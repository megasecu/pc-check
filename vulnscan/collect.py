"""NVD(CVE·CVSS·CPE), CISA KEV, 국내(KISA)·국외(CISA·MSRC·CERT/CC) 보안 권고 수집."""
import datetime as dt
import gzip
import hashlib
import html
import io
import json
import re
import shutil
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser

from . import db

UA = "vuln-checker/0.1"
NVD = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
BOHO = "https://www.boho.or.kr/kr/bbs/{}.do?menuNo=205020&bbsId=B0000133"
BOHO_VUL = "https://www.boho.or.kr/kr/bbs/{}.do?menuNo=205023&bbsId=B0000302"  # 취약점 정보 (국산 제품 포함)
VUL_SOURCE = "KISA 취약점 정보"
VUL_ROW = re.compile(r'nttId=(\d+)">\s*(.*?)\s*</a>.*?data-label="심각도 :">\s*<span[^>]*>\s*(\w*)\s*</span>'
                     r'.*?data-label="CVSS :">\s*([\d.]*)\s*</td>.*?data-label="게시일 :">\s*([\d-]+)', re.S)
MAX_TEXT = 100 * 1024 * 1024  # 권고·목록 응답 크기 상한
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


class SafeRedirects(urllib.request.HTTPRedirectHandler):
    """https 요청이 http 로 바뀌는 이동은 따라가지 않는다."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if req.full_url.startswith("https:") and urllib.parse.urlsplit(newurl).scheme != "https":
            raise ValueError("안전하지 않은 주소로 이동하려고 합니다.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(url, tries=3):
    for i in range(tries):
        try:
            opener = urllib.request.build_opener(SafeRedirects)
            return opener.open(urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"}), timeout=120)
        except OSError:
            if i == tries - 1:
                raise
            time.sleep(3 * (i + 1))


def _text(url):
    with _open(url) as r:
        return r.read(MAX_TEXT).decode("utf-8", "replace")


# ---------------------------------------------------------------- NVD

def iter_vulnerabilities(stream, chunk=1 << 20):
    """수백 MB 피드를 통째로 메모리에 올리지 않고 항목 단위로 읽는다."""
    dec = json.JSONDecoder()
    buf, key = "", re.compile(r'"vulnerabilities"\s*:\s*\[')  # 연도 피드는 들여쓰기 형식
    while not (found := key.search(buf)):
        more = stream.read(chunk)
        if not more:
            raise ValueError("NVD 피드 형식이 예상과 다릅니다")
        buf += more
    pos = found.end()
    while True:
        while pos < len(buf) and buf[pos] in " \r\n\t,":
            pos += 1
        if pos < len(buf) and buf[pos] == "]":
            while stream.read(chunk):  # 해시 검증을 위해 끝까지 읽음
                pass
            return
        try:
            obj, pos = dec.raw_decode(buf, pos)
        except json.JSONDecodeError:
            more = stream.read(chunk)
            if not more:
                raise ValueError("NVD 피드가 중간에 끊겼습니다")
            buf, pos = buf[pos:] + more, 0
            continue
        yield obj["cve"]


class _Hashing(io.RawIOBase):
    def __init__(self, raw):
        self.raw, self.sha = raw, hashlib.sha256()

    def readable(self):
        return True

    def readinto(self, b):
        n = self.raw.readinto(b)
        self.sha.update(b[:n])
        return n


def _cvss(metrics):
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        items = sorted(metrics.get(key, []), key=lambda m: m.get("type") != "Primary")
        if items:
            d = items[0]["cvssData"]
            sev = d.get("baseSeverity") or items[0].get("baseSeverity", "")
            return d.get("baseScore"), d.get("version"), d.get("vectorString"), sev
    return None, None, None, ""


def slug(s):
    return re.sub(r"\s+", "_", s.strip().lower())


_NON_WIN = re.compile(r"linux|mac|android|ios|iphone|ipad|unix|bsd|debian|ubuntu")


def _nvd_rows(cve):
    for conf in cve.get("configurations", []):
        matches = [m for n in conf.get("nodes", []) for m in n.get("cpeMatch", [])]
        # "앱 AND 운영체제" 구성에서 운영체제가 Windows 가 아니면 제외
        if conf.get("operator") == "AND":
            platforms = [m["criteria"] for m in matches if not m.get("vulnerable") and m["criteria"].startswith("cpe:2.3:o:")]
            if platforms and not any(":microsoft:windows" in p for p in platforms):
                continue
        for m in matches:
            if not m.get("vulnerable"):
                continue
            p = [x.replace("\\", "") for x in re.split(r"(?<!\\):", m["criteria"])]
            if len(p) < 13 or p[2] != "a":
                continue
            yield (cve["id"], p[3], p[4], p[10], p[5], m.get("versionStartIncluding"),
                   m.get("versionStartExcluding"), m.get("versionEndIncluding"), m.get("versionEndExcluding"), "nvd")


def _cna_rows(cve):
    """NVD 분석(CPE)이 아직 없는 CVE 는 발급기관의 affected 정보를 사용한다."""
    for src in cve.get("affected", []):
        for a in src.get("affectedData", []):
            vendor, product = slug(a.get("vendor") or ""), slug(a.get("product") or "")
            if not product or product == "n/a":
                continue
            plats = " ".join(a.get("platforms") or []).lower()
            if plats and "windows" not in plats and _NON_WIN.search(plats):
                continue
            for v in a.get("versions") or []:
                if v.get("status") != "affected" or v.get("versionType") == "git":
                    continue
                ver = str(v.get("version") or "").strip()
                lt, le = v.get("lessThan"), v.get("lessThanOrEqual")
                if lt or le:
                    start = None if ver in ("", "0", "*", "n/a", "unspecified", lt) else ver
                    yield (cve["id"], vendor, product, "*", "*", start, None,
                           None if le == "*" else le, None if lt == "*" else lt, "cna")
                elif re.match(r"^\d[\w.\-]*$", ver):
                    yield (cve["id"], vendor, product, "*", ver, None, None, None, None, "cna")


def store_cve(con, cve):
    cid = cve["id"]
    con.execute("DELETE FROM affected WHERE cve_id=?", (cid,))
    if cve.get("vulnStatus") == "Rejected":
        con.execute("DELETE FROM cve WHERE id=?", (cid,))
        return
    desc = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
    con.execute("INSERT OR REPLACE INTO cve VALUES (?,?,?,?,?,?,?,?)",
                (cid, cve.get("published"), cve.get("lastModified"), desc, *_cvss(cve.get("metrics", {}))))
    rows = list(_nvd_rows(cve))
    if not cve.get("configurations"):
        rows = list(_cna_rows(cve))
    con.executemany("INSERT INTO affected VALUES (?,?,?,?,?,?,?,?,?,?)", rows)


def update_feed(con, name, log=print, cache=None):
    """name: 연도 또는 'modified'. 내용이 바뀌지 않았으면 건너뛴다."""
    meta = dict(line.split(":", 1) for line in _text(NVD.format(name) + ".meta").split())
    sha = meta["sha256"].lower()
    if db.get_meta(con, f"nvd_sha_{name}") == sha:
        log(f"  NVD {name}: 변경 없음")
        return False
    cache = cache or db.ROOT / "data" / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / f"{name}.json.gz"
    with _open(NVD.format(name) + ".json.gz") as r, open(path, "wb") as f:
        shutil.copyfileobj(r, f)
    n = 0
    with con:  # 실패하면 전체 롤백
        with gzip.open(path, "rb") as gz:
            hashing = _Hashing(gz)
            reader = io.TextIOWrapper(io.BufferedReader(hashing), encoding="utf-8")
            for cve in iter_vulnerabilities(reader):
                store_cve(con, cve)
                n += 1
            if hashing.sha.hexdigest() != sha:
                raise ValueError(f"NVD {name}: SHA-256 불일치 (다시 실행하세요)")
        db.set_meta(con, f"nvd_sha_{name}", sha)
    path.unlink()
    log(f"  NVD {name}: {n:,}건 반영")
    return True


def _mark(con, key, add=(), remove=()):
    """meta 의 쉼표 목록(연도 등)에 넣고 뺀다."""
    items = {x for x in (db.get_meta(con, key, "") or "").split(",") if x}
    items = (items | {str(x) for x in add}) - {str(x) for x in remove}
    with con:
        db.set_meta(con, key, ",".join(sorted(items)))


def update_nvd(con, years=None, log=print):
    """연도 파일을 하나씩 받아 그때그때 저장한다. 중간에 끊겨도 받은 연도는 남고, 다시 실행하면 나머지만 받는다."""
    years = sorted(years or range(2002, dt.date.today().year + 1))
    failed = []
    for name in [*years, "modified"]:
        try:
            update_feed(con, name, log)
        except Exception as e:  # 한 해가 실패해도 나머지 연도는 받는다
            failed.append(name)
            _mark(con, "nvd_failed_years", add=[name])
            log(f"  NVD {name}: 실패: {e}")
            continue
        _mark(con, "nvd_years", add=[] if name == "modified" else [name])
        _mark(con, "nvd_failed_years", remove=[name])
    if failed:
        raise RuntimeError(f"받지 못한 파일: {', '.join(map(str, failed))}")


def update_kev(con, log=print):
    data = json.loads(_text(KEV))
    with con:
        con.execute("DELETE FROM kev")
        con.executemany("INSERT OR REPLACE INTO kev VALUES (?,?,?,?)", [
            (v["cveID"], v.get("dateAdded"), v.get("knownRansomwareCampaignUse"), v.get("vulnerabilityName"))
            for v in data["vulnerabilities"]])
        con.execute("DELETE FROM kev_detail")
        con.executemany("INSERT OR REPLACE INTO kev_detail VALUES (?,?,?,?,?)", [
            (v["cveID"], v.get("vendorProject"), v.get("product"), v.get("requiredAction"), v.get("dueDate"))
            for v in data["vulnerabilities"]])
    log(f"  CISA KEV(실제 악용): {len(data['vulnerabilities']):,}건")


# ---------------------------------------------------------------- KISA

class _Tables(HTMLParser):
    """표를 [[셀,...],...] 로 변환 (rowspan/colspan 전개)."""

    def __init__(self):
        super().__init__()
        self.tables, self.text = [], []
        self.rows = self.cell = None
        self.spans, self.row = {}, []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "table":
            self.rows, self.spans = [], {}
        elif tag == "tr":
            self.row = []
        elif tag in ("td", "th"):
            num = lambda k: int(a[k]) if str(a.get(k, "")).isdigit() else 1
            self.cell = [[], min(num("rowspan"), 500), min(num("colspan"), 20)]
        elif tag in ("br", "p") and self.cell:
            self.cell[0].append("\n")

    def _fill(self):
        while len(self.row) in self.spans:
            col = len(self.row)
            value, left = self.spans[col]
            self.row.append(value)
            if left <= 1:
                del self.spans[col]
            else:
                self.spans[col] = (value, left - 1)

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self.cell:
            parts, rs, cs = self.cell
            value = re.sub(r"[^\S\n]+", " ", "".join(parts)).strip()
            for _ in range(cs):
                self._fill()
                if rs > 1:
                    self.spans[len(self.row)] = (value, rs - 1)
                self.row.append(value)
            self.cell = None
        elif tag == "tr" and self.rows is not None:
            self._fill()
            self.rows.append(self.row)
            self.row = []
        elif tag == "table" and self.rows is not None:
            self.tables.append(self.rows)
            self.rows = None

    def handle_data(self, data):
        self.text.append(data)
        if self.cell:
            self.cell[0].append(data)


def parse_advisory(body):
    """본문 HTML -> (평문, [(cve, 제품명, 영향버전, 해결버전, 운영체제)])."""
    p = _Tables()
    p.feed(body)
    products = []
    for table in p.tables:
        if not table:
            continue
        head = [re.sub(r"\s", "", c) for c in table[0]]
        col = lambda *keys: next((i for i, h in enumerate(head) if any(k in h for k in keys)), None)
        ip, ia = col("제품명", "제품"), col("영향받는버전", "영향버전", "취약버전", "영향을받는버전")
        if ip is None or ia is None:
            continue
        ic, ifx, ios = col("취약점", "CVE"), col("해결", "패치"), col("운영체제")
        for row in table[1:]:
            get = lambda i: row[i] if i is not None and i < len(row) else ""
            cves = CVE_RE.findall(get(ic)) or [""]
            for cve in cves:
                products.append((cve, get(ip), get(ia), get(ifx), get(ios)))
    return re.sub(r"\s+", " ", "".join(p.text)).strip(), products


def update_kisa(con, pages=30, log=print, delay=0.3):
    new = 0
    for page in range(1, pages + 1):
        listing = _text(BOHO.format("list") + f"&pageIndex={page}")
        rows = re.findall(r'nttId=(\d+)">\s*(.*?)\s*</a>.*?<td class="date">([\d-]+)</td>', listing, re.S)
        if not rows:
            break
        for nid, title, date in rows:
            if con.execute("SELECT 1 FROM advisory WHERE source='KISA' AND ntt_id=?", (nid,)).fetchone():
                continue
            url = BOHO.format("view") + f"&nttId={nid}"
            page_html = _text(url)
            start = page_html.find('class="content_html"')
            if start < 0:
                log(f"  KISA {nid}: 본문을 찾지 못해 건너뜀")
                continue
            end = page_html.find('<div class="content">', start)
            body = page_html[page_html.index(">", start) + 1: end if end > 0 else None]
            text, products = parse_advisory(body)
            title = html.unescape(title).strip()
            with con:
                con.execute("INSERT INTO advisory VALUES ('KISA',?,?,?,?,?)", (nid, title, date, url, text[:20000]))
                con.executemany("INSERT INTO advisory_cve VALUES ('KISA',?,?)",
                                [(nid, c) for c in sorted(set(CVE_RE.findall(title + " " + text)))])
                con.executemany("INSERT INTO advisory_product VALUES ('KISA',?,?,?,?,?,?)",
                                [(nid, *row) for row in products])
            new += 1
            time.sleep(delay)
        log(f"  KISA 보안공지 {page}/{pages}쪽 (신규 {new}건)")


def _body(page_html):
    """게시글 본문 HTML. 못 찾으면 None."""
    start = page_html.find('class="content_html"')
    if start < 0:
        return None
    start = page_html.index(">", start) + 1
    ends = [i for i in (page_html.find('<div class="content">', start), page_html.find("<script", start)) if i > 0]
    return page_html[start:min(ends)] if ends else page_html[start:]


def update_kisa_vul(con, pages=30, log=print, delay=0.3):
    """보호나라 '취약점 정보' 게시판. CVE 마다 심각도·CVSS 와 영향받는 제품 표가 있다."""
    new = 0
    for page in range(1, pages + 1):
        rows = VUL_ROW.findall(_text(BOHO_VUL.format("list") + f"&pageIndex={page}"))
        if not rows:
            break
        for nid, title, severity, cvss, date in rows:
            if con.execute("SELECT 1 FROM advisory WHERE source=? AND ntt_id=?", (VUL_SOURCE, nid)).fetchone():
                continue
            url = BOHO_VUL.format("view") + f"&nttId={nid}"
            body = _body(_text(url))
            if body is None:
                log(f"  {VUL_SOURCE} {nid}: 본문을 찾지 못해 건너뜀")
                continue
            text, products = parse_advisory(body)
            title = html.unescape(title).strip()
            cves = sorted(set(CVE_RE.findall(title)))
            with con:
                con.execute("INSERT INTO advisory VALUES (?,?,?,?,?,?)", (VUL_SOURCE, nid, title, date, url, text[:20000]))
                for cve in cves:
                    con.execute("INSERT INTO advisory_cve VALUES (?,?,?)", (VUL_SOURCE, nid, cve))
                    # NVD 에 아직 없는 국산 제품 CVE 는 게시판의 점수를 쓴다. 있으면 NVD 값을 그대로 둔다.
                    con.execute("INSERT OR IGNORE INTO cve VALUES (?,?,?,?,?,?,?,?)",
                                (cve, date, date, title.split("|")[-1].strip(), float(cvss) if cvss else None, "",
                                 "", severity.upper()))
                con.executemany("INSERT INTO advisory_product VALUES (?,?,?,?,?,?,?)",
                                [(VUL_SOURCE, nid, cve, *row[1:]) for row in products for cve in ([row[0]] if row[0] else cves or [""])])
            new += 1
            time.sleep(delay)
        log(f"  {VUL_SOURCE} {page}/{pages}쪽 (신규 {new}건)")


# ---------------------------------------------------------------- 국외 권고

# CISA 는 KEV 목록으로 반영한다 (권고 RSS 는 자동 수집 요청을 거부함)
INTL_FEEDS = (("Microsoft", "https://api.msrc.microsoft.com/update-guide/rss"),
              ("CERT/CC", "https://www.kb.cert.org/vuls/atomfeed/"))


def _iso_date(text):
    text = (text or "").strip()
    if re.match(r"\d{4}-\d\d-\d\d", text):
        return text[:10]
    try:
        return parsedate_to_datetime(text).date().isoformat()
    except (TypeError, ValueError):
        pass
    try:  # CISA: "Thu, 10 Dec 26 12:00:00 +0000" 등
        return dt.datetime.strptime(" ".join(text.split()[1:4]), "%d %b %y").date().isoformat()
    except ValueError:
        return ""


def parse_feed(data):
    """RSS 2.0 / Atom -> [(url, 제목, 날짜, CVE 목록)]"""
    root = ET.fromstring(data.lstrip(b"\xef\xbb\xbf \r\n"))
    local = lambda e: e.tag.rsplit("}", 1)[-1]
    out = []
    for item in root.iter():
        if local(item) not in ("item", "entry"):
            continue
        fields, link = {}, ""
        for child in item:
            if local(child) == "link":
                link = link or (child.get("href") or child.text or "").strip()
            fields.setdefault(local(child), (child.text or "").strip())
        text = " ".join(fields.values())
        if link.startswith("https://") and fields.get("title"):
            date = _iso_date(fields.get("pubDate") or fields.get("published") or fields.get("updated"))
            out.append((link, fields["title"], date, ",".join(sorted(set(CVE_RE.findall(text))))))
    return out


def update_intl(con, log=print):
    errors = []
    for source, url in INTL_FEEDS:
        try:
            with _open(url) as r:
                items = parse_feed(r.read(MAX_TEXT))
            with con:
                con.executemany("INSERT OR REPLACE INTO intl VALUES (?,?,?,?,?)",
                                [(source, link, title, date, cves) for link, title, date, cves in items])
            log(f"  {source}: {len(items):,}건")
        except Exception as e:
            errors.append(f"{source}({e})")
    if errors:
        raise RuntimeError(", ".join(errors))


def update_all(con, years=None, kisa_pages=30, log=print, only=None):
    """소스별로 실패를 분리한다. 실패한 소스 이름 목록을 돌려준다. only: 'nvd' 또는 'other' 만 나눠서 수집."""
    failed = []
    jobs = [("NVD", lambda: update_nvd(con, years, log)),
            ("CISA KEV", lambda: update_kev(con, log)),
            ("KISA", lambda: update_kisa(con, kisa_pages, log)),
            (VUL_SOURCE, lambda: update_kisa_vul(con, kisa_pages, log)),
            ("국외 권고", lambda: update_intl(con, log))]
    if only:
        jobs = [j for j in jobs if (j[0] == "NVD") == (only == "nvd")]
    for name, job in jobs:
        log(f"[{name}] 수집 시작")
        try:
            job()
        except Exception as e:  # 한 곳이 막혀도 나머지는 계속
            failed.append(name)
            log(f"  실패: {e}")
    if len(failed) < len(jobs):
        with con:
            db.set_meta(con, "updated", dt.datetime.now().strftime("%Y-%m-%d %H:%M"))
            db.set_meta(con, "failed_sources", ", ".join(failed))
    return failed
