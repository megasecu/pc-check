"""정적 사이트 내보내기: 화면, 데이터(JSON), 점검 도구 ZIP, exe 갱신용 DB.

결과물 site/ 폴더를 그대로 정적 호스팅(GitHub Pages 등)에 올리면 된다.
"""
import datetime as dt
import functools
import gzip
import hashlib
import json
import shutil
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import db, match, package

SITE = db.ROOT / "site"
STATIC = Path(__file__).parent / "static"
MIN_CVE, MIN_KEV = 10_000, 1_000  # 정상 수집이면 이보다 훨씬 많다
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

# 빠른 확인에서 고를 수 있는 프로그램: (화면 이름, match.ALIASES 가 알아보는 설치 이름)
PROGRAMS = [(n, n) for n in ("Google Chrome", "Microsoft Edge", "Mozilla Firefox", "7-Zip", "WinRAR", "VLC media player",
                             "Notepad++", "Node.js", "Git", "Zoom", "Discord", "TeamViewer", "PuTTY", "WinSCP",
                             "FileZilla", "Wireshark", "LibreOffice")] + [
    ("Adobe Acrobat Reader", "Adobe Acrobat Reader"), ("Python", "Python 3.0.0 (64-bit)"), ("카카오톡", "카카오톡"),
    ("반디집", "반디집"), ("알집", "ALZip"), ("곰플레이어", "곰플레이어"), ("한컴오피스", "한컴오피스")]


def _rows(con, sql, args=()):
    return [dict(r) for r in con.execute(sql, args)]


def _write(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")


def _sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def _programs(con, out):
    index = []
    for i, (label, installed) in enumerate(PROGRAMS):
        prog = {"name": installed, "version": "", "publisher": ""}
        cves = {}
        for vendor, product, _ in match.candidates(con, prog):
            sql = """SELECT a.*, c.cvss, c.severity, c.description, EXISTS(SELECT 1 FROM kev k WHERE k.cve_id=a.cve_id) kev
                     FROM affected a JOIN cve c ON c.id=a.cve_id WHERE a.product=? AND a.vendor=?"""
            for r in con.execute(sql, (product, vendor)):
                if r["target_sw"] in match.SKIP_TARGETS or match.other_platform(r["description"]):
                    continue
                entry = cves.setdefault(r["cve_id"], [r["cve_id"], r["cvss"], r["severity"], r["kev"], []])
                entry[4].append([r["version"], r["start_inc"], r["start_exc"], r["end_inc"], r["end_exc"]])
        if not cves:
            continue
        download = next((u for rx, u in match.VENDOR_PAGES if rx.search(installed)), "")
        _write(out / "check" / f"{i}.json", {"name": label, "download": download, "cves": list(cves.values())})
        index.append({"name": label, "file": f"check/{i}.json"})
    _write(out / "programs.json", index)


def _cves(con, out):
    """검색 목록(search.json)과 상세(cve/연도-번호대.json)."""
    kev = {r["cve_id"]: {"action": r["action"]} for r in con.execute(
        "SELECT k.cve_id, d.action FROM kev k LEFT JOIN kev_detail d ON d.cve_id=k.cve_id")}
    affected, kr, products, intl = {}, {}, {}, {}
    for r in con.execute("SELECT cve_id, vendor, product, version, start_inc, start_exc, end_inc, end_exc FROM affected"):
        affected.setdefault(r[0], []).append(list(r[1:]))
    for r in con.execute("""SELECT DISTINCT x.cve_id, a.title, a.date, a.url FROM advisory_cve x JOIN advisory a
                            ON a.source=x.source AND a.ntt_id=x.ntt_id ORDER BY a.date DESC"""):
        kr.setdefault(r[0], []).append({"title": r[1], "date": r[2], "url": r[3]})
    for r in con.execute("SELECT DISTINCT cve_id, product, affected, fixed FROM advisory_product WHERE cve_id<>''"):
        products.setdefault(r[0], []).append(list(r[1:]))
    for r in con.execute("SELECT title, date, url, cves FROM intl ORDER BY date DESC"):
        for cve in filter(None, r["cves"].split(",")):
            intl.setdefault(cve, []).append({"title": r["title"], "date": r["date"], "url": r["url"]})

    search, buckets = [], {}
    for c in con.execute("SELECT * FROM cve ORDER BY published DESC"):
        cid = c["id"]
        _, year, number = cid.split("-")
        rows = affected.get(cid, [])
        names = " ".join(sorted({f"{r[0]} {r[1]}" for r in rows}))[:200]
        severity = (c["severity"] or "").upper()
        search.append([cid, (c["published"] or "")[:10], c["cvss"], severity, int(cid in kev), c["description"][:140], names])
        buckets.setdefault(f"{year}-{int(number) // 1000}", {})[cid] = {
            "cvss": c["cvss"], "severity": severity, "vector": c["vector"], "description": c["description"][:600] + ("…" if len(c["description"]) > 600 else ""),
            "kev": kev.get(cid), "affected": rows[:60], "kr": kr.get(cid, []),
            "kr_products": products.get(cid, [])[:60], "intl": intl.get(cid, [])[:10]}
    _write(out / "search.json", search)
    for name, items in buckets.items():
        _write(out / "cve" / f"{name}.json", items)
    return {r[0] for r in search}


def _summary(con, out, known):
    sev = dict(con.execute("SELECT upper(severity), COUNT(*) FROM cve GROUP BY upper(severity)").fetchall())
    first = (dt.date.today().replace(day=1) - dt.timedelta(days=334)).replace(day=1).isoformat()
    kr = _rows(con, "SELECT 'KISA' source, title, date, url FROM advisory ORDER BY date DESC, ntt_id DESC")
    intl = _rows(con, "SELECT source, title, date, url FROM intl ORDER BY date DESC LIMIT 2000")
    action = _rows(con, """SELECT k.cve_id, k.name title, k.date_added date, d.action FROM kev k
                           LEFT JOIN kev_detail d ON d.cve_id=k.cve_id ORDER BY k.date_added DESC""")
    recent = _rows(con, """SELECT k.cve_id, k.date_added, k.name, c.cvss, c.severity FROM kev k
                           LEFT JOIN cve c ON c.id=k.cve_id ORDER BY k.date_added DESC, k.cve_id DESC LIMIT 8""")
    stats = db.stats(con)
    _write(out / "summary.json", {
        "stats": {"updated": stats["updated"], "cve": stats["cve"], "kev": stats["kev"], "advisory": stats["advisory"],
                  "intl": con.execute("SELECT COUNT(*) FROM intl").fetchone()[0]},
        "severity": [{"name": s, "count": sev.get(s, 0)} for s in SEVERITIES]
                    + [{"name": "NONE", "count": sum(v for k, v in sev.items() if k not in SEVERITIES)}],
        "monthly": _rows(con, "SELECT substr(published,1,7) month, COUNT(*) count FROM cve WHERE published>=? GROUP BY month ORDER BY month", (first,)),
        "kev": [{**k, "searchable": k["cve_id"] in known} for k in recent], "kr": kr[:8], "intl": intl[:8]})
    _write(out / "kr.json", kr)
    _write(out / "intl.json", intl)
    _write(out / "action.json", action)


def export(slim_path, site=None):
    """선별 DB(slim_path)로 site 폴더를 만든다."""
    site = Path(site or SITE)
    shutil.rmtree(site, ignore_errors=True)
    data = site / "data"
    data.mkdir(parents=True)
    for name in ("index.html", "app.js", "app.css"):
        shutil.copy(STATIC / name, site / name)
    (site / ".nojekyll").write_text("")

    con = db.connect(slim_path)
    known = _cves(con, data)
    _summary(con, data, known)
    _programs(con, data)
    version = db.get_meta(con, "updated", "")
    con.close()

    # exe 갱신용 DB
    (site / "db").mkdir()
    packed = site / "db" / "vuln.db.gz"
    with open(slim_path, "rb") as src, gzip.open(packed, "wb", compresslevel=9) as dst:
        shutil.copyfileobj(src, dst)
    _write(site / "db" / "manifest.json", {"schema": 1, "version": version, "size": packed.stat().st_size,
                                           "sha256": _sha256(packed), "db_sha256": _sha256(slim_path)})

    info = {"ready": False}
    if package.ZIP.exists() and package.INFO.exists():
        (site / "downloads").mkdir()
        shutil.copy(package.ZIP, site / "downloads" / package.ZIP.name)
        info = {"ready": True, **json.loads(package.INFO.read_text(encoding="utf-8"))}
    _write(data / "package.json", info)
    return site


def publishable(slim_path):
    """수집이 덜 된 DB를 배포하면 '안전함'으로 잘못 알리게 되므로 막는다. 문제가 있으면 이유를 돌려준다."""
    con = db.connect(slim_path)
    stats, failed = db.stats(con), db.get_meta(con, "failed_sources", "")
    con.close()
    if "NVD" in failed or "CISA KEV" in failed:
        return f"필수 정보를 가져오지 못했습니다: {failed}"
    if stats["cve"] < MIN_CVE or stats["kev"] < MIN_KEV:
        return f"CVE {stats['cve']:,}건, 실제 악용 {stats['kev']:,}건으로 너무 적습니다."
    return ""


def build(url=""):
    """패키지와 사이트를 함께 만든다. url 은 사이트를 올릴 https 주소(exe 가 DB를 받아 갈 곳)."""
    if code := package.build(url):
        return code
    staging = package.DIST / "site-db" / "vuln.db"
    package.slim_db(db.DEFAULT_DB, staging)
    if problem := publishable(staging):
        print("배포하지 않습니다. " + problem)
        return 1
    export(staging)
    shutil.rmtree(staging.parent)
    files = [p for p in SITE.rglob("*") if p.is_file()]
    print(f"완료: site/ 폴더 (파일 {len(files):,}개, {sum(p.stat().st_size for p in files) / 1e6:.0f} MB)")
    return 0


def serve(port=8765):
    """내보낸 site/ 를 이 PC에서만 미리 본다."""
    if not (SITE / "index.html").exists():
        print("site 폴더가 없습니다. 먼저 'python -m vulnscan site'를 실행하세요.")
        return 1
    handler = functools.partial(SimpleHTTPRequestHandler, directory=str(SITE))
    print(f"미리 보기: http://127.0.0.1:{port}  (끝내려면 Ctrl+C)")
    try:
        ThreadingHTTPServer(("127.0.0.1", port), handler).serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
