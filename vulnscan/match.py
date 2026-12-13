"""설치 프로그램 ↔ 취약점 대조와 점수화."""
import re
from functools import cmp_to_key

# (표시 이름 정규식, 'vendor:product' 후보들). 이름이 다른 주요 프로그램은 여기에 추가한다.
ALIASES = [(re.compile(p, re.I), c.split()) for p, c in [
    (r"^Google Chrome$", "google:chrome"),
    (r"^Microsoft Edge$", "microsoft:edge_chromium microsoft:microsoft_edge_(chromium-based)"),
    (r"^Mozilla Firefox", "mozilla:firefox"),
    (r"^Mozilla Thunderbird", "mozilla:thunderbird"),
    (r"^(Naver )?Whale$|^네이버 웨일", "naver:whale naver:whale_browser"),
    (r"^7-Zip", "7-zip:7-zip igor_pavlov:7-zip"),
    (r"^WinRAR", "rarlab:winrar win.rar:winrar"),
    (r"^VLC media player", "videolan:vlc_media_player videolan:vlc"),
    (r"^Notepad\+\+", "notepad-plus-plus:notepad++ don_ho:notepad++"),
    (r"^Adobe Acrobat", "adobe:acrobat_reader_dc adobe:acrobat_dc adobe:acrobat_reader adobe:acrobat"),
    (r"^Java (\d+ )?(Update|SE Runtime)", "oracle:jre"),
    (r"^Java(\(TM\))? SE Development Kit", "oracle:jdk"),
    (r"^Python \d+\.\d+\.\d+ \((32|64)-bit\)$", "python:python python_software_foundation:cpython"),
    (r"^Node\.js$", "nodejs:node.js"),
    (r"^Git$|^Git version", "git-scm:git git_for_windows_project:git_for_windows gitforwindows:git"),
    (r"^PuTTY", "putty:putty simon_tatham:putty"),
    (r"^WinSCP", "winscp:winscp"),
    (r"^FileZilla", "filezilla-project:filezilla_client"),
    (r"^Wireshark", "wireshark:wireshark wireshark_foundation:wireshark"),
    (r"^OpenVPN", "openvpn:openvpn openvpn:connect"),
    (r"^Proton ?VPN$", "proton:protonvpn protonvpn:protonvpn proton:proton_vpn"),
    (r"^Zoom", "zoom:zoom zoom:meetings zoom:workplace_desktop"),
    (r"^Discord$", "discord:discord"),
    (r"^Slack", "slack:slack"),
    (r"^Telegram Desktop", "telegram:telegram_desktop"),
    (r"^TeamViewer", "teamviewer:teamviewer teamviewer:remote"),
    (r"^AnyDesk", "anydesk:anydesk"),
    (r"^iTunes", "apple:itunes"),
    (r"^Microsoft Visual Studio Code", "microsoft:visual_studio_code"),
    (r"^Docker Desktop", "docker:desktop docker:docker_desktop"),
    (r"^Oracle (VM )?VirtualBox", "oracle:vm_virtualbox"),
    (r"^VMware Workstation", "vmware:workstation"),
    (r"^LibreOffice", "libreoffice:libreoffice"),
    (r"^OpenOffice", "apache:openoffice"),
    (r"^(한컴오피스|한글과컴퓨터|Hancom Office|한글 \d)", "hancom:hancom_office hancom:hangul"),
    (r"^KeePass ", "keepass:keepass"),
    (r"^Foxit (PDF )?Reader", "foxit:pdf_reader foxitsoftware:foxit_reader foxit:reader"),
    (r"^OBS Studio", "obsproject:obs_studio"),
    (r"^NVIDIA (그래픽 드라이버|Graphics Driver)", "nvidia:gpu_display_driver nvidia:gpu_driver"),
    (r"^Steam$", "valvesoftware:steam_client"),
    (r"^PostgreSQL", "postgresql:postgresql"),
    (r"^MySQL Server", "oracle:mysql oracle:mysql_server"),
    (r"^GIMP", "gimp:gimp"),
    (r"^Audacity", "audacityteam:audacity"),
    (r"^카카오톡|^KakaoTalk", "kakao:kakaotalk kakaocorp:kakaotalk"),
    (r"^(알집|ALZip)", "estsoft:alzip"),
    (r"^(반디집|Bandizip)", "bandisoft:bandizip"),
    (r"^(곰플레이어|GOM Player)", "gomlab:gom_player gretech:gom_player"),
]]

SKIP_TARGETS = {"linux", "linux_kernel", "macos", "mac_os_x", "mac", "android", "iphone_os", "ios", "ipados",
                "node.js", "wordpress", "jenkins"}


# ---------------------------------------------------------------- 버전

def vkey(v):
    parts = re.findall(r"\d+|[a-z]+", str(v).lower().lstrip("v"))
    key = [(1, int(p), "") if p.isdigit() else (0, 0, p) for p in parts]
    while key and key[-1] == (1, 0, ""):
        key.pop()
    return key


def vcmp(a, b):
    x, y = vkey(a), vkey(b)
    n = max(len(x), len(y))
    pad = (1, 0, "")
    x, y = x + [pad] * (n - len(x)), y + [pad] * (n - len(y))
    return (x > y) - (x < y)


def affected_by(ver, row):
    """(해당 여부, 조치 버전 설명). 범위 정보가 전혀 없으면 판정하지 않는다."""
    bounds = [row["start_inc"], row["start_exc"], row["end_inc"], row["end_exc"]]
    if not any(bounds):
        exact = row["version"]
        return (exact not in ("*", "-", "") and vcmp(ver, exact) == 0), ""
    si, se, ei, ee = bounds
    if (si and vcmp(ver, si) < 0) or (se and vcmp(ver, se) <= 0):
        return False, ""
    if (ei and vcmp(ver, ei) > 0) or (ee and vcmp(ver, ee) >= 0):
        return False, ""
    return True, f"{ee} 이상" if ee else (f"{ei} 초과" if ei else "")


# CPE 에 운영체제 구분 없이 설명에만 다른 플랫폼 전용이라고 적힌 CVE
_OTHER_OS = re.compile(r"\b(?:Chrome|Firefox|Edge) (?:(?:on|for) )+(?:Android|iOS|macOS|Mac|Linux|ChromeOS)\b")


def other_platform(description):
    return bool(_OTHER_OS.search(description)) and "Windows" not in description


def branch(v):
    return tuple(vkey(v)[:2])


def patched_in_branch(ver, hit_row, rows):
    """같은 계열(major.minor)의 수정 버전 이상이면 넓은 범위의 행은 무시한다 (백포트 수정)."""
    if hit_row["start_inc"] and branch(hit_row["start_inc"]) == branch(ver):
        return False
    return any(r["end_exc"] and len(vkey(r["end_exc"])) >= 3 and branch(r["end_exc"]) == branch(ver)
               and vcmp(ver, r["end_exc"]) >= 0 for r in rows)


def recommended_fix(ver, findings):
    """'X 이상' 해결 버전 중 설치 계열의 최댓값, 없으면 전체 최댓값."""
    fixes = [f["fixed"][:-3] for f in findings if f["fixed"].endswith(" 이상") and vkey(f["fixed"][:-3])]
    same = [v for v in fixes if branch(v) == branch(ver)]
    return max(same or fixes, key=cmp_to_key(vcmp), default="")


_V = r"v?(\d+(?:[._\-]\d+)*[a-z]?)"


def kr_affected(ver, text):
    """'2.0 이상 2.5 미만' 같은 국문 표기 판정. 해석할 수 없으면 None."""
    if re.fullmatch(r"\s*(전|모든)\s*버전\s*", text):
        return True
    hit, parsed = False, False
    for line in re.split(r"\n|,", text):
        line = re.sub(r"\([^)]*\)", "", line).strip()
        if not line:
            continue
        lo = re.search(_V + r"\s*(?:버전)?\s*(이상|초과|부터)", line)
        hi = re.search(_V + r"(?:/\.?\d+)*\s*(?:버전)?\s*(미만|이하|및\s*이전|이전|까지)", line)
        tilde = re.search(_V + r"\s*~\s*" + _V, line)
        exact = re.fullmatch(_V + r"(?:\s*버전)?", line)
        if tilde and not (lo or hi):
            parsed = True
            hit |= vcmp(ver, tilde[1]) >= 0 and vcmp(ver, tilde[2]) <= 0
        elif lo or hi:
            parsed = True
            ok = True
            if lo:
                c = vcmp(ver, lo[1])
                ok &= c > 0 if lo[2] == "초과" else c >= 0
            if hi:
                c = vcmp(ver, hi[1])
                ok &= c < 0 if hi[2] in ("미만", "이전") else c <= 0
            hit |= ok
        elif exact:
            parsed = True
            hit |= vcmp(ver, exact[1]) == 0
    return hit if parsed else None


# ---------------------------------------------------------------- 이름

def clean_name(name, version=""):
    s = re.sub(r"\([^)]*\)|\[[^\]]*\]", " ", name)
    s = re.sub(r"\b(x64|x86|64-bit|32-bit|amd64)\b", " ", s, flags=re.I)
    if version:
        s = s.replace(version, " ")
    s = re.sub(r"\s(-\s*)?v?\d+(\.\d+)+.*$", " ", s)
    return re.sub(r"\s+", " ", s).strip(" -")


def real_version(prog):
    m = re.match(r"^Python (\d+\.\d+\.\d+)", prog["name"])
    if m:  # 레지스트리 버전(3.12.10150.0)은 실제 버전과 다름
        return m[1]
    if not prog["version"]:
        m = re.search(r"\d+(\.\d+)+", prog["name"])
        return m[0] if m else ""
    return prog["version"]


def candidates(con, prog):
    """[(vendor, product, 신뢰도)]"""
    for rx, cpes in ALIASES:
        if rx.search(prog["name"]):
            return [(*c.split(":", 1), "확정") for c in cpes]
    # 자동 추정: 제품명이 같고 게시자가 벤더와 일치할 때만 (오탐 억제)
    base = clean_name(prog["name"], prog["version"]).lower()
    pub = set(re.findall(r"[a-z0-9가-힣]{3,}", prog["publisher"].lower()))
    pub -= {"inc", "corp", "corporation", "ltd", "llc", "software", "the", "company", "technologies"}
    if not base or not pub:
        return []
    names = {base.replace(" ", "_")}
    head, _, rest = base.partition(" ")
    if rest and head in pub:
        names.add(rest.replace(" ", "_"))
    out = []
    for n in names:
        for r in con.execute("SELECT DISTINCT vendor FROM affected WHERE product=?", (n,)):
            if pub & set(re.findall(r"[a-z0-9가-힣]{3,}", r[0])):
                out.append((r[0], n, "추정"))
    return out


def _norm(s):
    return re.sub(r"[^a-z0-9가-힣+]", "", s.lower())


def kr_name_match(prog, product):
    base = clean_name(prog["name"], prog["version"])
    mine = {_norm(base)}
    words = base.split()
    if len(words) > 1 and words[0].lower() in prog["publisher"].lower():
        mine.add(_norm(" ".join(words[1:])))
    for part in re.split(r"\n|,| 및 ", product):
        theirs = _norm(clean_name(part))
        if len(theirs) >= 3 and theirs in mine:
            return True
    return False


# ---------------------------------------------------------------- 검사/점수

def finding_score(cvss, kev, kr):
    """0~100. CVSS×10, 실제 악용(KEV) +20(최소 90), 국내 권고 +5."""
    s = (cvss if cvss is not None else 5.0) * 10
    if kev:
        s = max(s + 20, 90)
    if kr:
        s += 5
    return min(round(s), 100)


def level(score):
    return "긴급" if score >= 90 else "높음" if score >= 70 else "보통" if score >= 40 else "낮음" if score > 0 else "해당 없음"


def program_score(findings):
    """가장 위험한 1건 + 건수 가산(최대 5)."""
    if not findings:
        return 0
    return min(100, max(f["score"] for f in findings) + min(5, (len(findings) - 1) // 5))


def device_score(program_scores):
    """가장 위험한 프로그램 + 다른 위험 프로그램 가산(높음 이상 3점, 보통 1점)."""
    s = sorted((x for x in program_scores if x), reverse=True)
    if not s:
        return 0
    return min(100, s[0] + sum(3 if x >= 70 else 1 if x >= 40 else 0 for x in s[1:]))


def _cve_info(con, cve_id):
    c = con.execute("SELECT * FROM cve WHERE id=?", (cve_id,)).fetchone()
    k = con.execute("SELECT * FROM kev WHERE cve_id=?", (cve_id,)).fetchone()
    a = con.execute("""SELECT a.title, a.url, a.date FROM advisory_cve x JOIN advisory a
                       ON a.source=x.source AND a.ntt_id=x.ntt_id WHERE x.cve_id=? ORDER BY a.date DESC LIMIT 3""",
                    (cve_id,)).fetchall()
    return c, k, [dict(r) for r in a]


def _finding(con, cve_id, confidence, fixed, advisory=None):
    c, k, kr = _cve_info(con, cve_id) if cve_id else (None, None, [])
    if advisory and advisory not in kr:
        kr.insert(0, advisory)
    cvss = c["cvss"] if c else None
    return {
        "id": cve_id or "국내 권고(CVE 없음)", "cvss": cvss, "cvss_version": c["cvss_version"] if c else None,
        "severity": (c["severity"] if c else "") or "", "kev": bool(k), "fixed": fixed, "confidence": confidence,
        "description": (c["description"] if c else "") or (advisory or {}).get("title", ""),
        "advisories": kr, "score": finding_score(cvss, k, kr),
    }


SAFE, UNKNOWN = "알려진 취약점 없음", "확인 불가"

# 공식 내려받기·업데이트 안내 페이지
VENDOR_PAGES = [(re.compile(p, re.I), u) for p, u in [
    (r"^Google Chrome$", "https://www.google.com/chrome/"),
    (r"^Microsoft Edge", "https://www.microsoft.com/edge/download"),
    (r"^Mozilla Firefox", "https://www.mozilla.org/firefox/new/"),
    (r"^Mozilla Thunderbird", "https://www.thunderbird.net/"),
    (r"^Python ", "https://www.python.org/downloads/windows/"),
    (r"^7-Zip", "https://www.7-zip.org/download.html"),
    (r"^WinRAR", "https://www.rarlab.com/download.htm"),
    (r"^VLC", "https://www.videolan.org/vlc/"),
    (r"^Notepad\+\+", "https://notepad-plus-plus.org/downloads/"),
    (r"^Adobe Acrobat", "https://helpx.adobe.com/security.html"),
    (r"^Git", "https://git-scm.com/downloads/win"),
    (r"^Node\.js", "https://nodejs.org/en/download"),
    (r"^NVIDIA (그래픽|Graphics)", "https://www.nvidia.com/drivers/"),
]]


def advice(name, ver, findings):
    """(권장 버전 문구, 덧붙일 안내)"""
    if not findings:
        return "", ""
    fix = recommended_fix(ver, findings)
    m = re.match(r"^Python 3\.12\.", name)
    if m and fix and vcmp(fix, "3.12.10") > 0:
        return "3.13 이상 최신 버전", "3.12.11부터는 공식 Windows 설치 파일이 제공되지 않아 상위 버전으로 올려야 합니다."
    return (f"{fix} 이상" if fix else "공급사 최신 버전"), ""


def scan(con, programs):
    kr_rows = con.execute("""SELECT p.*, a.title, a.url, a.date FROM advisory_product p JOIN advisory a
                             ON a.source=p.source AND a.ntt_id=p.ntt_id""").fetchall()
    results = []
    for prog in programs:
        ver = real_version(prog)
        cands = candidates(con, prog)
        found, review = {}, {}
        for vendor, product, confidence in cands:
            if not ver:
                break
            rows = {}
            for row in con.execute("SELECT * FROM affected WHERE product=? AND vendor=?", (product, vendor)):
                if row["target_sw"] not in SKIP_TARGETS:
                    rows.setdefault(row["cve_id"], []).append(row)
            for cve_id, group in rows.items():
                for row in group:
                    hit, fixed = affected_by(ver, row)
                    if hit and cve_id not in found and not patched_in_branch(ver, row, group):
                        finding = _finding(con, cve_id, confidence, fixed)
                        if not other_platform(finding["description"]):
                            found[cve_id] = finding
        kr_matched = False
        for row in kr_rows:
            if row["os"] and not re.search(r"windows|윈도|전체", row["os"], re.I):
                continue
            if not kr_name_match(prog, row["product"]):
                continue
            kr_matched = True
            adv = {"title": row["title"], "url": row["url"], "date": row["date"]}
            hit = kr_affected(ver, row["affected"]) if ver else None
            key = row["cve_id"] or row["url"]
            if hit:
                found.setdefault(key, _finding(con, row["cve_id"], "국내 권고", row["fixed"], adv))
            elif hit is None:
                review[row["url"]] = {**adv, "affected": row["affected"]}
        findings = sorted(found.values(), key=lambda f: (-f["score"], f["id"]))
        matched = bool(ver) and (bool(cands) and _known(con, cands) or kr_matched)
        score = program_score(findings)
        results.append({
            **prog, "checked_version": ver, "findings": findings, "review": list(review.values()),
            "score": score, "level": level(score),
            "recommended": advice(prog["name"], ver, findings)[0], "note": advice(prog["name"], ver, findings)[1],
            "download": next((u for rx, u in VENDOR_PAGES if rx.search(prog["name"])), ""),
            "status": "취약" if findings else "확인 필요" if review else SAFE if matched else UNKNOWN,
        })
    results.sort(key=lambda r: (-r["score"], r["status"] == UNKNOWN, r["name"].lower()))
    return {"score": device_score([r["score"] for r in results]), "programs": results}


def _known(con, cands):
    return any(con.execute("SELECT 1 FROM affected WHERE product=? AND vendor=? LIMIT 1", (p, v)).fetchone()
               for v, p, _ in cands)
