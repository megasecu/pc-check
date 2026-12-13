"""점검 도구 ZIP: 맨 위에는 점검 시작 하나, 나머지는 app 폴더. Windows 에 기본으로 있는 것만으로 실행된다."""
import io
import json
import zipfile
from pathlib import Path

from . import db, match, report

HERE = Path(__file__).parent

# 두 번 눌러 실행하는 파일. Windows 기본 설정은 내려받은 PowerShell 스크립트를 막으므로,
# 설정을 바꾸지 않고 이번 실행에만 허용해 PC-Check.ps1 하나를 연다.
LAUNCHER = """@echo off
cd /d "%~dp0"
if not exist "app\\PC-Check.ps1" goto unzip
"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "app\\PC-Check.ps1" %*
if errorlevel 1 pause
exit /b
:unzip
chcp 65001 >nul
echo 압축을 먼저 모두 푼 다음, 풀린 폴더에서 '점검 시작'을 실행해 주세요.
pause
exit /b 1
"""


def script():
    """보안 설정 점검까지 합친 점검 스크립트 하나."""
    read = lambda name: (HERE / "ps" / name).read_text(encoding="utf-8-sig")
    main, line = read("PC-Check.ps1"), ". (Join-Path $here 'security.ps1')\n"
    if line not in main:
        raise ValueError("PC-Check.ps1 에서 security.ps1 을 불러오는 줄을 찾지 못했습니다")
    return main.replace(line, read("security.ps1") + "\n", 1)


def _info(con, cve_id):
    c, k, adv = match._cve_info(con, cve_id)
    if not c:
        return [None, None, "", int(bool(k)), "", [[a["title"], a["url"], a["date"]] for a in adv]]
    return [c["cvss"], c["cvss_version"], c["severity"] or "", int(bool(k)), (c["description"] or "")[:300],
            [[a["title"], a["url"], a["date"]] for a in adv]]


def write(source, target):
    """source: 배포용 DB. target: 만들 ZIP. 담긴 프로그램 수를 돌려준다."""
    con = db.connect(source)
    dump = lambda v: json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    tmp = Path(target).with_suffix(".tmp")
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        products = {}
        pairs = con.execute("SELECT DISTINCT vendor, product FROM affected ORDER BY vendor, product").fetchall()
        for n, (vendor, product) in enumerate(pairs):
            rows, cves = [], {}
            for r in con.execute("SELECT * FROM affected WHERE product=? AND vendor=?", (product, vendor)):
                if r["target_sw"] in match.SKIP_TARGETS:
                    continue
                rows.append([r["cve_id"], r["version"], r["start_inc"], r["start_exc"], r["end_inc"], r["end_exc"]])
                if r["cve_id"] not in cves:
                    cves[r["cve_id"]] = _info(con, r["cve_id"])
            products[f"{vendor}:{product}"] = f"p/{n}.json"
            z.writestr(f"p/{n}.json", dump({"rows": rows, "cve": cves}))
        kr = [{"product": r["product"], "affected": r["affected"], "fixed": r["fixed"], "os": r["os"], "cve": r["cve_id"],
               "title": r["title"], "url": r["url"], "date": r["date"]}
              for r in con.execute("""SELECT p.*, a.title, a.url, a.date FROM advisory_product p JOIN advisory a
                                      ON a.source=p.source AND a.ntt_id=p.ntt_id""")]
        stats = db.stats(con)
        z.writestr("index.json", dump({
            "updated": stats["updated"], "years": stats["years"], "advisory": stats["advisory"],
            "failed": db.get_meta(con, "failed_sources", ""),
            "css": report.CSS, "types": report.TYPES, "remote": report.REMOTE, "effects": report.EFFECTS,
            "aliases": [[rx.pattern, cpes] for rx, cpes in match.ALIASES],
            "vendorPages": [[rx.pattern, url] for rx, url in match.VENDOR_PAGES],
            "products": products, "kr": kr, "krCve": {r["cve"]: _info(con, r["cve"]) for r in kr if r["cve"]},
        }))
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("점검 시작.cmd", LAUNCHER.replace("\n", "\r\n").encode("utf-8"))
        # Windows PowerShell 5.1 은 BOM 이 있어야 한글을 바르게 읽는다
        z.writestr("app/PC-Check.ps1", script().encode("utf-8-sig"))
        z.writestr("app/vulndb.dat", packed.getvalue(), zipfile.ZIP_STORED)
    con.close()
    tmp.replace(target)
    return len(pairs)
