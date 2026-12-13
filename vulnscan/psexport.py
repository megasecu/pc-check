"""점검 스크립트 ZIP: PowerShell 스크립트와 JSON 만 담는다. Windows 에 기본으로 있는 것만으로 실행된다."""
import json
import zipfile
from pathlib import Path

from . import db, match, report

HERE = Path(__file__).parent

README_TXT = """PC 보안 점검

1. 압축 파일을 원하는 폴더에 모두 풉니다.
2. 'PC-Check.ps1'을 마우스 오른쪽 단추로 누르고 'PowerShell에서 실행'을 고릅니다.
   (Windows 11은 '추가 옵션 표시' 안에 있을 수 있습니다.)
   따로 설치할 프로그램은 없습니다.
3. '점검을 시작하겠습니까?' 에 Y 를 입력하고 Enter 를 누릅니다.
4. 점검이 끝나면 저장 위치가 화면에 표시되고 '요약과 조치' 보고서가 열립니다. 위의 '상세 분석'을 누르면 얼마나 위험한지, 왜 위험한지 볼 수 있습니다.
   Enter 를 누르면 종료합니다.

- 설치 목록과 설정은 PC 밖으로 보내지 않습니다. 스크립트는 인터넷에 접속하지 않습니다.
- Windows 설정은 읽기만 하고 바꾸지 않습니다.
- 실행이 차단되면 파일 속성에서 '차단 해제'를 선택한 뒤 다시 실행하세요.
- 회사 PC처럼 스크립트 실행이 정책으로 막힌 곳에서는 관리자에게 문의하세요.
- 취약점 DB 기준일: {updated}

This product uses data from the NVD API but is not endorsed or certified by the NVD.
"""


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
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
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
            z.writestr(f"data/p/{n}.json", dump({"rows": rows, "cve": cves}))
        kr = [{"product": r["product"], "affected": r["affected"], "fixed": r["fixed"], "os": r["os"], "cve": r["cve_id"],
               "title": r["title"], "url": r["url"], "date": r["date"]}
              for r in con.execute("""SELECT p.*, a.title, a.url, a.date FROM advisory_product p JOIN advisory a
                                      ON a.source=p.source AND a.ntt_id=p.ntt_id""")]
        stats = db.stats(con)
        z.writestr("data/index.json", dump({
            "updated": stats["updated"], "years": stats["years"], "advisory": stats["advisory"],
            "failed": db.get_meta(con, "failed_sources", ""),
            "css": report.CSS, "types": report.TYPES, "remote": report.REMOTE, "effects": report.EFFECTS,
            "aliases": [[rx.pattern, cpes] for rx, cpes in match.ALIASES],
            "vendorPages": [[rx.pattern, url] for rx, url in match.VENDOR_PAGES],
            "products": products, "kr": kr, "krCve": {r["cve"]: _info(con, r["cve"]) for r in kr if r["cve"]},
        }))
        # Windows PowerShell 5.1 은 BOM 이 있어야 한글을 바르게 읽는다
        for name in ("PC-Check.ps1", "security.ps1"):
            z.writestr(name, (HERE / "ps" / name).read_text(encoding="utf-8-sig").encode("utf-8-sig"))
        z.writestr("읽어주세요.txt", README_TXT.format(updated=stats["updated"]).encode("utf-8-sig"))
    con.close()
    tmp.replace(target)
    return len(pairs)
