"""단말(Windows PC) 기준 취약점 정리본: 프로그램 × CVE 한 줄. SQLite 와 엑셀용 CSV 로 내보낸다."""
import csv
import datetime as dt
import sqlite3
import zipfile
from functools import cmp_to_key

from . import db, match, package
from .report import _safe_cell

OUT = package.DIST / "pc-vuln-db"
WINDOWS = "Windows 운영체제"

SOFTWARE = ["구분", "벤더", "제품", "취약점수", "실제악용", "최고CVSS", "국내권고수", "최근해결버전"]
VULN = ["구분", "벤더", "제품", "CVE", "CVSS", "심각도", "점수", "실제악용", "영향버전", "해결버전",
        "공개일", "국내권고", "국내권고링크", "국외권고링크", "설명"]

GUIDE = """# 단말(Windows PC) 기준 취약점 DB

기준일: {updated}

## 파일
- pc_vuln.db: SQLite. 표 software(프로그램 요약), vulnerability(프로그램 × CVE)
- software.csv, vulnerability.csv: 같은 내용. 엑셀에서 바로 열립니다(UTF-8).

## 담은 범위
- Windows PC에 설치해 쓰는 프로그램의 CVE (영향 버전 정보가 있는 것)
- Windows 자체의 실제 악용 취약점 (구분: Windows 운영체제. 버전 대조 대신 Windows 업데이트로 조치)
- 서버, 네트워크 장비, 모바일 전용 취약점은 담지 않았습니다.

## 열
- 점수: CVSS x 10 (미평가는 50). 실제 악용(CISA KEV)이면 +20, 최소 90. 국내 권고 대상이면 +5. 최대 100.
- 영향버전: 여러 범위는 ' / '로 구분합니다. '이상, 초과, 이하, 미만'은 버전 비교 기준입니다.
- 해결버전: 영향 범위의 '미만' 값 중 가장 높은 버전. 비어 있으면 공급사 공지를 확인하세요.
  계열(예: 3.12, 3.13)마다 해결 버전이 다를 수 있으므로 설치한 계열은 영향버전에서 확인하세요.
- 최근해결버전(software): 최근 1년에 공개된 CVE의 해결 버전 중 가장 높은 값. 비어 있으면 자료에 없는 것입니다.
- 벤더, 제품: NVD의 CPE 이름입니다. 같은 프로그램이 벤더 표기에 따라 두 줄로 나뉠 수 있습니다.

## 출처
NVD, CNA(CVE 발급기관), CISA KEV, KISA 보호나라, Microsoft Security Response Center, CERT/CC.
This product uses data from the NVD API but is not endorsed or certified by the NVD.
"""


def _range(r):
    parts = [f"{v} {word}" for v, word in ((r["start_inc"], "이상"), (r["start_exc"], "초과"),
                                          (r["end_inc"], "이하"), (r["end_exc"], "미만")) if v]
    if parts:
        return " ".join(parts)
    return r["version"] if r["version"] not in ("*", "-", "") else "전체 또는 미지정"


def _highest(versions):
    versions = [v for v in versions if v and match.vkey(v)]
    return max(versions, key=cmp_to_key(match.vcmp), default="")


def rows(con):
    """(프로그램 요약, 프로그램×CVE) 행."""
    cves = {r["id"]: r for r in con.execute("SELECT * FROM cve")}
    kev = {r[0] for r in con.execute("SELECT cve_id FROM kev")}
    kr, intl, groups = {}, {}, {}
    for r in con.execute("""SELECT x.cve_id, a.title, a.url FROM advisory_cve x JOIN advisory a
                            ON a.source=x.source AND a.ntt_id=x.ntt_id ORDER BY a.date"""):
        kr[r[0]] = (r[1], r[2])  # 가장 최근 것
    for r in con.execute("SELECT url, cves FROM intl ORDER BY date"):
        for cve in filter(None, r[1].split(",")):
            intl[cve] = r[0]
    for r in con.execute("SELECT * FROM affected"):
        if r["target_sw"] not in match.SKIP_TARGETS:
            groups.setdefault((r["vendor"], r["product"], r["cve_id"]), []).append(r)
    covered = {cve for _, _, cve in groups}
    for r in con.execute("SELECT cve_id, product FROM kev_detail WHERE vendor='Microsoft' AND product LIKE 'Windows%'"):
        if r[0] not in covered:
            groups[("microsoft", r[1], r[0])] = []

    vulns, programs = [], {}
    # 오래된 해결 버전이 최신인 것처럼 보이지 않게, 요약에는 최근 1년에 공개된 CVE 의 것만 쓴다
    newest = max((c["published"][:10] for c in cves.values() if c["published"]), default="1970-01-01")
    cutoff = (dt.date.fromisoformat(newest) - dt.timedelta(days=365)).isoformat()
    for (vendor, product, cve), ranges in sorted(groups.items()):
        c = cves.get(cve)
        if not c or match.other_platform(c["description"]):
            continue
        kind = "프로그램" if ranges else WINDOWS
        fixed = _highest([r["end_exc"] for r in ranges])
        title, url = kr.get(cve, ("", ""))
        score = match.finding_score(c["cvss"], cve in kev, title)
        vulns.append([kind, vendor, product, cve, c["cvss"], c["severity"] or "", score, "예" if cve in kev else "",
                      " / ".join(dict.fromkeys(map(_range, ranges))), fixed, (c["published"] or "")[:10],
                      title, url, intl.get(cve, ""), c["description"]])
        p = programs.setdefault((kind, vendor, product), {"n": 0, "kev": 0, "cvss": None, "kr": set(), "fixed": []})
        p["n"] += 1
        p["kev"] += cve in kev
        if c["cvss"] is not None:
            p["cvss"] = max(p["cvss"] or 0, c["cvss"])
        if url:
            p["kr"].add(url)
        if (c["published"] or newest)[:10] >= cutoff:  # 공개일이 없으면 최근으로 본다
            p["fixed"].append(fixed)
    software = [[*key, p["n"], p["kev"], p["cvss"], len(p["kr"]), _highest(p["fixed"])] for key, p in programs.items()]
    software.sort(key=lambda r: (-r[4], -r[3]))
    return software, vulns


def write(slim_path, out=None):
    """선별 DB(slim_path)로 정리본 폴더와 ZIP 을 만든다."""
    out = out or OUT
    out.mkdir(parents=True, exist_ok=True)
    con = db.connect(slim_path)
    software, vulns = rows(con)
    updated = db.get_meta(con, "updated", "")
    con.close()
    target = out / "pc_vuln.db"
    target.unlink(missing_ok=True)
    tidy = sqlite3.connect(target)
    for name, heads, data, csv_name in (("software", SOFTWARE, software, "software.csv"),
                                        ("vulnerability", VULN, vulns, "vulnerability.csv")):
        tidy.execute(f"CREATE TABLE {name} ({', '.join(heads)})")
        tidy.executemany(f"INSERT INTO {name} VALUES ({', '.join('?' * len(heads))})", data)
        with open(out / csv_name, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(heads)
            w.writerows([_safe_cell(v) if isinstance(v, str) else v for v in row] for row in data)
    tidy.execute("CREATE INDEX ix_vuln_product ON vulnerability(제품, 벤더)")
    tidy.execute("CREATE INDEX ix_vuln_cve ON vulnerability(CVE)")
    tidy.commit()
    tidy.close()
    (out / "설명서.md").write_text(GUIDE.format(updated=updated), encoding="utf-8-sig")
    with zipfile.ZipFile(out.with_suffix(".zip"), "w", zipfile.ZIP_DEFLATED) as z:
        for name in ("pc_vuln.db", "software.csv", "vulnerability.csv", "설명서.md"):
            z.write(out / name, name)
    return software, vulns


def build():
    if not db.DEFAULT_DB.exists():
        print("취약점 DB가 없습니다. 먼저 'python -m vulnscan update'를 실행하세요.")
        return 1
    staging = package.DIST / "dataset-db" / "vuln.db"
    package.slim_db(db.DEFAULT_DB, staging)
    software, vulns = write(staging)
    staging.unlink()
    staging.parent.rmdir()
    print(f"완료: dist/{OUT.name}.zip (프로그램 {len(software):,}종, 취약점 {len(vulns):,}줄)")
    return 0
