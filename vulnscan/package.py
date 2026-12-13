"""배포용 ZIP 만들기: 점검 스크립트 + 점검에 필요한 것만 담은 DB."""
import hashlib
import json
import shutil
import sqlite3

from . import common, db, psexport
from .match import SKIP_TARGETS

DIST = db.ROOT / "dist"
ZIP = DIST / "PC-Check.zip"
INFO = DIST / "PC-Check.json"


def _select_pc(con):
    """affected(PC 프로그램) 를 채운 뒤, 나머지 표도 단말 기준으로만 옮긴다. 서버·네트워크 장비 항목은 버린다."""
    con.execute("CREATE TEMP TABLE keep_cve (id TEXT PRIMARY KEY)")
    con.execute("CREATE TEMP TABLE keep_adv (source TEXT, ntt_id TEXT, PRIMARY KEY (source, ntt_id))")
    con.execute("INSERT OR IGNORE INTO keep_cve SELECT DISTINCT cve_id FROM affected")
    # Windows 자체의 악용 취약점: 버전 대조는 하지 않고 Windows 업데이트 안내용으로 담는다
    con.execute("""INSERT OR IGNORE INTO keep_cve SELECT cve_id FROM full.kev_detail
                   WHERE vendor='Microsoft' AND product LIKE 'Windows%' AND product NOT LIKE '%Server%'""")
    pc_rows = [r for r in con.execute("SELECT * FROM full.advisory_product") if common.pc_product(r["product"])]
    con.executemany("INSERT OR IGNORE INTO keep_cve VALUES (?)", [(r["cve_id"],) for r in pc_rows if r["cve_id"]])
    con.executemany("INSERT OR IGNORE INTO keep_adv VALUES (?,?)", [(r["source"], r["ntt_id"]) for r in pc_rows])
    con.executemany("INSERT INTO advisory_product VALUES (?,?,?,?,?,?,?)", [tuple(r) for r in pc_rows])
    # 제품 표가 없는 권고는 CVE 로 판단한다 (제품 표가 있는데 PC 제품이 하나도 없으면 서버·장비 권고)
    con.execute("""INSERT OR IGNORE INTO keep_adv SELECT x.source, x.ntt_id FROM full.advisory_cve x
                   WHERE x.cve_id IN (SELECT DISTINCT cve_id FROM affected)""")
    con.execute("""INSERT INTO advisory SELECT a.source, a.ntt_id, a.title, a.date, a.url, '' FROM full.advisory a
                   JOIN keep_adv k ON k.source=a.source AND k.ntt_id=a.ntt_id""")
    con.execute("""INSERT INTO cve SELECT id, published, modified, substr(description,1,300), cvss, cvss_version, vector, severity
                   FROM full.cve WHERE id IN (SELECT id FROM keep_cve)""")
    con.execute("""INSERT INTO advisory_cve SELECT x.* FROM full.advisory_cve x JOIN keep_adv k
                   ON k.source=x.source AND k.ntt_id=x.ntt_id WHERE x.cve_id IN (SELECT id FROM keep_cve)""")
    for table in ("kev", "kev_detail"):
        con.execute(f"INSERT INTO {table} SELECT * FROM full.{table} WHERE cve_id IN (SELECT id FROM keep_cve)")
    pc = {r[0] for r in con.execute("SELECT id FROM keep_cve")}
    for r in con.execute("SELECT * FROM full.intl").fetchall():
        client = "Windows" in r["title"] and "Windows Server" not in r["title"]
        if client or pc.intersection(r["cves"].split(",")):
            con.execute("INSERT INTO intl VALUES (?,?,?,?,?)", tuple(r))


def slim_db(source, target):
    """Windows PC에서 흔히 쓰는 소프트웨어(common.py)만 골라 담은 DB."""
    target.unlink(missing_ok=True)
    target.parent.mkdir(parents=True, exist_ok=True)
    con = db.connect(target)
    con.execute("ATTACH DATABASE ? AS full", (str(source),))
    skip = ",".join("?" * len(SKIP_TARGETS))
    with con:
        con.execute("CREATE TEMP TABLE pick (vendor TEXT, product TEXT, PRIMARY KEY (vendor, product))")
        con.executemany("INSERT INTO pick VALUES (?,?)", sorted(common.pairs()))
        vendors = ",".join("?" * len(common.VENDORS))
        con.execute(f"""INSERT INTO affected SELECT * FROM full.affected a WHERE a.target_sw NOT IN ({skip})
                        AND (a.vendor IN ({vendors}) OR EXISTS(SELECT 1 FROM pick p WHERE p.vendor=a.vendor AND p.product=a.product))""",
                    [*sorted(SKIP_TARGETS), *common.VENDORS])
        _select_pc(con)
        con.execute("INSERT INTO meta SELECT * FROM full.meta")
        db.set_meta(con, "edition", "common")
    con.execute("DETACH DATABASE full")
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("VACUUM")
    info = {"db_updated": db.get_meta(con, "updated", ""),
            "cve": con.execute("SELECT COUNT(*) FROM cve").fetchone()[0],
            "products": con.execute("SELECT COUNT(*) FROM (SELECT DISTINCT vendor, product FROM affected)").fetchone()[0]}
    con.close()
    return info


def build():
    if not db.DEFAULT_DB.exists():
        print("취약점 DB가 없습니다. 먼저 'python -m vulnscan update'를 실행하세요.")
        return 1
    staging = DIST / "staging"
    info = slim_db(db.DEFAULT_DB, staging / "data" / "vuln.db")
    psexport.write(staging / "data" / "vuln.db", ZIP)
    shutil.rmtree(staging)
    with open(ZIP, "rb") as f:
        sha = hashlib.file_digest(f, "sha256").hexdigest()
    INFO.write_text(json.dumps({"size": ZIP.stat().st_size, "sha256": sha, **info}), encoding="utf-8")
    print(f"완료: dist/{ZIP.name} ({ZIP.stat().st_size / 1e6:.0f} MB, 소프트웨어 {info['products']:,}종, CVE {info['cve']:,}건)")
    return 0
