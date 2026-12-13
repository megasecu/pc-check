"""배포용 ZIP 만들기: exe + 점검에 필요한 것만 담은 DB."""
import hashlib
import importlib.util
import json
import shutil
import sqlite3
import subprocess
import sys
import zipfile

from . import common, db, updater
from .match import SKIP_TARGETS

DIST = db.ROOT / "dist"
ZIP = DIST / "PC-Check.zip"
INFO = DIST / "PC-Check.json"
EXE_NAME = "PC보안점검"

README_TXT = """PC 보안 점검

1. 압축 파일을 원하는 폴더에 모두 풉니다.
2. 'PC보안점검.exe'를 더블클릭합니다. 점검이 끝나면 결과 대시보드가 브라우저에 열립니다.

- 설치 목록은 PC 밖으로 보내지 않습니다.
{update}- 취약점 DB는 Windows PC에서 흔히 쓰는 소프트웨어를 선별한 것입니다.
- 처음 실행할 때 Windows가 '알 수 없는 게시자' 경고를 표시할 수 있습니다(코드 서명이 없는 프로그램).
- 취약점 DB 기준일: {updated}

This product uses data from the NVD API but is not endorsed or certified by the NVD.
"""


def build_exe(python=sys.executable):
    """PyInstaller 가 설치된 파이썬으로 실행해야 한다."""
    work = db.ROOT / "build"
    subprocess.run([python, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--windowed",
                    "--name", EXE_NAME, "--distpath", str(DIST), "--workpath", str(work),
                    "--specpath", str(work), str(db.ROOT / "app.py")], check=True, cwd=db.ROOT)
    return DIST / f"{EXE_NAME}.exe"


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
        con.execute("""INSERT INTO cve SELECT id, published, modified, substr(description,1,300), cvss, cvss_version, vector, severity
                       FROM full.cve WHERE id IN (SELECT cve_id FROM affected UNION SELECT cve_id FROM full.advisory_cve
                                                  UNION SELECT cve_id FROM full.kev)""")
        con.execute("INSERT INTO advisory SELECT source, ntt_id, title, date, url, '' FROM full.advisory")
        for table in ("advisory_cve", "advisory_product", "kev", "kev_detail", "meta"):
            con.execute(f"INSERT INTO {table} SELECT * FROM full.{table}")
        db.set_meta(con, "edition", "common")
    con.execute("DETACH DATABASE full")
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("VACUUM")
    info = {"db_updated": db.get_meta(con, "updated", ""),
            "cve": con.execute("SELECT COUNT(*) FROM cve").fetchone()[0],
            "products": con.execute("SELECT COUNT(*) FROM (SELECT DISTINCT vendor, product FROM affected)").fetchone()[0]}
    con.close()
    return info


def build(url=""):
    url = url.strip().rstrip("/")
    if url and not updater.allowed(url):
        print("사이트 주소는 https:// 로 시작해야 합니다.")
        return 1
    exe = DIST / f"{EXE_NAME}.exe"
    if importlib.util.find_spec("PyInstaller"):  # 있으면 항상 최신 코드로 다시 만든다
        build_exe()
    elif not exe.exists():
        print("exe를 만들지 못했습니다. 'pip install pyinstaller' 후 다시 실행하세요.")
        return 1
    if not db.DEFAULT_DB.exists():
        print("취약점 DB가 없습니다. 먼저 'python -m vulnscan update'를 실행하세요.")
        return 1
    staging = DIST / "staging"
    info = slim_db(db.DEFAULT_DB, staging / "data" / "vuln.db")
    tmp = ZIP.with_suffix(".tmp")
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        z.write(exe, exe.name)
        z.write(staging / "data" / "vuln.db", "data/vuln.db")
        note = "- 실행할 때 최신 취약점 정보를 자동으로 받습니다.\n" if url else "- 새 정보를 반영하려면 패키지를 다시 받아 주세요.\n"
        z.writestr("읽어주세요.txt", README_TXT.format(updated=info["db_updated"], update=note).encode("utf-8-sig"))
        if url:
            z.writestr(updater.URL_FILE, url + "\n")
    tmp.replace(ZIP)
    shutil.rmtree(staging)
    with open(ZIP, "rb") as f:
        sha = hashlib.file_digest(f, "sha256").hexdigest()
    INFO.write_text(json.dumps({"size": ZIP.stat().st_size, "sha256": sha, **info}), encoding="utf-8")
    print(f"완료: dist/{ZIP.name} ({ZIP.stat().st_size / 1e6:.0f} MB, 소프트웨어 {info['products']:,}종, CVE {info['cve']:,}건)")
    return 0
