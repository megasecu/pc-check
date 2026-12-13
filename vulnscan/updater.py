"""배포 사이트에서 최신 취약점 DB 받기 (exe 실행 시)."""
import gzip
import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

from . import db

URL_FILE = "update_url.txt"  # exe 옆에 두는 파일. 사이트 주소 한 줄.
MAX_BYTES = 500 * 1024 * 1024


def site_url():
    try:
        return (db.ROOT / URL_FILE).read_text(encoding="utf-8-sig").strip().rstrip("/")
    except OSError:
        return ""


def allowed(url):
    """https 만 허용. 시험용으로 이 PC(localhost)의 http 는 허용."""
    parts = urllib.parse.urlsplit(url)
    return parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1"))


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not allowed(newurl):
            raise ValueError("안전하지 않은 주소로 이동하려고 합니다.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(url):
    opener = urllib.request.build_opener(_Redirects)
    return opener.open(urllib.request.Request(url, headers={"User-Agent": "vuln-checker/0.1"}), timeout=20)


def _local_version():
    if not db.DEFAULT_DB.exists():
        return ""
    con = db.connect()
    try:
        return db.get_meta(con, "updated", "")
    finally:
        con.close()


def _copy(src, dst, limit=MAX_BYTES):
    total, digest = 0, hashlib.sha256()
    while chunk := src.read(1 << 20):
        total += len(chunk)
        if total > limit:
            raise ValueError("파일이 너무 큽니다.")
        digest.update(chunk)
        dst.write(chunk)
    return digest.hexdigest()


def update(url=None, progress=lambda msg: None):
    """새 DB를 받았으면 True, 이미 최신이면 False. 실패하면 예외(기존 DB는 그대로)."""
    url = (url or site_url()).rstrip("/")
    if not url:
        return False
    if not allowed(url):
        raise ValueError("갱신 주소는 https 여야 합니다.")
    with _open(url + "/db/manifest.json") as r:
        manifest = json.loads(r.read(100_000))
    if manifest.get("schema") != 1:
        raise ValueError("새 점검 도구를 내려받아야 합니다.")
    if str(manifest["version"]) <= _local_version():  # 'YYYY-MM-DD HH:MM' 이라 문자열 비교로 충분
        return False

    progress("최신 취약점 정보를 내려받고 있습니다…")
    db.DEFAULT_DB.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=db.DEFAULT_DB.parent) as tmp:
        packed, fresh = Path(tmp) / "db.gz", Path(tmp) / "vuln.db"
        with _open(url + "/db/vuln.db.gz") as r, open(packed, "wb") as f:
            if _copy(r, f) != manifest["sha256"]:
                raise ValueError("내려받은 파일이 손상되었습니다.")
        with gzip.open(packed, "rb") as src, open(fresh, "wb") as dst:
            if _copy(src, dst) != manifest["db_sha256"]:
                raise ValueError("압축을 푼 파일이 손상되었습니다.")
        con = sqlite3.connect(fresh)
        try:
            if con.execute("PRAGMA quick_check").fetchone()[0] != "ok" or not con.execute("SELECT 1 FROM cve LIMIT 1").fetchone():
                raise ValueError("내려받은 DB를 열 수 없습니다.")
        finally:
            con.close()
        for suffix in ("-wal", "-shm"):
            Path(str(db.DEFAULT_DB) + suffix).unlink(missing_ok=True)
        os.replace(fresh, db.DEFAULT_DB)
    return True
