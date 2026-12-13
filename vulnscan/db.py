import sqlite3
import sys
from pathlib import Path

# exe 로 실행하면 exe 가 있는 폴더, 그 외에는 프로젝트 폴더를 기준으로 한다
ROOT = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent.parent
DEFAULT_DB = ROOT / "data" / "vuln.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS cve (
    id TEXT PRIMARY KEY, published TEXT, modified TEXT, description TEXT,
    cvss REAL, cvss_version TEXT, vector TEXT, severity TEXT
);
-- source: 'nvd' (NVD 분석 CPE) 또는 'cna' (발급기관 affected 정보)
CREATE TABLE IF NOT EXISTS affected (
    cve_id TEXT, vendor TEXT, product TEXT, target_sw TEXT, version TEXT,
    start_inc TEXT, start_exc TEXT, end_inc TEXT, end_exc TEXT, source TEXT
);
CREATE INDEX IF NOT EXISTS ix_affected_product ON affected(product, vendor);
CREATE INDEX IF NOT EXISTS ix_affected_cve ON affected(cve_id);
CREATE TABLE IF NOT EXISTS kev (cve_id TEXT PRIMARY KEY, date_added TEXT, ransomware TEXT, name TEXT);
CREATE TABLE IF NOT EXISTS advisory (
    source TEXT, ntt_id TEXT, title TEXT, date TEXT, url TEXT, body TEXT,
    PRIMARY KEY (source, ntt_id)
);
CREATE TABLE IF NOT EXISTS advisory_cve (source TEXT, ntt_id TEXT, cve_id TEXT);
CREATE INDEX IF NOT EXISTS ix_advcve ON advisory_cve(cve_id);
CREATE TABLE IF NOT EXISTS advisory_product (
    source TEXT, ntt_id TEXT, cve_id TEXT, product TEXT, affected TEXT, fixed TEXT, os TEXT
);
CREATE INDEX IF NOT EXISTS ix_cve_published ON cve(published);
CREATE INDEX IF NOT EXISTS ix_cve_severity ON cve(severity, published);
CREATE TABLE IF NOT EXISTS kev_detail (cve_id TEXT PRIMARY KEY, vendor TEXT, product TEXT, action TEXT, due TEXT);
CREATE TABLE IF NOT EXISTS intl (source TEXT, url TEXT PRIMARY KEY, title TEXT, date TEXT, cves TEXT);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


def connect(path=DEFAULT_DB):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(SCHEMA)
    return con


def get_meta(con, key, default=None):
    row = con.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row[0] if row else default


def set_meta(con, key, value):
    con.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (key, str(value)))


def stats(con):
    one = lambda sql: con.execute(sql).fetchone()[0]
    return {
        "cve": one("SELECT COUNT(*) FROM cve"),
        "affected": one("SELECT COUNT(*) FROM affected"),
        "kev": one("SELECT COUNT(*) FROM kev"),
        "advisory": one("SELECT COUNT(*) FROM advisory"),
        "years": get_meta(con, "nvd_years", ""),
        "updated": get_meta(con, "updated", ""),
    }
