import io
import json
import tempfile
import sqlite3
import unittest
from pathlib import Path
from unittest import mock

from vulnscan import collect, db, match, package, report, site, updater


def cve(cid, score, configs=None, affected=None):
    return {"id": cid, "descriptions": [{"lang": "en", "value": "<script>x</script>"}],
            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"version": "3.1", "baseScore": score}}]},
            "configurations": configs or [], "affected": affected or []}


def cpe(vendor, product, **kw):
    return [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*", **kw}]}]}]


class Versions(unittest.TestCase):
    def test_compare(self):
        self.assertEqual(match.vcmp("1.2", "1.2.0"), 0)
        self.assertLess(match.vcmp("9.0", "10.0"), 0)
        self.assertGreater(match.vcmp("140.0.7339.200", "140.0.7339.185"), 0)

    def test_korean_ranges(self):
        self.assertTrue(match.kr_affected("2.28.3", "2.28.0 이상 2.28.6 미만"))
        self.assertFalse(match.kr_affected("2.28.6", "2.28.0 이상 2.28.6 미만"))
        self.assertTrue(match.kr_affected("1.5", "1.5 이하"))
        self.assertTrue(match.kr_affected("158.0.8127.90", "158.0.8127.100/.101 미만"))
        self.assertIsNone(match.kr_affected("1.0", "전 버전 확인 필요"))
        self.assertTrue(match.kr_affected("1.0", "모든 버전"))


class Pipeline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.con = db.connect(Path(self.tmp.name) / "t.db")
        collect.store_cve(self.con, cve("CVE-2025-0001", 8.8, cpe("google", "chrome", versionEndExcluding="140.0.1")))
        collect.store_cve(self.con, cve("CVE-2026-0002", 7.5, affected=[{"affectedData": [
            {"vendor": "VideoLAN", "product": "VLC media player",
             "versions": [{"version": "0", "lessThan": "3.0.21", "status": "affected"}]}]}]))
        self.con.execute("INSERT INTO kev VALUES ('CVE-2025-0001','2025-01-01','Unknown','x')")
        body = """<table><tr><th>취약점</th><th>제품명</th><th>영향받는 버전</th><th>해결 버전</th></tr>
        <tr><td rowspan="2">KVE</td><td>가나 보안모듈</td><td>1.0.0.5 이하</td><td>1.0.0.6</td></tr>
        <tr><td>다라 뷰어</td><td>2.0 미만</td><td>2.0</td></tr></table>"""
        text, rows = collect.parse_advisory(body)
        self.assertEqual([r[1] for r in rows], ["가나 보안모듈", "다라 뷰어"])
        self.con.execute("INSERT INTO advisory VALUES ('KISA','1','국산 SW 권고','2026-01-01','https://example.test',?)", (text,))
        self.con.executemany("INSERT INTO advisory_product VALUES ('KISA','1',?,?,?,?,?)", rows)

    def tearDown(self):
        self.con.close()
        self.tmp.cleanup()

    def scan(self, name, version, publisher=""):
        return match.scan(self.con, [{"name": name, "version": version, "publisher": publisher}])

    def test_vulnerable_and_patched(self):
        r = self.scan("Google Chrome", "139.0.0")["programs"][0]
        self.assertEqual((r["status"], r["score"], r["findings"][0]["kev"]), ("취약", 100, True))
        self.assertEqual(self.scan("Google Chrome", "140.0.1")["programs"][0]["status"], match.SAFE)

    def test_backport_and_other_platform(self):
        def row(**kw):
            return {"version": "0", "status": "affected", **kw}
        collect.store_cve(self.con, cve("CVE-2024-0003", 8.0, affected=[{"affectedData": [
            {"vendor": "python", "product": "python", "versions": [
                row(lessThanOrEqual="3.13.0"), row(version="3.12.0", lessThan="3.12.6")]}]}]))
        android = cve("CVE-2025-0004", 9.0, cpe("google", "chrome", versionEndExcluding="150"))
        android["descriptions"][0]["value"] = "Bug in Google Chrome on Android prior to 150"
        collect.store_cve(self.con, android)
        ids = lambda name, ver: [f["id"] for f in self.scan(name, ver)["programs"][0]["findings"]]
        self.assertEqual(ids("Python 3.12.10 (64-bit)", "3.12.10150.0"), [])
        self.assertEqual(ids("Python 3.12.1 (64-bit)", "3.12.1150.0"), ["CVE-2024-0003"])
        self.assertEqual(ids("Google Chrome", "145.0"), [])

    def test_cna_fallback(self):
        self.assertEqual(self.scan("VLC media player", "3.0.20")["programs"][0]["findings"][0]["id"], "CVE-2026-0002")

    def test_korean_advisory_without_cve(self):
        r = self.scan("가나 보안모듈", "1.0.0.3")["programs"][0]
        self.assertEqual((r["status"], r["findings"][0]["confidence"]), ("취약", "국내 권고"))

    def test_dashboard_shows_only_actions(self):
        result = match.scan(self.con, [{"name": "Google Chrome", "version": "139.0", "publisher": ""},
                                       {"name": "MysteryTool", "version": "1.0", "publisher": ""}])
        path = report.write(result, {"host": "h", "os": "o"}, self.con, Path(self.tmp.name))
        page = path.read_text(encoding="utf-8")
        self.assertIn("지금 조치하세요", page)
        self.assertNotIn("MysteryTool", page)

    def test_unknown_is_not_reported_as_safe(self):
        self.assertEqual(self.scan("Claude", "1.0", "Google\\Chrome")["programs"][0]["status"], match.UNKNOWN)

    def test_report_escapes_and_writes(self):
        path = report.write(self.scan("Google Chrome", "139.0"), {"host": "h", "os": "o"}, self.con, Path(self.tmp.name))
        self.assertNotIn("<script>", path.read_text(encoding="utf-8"))
        self.assertTrue(path.with_suffix(".csv").exists())
        detail = path.with_name(path.stem + "-detail.html")
        self.assertIn("140.0.1 이상", path.read_text(encoding="utf-8"))
        self.assertNotIn("<script>", detail.read_text(encoding="utf-8"))

    def test_stream_parser_small_chunks(self):
        doc = json.dumps({"a": 1, "vulnerabilities": [{"cve": {"id": str(i)}} for i in range(20)]}, separators=(",", ":"))
        self.assertEqual(len(list(collect.iter_vulnerabilities(io.StringIO(doc), chunk=7))), 20)
        pretty = json.dumps(json.loads(doc), indent=2, separators=(",", " : "))
        self.assertEqual(len(list(collect.iter_vulnerabilities(io.StringIO(pretty), chunk=7))), 20)


class Package(Pipeline):
    def test_slim_db_keeps_only_common_software(self):
        collect.store_cve(self.con, cve("CVE-2025-0009", 9.0, cpe("acme", "server", versionEndExcluding="2")))
        self.con.commit()
        source = Path(self.tmp.name) / "t.db"
        target = Path(self.tmp.name) / "slim" / "vuln.db"
        info = package.slim_db(source, target)
        slim = db.connect(target)
        products = {r[0] for r in slim.execute("SELECT product FROM affected")}
        slim.close()
        self.assertEqual(products, {"chrome", "vlc_media_player"})
        self.assertEqual(info["products"], 2)


class StaticSite(Pipeline):
    def publish(self):
        self.con.execute("INSERT INTO meta VALUES ('updated', '2026-02-01 00:00')")
        self.con.commit()
        slim = Path(self.tmp.name) / "slim" / "vuln.db"
        package.slim_db(Path(self.tmp.name) / "t.db", slim)
        return site.export(slim, Path(self.tmp.name) / "site")

    def test_export(self):
        out = self.publish()
        index = json.loads((out / "data" / "programs.json").read_text(encoding="utf-8"))
        chrome = json.loads((out / "data" / next(p["file"] for p in index if p["name"] == "Google Chrome")).read_text(encoding="utf-8"))
        self.assertEqual(chrome["cves"][0][0], "CVE-2025-0001")
        self.assertIn("CVE-2025-0001", json.loads((out / "data" / "cve" / "2025-0.json").read_text(encoding="utf-8")))
        self.assertTrue((out / "db" / "manifest.json").exists())

    def test_update_downloads_verifies_and_keeps_old_db_on_error(self):
        out = self.publish()
        target = Path(self.tmp.name) / "client" / "data" / "vuln.db"
        files = {"manifest.json": out / "db" / "manifest.json", "vuln.db.gz": out / "db" / "vuln.db.gz"}
        opener = lambda url: open(files[url.rsplit("/", 1)[1]], "rb")
        with mock.patch.object(db, "DEFAULT_DB", target), mock.patch.object(updater, "_open", opener), \
                mock.patch.object(updater, "_local_version", lambda: ""):
            self.assertTrue(updater.update("https://example.test"))
            good = target.read_bytes()
            files["vuln.db.gz"] = out / "index.html"  # 내용이 다른 파일
            with self.assertRaises(ValueError):
                updater.update("https://example.test")
            self.assertEqual(target.read_bytes(), good)

    def test_incomplete_db_is_not_published(self):
        self.publish()
        self.assertIn("너무 적", site.publishable(Path(self.tmp.name) / "slim" / "vuln.db"))

    def test_update_rejects_db_with_triggers(self):
        self.publish()
        slim = Path(self.tmp.name) / "slim" / "vuln.db"
        con = sqlite3.connect(slim)
        con.execute("CREATE TRIGGER t AFTER INSERT ON meta BEGIN DELETE FROM cve; END")
        con.commit()
        con.close()
        with self.assertRaises(ValueError):
            updater._check(slim)

    def test_update_requires_https(self):
        with self.assertRaises(ValueError):
            updater.update("http://example.test")


class Feeds(unittest.TestCase):
    def test_rss_and_atom(self):
        rss = (b"\xef\xbb\xbf<?xml version='1.0'?><rss><channel><item><title>CVE-2026-0001 x</title>"
               b"<link>https://a.test/1</link><pubDate>Sat, 12 Dec 2026 08:00:00 -0800</pubDate></item></channel></rss>")
        atom = (b"<feed xmlns='http://www.w3.org/2005/Atom'><entry><title>t</title><link href='https://a.test/2'/>"
                b"<updated>2026-12-10T20:33:34+00:00</updated></entry></feed>")
        self.assertEqual(collect.parse_feed(rss), [("https://a.test/1", "CVE-2026-0001 x", "2026-12-12", "CVE-2026-0001")])
        self.assertEqual(collect.parse_feed(atom)[0][2], "2026-12-10")


if __name__ == "__main__":
    unittest.main()
