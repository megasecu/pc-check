import io
import json
import os
import shutil
import subprocess
import zipfile
import tempfile
import sqlite3
import sys
import unittest
from pathlib import Path
from unittest import mock

from vulnscan import check, collect, common, dataset, db, match, package, psexport, report, site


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
        self.assertIn("개선 조치 1건", page)
        self.assertNotIn("MysteryTool", page)

    def test_unknown_is_not_reported_as_safe(self):
        self.assertEqual(self.scan("Claude", "1.0", "Google\\Chrome")["programs"][0]["status"], match.UNKNOWN)

    def test_report_escapes_and_writes(self):
        path = report.write(self.scan("Google Chrome", "139.0"), {"host": "h", "os": "o"}, self.con, Path(self.tmp.name))
        self.assertNotIn("<script>", path.read_text(encoding="utf-8"))
        self.assertEqual(sorted(p.name for p in path.parent.glob("report-*")), sorted([path.name, path.stem + "-detail.html"]))
        detail = path.with_name(path.stem + "-detail.html")
        self.assertIn("140.0.1 이상", path.read_text(encoding="utf-8"))
        self.assertNotIn("<script>", detail.read_text(encoding="utf-8"))

    def test_stream_parser_small_chunks(self):
        doc = json.dumps({"a": 1, "vulnerabilities": [{"cve": {"id": str(i)}} for i in range(20)]}, separators=(",", ":"))
        self.assertEqual(len(list(collect.iter_vulnerabilities(io.StringIO(doc), chunk=7))), 20)
        pretty = json.dumps(json.loads(doc), indent=2, separators=(",", " : "))
        self.assertEqual(len(list(collect.iter_vulnerabilities(io.StringIO(pretty), chunk=7))), 20)


SECURITY = {"items": [
    {"group": "g", "name": "<script>설정</script>", "level": "상", "recommend": "켜짐", "current": "꺼짐", "ok": False, "fix": "고치기"},
    {"group": "g", "name": "둘", "level": "중", "recommend": "켜짐", "current": "켜짐", "ok": True, "fix": "-"},
    {"group": "g", "name": "셋", "level": "하", "recommend": "켜짐", "current": "확인 불가", "ok": None, "fix": "-"}]}


class Score(unittest.TestCase):
    def test_points_are_taken_from_100_with_a_limit_per_area(self):
        bad = [{"level": "상", "ok": False}] * 5 + [{"level": "하", "ok": None}]
        result = {"programs": [{"score": 100, "findings": [1]}, {"score": 45, "findings": [1]}, {"score": 0, "findings": []}],
                  "security": {"items": bad}}
        self.assertEqual(report.security_score(result), {"score": 100 - 25 - 40, "programs": 25, "settings": 50, "checked": True})
        self.assertEqual(report.security_score({"programs": [], "security": None})["score"], 100)


class Scripts(Pipeline):
    def unpack(self):
        self.con.commit()
        folder = Path(self.tmp.name)
        psexport.write(folder / "t.db", folder / "s.zip")
        zipfile.ZipFile(folder / "s.zip").extractall(folder / "s")
        return folder

    PROGRAMS = [{"name": n, "version": v, "publisher": p} for n, v, p in [
        ("Google Chrome", "139.0", "Google LLC"), ("VLC media player", "3.0.21", "VideoLAN"),
        ("가나 보안모듈", "1.0.0.5", ""), ("다라 뷰어", "2.0", ""), ("<b>x</b>", "1", "")]]

    @unittest.skipUnless(shutil.which("powershell"), "Windows PowerShell 필요")
    def test_powershell_same_result_as_python(self):
        folder = self.unpack()
        self.assertTrue((folder / "s" / "app" / "PC-Check.ps1").read_bytes().startswith(b"\xef\xbb\xbf"))
        (folder / "p.json").write_text(json.dumps(self.PROGRAMS), encoding="utf-8")
        (folder / "sec.json").write_text(json.dumps(SECURITY), encoding="utf-8")
        run = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(folder / "s" / "app" / "PC-Check.ps1"),
                              "-Yes", "-NoOpen", "-ProgramsJson", str(folder / "p.json"), "-SecurityJson", str(folder / "sec.json"),
                              "-OutDir", str(folder / "out"), "-JsonOut", str(folder / "got.json")], capture_output=True, timeout=120)
        self.assertEqual(run.returncode, 0, run.stderr)
        got = json.loads((folder / "got.json").read_text(encoding="utf-8"))
        self.assertEqual(len(list((folder / "out").iterdir())), 2)  # 요약과 상세 두 쪽
        want = match.scan(self.con, self.PROGRAMS)
        want["security"] = SECURITY
        key = lambda r: (r["score"] if "score" in r else report.security_score(r)["score"], sorted((p["name"], p["score"], p["status"], p["recommended"],
                                             sorted(f'{f["id"]}|{f["score"]}|{f["fixed"]}' if isinstance(f, dict) else f for f in p["findings"]))
                                            for p in r["programs"]))
        self.assertEqual(key(got), key(want))
        for page in (folder / "out").glob("*.html"):
            self.assertNotIn("<script>", page.read_text(encoding="utf-8"))

    def test_zip_needs_only_powershell(self):
        folder = self.unpack()
        files = {p.relative_to(folder / "s").as_posix() for p in (folder / "s").rglob("*") if p.is_file()}
        self.assertEqual(files, {"점검 시작.cmd", "app/PC-Check.ps1", "app/vulndb.dat"})
        self.assertNotIn("security.ps1'", (folder / "s" / "app" / "PC-Check.ps1").read_text(encoding="utf-8-sig"))

    @unittest.skipUnless(shutil.which("powershell"), "Windows PowerShell 필요")
    def test_launcher_works_under_the_default_policy(self):
        folder = self.unpack()
        env = {k: v for k, v in os.environ.items() if k.upper() != "PSEXECUTIONPOLICYPREFERENCE"}
        (folder / "p.json").write_text(json.dumps(self.PROGRAMS), encoding="utf-8")
        run = subprocess.run(["cmd", "/c", str(folder / "s" / "점검 시작.cmd"), "-Yes", "-NoOpen",
                              "-ProgramsJson", str(folder / "p.json")], capture_output=True, env=env, timeout=120)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(len(list((folder / "s" / "점검 결과").glob("*.html"))), 2)

    @unittest.skipUnless(shutil.which("powershell"), "Windows PowerShell 필요")
    def test_script_asks_before_checking(self):
        folder = self.unpack()
        run = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
                              "[Console]::OutputEncoding=[Text.Encoding]::UTF8; & .\\app\\PC-Check.ps1 -NoOpen"],
                             input="n\n\n", capture_output=True, encoding="utf-8", errors="replace", cwd=folder / "s", timeout=120)
        self.assertEqual(run.returncode, 0, run.stderr)
        for text in ("결과 저장 위치", "점검을 시작하지 않았습니다"):
            self.assertIn(text, run.stdout)
        script = (folder / "s" / "app" / "PC-Check.ps1").read_text(encoding="utf-8-sig")  # Read-Host 의 질문은 파이프로 잡히지 않는다
        self.assertIn("Read-Host '점검을 시작하겠습니까?", script)
        self.assertIn("Enter 키를 누르면 종료합니다", script)
        self.assertFalse((folder / "s" / "점검 결과").exists() and list((folder / "s" / "점검 결과").iterdir()))

    def test_python_report_shows_settings(self):
        self.con.commit()
        folder = Path(self.tmp.name)
        with mock.patch.object(db, "DEFAULT_DB", folder / "t.db"), mock.patch.object(db, "connect", lambda path=None, c=db.connect: c(folder / "t.db")):
            path, result = check.run_check(folder, self.PROGRAMS, SECURITY, say=lambda _: None)
        page = path.read_text(encoding="utf-8")
        self.assertIn("권장과 다른 설정 1개", page)
        self.assertIn("-10점", page)
        self.assertIn("고치기", page)
        self.assertIn("확인하지 못한 1개", page)
        self.assertNotIn("<script>", page)
        lines = "\n".join(check.summary_lines(path, result))
        self.assertIn(f"{report.security_score(result)['score']}/100", lines)
        self.assertIn("PC 보안 설정   : -10점", lines)
        self.assertIn(str(path), lines)

    def test_detail_page_explains_risk_instead_of_listing_cves(self):
        finding = {"id": "CVE-2025-0001", "score": 100, "kev": True, "advisories": [],
                   "description": "A remote attacker can execute arbitrary code"}
        program = {"name": "P", "checked_version": "1", "recommended": "2 이상", "note": "", "download": "", "score": 100,
                   "findings": [finding, {**finding, "id": "CVE-2025-0002", "score": 0, "kev": False}], "review": []}
        setting = {"group": "g", "name": "n", "level": "상", "recommend": "r", "current": "c", "ok": False, "fix": "f", "why": "위험한 이유"}
        page = report.build_detail({"programs": [program], "security": {"items": [setting]}}, {"host": "h"}, "d.html")
        for text in ("긴급 1", "낮음 1", "원격 코드 실행", "위험한 이유"):
            self.assertIn(text, page)
        self.assertNotIn("CVE-2025-0001", page)

    def test_unread_settings_are_not_reported_as_safe(self):
        page = report.build_dashboard({"programs": [], "security": None}, {"host": "h"}, {"updated": ""}, [], "d.html")
        self.assertIn("안전하다는 뜻이 아닙니다", page)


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

    def test_incomplete_db_is_not_published(self):
        self.publish()
        self.assertIn("너무 적", site.publishable(Path(self.tmp.name) / "slim" / "vuln.db"))

    def test_international_advisories_are_published(self):
        self.con.execute("INSERT INTO intl VALUES ('CERT/CC', 'https://example.test/1', 't', '2026-01-01', 'CVE-2025-0001')")
        out = self.publish()
        self.assertEqual(len(json.loads((out / "data" / "intl.json").read_text(encoding="utf-8"))), 1)


class PcSelection(unittest.TestCase):
    def test_server_products_are_left_out(self):
        for name in ("Google Chrome", "AnySign4PC", "FortiClientWindows", "Acrobat Reader", ".NET Framework 4.8", "7-Zip"):
            self.assertTrue(common.pc_product(name), name)
        for name in ("PAN-OS 10.2", "Linux Kernel", "NetScaler ADC", "Microsoft IIS (Windows 10 1809, Windows Server 2019)", "FortiOS"):
            self.assertFalse(common.pc_product(name), name)


class Dataset(unittest.TestCase):
    def test_one_row_per_program_and_cve(self):
        with tempfile.TemporaryDirectory() as tmp:
            con = db.connect(Path(tmp) / "v.db")
            collect.store_cve(con, cve("CVE-2025-0001", 8.8, cpe("google", "chrome", versionEndExcluding="140.0.1")))
            con.commit()
            con.close()
            software, vulns = dataset.write(Path(tmp) / "v.db", Path(tmp) / "out")
            self.assertEqual((software[0][2], software[0][-1], len(vulns)), ("chrome", "140.0.1", 1))
            self.assertIn("140.0.1 미만", (Path(tmp) / "out" / "vulnerability.csv").read_text(encoding="utf-8-sig"))
            self.assertTrue((Path(tmp) / "out.zip").exists())


class VulnerabilityBoard(Pipeline):
    LIST = """<tr><td class="num">1</td><td><a href="/v.do?bbsId=B0000302&amp;nttId=7">
        CVE-2026-9999 | 마바 편집기 코드 실행</a></td><td class="date" data-label="심각도 :"><span class="severity_state critical">Critical</span></td>
        <td class="date" data-label="CVSS :"> 9.3 </td><td class="count" data-label="조회수 :">1</td><td class="date" data-label="게시일 :">2026-03-01</td></tr>"""
    VIEW = """<div class="content_html"><table><tr><th>제품</th><th>영향받는 버전</th><th>해결 버전</th></tr>
        <tr><td>마바 편집기</td><td>3.0 미만</td><td>3.0</td></tr></table></div><script>x()</script>"""

    def test_board_entry_is_scored_and_matched(self):
        with mock.patch.object(collect, "_text", lambda url: self.VIEW if "view.do" in url else self.LIST):
            collect.update_kisa_vul(self.con, pages=1, log=lambda _: None, delay=0)
            collect.update_kisa_vul(self.con, pages=1, log=lambda _: None, delay=0)  # 두 번 받아도 한 번만 저장
        found = self.scan("마바 편집기", "2.9")["programs"][0]["findings"]
        self.assertEqual([(f["id"], f["cvss"], f["fixed"]) for f in found], [("CVE-2026-9999", 9.3, "3.0")])
        self.assertFalse(self.scan("마바 편집기", "3.0")["programs"][0]["findings"])


class SplitDownload(unittest.TestCase):
    setUp, tearDown = Pipeline.setUp, getattr(Pipeline, "tearDown", unittest.TestCase.tearDown)

    def test_a_failed_year_keeps_the_others_and_blocks_publishing(self):
        def feed(con, name, log=print):
            if name == 2004:
                raise OSError("끊김")
        with mock.patch.object(collect, "update_feed", feed):
            self.assertEqual(collect.update_all(self.con, [2002, 2003, 2004], only="nvd", log=lambda _: None), ["NVD"])
        self.assertEqual(db.get_meta(self.con, "nvd_years").split(",")[:2], ["2002", "2003"])
        self.assertIn("2004", site.missing_years(self.con))
        with mock.patch.object(collect, "update_feed", lambda con, name, log=print: None):
            collect.update_all(self.con, only="nvd", log=lambda _: None)  # 다시 실행하면 채워진다
        self.assertEqual(site.missing_years(self.con), [])

    def test_open_ended_years(self):
        from vulnscan.__main__ import parse_years
        self.assertEqual(parse_years("2002-2004"), [2002, 2003, 2004])
        self.assertEqual(parse_years("2025-")[0], 2025)


class KoreanSearch(unittest.TestCase):
    def test_types_are_named_in_korean(self):
        self.assertEqual(site.kinds("Use after free allows a remote attacker to execute arbitrary code"), ["원격 코드 실행", "메모리 오류"])
        self.assertEqual(site.kinds("Elevation of privilege in the kernel"), ["권한 상승"])
        self.assertEqual(site.kinds("An authentication bypass"), ["인증 우회"])


class CheckList(unittest.TestCase):
    def test_every_setting_is_listed_on_the_web(self):
        script = (Path(site.__file__).parent / "ps" / "security.ps1").read_text(encoding="utf-8-sig")
        items = site.settings_checks()
        self.assertEqual(len(items), script.count("\n        New-Check "))
        self.assertEqual({i["level"] for i in items}, {"상", "중", "하"})
        why = script[script.index("$Why = @{"):script.index("function Get-RegValue")]
        for name in (i["name"] for i in items):  # 모든 항목에 위험한 이유가 있고, 명령어로 안내하지 않는다
            self.assertIn(f"'{name}' = '", why)
        self.assertNotIn("터미널", script)
        self.assertNotIn("net accounts /", script)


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
