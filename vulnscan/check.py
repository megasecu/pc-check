"""PC 점검 (파이썬): 시작 확인 → 프로그램·보안 설정 점검 → 저장 위치 안내 → Enter 로 종료."""
import argparse
import json
import subprocess
import sys
from pathlib import Path

from . import db, inventory, match, report

SECURITY = Path(__file__).with_name("ps") / "security.ps1"

INTRO = """
==============================================
 PC 보안 점검
==============================================
설치된 프로그램의 취약점과 Windows 보안 설정을 확인합니다.
설정은 읽기만 하고 바꾸지 않으며, 결과를 PC 밖으로 보내지 않습니다.
"""


def security_settings():
    """security.ps1 의 점검을 실행한다. 확인하지 못하면 None (안전하다고 보지 않는다)."""
    try:
        code = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8\n" + SECURITY.read_text(encoding="utf-8-sig")
                + "\nGet-SecurityResult | ConvertTo-Json -Depth 4 -Compress\n")
        run = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", code], capture_output=True, timeout=180)
        if run.returncode:
            return None
        return json.loads(run.stdout.decode("utf-8-sig"))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def run_check(outdir=None, programs=None, security=None, say=print):
    """점검하고 (대시보드 경로, 결과) 를 돌려준다."""
    if not db.DEFAULT_DB.exists():
        raise RuntimeError("취약점 DB(data\\vuln.db)가 없습니다. 압축 파일을 모두 풀고, 풀린 폴더에서 다시 실행해 주세요.")
    con = db.connect()
    try:
        if not db.stats(con)["cve"]:
            raise RuntimeError("취약점 DB가 비어 있어 점검하지 않았습니다.")
        say("[1/3] 설치된 프로그램을 읽는 중...")
        if programs is None:
            programs = inventory.installed_programs()
        say("[2/3] Windows 보안 설정을 확인하는 중...")
        if security is None:
            security = security_settings()
        say(f"[3/3] 프로그램 {len(programs)}개를 취약점 정보와 대조하는 중...")
        result = match.scan(con, programs)
        result["security"] = security
        return report.write(result, inventory.host_info(), con, outdir), result
    finally:
        con.close()


def _ask(prompt):
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


def summary_lines(path, result):
    s = report.security_score(result)
    settings = f"-{min(s['settings'], report.SETTING_MAX)}점" if s["checked"] else "확인하지 못함"
    lines = ["", "점검 결과",
             f"  보안 점수      : {s['score']}/100 ({report.grade(s['score'])})  높을수록 안전",
             f"  프로그램 취약점: -{min(s['programs'], report.PROGRAM_MAX)}점",
             f"  PC 보안 설정   : {settings}"]
    return lines + ["", "저장 위치",
                    f"  요약과 조치: {path}",
                    f"  상세 분석  : {path.with_name(path.stem + '-detail.html')}"]


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if stream:
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="PC-Check", description="PC 보안 점검")
    ap.add_argument("--yes", action="store_true", help="묻지 않고 바로 점검하고 끝낸다")
    ap.add_argument("--no-open", action="store_true", help="보고서를 브라우저로 열지 않는다")
    args = ap.parse_args(argv)

    print(INTRO + f"결과 저장 위치: {report.output_dir()}\n")
    code = 0
    if not args.yes and _ask("점검을 시작하겠습니까? (Y 입력 후 Enter): ").lower() != "y":
        print("점검을 시작하지 않았습니다.")
    else:
        try:
            path, result = run_check()
            print("\n".join(summary_lines(path, result)))
            if not args.no_open:
                import os
                os.startfile(path)
        except Exception as e:  # 창이 바로 닫히지 않게 알려 준다
            print(f"점검하지 못했습니다: {e}")
            code = 1
    if not args.yes:
        _ask("\nEnter 키를 누르면 종료합니다.")
    return code
