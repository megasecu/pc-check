import argparse
import sys

from . import collect, db, gui, match


def parse_years(text):
    a, _, b = text.partition("-")
    return list(range(int(a), int(b or a) + 1))


def main():
    for stream in (sys.stdout, sys.stderr):
        if stream:
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="vulnscan", description="Windows 설치 프로그램 취약점 점검기")
    sub = ap.add_subparsers(dest="cmd")
    up = sub.add_parser("update", help="취약점 DB 수집·갱신")
    up.add_argument("--years", type=parse_years, help="예: 2020-2026 (기본: 2002년~올해)")
    up.add_argument("--kisa-pages", type=int, default=30, help="보호나라 보안공지 쪽 수 (쪽당 10건)")
    sub.add_parser("scan", help="이 PC를 점검하고 리포트 만들기")
    sub.add_parser("stats", help="DB 현황")
    sub.add_parser("gui", help="점검 창 열기 (기본)")
    web = sub.add_parser("web", help="만든 사이트를 이 PC에서 미리 보기")
    web.add_argument("--port", type=int, default=8765)
    for name, text in (("package", "배포용 ZIP(exe + DB) 만들기"), ("site", "정적 웹사이트 만들기 (ZIP 포함)")):
        sub.add_parser(name, help=text).add_argument("--url", default="", help="사이트를 올릴 https 주소 (exe 자동 갱신)")
    args = ap.parse_args()

    if args.cmd in (None, "gui"):
        return gui.main()
    if args.cmd in ("web", "site"):
        from . import site
        return site.serve(args.port) if args.cmd == "web" else site.build(args.url)
    if args.cmd == "package":
        from . import package
        return package.build(args.url)
    if args.cmd == "scan":
        try:
            path, result = gui.run_check(print)
        except RuntimeError as e:
            print(e)
            return 1
        print(f"위험 점수 {result['score']}/100 ({match.level(result['score'])})\n대시보드: {path.name} (reports 폴더)")
        return 0
    con = db.connect()
    if args.cmd == "update":
        return 1 if collect.update_all(con, args.years, args.kisa_pages) else 0
    print(db.stats(con))
    return 0


if __name__ == "__main__":
    sys.exit(main())
