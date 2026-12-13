import argparse
import datetime as dt
import sys

from . import check, collect, db


def parse_years(text):
    """'2024', '2002-2010', '2023-'(올해까지)."""
    a, dash, b = text.partition("-")
    return list(range(int(a), (int(b) if b else dt.date.today().year if dash else int(a)) + 1))


def main():
    for stream in (sys.stdout, sys.stderr):
        if stream:
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="vulnscan", description="Windows 설치 프로그램 취약점 점검기")
    sub = ap.add_subparsers(dest="cmd")
    up = sub.add_parser("update", help="취약점 DB 수집·갱신")
    up.add_argument("--years", type=parse_years, help="예: 2020-2026 (기본: 2002년~올해)")
    up.add_argument("--only", choices=["nvd", "other"], help="나눠 받기: NVD 만 또는 나머지 출처만")
    up.add_argument("--kisa-pages", type=int, default=30, help="보호나라 보안공지 쪽 수 (쪽당 10건)")
    sub.add_parser("scan", help="이 PC를 점검하고 리포트 만들기")
    sub.add_parser("stats", help="DB 현황")
    web = sub.add_parser("web", help="만든 사이트를 이 PC에서 미리 보기")
    web.add_argument("--port", type=int, default=8765)
    sub.add_parser("export", help="단말 기준 정리본(SQLite, CSV) 만들기")
    for name, text in (("package", "배포용 ZIP(점검 스크립트 + DB) 만들기"), ("site", "정적 웹사이트 만들기 (ZIP 포함)")):
        sub.add_parser(name, help=text)
    args = ap.parse_args()

    if args.cmd in (None, "scan"):
        return check.main([])
    if args.cmd == "export":
        from . import dataset
        return dataset.build()
    if args.cmd in ("web", "site"):
        from . import site
        return site.serve(args.port) if args.cmd == "web" else site.build()
    if args.cmd == "package":
        from . import package
        return package.build()
    con = db.connect()
    if args.cmd == "update":
        return 1 if collect.update_all(con, args.years, args.kisa_pages, only=args.only) else 0
    print(db.stats(con))
    return 0


if __name__ == "__main__":
    sys.exit(main())
