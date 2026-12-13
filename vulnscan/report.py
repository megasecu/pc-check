"""점검 결과 대시보드, 상세 리포트, CSV, JSON 생성."""
import csv
import datetime as dt
import json
import os
from html import escape
from pathlib import Path

from . import db
from .match import level

MAX_PER_PROGRAM = 50

# 웹(static/app.css)과 같은 색·글꼴. 주인공은 '지금 버전'과 '권장 버전' 한 쌍
CSS = """
:root{
  --font:'Microsoft GothicNeo','MS GothicNeo','Microsoft NeoGothic','Malgun Gothic',sans-serif;
  --ground:#EEF1F6; --surface:#FFFFFF; --ink:#0C1B33; --muted:#4A5772; --rule:#D5DBE7;
  --signal:#2446D8; --alert:#C62F3D; --safe:#0F7A5A; --safe-soft:#E2F3EC; --warm:#FBE3B5; --hot:#F9C7A8;
  --r-panel:14px; --r-control:8px; --r-chip:5px;
}
*{box-sizing:border-box}html,body{overflow-x:clip}
body{margin:0;background:var(--ground);color:var(--ink);font:16px/1.65 var(--font);word-break:keep-all;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
main{max-width:960px;margin:0 auto;padding:40px 20px 64px}
h1{font-size:30px;line-height:1.3;margin:0;letter-spacing:-0.025em}h2{font-size:21px;margin:44px 0 14px}
.muted{color:var(--muted);font-size:14px}
.summary{display:flex;flex-wrap:wrap;gap:20px 36px;align-items:center;margin-top:24px;padding:26px 30px;border-radius:var(--r-panel);background:var(--ink);color:var(--surface)}
.summary .muted{color:var(--rule)}.score{font-size:64px;font-weight:700;line-height:1}
.say{flex:1;min-width:260px}.say strong{font-size:23px}.say p{margin:4px 0 0}
.item{background:var(--surface);border-radius:var(--r-panel);padding:22px 26px;margin-bottom:12px}
.item h3{margin:0;font-size:20px;display:flex;flex-wrap:wrap;gap:10px;align-items:center}
.pair{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:4px;margin:14px 0}
.pair div{padding:12px 16px;border-radius:var(--r-chip);background:var(--ground)}.pair .to{background:var(--safe-soft);color:var(--safe)}
.pair dt{font-size:14px}.pair dd{margin:2px 0 0;font-size:26px;font-weight:700;line-height:1.3}
.acts{display:flex;flex-wrap:wrap;gap:16px;align-items:center}
.rec{font-weight:700;color:var(--safe)}
.level{display:inline-block;padding:1px 9px;border-radius:var(--r-chip);font-size:14px;font-weight:700;white-space:nowrap;background:var(--rule);color:var(--ink)}
.긴급{background:var(--alert);color:var(--surface)}.높음{background:var(--hot)}.보통{background:var(--warm)}
a{color:var(--signal);text-underline-offset:3px}a:focus-visible,summary:focus-visible{outline:3px solid var(--signal);outline-offset:2px}
a.btn{display:inline-flex;align-items:center;min-height:46px;padding:0 22px;border-radius:var(--r-control);background:var(--signal);color:var(--surface);text-decoration:none;font-weight:700}
.scroll{overflow-x:auto;background:var(--surface);border-radius:var(--r-panel);padding:4px 20px}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;vertical-align:top;padding:12px 14px 12px 0;border-bottom:1px solid var(--rule)}th{color:var(--muted);white-space:nowrap}
.nw{white-space:nowrap}
details{margin-top:28px}summary{cursor:pointer;min-height:32px;font-weight:700;margin-bottom:10px}
.note{margin-top:40px}
@media(max-width:600px){.pair{grid-template-columns:minmax(0,1fr)}.pair dd{font-size:22px}}
"""


def _badge(score):
    lv = level(score)
    return f'<span class="level {lv.split()[-1]}">{lv}</span>'


def _link(url, text, cls=""):
    if not url.startswith("https://"):
        return escape(text)
    return f'<a class="{cls}" href="{escape(url)}" target="_blank" rel="noreferrer">{escape(text)}</a>'


def _page(title, body):
    return (f"<!doctype html><html lang='ko'><head><meta charset='utf-8'>"
            f"<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'><title>{escape(title)}</title>"
            f"<style>{CSS}</style></head><body><main>{body}</main></body></html>")


URGENT = 70  # 이 점수 이상은 '지금 조치'


def _items(items, detail):
    """조치 목록. items: [(상세 리포트 앵커 번호, 프로그램)]"""
    out = []
    for i, p in items:
        kev = sum(f["kev"] for f in p["findings"])
        get = _link(p["download"], "업데이트 받기", "btn") if p["download"] else ""
        note = f"<p class='muted'>{escape(p['note'])}</p>" if p["note"] else ""
        out.append(f"<article class='item'><h3>{escape(p['name'])} {_badge(p['score'])}</h3>"
                   f"<dl class='pair'><div><dt>지금 버전</dt><dd>{escape(p['checked_version'])}</dd></div>"
                   f"<div class='to'><dt>권장 버전</dt><dd>{escape(p['recommended'])}</dd></div></dl>{note}"
                   f"<div class='acts'>{get}<a href='{detail}#p{i}'>상세 보기</a>"
                   f"<span class='muted'>취약점 {len(p['findings']):,}건{f', 실제 악용 {kev}건' if kev else ''}</span></div></article>")
    return "".join(out)


def build_dashboard(result, host, stats, warnings, detail_name):
    """지금 조치할 것만 보여준다."""
    risky = [p for p in result["programs"] if p["findings"]]
    review = [p for p in result["programs"] if p["review"]]
    now = [(i, p) for i, p in enumerate(risky) if p["score"] >= URGENT]
    later = [(i, p) for i, p in enumerate(risky) if p["score"] < URGENT]
    score = result["score"]
    detail = escape(detail_name)
    if now:
        headline = f"지금 업데이트할 프로그램이 {len(now)}개 있습니다"
        todo = f"<b>{escape(now[0][1]['name'])}</b>부터 업데이트하세요."
    elif later:
        headline, todo = "급한 항목은 없습니다", f"여유 있을 때 {len(later)}개 프로그램을 업데이트해 주세요."
    else:
        headline, todo = "지금 조치할 항목이 없습니다", "프로그램을 항상 최신 버전으로 유지해 주세요."
    out = ["<h1>내 PC 보안 점검 결과</h1>",
           f"<div class='muted'>{escape(host['host'])} PC, {dt.datetime.now():%Y년 %m월 %d일 %H:%M} 점검</div>",
           f"<section class='summary'><div><div class='score'>{score}</div>"
           "<div class='muted'>위험 점수 (100점이 가장 위험)</div></div>"
           f"<div class='say'><strong>{headline}</strong><p>{todo}</p></div></section>"]
    if now:
        out.append("<h2>지금 조치하세요</h2>" + _items(now, detail))
    if later:
        out.append(f"<details><summary>여유 있을 때 조치 ({len(later)}개)</summary>{_items(later, detail)}</details>")
    if review:
        out.append("<h2>버전을 직접 확인하세요</h2><ul>")
        for p in review:
            for a in p["review"]:
                out.append(f"<li><b>{escape(p['name'])}</b> {escape(p['checked_version'])}: {_link(a['url'], a['title'])}"
                           f" <span class='muted'>(영향 버전: {escape(a['affected'])})</span></li>")
        out.append("</ul>")
    out.append("<div class='note muted'>" + "<br>".join(map(escape, warnings)) +
               f"<br>취약점 정보 기준: {escape(stats['updated'] or '기록 없음')}</div>")
    return _page(f"PC 보안 점검 - {host['host']}", "".join(out))


def build_detail(result, host, dashboard_name):
    out = [f"<p><a href='{escape(dashboard_name)}'>대시보드로 돌아가기</a></p><h1>상세 리포트</h1>",
           f"<div class='muted'>{escape(host['host'])} PC, {dt.datetime.now():%Y-%m-%d %H:%M}</div>"]
    risky = [p for p in result["programs"] if p["findings"]]
    if not risky:
        out.append("<p>표시할 취약점이 없습니다.</p>")
    for i, p in enumerate(risky):
        out.append(f"<h2 id='p{i}'>{_badge(p['score'])} {escape(p['name'])} {escape(p['checked_version'])}</h2>"
                   f"<p>권장 버전 <span class='rec'>{escape(p['recommended'])}</span> · 취약점 {len(p['findings']):,}건. {escape(p['note'])}</p>"
                   "<div class='scroll'><table><tr><th>취약점</th><th>점수</th><th>CVSS</th><th>해결 버전</th><th>근거</th><th>설명과 관련 권고</th></tr>")
        for f in p["findings"][:MAX_PER_PROGRAM]:
            cve = f["id"]
            cell = _link(f"https://nvd.nist.gov/vuln/detail/{cve}", cve) if cve.startswith("CVE-") else escape(cve)
            if f["kev"]:
                cell += "<br><span class='level 긴급'>실제 악용</span>"
            cvss = "미평가<br><span class='muted'>5.0으로 계산</span>" if f["cvss"] is None else f"{f['cvss']} (v{f['cvss_version']})"
            adv = "".join(f"<br>▸ {_link(a['url'], a['title'])} <span class='muted'>{escape(a['date'])}</span>" for a in f["advisories"])
            out.append(f"<tr><td class='nw'>{cell}</td><td>{f['score']}</td><td class='nw'>{cvss}</td><td class='nw'>{escape(f['fixed'] or '-')}</td>"
                       f"<td class='nw'>{escape(f['confidence'])}</td><td>{escape(f['description'][:300])}{adv}</td></tr>")
        out.append("</table></div>")
        if len(p["findings"]) > MAX_PER_PROGRAM:
            out.append(f"<p class='muted'>위험한 순서로 {MAX_PER_PROGRAM}건만 표시했습니다. 전체 목록은 함께 저장된 CSV 파일에 있습니다.</p>")
    out.append("<h2>점수는 이렇게 계산합니다</h2><ul>"
               "<li>취약점: CVSS×10. 평가 전이면 5.0으로 봅니다. 실제 악용이 확인되면 20점을 더하고 최소 90점, 국내 권고 대상이면 5점을 더합니다.</li>"
               "<li>프로그램: 가장 높은 취약점 점수에 건수 가산점(5건당 1점, 최대 5점)을 더합니다.</li>"
               "<li>PC: 가장 높은 프로그램 점수에, 나머지 취약 프로그램마다 '높음' 이상은 3점, '보통'은 1점을 더합니다(최대 100점).</li>"
               "<li>90점 이상 긴급, 70점 이상 높음, 40점 이상 보통, 그 아래는 낮음입니다.</li></ul>")
    return _page(f"상세 리포트 - {host['host']}", "".join(out))


def _safe_cell(v):
    s = str(v)
    return "'" + s if s.startswith(("=", "+", "-", "@", "\t", "\r")) else s  # CSV 수식 삽입 방지


def warnings_for(con, stats):
    out = ["취약점 정보가 공개된 주요 프로그램을 대상으로 점검합니다. Windows 업데이트는 'Windows Update'에서 따로 확인해 주세요."]
    if len(stats["years"].split(",")) < dt.date.today().year - 2001:
        out.append(f"CVE DB에 일부 연도만 들어 있습니다: {stats['years'] or '없음'}")
    if not stats["advisory"]:
        out.append("국내 권고가 수집되지 않았습니다.")
    failed = db.get_meta(con, "failed_sources", "")
    if failed:
        out.append(f"마지막 갱신에서 가져오지 못한 정보: {failed}")
    try:
        age = (dt.datetime.now() - dt.datetime.strptime(stats["updated"], "%Y-%m-%d %H:%M")).days
        if age > 7:
            out.insert(0, f"취약점 DB가 {age}일 전 것입니다. 최신 패키지를 다시 받아 주세요.")
    except ValueError:
        pass
    return out


def output_dir():
    """실행 폴더의 reports. 쓸 수 없는 위치면 사용자 폴더를 쓴다."""
    path = db.ROOT / "reports"
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".write"
        probe.write_text("")
        probe.unlink()
        return path
    except OSError:
        path = Path(os.environ["LOCALAPPDATA"]) / "PCVulnCheck" / "reports"
        path.mkdir(parents=True, exist_ok=True)
        return path


def write(result, host, con, outdir=None):
    """대시보드 HTML 경로를 돌려준다. 같은 이름의 -detail.html, .csv, .json 도 만든다."""
    stats = db.stats(con)
    warnings = warnings_for(con, stats)
    outdir = Path(outdir) if outdir else output_dir()
    base = outdir / f"report-{dt.datetime.now():%Y%m%d-%H%M%S}"
    path, detail = base.with_suffix(".html"), outdir / f"{base.name}-detail.html"
    path.write_text(build_dashboard(result, host, stats, warnings, detail.name), encoding="utf-8")
    detail.write_text(build_detail(result, host, path.name), encoding="utf-8")
    base.with_suffix(".json").write_text(
        json.dumps({"host": host, "db": stats, "warnings": warnings, **result}, ensure_ascii=False, indent=1),
        encoding="utf-8")
    with open(base.with_suffix(".csv"), "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["프로그램", "현재 버전", "권장 버전", "취약점", "점수", "CVSS", "실제 악용", "해결 버전", "근거"])
        for p in result["programs"]:
            head = [p["name"], p["checked_version"], p["recommended"]]
            for x in p["findings"]:
                tail = [x["id"], x["score"], x["cvss"], "Y" if x["kev"] else "", x["fixed"], x["confidence"]]
                w.writerow([_safe_cell(v if v is not None else "") for v in head + tail])
    return path
