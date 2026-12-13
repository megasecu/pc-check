"""점검 결과 보고서: 요약(점수와 개선 조치) 한 쪽, 상세 분석 한 쪽."""
import datetime as dt
import os
import re
from html import escape
from pathlib import Path

from . import db
from .match import level


# 보안 점수는 100점에서 뺀다. 프로그램은 위험 등급, 설정은 중요도에 따라. 영역마다 한도가 있다.
PROGRAM_COST = {"긴급": 20, "높음": 10, "보통": 5, "낮음": 2}
SETTING_COST = {"상": 10, "중": 5, "하": 2}
PROGRAM_MAX, SETTING_MAX = 60, 40

# 취약점의 영어 설명에서 뽑는 한글 유형. 보고서, 웹 검색, PowerShell 스크립트가 같이 쓴다.
TYPES = [
    ("코드 실행", r"code execution|execut\w+ (arbitrary |malicious )?(code|commands?)|run arbitrary code|(code|command) injection"),
    ("권한 상승", r"privilege escalation|(escalat|elevat)\w+ (of |their |its )?privileges?|elevation of privilege|gain (elevated |root |admin\w* |system )?privileges"),
    ("정보 유출", r"information disclosure|disclos\w+ (sensitive )?information|sensitive information|information leak|leak\w* (sensitive )?(data|information|memory)"),
    ("서비스 거부", r"denial[- ]of[- ]service|\bcrash"),
    ("인증 우회", r"authentication bypass|bypass\w* authentication|improper authentication|missing authentication"),
    ("보안 기능 우회", r"bypass"),
    ("위장(스푸핑)", r"spoof"),
    ("메모리 오류", r"use[- ]after[- ]free|buffer overflow|out[- ]of[- ]bounds|memory corruption|type confusion|double free|null pointer"),
    ("스크립트 삽입(XSS)", r"cross[- ]site scripting|\bxss\b"),
    ("SQL 삽입", r"sql injection"),
    ("경로 조작", r"(path|directory) traversal"),
]
REMOTE = r"remote|over a network|network[- ]adjacent"
# 그대로 두면 생길 수 있는 일. 위험한 순서.
EFFECTS = [
    ("원격 코드 실행", "공격자가 만든 웹페이지나 파일을 여는 것만으로 내 PC에서 악성 프로그램이 실행될 수 있습니다."),
    ("코드 실행", "악성 파일을 열면 원하지 않는 명령이 실행될 수 있습니다."),
    ("권한 상승", "공격자가 관리자 권한을 얻어 PC 전체를 조작할 수 있습니다."),
    ("인증 우회", "로그인하지 않은 사람이 기능을 쓸 수 있습니다."),
    ("정보 유출", "저장된 비밀번호나 문서 같은 정보가 밖으로 새어 나갈 수 있습니다."),
    ("보안 기능 우회", "프로그램의 보호 장치를 피해 공격할 수 있습니다."),
    ("위장(스푸핑)", "가짜 화면이나 주소를 진짜처럼 보이게 속일 수 있습니다."),
    ("메모리 오류", "프로그램이 오작동해 다른 공격의 발판이 됩니다."),
    ("서비스 거부", "프로그램이 멈추거나 강제로 꺼질 수 있습니다."),
    ("스크립트 삽입(XSS)", "웹 화면에 악성 코드를 끼워 넣을 수 있습니다."),
    ("SQL 삽입", "저장된 데이터를 훔치거나 바꿀 수 있습니다."),
    ("경로 조작", "허용되지 않은 파일을 읽거나 덮어쓸 수 있습니다."),
]


def kinds(description):
    """한글 유형 목록. '인증 우회'가 있으면 '보안 기능 우회'는 겹치므로 뺀다."""
    found = [label for label, rx in TYPES if re.search(rx, description, re.I)]
    if "코드 실행" in found and re.search(REMOTE, description, re.I):
        found[found.index("코드 실행")] = "원격 코드 실행"
    if "인증 우회" in found and "보안 기능 우회" in found:
        found.remove("보안 기능 우회")
    return found

# 웹(static/app.css)과 같은 색·글꼴·카드. PowerShell 스크립트도 이 값을 그대로 쓴다.
CSS = """
:root{--font:'Microsoft GothicNeo','MS GothicNeo','Microsoft NeoGothic','Noto Sans KR','Malgun Gothic',sans-serif;
--bg:#F8FAFC;--card:#FFF;--ink:#1E293B;--muted:#475569;--rule:#E2E8F0;--primary:#2563EB;--primary-dark:#1D4ED8;--primary-soft:#EFF4FF;
--danger:#B91C1C;--safe:#047857;--safe-soft:#ECFDF5;--shadow:0 1px 2px rgb(15 23 42 / .06),0 4px 16px rgb(15 23 42 / .06)}
*{box-sizing:border-box}html,body{overflow-x:clip}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 var(--font);word-break:keep-all;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
a{color:var(--primary-dark);text-underline-offset:3px}a:focus-visible{outline:3px solid var(--primary);outline-offset:2px}
header{background:var(--card);border-bottom:1px solid var(--rule)}
header div{max-width:1100px;margin:0 auto;padding:8px 16px;display:flex;gap:8px 24px;align-items:center;flex-wrap:wrap}
header b{font-size:16px}header nav{display:flex;gap:4px}
header nav a{display:flex;align-items:center;min-height:44px;padding:0 14px;border-radius:10px;color:var(--muted);text-decoration:none}
header nav a.on{background:var(--primary-soft);color:var(--primary-dark);font-weight:800}
header span{margin-left:auto;font-size:13px;color:var(--muted)}
main{max-width:1100px;margin:0 auto;padding:20px 16px 48px}
h1{font-size:26px;line-height:1.35;margin:0 0 2px;letter-spacing:-.02em}h2{font-size:17px;margin:28px 0 12px}h3{font-size:15px;margin:22px 0 8px}
.muted{color:var(--muted);font-size:13px}
.card,.scroll{background:var(--card);border:1px solid var(--rule);border-radius:14px;box-shadow:var(--shadow)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(360px,100%),1fr));gap:18px;margin:18px 0}
.summary{display:flex;align-items:center;gap:22px;padding:20px 24px}
.summary strong{display:block;font-size:18px;line-height:1.45}.summary p{margin:4px 0 0}
.ring{width:108px;height:108px;flex:none;border-radius:50%;border:10px solid var(--safe);display:grid;place-content:center;text-align:center;line-height:1.2}
.ring b{font-size:30px}.ring span{font-size:12px;color:var(--muted)}.ring.act{border-color:var(--danger)}.ring.act b{color:var(--danger)}
.ring.warn{border-color:#D97706}.ring.warn b{color:#92400E}
.part{padding:18px 24px}.part strong{display:block;font-size:24px;line-height:1.3;color:var(--danger)}.part strong.zero{color:var(--safe)}.part p{margin:2px 0 0}
.lead{margin:0 0 12px}
.item{padding:18px 22px;margin:0 0 14px}.item h3{margin:0 0 8px;font-size:16px}.item p{margin:6px 0}.item ul{margin:4px 0 10px;padding-left:20px}.item li{margin:3px 0}
.chips{display:flex;flex-wrap:wrap;gap:6px;align-items:center}.alert{color:var(--danger);font-weight:700}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}
th{text-align:left;font-size:13px;color:var(--muted);padding:10px 14px;border-bottom:1px solid var(--rule);white-space:nowrap}
td{vertical-align:top;padding:12px 14px;border-bottom:1px solid var(--rule)}tr:last-child td{border-bottom:0}
.nw{white-space:nowrap}.how{min-width:14em}.text{min-width:18em}
.level{display:inline-block;min-width:44px;text-align:center;padding:1px 9px;border-radius:999px;font-size:13px;font-weight:700;white-space:nowrap;background:#E9EFF8}
.긴급{background:var(--danger);color:#fff}.높음{background:#FFEDD5;color:#9A3412}.보통{background:#FEF3C7;color:#92400E}
.ok{background:var(--safe-soft);color:var(--safe)}
.ver{display:inline-block;white-space:nowrap;padding:1px 10px;border-radius:8px;background:var(--safe-soft);color:var(--safe);font-weight:800}
a.btn{display:inline-flex;align-items:center;min-height:36px;padding:0 14px;border-radius:10px;background:var(--primary);color:#fff;text-decoration:none;font-weight:700;white-space:nowrap}
a.btn:hover{background:var(--primary-dark)}
@media(max-width:760px){header span{margin-left:0;width:100%}
.stack thead{display:none}.stack,.stack tbody{display:block}.stack tr{display:flex;flex-wrap:wrap;gap:4px 12px;padding:14px 16px;border-bottom:1px solid var(--rule)}
.stack td{display:block;border:0;padding:0;min-width:0}.stack td[data-label]::before{content:attr(data-label) " ";color:var(--muted)}.stack .how,.stack .text{flex:1 1 100%}}
@media print{header nav,a.btn{display:none}}
"""


def _badge(name):
    return f'<span class="level {name.split()[-1]}">{name}</span>'


def _link(url, text, cls=""):
    if not url.startswith("https://"):
        return escape(text)
    return f'<a class="{cls}" href="{escape(url)}" target="_blank" rel="noreferrer">{escape(text)}</a>'


def _page(title, here, pages, note, body):
    """pages: [(주소, 이름)], here: 지금 쪽의 번호."""
    nav = "".join(f"<a href='{escape(href)}' class='{'on' if n == here else ''}'>{text}</a>" for n, (href, text) in enumerate(pages))
    return (f"<!doctype html><html lang='ko'><head><meta charset='utf-8'>"
            f"<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'><title>{escape(title)}</title>"
            f"<style>{CSS}</style></head><body><header><div><b>PC 보안 점검</b><nav>{nav}</nav><span>{note}</span></div></header>"
            f"<main>{body}</main></body></html>")


def _table(heads, rows):
    """좁은 화면에서는 한 줄씩 쌓는다. rows: [[(내용, 클래스, 쌓을 때 붙일 이름)]]"""
    body = "".join("<tr>" + "".join(
        f"<td{f' class=\"{cls}\"' if cls else ''}{f' data-label=\"{label}\"' if label else ''}>{html}</td>" for html, cls, label in row) + "</tr>"
        for row in rows)
    return ("<div class='scroll'><table class='stack'><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads)
            + "</tr></thead><tbody>" + body + "</tbody></table></div>")


def security_score(result):
    """programs, settings: 영역별로 깎을 점수의 합(한도 적용 전). score: 100에서 한도까지 뺀 값."""
    programs = sum(PROGRAM_COST[level(p["score"])] for p in result["programs"] if p["findings"])
    items = (result.get("security") or {}).get("items", [])
    settings = sum(SETTING_COST[c["level"]] for c in items if c["ok"] is False)
    checked = any(c["ok"] is not None for c in items)
    return {"score": 100 - min(programs, PROGRAM_MAX) - min(settings, SETTING_MAX),
            "programs": programs, "settings": settings, "checked": checked}


def grade(score):
    return "안전" if score >= 90 else "주의" if score >= 70 else "위험" if score >= 40 else "매우 위험"


def _part_card(title, total, limit, detail):
    lost = min(total, limit)
    over = f" 합계는 {total}점이지만 {limit}점까지만 뺍니다." if total > limit else ""
    return (f"<div class='card part'><div>{title}</div><strong{'' if lost else ' class=\"zero\"'}>{f'-{lost}점' if lost else '감점 없음'}</strong>"
            f"<p class='muted'>{detail}{over}</p></div>")


RANK = {"긴급": 0, "높음": 1, "보통": 2, "낮음": 3}
SETTING_RANK = {"상": "높음", "중": "보통", "하": "낮음"}


def actions(result, detail):
    """개선 조치 목록: 업데이트할 프로그램과 바꿀 설정을 급한 순서로 합친다. [(우선순위, 항목, 지금, 권장, 감점, 조치)]"""
    items = []
    risky = [p for p in result["programs"] if p["findings"]]
    for i, p in enumerate(risky):
        kev = sum(f["kev"] for f in p["findings"])
        note = f"<div class='muted'>{escape(p['note'])}</div>" if p["note"] else ""
        how = _link(p["download"], "업데이트 받기", "btn") if p["download"] else "공급사에서 최신 버전 설치"
        count = f"<div class='muted'>프로그램, <a class='nw' href='{detail}#p{i}'>취약점 {len(p['findings']):,}건</a>{f', 실제 악용 {kev}건' if kev else ''}</div>"
        items.append((level(p["score"]), f"<b>{escape(p['name'])}</b>{count}", f"<span class='nw'>{escape(p['checked_version'])}</span>",
                      f"<span class='ver'>{escape(p['recommended'].replace(' 최신 버전', ''))}</span>{note}", f"-{PROGRAM_COST[level(p['score'])]}점", how))
    sec = result.get("security") or {}
    for c in sec.get("items", []):
        if c["ok"] is False:
            items.append((SETTING_RANK[c["level"]], f"<b>{escape(c['name'])}</b><div class='muted'>보안 설정</div>", escape(c["current"]),
                          f"<span class='ver'>{escape(c['recommend'])}</span>", f"-{SETTING_COST[c['level']]}점", _setting_action(c)))
    items.sort(key=lambda x: RANK.get(x[0], 3))
    for p in result["programs"]:
        for a in p["review"]:
            items.append(("확인", f"<b>{escape(p['name'])}</b><div class='muted'>{_link(a['url'], a['title'])}</div>",
                          escape(p["checked_version"]), f"영향 버전 {escape(a['affected'])}", "-", "버전 직접 확인"))
    for c in sec.get("items", []):
        if c.get("manual"):
            items.append(("확인", f"<b>{escape(c['name'])}</b><div class='muted'>보안 설정</div>", escape(c["current"]),
                          f"<span class='ver'>{escape(c['recommend'])}</span>", "-", _setting_action(c)))
    return items


def _setting_action(c):
    """바꾸는 방법. 바로 열 수 있는 설정 화면이 있으면 버튼을 붙인다."""
    how = escape(c["fix"])
    if str(c.get("open", "")).startswith(("ms-settings:", "windowsdefender:")):
        how = f"<a class='btn' href='{escape(c['open'])}'>설정 열기</a><div class='muted'>{how}</div>"
    return how


def build_dashboard(result, host, stats, warnings, detail_name):
    """첫 쪽: 보안 점수, 깎인 이유, 개선 조치."""
    detail = escape(detail_name)
    s = security_score(result)
    score = s["score"]
    risky = [p for p in result["programs"] if p["findings"]]
    bad = [c for c in (result.get("security") or {}).get("items", []) if c["ok"] is False]
    unknown = sum(c["ok"] is None for c in (result.get("security") or {}).get("items", []))
    head = {"안전": "잘 관리되고 있습니다", "주의": "몇 가지를 고치면 더 안전합니다",
            "위험": "지금 조치가 필요합니다", "매우 위험": "바로 조치해 주세요"}[grade(score)]
    ring = "" if score >= 90 else " warn" if score >= 70 else " act"
    hero = (f"<div class='cards'><div class='card summary'><div class='ring{ring}' role='img' aria-label='보안 점수 {score}점, 100점 만점'>"
            f"<b>{score}</b></div><div><strong>{grade(score)}: {head}</strong></div></div></div>")
    parts = _part_card("프로그램 취약점", s["programs"], PROGRAM_MAX,
                       f"업데이트가 필요한 프로그램 {len(risky)}개." if risky else "업데이트가 필요한 프로그램이 없습니다.")
    if s["checked"]:
        parts += _part_card("PC 보안 설정", s["settings"], SETTING_MAX,
                            (f"권장과 다른 설정 {len(bad)}개." if bad else "확인한 설정은 모두 권장대로입니다.")
                            + (f" 확인하지 못한 {unknown}개는 빼지 않았습니다." if unknown else ""))
    else:
        parts += ("<div class='card part'><div>PC 보안 설정</div><p><b>확인하지 못했습니다.</b> 안전하다는 뜻이 아닙니다. "
                  "점수에는 프로그램만 반영했습니다.</p></div>")
    items = actions(result, detail)
    rows = [[(_badge(rank), "nw", ""), (name, "", ""), (old, "", "지금"), (new, "", "권장"), (cost, "nw", "감점"), (how, "how", "")]
            for rank, name, old, new, cost, how in items]
    todo = ("<p class='muted lead'>'설정 열기'를 누르면 Windows 설정 화면이 열립니다. 브라우저가 열지 물으면 '열기'를 누르세요. "
            "바꾼 뒤 다시 점검하면 점수에 반영됩니다.</p>"
            + _table(["우선순위", "항목", "지금", "권장", "감점", "조치하기"], rows) if rows
            else "<div class='card summary'><p>지금 조치할 항목이 없습니다.</p></div>")
    body = (f"<h1>내 PC 보안 점수</h1><div class='muted'>{escape(host['host'])} PC, {dt.datetime.now():%Y년 %m월 %d일 %H:%M} 점검</div>"
            f"{hero}<div class='cards'>{parts}</div><h2>개선 조치 {len(items)}건</h2>{todo}"
            f"<p class='muted'>{'<br>'.join(map(escape, warnings))}</p>")
    return _page(f"PC 보안 점검 - {host['host']}", 0, [("#", "요약과 조치"), (detail_name, "상세 분석")],
                 f"정보 기준일 {escape((stats['updated'] or '기록 없음')[:10])}", body)


def _program_card(i, p):
    findings = p["findings"]
    counts = {name: 0 for name in RANK}
    effects = {}
    for f in findings:
        counts[level(f["score"]) if f["score"] else "낮음"] += 1
        for kind in kinds(f["description"]):
            effects[kind] = effects.get(kind, 0) + 1
    chips = "".join(f"<span class='level {name}'>{name} {n:,}</span>" for name, n in counts.items() if n)
    kev = sum(f["kev"] for f in findings)
    risks = [f"<li><b>{kind}</b> {effects[kind]:,}건: {text}</li>" for kind, text in EFFECTS if kind in effects][:4]
    links = {a["url"]: a for f in findings for a in f["advisories"]}
    notices = "".join(f"<li>{_link(a['url'], a['title'])}</li>" for a in list(links.values())[:3])
    button = _link(p["download"], "업데이트 받기", "btn") if p["download"] else "공급사에서 최신 버전을 설치하세요."
    note = f"<p class='muted'>{escape(p['note'])}</p>" if p["note"] else ""
    return (f"<section class='card item' id='p{i}'><h3>{_badge(level(p['score']))} {escape(p['name'])}</h3>"
            f"<p class='muted'>지금 버전 {escape(p['checked_version'])}</p>"
            f"<p class='chips'><b>취약점 {len(findings):,}건</b>{chips}</p>"
            + (f"<p class='alert'>이 가운데 {kev:,}건은 실제 공격에 이미 쓰였습니다.</p>" if kev else "")
            + (f"<p><b>그대로 두면</b></p><ul>{''.join(risks)}</ul>" if risks else "")
            + (f"<p><b>국내 보안 권고</b></p><ul>{notices}</ul>" if notices else "")
            + f"<p>해결: <span class='ver'>{escape(p['recommended'].replace(' 최신 버전', ''))}</span> 으로 업데이트</p>{note}<p>{button}</p></section>")


def _setting_card(c):
    badge = "<span class='level 긴급'>취약</span>" if c["ok"] is False else "<span class='level'>직접 확인</span>"
    why = f"<p><b>왜 위험한가</b><br>{escape(c['why'])}</p>" if c.get("why") else ""
    return (f"<section class='card item'><h3>{badge} {escape(c['name'])}</h3>"
            f"<p>지금: <b>{escape(c['current'])}</b> · 권장: <span class='ver'>{escape(c['recommend'])}</span></p>{why}"
            f"<p><b>바꾸는 방법</b></p><div>{_setting_action(c)}</div></section>")


def build_detail(result, host, dashboard_name):
    """둘째 쪽: 프로그램마다 얼마나 위험한지, 설정마다 왜 위험한지."""
    out = [f"<h1>상세 분석</h1><div class='muted'>{escape(host['host'])} PC, {dt.datetime.now():%Y년 %m월 %d일 %H:%M}</div>",
           "<h2>프로그램 위험</h2>"]
    risky = [p for p in result["programs"] if p["findings"]]
    if not risky:
        out.append("<p>업데이트가 필요한 프로그램이 없습니다.</p>")
    out += [_program_card(i, p) for i, p in enumerate(risky)]
    out.append("<h2>Windows 보안 설정</h2>")
    if not security_score(result)["checked"]:
        out.append("<p>보안 설정을 확인하지 못했습니다. 안전하다는 뜻이 아닙니다.</p>")
    else:
        items = result["security"]["items"]
        weak = sorted((c for c in items if c["ok"] is False), key=lambda c: -SETTING_COST[c["level"]])
        out += [_setting_card(c) for c in weak + [c for c in items if c.get("manual")]]
        rest = [c for c in items if c["ok"] is not False and not c.get("manual")]
        out.append("<h2>그 밖의 점검 항목</h2>" + _table(["결과", "항목", "지금", "막아 주는 위험"], [
            [("<span class='level ok'>양호</span>" if c["ok"] else "<span class='level'>확인 불가</span>", "nw", ""),
             (f"<b>{escape(c['name'])}</b>", "", ""), (escape(c["current"]), "", "지금"), (escape(c.get("why", "")), "text", "")] for c in rest]))
    return _page(f"상세 분석 - {host['host']}", 1, [(dashboard_name, "요약과 조치"), ("#", "상세 분석")], "점검 결과는 이 PC에만 저장됩니다", "".join(out))


def _safe_cell(v):
    s = str(v)
    return "'" + s if s.startswith(("=", "+", "-", "@", "\t", "\r")) else s  # CSV 수식 삽입 방지


def warnings_for(con, stats):
    out = ["취약점 정보가 공개된 주요 프로그램을 점검합니다. Windows 업데이트는 'Windows Update'에서 따로 확인해 주세요."]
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
    """요약 보고서 경로를 돌려준다. 같은 이름의 -detail.html 이 상세 분석이다."""
    stats = db.stats(con)
    warnings = warnings_for(con, stats)
    outdir = Path(outdir) if outdir else output_dir()
    base = outdir / f"report-{dt.datetime.now():%Y%m%d-%H%M%S}"
    path, detail = base.with_suffix(".html"), outdir / f"{base.name}-detail.html"
    path.write_text(build_dashboard(result, host, stats, warnings, detail.name), encoding="utf-8")
    detail.write_text(build_detail(result, host, path.name), encoding="utf-8")
    return path
