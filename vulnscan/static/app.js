'use strict';
// 정적 사이트: 모든 데이터는 data/*.json 에서 읽는다. 외부 문자열은 textContent 로만 넣는다.
const view = document.getElementById('view');
const SEV = {CRITICAL: '긴급', HIGH: '높음', MEDIUM: '보통', LOW: '낮음'};
const VECTOR = {
  AV: ['공격 경로', {N: '네트워크', A: '인접망', L: '로컬', P: '물리적 접근'}],
  AC: ['공격 복잡도', {L: '낮음', M: '보통', H: '높음'}],
  PR: ['필요 권한', {N: '없음', L: '일반 사용자', H: '관리자'}],
  UI: ['사용자 동작', {N: '필요 없음', R: '필요', P: '소극적 동작 필요', A: '적극적 동작 필요'}],
  C: ['기밀성 영향', {N: '없음', L: '낮음', P: '부분', H: '높음'}],
  I: ['무결성 영향', {N: '없음', L: '낮음', P: '부분', H: '높음'}],
  A: ['가용성 영향', {N: '없음', L: '낮음', P: '부분', H: '높음'}],
};
VECTOR.VC = VECTOR.C; VECTOR.VI = VECTOR.I; VECTOR.VA = VECTOR.A;
const PAGE = 20;

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'on') for (const [ev, fn] of Object.entries(v)) node.addEventListener(ev, fn);
    else if (v !== false && v != null) node.setAttribute(k, v);
  }
  node.append(...children.flat().filter(c => c != null && c !== false));
  return node;
}
const fmt = n => Number(n).toLocaleString('ko-KR');
const md = d => d ? `${Number(d.slice(5, 7))}월 ${Number(d.slice(8, 10))}일` : '';
const link = (url, text) => String(url || '').startsWith('https://')
  ? el('a', {href: url, target: '_blank', rel: 'noreferrer'}, text) : el('span', {}, text);
const sevName = score => score >= 9 ? '긴급' : score >= 7 ? '높음' : score >= 4 ? '보통' : score > 0 ? '낮음' : '평가 전';
const sev = score => el('span', {class: 'sev s' + sevName(score)}, sevName(score));
const table = (heads, rows) => el('div', {class: 'scroll'}, el('table', {},
  el('thead', {}, el('tr', {}, heads.map(([text, cls]) => el('th', {scope: 'col', class: cls}, text)))), el('tbody', {}, rows)));
const card = (title, more, ...children) => el('section', {class: 'card'},
  el('div', {class: 'head'}, el('h2', {}, title), more ? el('a', {href: more}, '모두 보기') : null), children);

const cache = new Map();
function data(path) {
  if (!cache.has(path)) {
    cache.set(path, fetch('data/' + path).then(r => {
      if (!r.ok) throw new Error('데이터를 불러오지 못했습니다. 잠시 후 다시 시도해 주세요.');
      return r.json();
    }).catch(e => { cache.delete(path); throw e; }));
  }
  return cache.get(path);
}

// ---------------- 버전 비교 (vulnscan/match.py 와 같은 규칙)
function vkey(v) {
  const key = (String(v).toLowerCase().replace(/^v+/, '').match(/\d+|[a-z]+/g) || [])
    .map(p => /^\d/.test(p) ? [1, Number(p), ''] : [0, 0, p]);
  while (key.length && key[key.length - 1][0] === 1 && key[key.length - 1][1] === 0) key.pop();
  return key;
}
function vcmp(a, b) {
  const x = vkey(a), y = vkey(b), pad = [1, 0, ''];
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const p = x[i] || pad, q = y[i] || pad;
    for (let j = 0; j < 3; j++) if (p[j] !== q[j]) return p[j] > q[j] ? 1 : -1;
  }
  return 0;
}
const branch = v => JSON.stringify(vkey(v).slice(0, 2));
// row: [version, start_inc, start_exc, end_inc, end_exc]
function affectedBy(ver, [exact, si, se, ei, ee]) {
  if (!(si || se || ei || ee)) return [!['*', '-', ''].includes(exact) && vcmp(ver, exact) === 0, ''];
  if ((si && vcmp(ver, si) < 0) || (se && vcmp(ver, se) <= 0)) return [false, ''];
  if ((ei && vcmp(ver, ei) > 0) || (ee && vcmp(ver, ee) >= 0)) return [false, ''];
  return [true, ee ? ee : ''];
}
function patchedInBranch(ver, row, rows) {
  if (row[1] && branch(row[1]) === branch(ver)) return false;
  return rows.some(r => r[4] && vkey(r[4]).length >= 3 && branch(r[4]) === branch(ver) && vcmp(ver, r[4]) >= 0);
}
function evaluate(ver, program) {
  const found = [];
  for (const [id, cvss, severity, kev, rows] of program.cves) {
    for (const row of rows) {
      const [hit, fixed] = affectedBy(ver, row);
      if (hit && !patchedInBranch(ver, row, rows)) { found.push({id, cvss, severity, kev, fixed}); break; }
    }
  }
  found.sort((a, b) => b.kev - a.kev || (b.cvss ?? 5) - (a.cvss ?? 5) || a.id.localeCompare(b.id));
  const fixes = found.map(f => f.fixed).filter(Boolean);
  const same = fixes.filter(v => branch(v) === branch(ver));
  const best = (same.length ? same : fixes).reduce((m, v) => !m || vcmp(v, m) > 0 ? v : m, '');
  let recommended = best ? `${best} 이상` : '공급사 최신 버전', note = '';
  if (program.name === 'Python' && /^3\.12\./.test(ver) && best && vcmp(best, '3.12.10') > 0) {
    recommended = '3.13 이상 최신 버전';
    note = '3.12.11부터는 공식 Windows 설치 파일이 제공되지 않습니다.';
  }
  return {found, recommended, note};
}

// ---------------- 목록 조각
const noticeList = items => el('ul', {class: 'list'}, items.map(a =>
  el('li', {}, link(a.url, a.title), el('time', {datetime: a.date}, md(a.date)))));
const kevList = items => el('ul', {class: 'list'}, items.map(x =>
  el('li', {}, el('div', {}, el('a', {href: '#cve/' + x.cve_id}, x.name), el('div', {class: 'muted'}, x.cve_id)),
    el('time', {datetime: x.date}, md(x.date)))));
const programTable = items => table([['프로그램'], ['업데이트할 버전'], ['최근 30일 새 취약점', 'hide-s'], ['위험도'], ['다운로드', 'hide-s']], items.map(p => el('tr', {},
  el('td', {}, el('a', {href: '#p/' + p.file.replace(/\D/g, '')}, el('b', {}, p.name))),
  el('td', {}, p.fixed ? el('span', {class: 'ver'}, p.fixed + ' 이상') : '최신 버전'),
  el('td', {class: 'nw hide-s'}, `${fmt(p.new)}건`),
  el('td', {class: 'nw'}, p.new ? sev(p.max) : el('span', {class: 'muted'}, '새 소식 없음')),
  el('td', {class: 'nw hide-s'}, p.url ? link(p.url, '받기') : el('span', {class: 'muted'}, '-')))));
const band = (title, lead, action) => el('section', {class: 'card band'}, el('div', {}, el('h1', {}, title), el('p', {}, lead)), action);
const columns = (main, side) => el('div', {class: 'columns'}, el('div', {}, main), el('div', {}, side));
const sideLists = (kr, action) => [card('긴급 권고', '#info/kr', noticeList(kr.slice(0, 5))), card('실제 악용 확인', '#info/kev', kevList(action.slice(0, 4)))];

function paged(items, draw) {
  const holder = el('div', {});
  let page = 1;
  const pages = Math.max(1, Math.ceil(items.length / PAGE));
  const show = () => holder.replaceChildren(draw(items.slice((page - 1) * PAGE, page * PAGE)), pages > 1 ? el('div', {class: 'pager'},
    el('button', {type: 'button', disabled: page === 1 ? '' : null, on: {click: () => { page--; show(); }}}, '이전'), `${page} / ${fmt(pages)}쪽`,
    el('button', {type: 'button', disabled: page === pages ? '' : null, on: {click: () => { page++; show(); }}}, '다음')) : '');
  show();
  return holder;
}

// ---------------- 화면
const daysBefore = (date, days) => new Date(Date.parse(date) - days * 864e5).toISOString().slice(0, 10);

async function homeView() {
  const [summary, kr, action, programs] = await Promise.all([data('summary.json'), data('kr.json'), data('action.json'), data('programs.json')]);
  const week = kr.filter(a => a.date >= daysBefore(summary.stats.updated.slice(0, 10), 7));
  return [
    band(week.length ? `이번 주 국내 보안 권고 ${week.length}건` : '이번 주 새 국내 권고는 없습니다',
      week.length ? `${week[0].title}${week.length > 1 ? ` 외 ${week.length - 1}건` : ''}. 지금 쓰는 프로그램이 해당하는지 점검해 보세요.` : '쓰는 프로그램은 항상 최신 버전으로 유지해 주세요.',
      el('a', {class: 'btn', href: '#check'}, '내 PC 한번에 점검')),
    columns(card('새 취약점이 나온 프로그램', '#info/new', el('p', {class: 'muted'}, '최근 30일'), programTable(programs.filter(p => p.new))), sideLists(kr, action)),
  ];
}

const STEPS = [
  ['내려받기', '위의 「점검 도구 내려받기」를 누릅니다.'],
  ['압축 풀기', '받은 파일을 마우스 오른쪽 단추로 누르고 「압축 풀기」를 고릅니다.'],
  ['실행하기', '풀린 폴더의 PC-Check.ps1을 마우스 오른쪽 단추로 누르고 「PowerShell에서 실행」을 고릅니다.'],
  ['결과 보기', 'Y를 입력하고 Enter를 누르면 점검 후 결과 화면이 열립니다.'],
];
const AREAS = {'악성코드 방어': '백신이 켜져 있고 최신인지', '네트워크': '방화벽이 켜져 있는지', '계정': '암호, 잠금, 관리자 확인이 안전한지',
  '업데이트': 'Windows가 최신인지', '앱 실행': '위험한 파일이 쉽게 실행되지 않는지', '원격·공유': '밖에서 접속할 길이 열려 있는지', '기기 보호': '부팅과 디스크가 보호되는지'};
async function checkView() {
  const [pkg, checks] = await Promise.all([data('package.json'), data('checks.json')]);
  const groups = [...new Set(checks.map(c => c.group))];
  return [
    band('내 PC를 한번에 점검합니다', '업데이트가 필요한 프로그램과 위험한 Windows 설정을 찾아, 보안 점수와 고치는 방법을 알려드립니다.',
      pkg.ready ? el('a', {class: 'btn', href: 'downloads/PC-Check.zip'}, '점검 도구 내려받기') : el('span', {class: 'muted'}, '점검 도구를 준비 중입니다.')),
    el('section', {class: 'card'}, el('h2', {}, '점검 방법'),
      el('ol', {class: 'flow'}, STEPS.map(([title, text]) => el('li', {}, el('b', {}, title), el('p', {}, text)))),
      el('p', {class: 'muted'}, 'Windows 10, 11에서 쓸 수 있습니다. 설정은 확인만 하고 바꾸지 않으며, 결과는 내 PC에만 저장됩니다.')),
    el('div', {class: 'duo'},
      el('section', {class: 'card'}, el('h2', {}, '설치된 프로그램'),
        el('ul', {class: 'list'}, ['설치된 프로그램을 모두 찾습니다. 하나씩 고르지 않아도 됩니다.', '보안 문제가 있는 버전인지 확인합니다.',
          '올려야 할 버전과 받는 곳을 알려줍니다.'].map(t => el('li', {}, t)))),
      el('section', {class: 'card'}, el('h2', {}, `Windows 보안 설정 ${checks.length}가지`),
        el('ul', {class: 'list'}, groups.map(g => el('li', {}, el('b', {}, g), el('span', {class: 'muted'}, AREAS[g] || '')))),
        el('details', {}, el('summary', {}, '항목과 권장 설정 모두 보기'), table([['점검 항목'], ['권장 설정']],
          checks.map(c => el('tr', {}, el('td', {}, c.name), el('td', {}, c.recommend))))))),
  ];
}

// ---------------- CVE 검색: 번호, CVSS 점수, 한글 검색어
const RANGES = [['', '모든 점수'], ['9', '9.0 이상 (긴급)'], ['7', '7.0~8.9 (높음)'], ['4', '4.0~6.9 (보통)'], ['0', '3.9 이하 (낮음)'], ['none', '평가 전']];
const inRange = (score, range) => !range || (range === 'none' ? score == null : score != null &&
  (range === '9' ? score >= 9 : range === '7' ? score >= 7 && score < 9 : range === '4' ? score >= 4 && score < 7 : score < 4));
const found = {q: '', range: '', kev: false};
let indexed = null;
// 낱말을 모두 포함해야 한다. 9.8 처럼 쓴 낱말은 CVSS 점수로 본다.
function matcher(query) {
  const words = query.toLowerCase().split(/\s+/).filter(w => w && w !== 'cvss');
  return row => words.every(w => /^(10\.0|\d\.\d)$/.test(w) ? row.cvss != null && row.cvss.toFixed(1) === w : row.text.includes(w));
}
async function cveSearch() {
  const [rows, kr] = await Promise.all([data('search.json'), data('kr.json')]);
  indexed = indexed || rows.map(([id, date, cvss, , kev, desc, names, hasKr, types, korean]) => ({id, date, cvss, kev, desc, types, hasKr,
    names: names.replace(/_/g, ' '), text: `${id} ${names.replace(/_/g, ' ')} ${names} ${types} ${korean} ${desc}`.toLowerCase()}));
  const out = el('div', {'aria-live': 'polite'});
  const input = el('input', {class: 'find', type: 'search', autocomplete: 'off', 'aria-label': 'CVE 번호, CVSS 점수, 제품 이름이나 한글 검색어',
    placeholder: '예: CVE-2026-105519, 9.8, 크롬 원격 코드 실행'});
  input.value = found.q;
  const range = el('select', {id: 'range'}, RANGES.map(([v, text]) => el('option', {value: v, selected: v === found.range ? '' : null}, text)));
  const kev = el('input', {type: 'checkbox'});
  kev.checked = found.kev;
  const draw = () => {
    Object.assign(found, {q: input.value, range: range.value, kev: kev.checked});
    const q = found.q.trim().toLowerCase(), match = matcher(q);
    const hits = indexed.filter(r => inRange(r.cvss, found.range) && (!found.kev || r.kev) && match(r));
    // 국내 권고 가운데는 CVE 번호가 없는 것도 있어 제목으로도 찾는다
    const notices = q.length < 2 || found.range || found.kev ? [] : kr.filter(a => q.split(/\s+/).every(w => a.title.toLowerCase().includes(w)));
    out.replaceChildren(...[
      notices.length ? el('div', {}, el('h3', {}, `국내 권고 ${fmt(notices.length)}건`), noticeList(notices.slice(0, 5))) : null,
      el('h3', {}, `CVE ${fmt(hits.length)}건`),
      hits.length ? paged(hits, items => table([['CVE 번호'], ['제품과 유형'], ['CVSS'], ['위험도', 'hide-s'], ['공개일', 'hide-s']], items.map(r => el('tr', {},
        el('td', {class: 'nw'}, el('a', {href: '#cve/' + r.id}, r.id), r.kev ? el('div', {}, el('span', {class: 'sev s긴급'}, '실제 악용')) : null),
        el('td', {}, el('div', {}, r.types || '유형 미분류'), el('div', {class: 'muted'}, r.names || r.desc)),
        el('td', {class: 'nw'}, r.cvss == null ? '-' : r.cvss.toFixed(1)),
        el('td', {class: 'nw hide-s'}, sev(r.cvss ?? 0)),
        el('td', {class: 'nw hide-s'}, r.date))))) : el('p', {role: 'status'}, '찾는 취약점이 없습니다. 검색어를 줄이거나 점수 범위를 바꿔 보세요.'),
    ].filter(Boolean));
  };
  let timer;
  input.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(draw, 200); });
  range.addEventListener('change', draw);
  kev.addEventListener('change', draw);
  draw();
  return el('section', {class: 'card'}, el('h2', {}, 'CVE 검색'),
    el('p', {class: 'muted'}, `PC 소프트웨어 관련 취약점 ${fmt(indexed.length)}건. CVE 번호, CVSS 점수, 제품 이름, 한글 검색어로 찾을 수 있습니다.`), input,
    el('div', {class: 'form filters'}, el('label', {for: 'range'}, 'CVSS 점수'), range, el('label', {class: 'check'}, kev, '실제 악용만')), out);
}

// ---------------- 취약점 정보: 국내 권고 / 새 취약점 / 실제 악용 / CVE 검색
const TABS = [['kr', '국내 권고'], ['new', '새 취약점'], ['kev', '실제 악용'], ['search', 'CVE 검색']];
async function infoView(tab) {
  const now = TABS.some(t => t[0] === tab) ? tab : 'kr';
  let body;
  if (now === 'kr') {
    const kr = await data('kr.json');
    body = card(`국내 보안 권고 ${fmt(kr.length)}건`, null, el('p', {class: 'muted'}, 'PC에서 쓰는 프로그램에 관한 국내 기관의 안내입니다. 제목을 누르면 원문이 열립니다.'),
      paged(kr, items => table([['제목'], ['게시일']], items.map(a => el('tr', {},
        el('td', {}, link(a.url, a.title)), el('td', {class: 'nw'}, a.date))))));
  } else if (now === 'new') {
    const programs = await data('programs.json');
    body = card('새 취약점이 나온 프로그램', null, el('p', {class: 'muted'}, '최근 30일'), programTable(programs.filter(p => p.new)));
  } else if (now === 'search') {
    body = await cveSearch();
  } else {
    const action = await data('action.json');
    body = card(`실제 공격에 쓰인 취약점 ${fmt(action.length)}건`, null, el('p', {class: 'muted'}, '이미 공격에 쓰인 것이 확인된 문제입니다. 해당 프로그램은 먼저 업데이트하세요.'),
      paged(action, items => table([['제품'], ['취약점 번호'], ['확인일']], items.map(x => el('tr', {},
        el('td', {}, x.name), el('td', {class: 'nw'}, el('a', {href: '#cve/' + x.cve_id}, x.cve_id)), el('td', {class: 'nw'}, x.date))))));
  }
  return [el('nav', {class: 'tabs', 'aria-label': '취약점 정보 구분'}, TABS.map(([id, text]) =>
    el('a', {href: '#info/' + id, class: id === now ? 'on' : null, 'aria-current': id === now ? 'page' : null}, text))), body];
}

// ---------------- 프로그램 검색
let cveRows = null, typed = '';
async function searchView() {
  const [programs, kr, action] = await Promise.all([data('programs.json'), data('kr.json'), data('action.json')]);
  const holder = el('div', {}), more = el('div', {});
  const box = el('input', {class: 'find', type: 'search', autocomplete: 'off', 'aria-label': '프로그램 이름이나 CVE 번호 검색', placeholder: '프로그램 이름만 입력해도 찾습니다 (예: 크롬, 알집)'});
  box.value = typed;
  const draw = async () => {
    typed = box.value;
    const q = typed.trim().toLowerCase();
    const found = programs.filter(p => `${p.name} ${p.alias}`.toLowerCase().includes(q));
    holder.replaceChildren(found.length ? programTable(found)
      : el('p', {role: 'status'}, '목록에 없는 프로그램입니다. 「내 PC 점검」으로 확인하세요.'));
    if (q.length < 2) { more.replaceChildren(); return; }
    let hits = [
      ...kr.filter(a => a.title.toLowerCase().includes(q)).map(a => el('li', {}, link(a.url, a.title), el('time', {}, md(a.date)))),
      ...action.filter(x => `${x.cve_id} ${x.name}`.toLowerCase().includes(q))
        .map(x => el('li', {}, el('a', {href: '#cve/' + x.cve_id}, `${x.cve_id} ${x.name}`), el('time', {}, '실제 악용'))),
    ];
    // CVE 2만여 건은 번호를 찾을 때만 읽는다
    if (/^(cve|\d{4}-)/.test(q)) {
      cveRows = cveRows || await data('search.json');
      if (q !== box.value.trim().toLowerCase()) return;
      const seen = new Set(action.map(x => x.cve_id));
      hits = hits.concat(cveRows.filter(r => r[0].toLowerCase().includes(q) && !seen.has(r[0])).map(r =>
        el('li', {}, el('a', {href: '#cve/' + r[0]}, `${r[0]} ${r[6].replace(/_/g, ' ')}`), el('time', {}, sevName(r[2] ?? 0)))));
    }
    more.replaceChildren(hits.length ? card(`권고와 취약점 ${fmt(hits.length)}건`, null,
      hits.length > 10 ? el('p', {class: 'muted'}, '10건만 보여 줍니다.') : null, el('ul', {class: 'list'}, hits.slice(0, 10))) : '');
  };
  const run = () => draw().catch(e => more.replaceChildren(el('p', {role: 'alert'}, e.message)));
  box.addEventListener('input', run);
  run();
  return [
    band('내 PC 프로그램을 한번에 확인하세요', '하나씩 고를 필요 없이 설치된 프로그램 전체를 점검합니다.', el('a', {class: 'btn', href: '#check'}, '내 PC 한번에 점검')),
    columns([el('section', {class: 'card'}, box, holder), more], sideLists(kr, action)),
  ];
}

async function programView(id) {
  const index = await data('programs.json');
  const info = index.find(p => p.file === `check/${id}.json`);
  if (!info) return missing();
  const program = await data(info.file);
  const out = el('div', {'aria-live': 'polite'});
  const input = el('input', {id: 'ver', required: '', pattern: 'v?[0-9].*', inputmode: 'decimal', autocomplete: 'off', placeholder: '예: 24.08'});
  const submit = e => {
    e.preventDefault();
    const ver = input.value.trim().replace(/^v/, ''), r = evaluate(ver, program);
    if (!r.found.length) {
      out.replaceChildren(el('div', {class: 'verdict ok'}, el('h3', {}, `${ver} 버전에는 알려진 취약점이 없습니다`),
        el('p', {}, '새 취약점은 계속 공개되니 최신 버전을 유지해 주세요.')));
      return;
    }
    const kev = r.found.filter(f => f.kev).length;
    out.replaceChildren(el('div', {class: 'verdict'}, el('h3', {}, '업데이트가 필요합니다'),
      el('p', {}, `취약점 ${fmt(r.found.length)}건이 있습니다.`, kev ? ` 이 중 ${kev}건은 실제 공격에 쓰였습니다.` : ''),
      el('p', {}, '업데이트할 버전 ', el('span', {class: 'ver'}, r.recommended)), r.note ? el('p', {}, r.note) : null),
    table([['취약점 번호'], ['위험도'], ['해결 버전']], r.found.slice(0, 10).map(f => el('tr', {},
      el('td', {class: 'nw'}, el('a', {href: '#cve/' + f.id}, f.id)), el('td', {}, sev(f.cvss ?? 0)), el('td', {}, f.fixed || '-')))));
  };
  return [
    el('section', {class: 'card'}, el('h1', {}, info.name),
      el('p', {}, info.fixed ? ['업데이트할 버전 ', el('span', {class: 'ver'}, info.fixed + ' 이상')] : '최신 버전으로 유지하세요.'),
      el('p', {class: 'muted'}, `최근 1년 취약점 ${fmt(info.year)}건, 그중 실제 악용 ${fmt(info.kev)}건`),
      info.url ? el('p', {}, link(info.url, '공식 사이트에서 받기')) : null),
    el('section', {class: 'card'}, el('h2', {}, '지금 쓰는 버전 확인'),
      el('form', {class: 'form', on: {submit}}, el('label', {for: 'ver'}, '설치된 버전'), input, el('button', {class: 'btn', type: 'submit'}, '확인하기')),
      el('p', {class: 'muted'}, '버전은 Windows 설정의 「설치된 앱」에서 볼 수 있습니다. 입력한 내용은 브라우저 밖으로 보내지 않습니다.'), out),
  ];
}

function vectorRows(vector) {
  return String(vector || '').split('/').flatMap(part => {
    const [k, v] = part.split(':'), item = VECTOR[k];
    return item && item[1][v] ? [el('dt', {}, item[0]), el('dd', {}, item[1][v])] : [];
  });
}

async function cveView(id) {
  const m = /^CVE-(\d{4})-(\d+)$/.exec(id);
  if (!m) return missing();
  const items = await data(`cve/${m[1]}-${Math.floor(Number(m[2]) / 1000)}.json`).catch(() => ({}));
  const c = items[id];
  if (!c) return [el('section', {class: 'card'}, el('h1', {}, id), el('p', {}, '이 사이트의 PC 소프트웨어 목록에 없는 취약점입니다. ', link('https://nvd.nist.gov/vuln/detail/' + id, 'NVD에서 확인하기')))];
  const names = [...new Set(c.affected.map(r => `${r[0]} ${r[1]}`.replace(/_/g, ' ')))].slice(0, 8);
  return [
    el('section', {class: 'card'}, el('h1', {}, id),
      el('p', {}, sev(c.cvss ?? 0), c.cvss == null ? ' 아직 평가 전입니다' : ` 위험 점수 ${Number(c.cvss).toFixed(1)} (10점 만점)`),
      c.kev ? el('div', {class: 'verdict'}, el('h3', {}, '실제 공격에 쓰였습니다'), el('p', {}, '바로 업데이트하세요.')) : null,
      el('dl', {}, c.types.length ? [el('dt', {}, '유형'), el('dd', {}, c.types.join(', '))] : null,
        names.length ? [el('dt', {}, '영향받는 소프트웨어'), el('dd', {}, names.join(', '))] : null),
      el('p', {class: 'muted'}, '설명 (영문)'), el('p', {lang: 'en'}, c.description),
      vectorRows(c.vector).length ? el('details', {}, el('summary', {}, '공격 조건 자세히'), el('dl', {}, vectorRows(c.vector))) : null,
      el('p', {}, link('https://nvd.nist.gov/vuln/detail/' + id, 'NVD에서 원문 보기'))),
    c.kr.length || c.kr_products.length ? el('section', {class: 'card'}, el('h2', {}, '국내 안내'),
      c.kr_products.length ? table([['제품'], ['영향받는 버전'], ['해결 버전']], c.kr_products.map(r => el('tr', {}, r.map(x => el('td', {}, x || '-'))))) : null,
      noticeList(c.kr)) : null,
    c.intl.length ? el('section', {class: 'card'}, el('h2', {}, '국외 안내'), noticeList(c.intl)) : null,
  ];
}

const missing = () => [el('section', {class: 'card'}, el('h1', {}, '찾는 화면이 없습니다'), el('p', {}, el('a', {href: '#'}, '오늘의 현황으로 가기')))];

// ---------------- 길 찾기
const VIEWS = {'': homeView, check: checkView, info: infoView, search: searchView, p: programView, cve: cveView};
const PARENT = {'': 'home', p: 'search', cve: 'info'};
document.querySelector('.skip').addEventListener('click', e => { e.preventDefault(); view.focus(); });
let turn = 0;
async function route() {
  const mine = ++turn;
  const [name = '', arg] = location.hash.slice(1).split('/');
  for (const a of document.querySelectorAll('[data-nav]')) a.classList.toggle('on', a.dataset.nav === (PARENT[name] || name));
  let content;
  try { content = await (Object.hasOwn(VIEWS, name) ? VIEWS[name](arg) : missing()); }
  catch (e) { content = [el('section', {class: 'card', role: 'alert'}, e.message)]; }
  if (mine !== turn) return;
  view.replaceChildren(...content.filter(Boolean));
  window.scrollTo(0, 0);
}
window.addEventListener('hashchange', route);

data('summary.json').then(s => { document.getElementById('asof').append(`${s.stats.updated.slice(0, 10)} 기준`); }).catch(() => {});
route();
