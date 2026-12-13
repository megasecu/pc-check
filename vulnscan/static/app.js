'use strict';
// 정적 사이트: 모든 데이터는 data/*.json 에서 읽는다. 외부 문자열은 textContent 로만 넣는다.
const view = document.getElementById('view');
const SEV = {CRITICAL: '심각', HIGH: '높음', MEDIUM: '보통', LOW: '낮음', NONE: '미평가'};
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
const PAGE = 30;

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'on') for (const [ev, fn] of Object.entries(v)) node.addEventListener(ev, fn);
    else if (k === 'style') Object.assign(node.style, v);
    else if (v !== false && v != null) node.setAttribute(k, v);
  }
  node.append(...children.flat().filter(c => c != null && c !== false));
  return node;
}
const fmt = n => Number(n).toLocaleString('ko-KR');
const link = (url, text, cls) => String(url || '').startsWith('https://')
  ? el('a', {href: url, target: '_blank', rel: 'noreferrer', class: cls}, text) : el('span', {}, text);
const level = (sev, cvss) => {
  const key = SEV[String(sev).toUpperCase()] ? String(sev).toUpperCase() : 'NONE';
  return el('span', {class: 'level ' + key}, cvss == null ? SEV[key] : `${SEV[key]} ${Number(cvss).toFixed(1)}`);
};
const table = (heads, rows) => el('div', {class: 'scroll'},
  el('table', {}, el('thead', {}, el('tr', {}, heads.map(h => el('th', {scope: 'col'}, h)))), el('tbody', {}, rows)));
const tr = cells => el('tr', {}, cells.map(c => el('td', {}, c)));
const nw = text => el('span', {class: 'nw'}, text);
const cveButton = id => el('button', {type: 'button', class: 'link nw', on: {click: () => openCve(id).catch(e => alert(e.message))}}, id);
const loading = text => el('div', {class: 'loading'}, text);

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

// ---------------- 내 PC 점검 (첫 화면은 바로 써 보는 버전 확인창)
async function checkView() {
  const [pkg, index] = await Promise.all([data('package.json'), data('programs.json')]);
  const download = pkg.ready ? [
    el('p', {}, el('a', {class: 'btn big', href: 'downloads/PC-Check.zip'}, '점검 도구 내려받기')),
    el('p', {class: 'muted'}, `Windows 10, 11용 ${fmt(Math.round(pkg.size / 1e6))}MB. 취약점 정보 기준일은 ${pkg.db_updated.slice(0, 10)}입니다.`),
    el('details', {class: 'muted'}, el('summary', {}, '파일 SHA-256'), el('code', {}, pkg.sha256)),
  ] : el('p', {}, '점검 도구를 준비하고 있습니다.');
  return [
    quickCheck(index),
    el('div', {class: 'get'},
      el('div', {}, el('h2', {}, '설치된 프로그램을 한 번에 점검하기'),
        el('p', {}, '점검 도구는 지금 업데이트할 프로그램과 권장 버전을 알려줍니다. 설치 목록은 PC 밖으로 보내지 않습니다.'), download),
      el('div', {}, el('h2', {}, '사용 순서'), el('ol', {},
        el('li', {}, '내려받은 ZIP 파일의 압축을 모두 풉니다.'),
        el('li', {}, 'PC보안점검.exe를 더블클릭합니다.'),
        el('li', {}, '"지금 조치하세요" 목록의 프로그램부터 업데이트합니다.')))),
  ];
}

const pair = (from, to) => el('dl', {class: 'pair'},
  el('div', {}, el('dt', {}, '지금 버전'), el('dd', {}, from)),
  el('div', {class: 'to'}, el('dt', {}, '권장 버전'), el('dd', {}, to)));

function quickCheck(index) {
  const out = el('div', {'aria-live': 'polite'});
  const name = el('select', {id: 'qc-name', required: ''}, el('option', {value: ''}, '선택하세요'),
    index.map(p => el('option', {value: p.file}, p.name)));
  const version = el('input', {id: 'qc-ver', required: '', placeholder: '예: 24.08', autocomplete: 'off', inputmode: 'decimal', pattern: 'v?[0-9].*'});
  const submit = async e => {
    e.preventDefault();
    out.replaceChildren(loading('확인하고 있습니다.'));
    try {
      const program = await data(name.value), ver = version.value.trim().replace(/^v/, '');
      out.replaceChildren(...verdict(program, ver, evaluate(ver, program)));
    } catch (err) { out.replaceChildren(el('p', {role: 'alert'}, err.message)); }
  };
  return el('section', {class: 'panel checker'}, el('h1', {}, '이 버전, 그대로 써도 될까요?'),
    el('p', {}, '프로그램과 설치된 버전을 넣으면 올려야 할 버전을 알려드립니다.'),
    el('form', {on: {submit}},
      el('div', {class: 'field'}, el('label', {for: 'qc-name'}, '프로그램'), name),
      el('div', {class: 'field'}, el('label', {for: 'qc-ver'}, '설치된 버전'), version),
      el('button', {type: 'submit'}, '확인하기')),
    el('p', {class: 'muted'}, '버전은 Windows 설정의 설치된 앱에서 볼 수 있습니다. 입력한 내용은 브라우저 안에서만 비교합니다.'),
    out);
}

function verdict(program, ver, r) {
  if (!r.found.length) {
    return [el('div', {class: 'verdict ok'}, el('strong', {}, '이 버전에서 알려진 취약점은 없습니다'),
      el('p', {}, '새 취약점은 계속 공개되니 최신 버전을 유지해 주세요.'))];
  }
  const kev = r.found.filter(f => f.kev).length;
  return [el('div', {class: 'verdict act'}, el('strong', {}, '업데이트가 필요합니다'),
    pair(ver, r.recommended),
    el('p', {}, `이 버전에는 취약점 ${fmt(r.found.length)}건이 있습니다.`, kev ? ` 이 중 ${kev}건은 실제 공격에 악용되었습니다.` : ''),
    r.note ? el('p', {class: 'muted'}, r.note) : null,
    program.download ? link(program.download, '공식 사이트에서 업데이트 받기', 'btn') : null),
  el('h2', {}, '위험한 취약점 10건'),
  table(['CVE', 'CVSS', '해결 버전'], r.found.slice(0, 10).map(f => tr([cveButton(f.id), level(f.severity, f.cvss), f.fixed || '-'])))];
}

// ---------------- 위험 현황
async function dashboard() {
  const d = await data('summary.json'), s = d.stats;
  const figure = (label, value) => el('div', {}, el('dt', {}, label), el('dd', {}, fmt(value)));
  const max = Math.max(1, ...d.severity.map(x => x.count));
  const top = Math.max(1, ...d.monthly.map(x => x.count));
  const list = (rows, withSource) => table(withSource ? ['날짜', '출처', '제목'] : ['날짜', '제목'],
    rows.map(a => tr([nw(a.date), ...(withSource ? [a.source] : []), link(a.url, a.title)])));
  return [
    el('h1', {}, '취약점 위험 현황'), el('p', {class: 'muted'}, `${s.updated} 갱신`),
    el('h2', {}, '지금 공격에 쓰이고 있는 취약점'),
    table(['추가일', 'CVE', 'CVSS', '내용(원문)'], d.kev.map(k => tr([nw(k.date_added), k.searchable ? cveButton(k.cve_id) : nw(k.cve_id), level(k.severity, k.cvss), k.name]))),
    el('h2', {}, '국내 최신 권고'), list(d.kr),
    el('h2', {}, '국외 최신 권고'), list(d.intl, true),
    el('h2', {}, 'PC 소프트웨어 취약점 통계'),
    el('dl', {class: 'figures'}, figure('CVE', s.cve), figure('실제 악용', s.kev), figure('국내 권고', s.advisory), figure('국외 권고', s.intl)),
    el('h2', {}, 'CVSS 심각도 분포'),
    d.severity.map(x => el('div', {class: 'bar'}, el('span', {}, SEV[x.name]),
      el('span', {}, el('i', {style: {width: (x.count / max * 100) + '%'}})), el('span', {}, fmt(x.count)))),
    el('h2', {}, '최근 12개월 CVE 등록 추이'),
    el('div', {class: 'cols', role: 'img', 'aria-label': d.monthly.map(x => `${x.month} ${x.count}건`).join(', ')},
      d.monthly.map(x => el('div', {title: `${x.month}: ${fmt(x.count)}건`}, el('i', {style: {height: (x.count / top * 100) + '%'}})))),
    el('div', {class: 'axis'}, d.monthly.map(x => el('span', {}, Number(x.month.slice(5)) + '월'))),
  ];
}

// ---------------- 목록 공통: 페이지 나누기
function paged(rows, state, draw, empty, target) {
  const pages = Math.max(1, Math.ceil(rows.length / PAGE));
  state.page = Math.min(state.page, pages);
  const move = step => () => { state.page += step; paged(rows, state, draw, empty, target); };
  target.replaceChildren(...(rows.length ? [draw(rows.slice((state.page - 1) * PAGE, state.page * PAGE)),
    el('div', {class: 'pager'}, el('button', {type: 'button', class: 'plain', disabled: state.page === 1, on: {click: move(-1)}}, '이전'),
      `${state.page} / ${fmt(pages)}쪽`,
      el('button', {type: 'button', class: 'plain', disabled: state.page === pages, on: {click: move(1)}}, '다음'))]
    : [el('p', {}, empty)]));
}

// ---------------- CVE 검색   search.json 행: [id, 공개일, cvss, severity, kev, 설명, 제품들]
const filter = {q: '', severity: '', kev: false, page: 1};
async function cveView() {
  const result = el('div', {'aria-live': 'polite'}, loading('CVE 목록을 불러오고 있습니다.'));
  const q = el('input', {id: 'cve-q', type: 'search', placeholder: '예: CVE-2025-8088, chrome, winrar', value: filter.q});
  const sev = el('select', {id: 'cve-sev'}, el('option', {value: ''}, '전체'),
    ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(k => el('option', {value: k}, SEV[k])));
  sev.value = filter.severity;
  const kev = el('input', {type: 'checkbox'});
  kev.checked = filter.kev;
  const load = async () => {
    const all = await data('search.json');
    const needle = filter.q.trim().toLowerCase().replace(/\s+/g, ' ');
    const rows = all.filter(r => (!filter.severity || r[3] === filter.severity) && (!filter.kev || r[4])
      && (!needle || (r[0] + ' ' + r[6] + ' ' + r[5]).toLowerCase().includes(needle) || r[6].includes(needle.replace(/ /g, '_'))));
    paged(rows, filter, items => table(['CVE', '공개일', 'CVSS', '설명(원문)'], items.map(r => tr([
      el('span', {}, cveButton(r[0]), r[4] ? el('div', {}, el('span', {class: 'level act'}, '실제 악용')) : null),
      nw(r[1]), level(r[3], r[2]), r[5]]))), '조건에 맞는 CVE가 없습니다. 검색어를 줄여 보세요.', result);
  };
  const form = el('form', {on: {submit: e => {
    e.preventDefault();
    Object.assign(filter, {q: q.value, severity: sev.value, kev: kev.checked, page: 1});
    load().catch(showError);
  }}},
    el('div', {class: 'field'}, el('label', {for: 'cve-q'}, 'CVE 번호, 제품명 또는 단어'), q),
    el('div', {}, el('label', {for: 'cve-sev'}, '심각도'), sev),
    el('label', {class: 'check'}, kev, '실제 악용만'), el('button', {type: 'submit'}, '검색'));
  load().catch(showError);
  return [el('h1', {}, 'CVE 검색'), el('p', {class: 'muted'}, 'PC에서 흔히 쓰는 소프트웨어의 CVE를 모았습니다.'), form, result];
}

function range([exact, si, se, ei, ee]) {
  const parts = [si && `${si} 이상`, se && `${se} 초과`, ei && `${ei} 이하`, ee && `${ee} 미만`].filter(Boolean);
  return parts.length ? parts.join(' ') : exact === '*' ? '전체 또는 미지정' : exact;
}

async function openCve(id) {
  const [, year, number] = id.match(/^CVE-(\d{4})-(\d+)$/) || [];
  if (!year) return;
  const c = (await data(`cve/${year}-${Math.floor(Number(number) / 1000)}.json`))[id];
  if (!c) throw new Error('이 CVE의 상세 정보는 사이트에 없습니다.');
  const metrics = String(c.vector || '').split('/').map(p => p.split(':')).filter(([k, v]) => VECTOR[k] && VECTOR[k][1][v])
    .map(([k, v]) => tr([VECTOR[k][0], VECTOR[k][1][v]]));
  const refs = rows => table(['날짜', '권고'], rows.map(a => tr([nw(a.date), link(a.url, a.title)])));
  const dialog = el('dialog', {'aria-label': id},
    el('button', {type: 'button', class: 'plain close', on: {click: () => dialog.close()}}, '닫기'),
    el('h1', {}, id), el('div', {}, level(c.severity, c.cvss), c.kev ? [' ', el('span', {class: 'level act'}, '실제 악용')] : null),
    el('h2', {}, '해결 방법'),
    el('p', {}, c.affected.some(r => r[6]) ? '아래 영향 제품의 "미만" 버전 이상으로 업데이트하세요.' : '공급사의 보안 공지를 확인하고 최신 버전으로 업데이트하세요.'),
    c.kev && c.kev.action ? el('p', {}, `CISA 필수 조치(원문): ${c.kev.action}`) : null,
    el('p', {}, link('https://nvd.nist.gov/vuln/detail/' + id, 'NVD 원문과 공급사 참고 링크')),
    c.kr_products.length ? [el('h2', {}, '국내 권고의 영향 제품'), table(['제품', '영향 버전', '해결 버전'], c.kr_products.map(p => tr(p)))] : null,
    c.kr.length ? [el('h2', {}, '국내 권고'), refs(c.kr)] : null,
    c.intl.length ? [el('h2', {}, '국외 권고'), refs(c.intl)] : null,
    el('h2', {}, '내용(원문)'), el('p', {}, c.description),
    el('h2', {}, 'CVSS 평가'),
    metrics.length ? table(['항목', '값'], metrics) : el('p', {}, '아직 평가되지 않았습니다.'),
    c.affected.length ? [el('h2', {}, '영향받는 제품'), table(['벤더', '제품', '영향 버전'],
      c.affected.map(([vendor, product, ...r]) => tr([vendor, product, range(r)])))] : null);
  dialog.addEventListener('close', () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
}

// ---------------- 해결 권고
const adv = {scope: 'kr', q: '', page: 1};
async function advisoryView() {
  const result = el('div', {'aria-live': 'polite'});
  const q = el('input', {id: 'adv-q', type: 'search', placeholder: '제품명, 제목 또는 CVE 번호', value: adv.q});
  const load = async () => {
    result.replaceChildren(loading('불러오고 있습니다.'));
    const rows = await data(adv.scope + '.json'), needle = adv.q.trim().toLowerCase();
    const hits = rows.filter(a => !needle || Object.values(a).join(' ').toLowerCase().includes(needle));
    const draw = adv.scope === 'action'
      ? items => table(['등록일', '취약점', '해야 할 조치(원문)'], items.map(a => tr([nw(a.date), el('span', {}, nw(a.cve_id), el('div', {}, a.title)), a.action || '-'])))
      : items => table(['날짜', '출처', '제목'], items.map(a => tr([nw(a.date), nw(a.source), link(a.url, a.title)])));
    paged(hits, adv, draw, '결과가 없습니다. 검색어를 바꿔 보세요.', result);
  };
  const tabs = el('div', {class: 'tabs', role: 'group', 'aria-label': '권고 종류'},
    [['kr', '국내 권고'], ['intl', '국외 권고'], ['action', '악용 취약점 조치']].map(([key, name]) =>
      el('button', {type: 'button', 'aria-pressed': String(adv.scope === key), on: {click: e => {
        adv.scope = key; adv.page = 1;
        for (const b of tabs.children) b.setAttribute('aria-pressed', String(b === e.currentTarget));
        load().catch(showError);
      }}}, name)));
  const form = el('form', {on: {submit: e => { e.preventDefault(); adv.q = q.value; adv.page = 1; load().catch(showError); }}},
    el('div', {class: 'field'}, el('label', {for: 'adv-q'}, '검색어'), q), el('button', {type: 'submit'}, '검색'));
  load().catch(showError);
  return [el('h1', {}, '해결 권고'), tabs, form, result];
}

// ---------------- 화면 전환
const routes = {check: checkView, dashboard, advisory: advisoryView, cve: cveView};
function showError(e) {
  view.replaceChildren(el('h1', {}, '불러오지 못했습니다'), el('p', {role: 'alert'}, e.message),
    el('button', {type: 'button', on: {click: render}}, '다시 시도'));
}
async function render() {
  const hash = location.hash.slice(1);
  if (hash === 'view') return view.focus();
  for (const d of document.querySelectorAll('dialog')) d.close();
  const name = Object.hasOwn(routes, hash) ? hash : 'check';
  for (const a of document.querySelectorAll('nav a')) {
    if (a.hash === '#' + name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  view.replaceChildren(loading('불러오고 있습니다.'));
  try {
    view.replaceChildren(...[await routes[name]()].flat());
  } catch (e) { showError(e); }
}
window.addEventListener('hashchange', render);
render();
