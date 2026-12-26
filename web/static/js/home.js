// home.js - ホーム（?view=home）。?api=attention の返事を描くだけにする。
// 何を「手を打つ」「分からない」「正常」と言うかは、返事のとおりにする。ここで決めるのは、返事そのものが
// 古い・届かないときに「いまの状態は分かりません」に変えることと、件が多い日のまとめ方だけ。
'use strict';

const REFRESH_MS = 60 * 1000;  // 読み直す間隔
const TICK_MS = 10 * 1000;     // 「n 分前」と、古くなったかを見直す間隔
const TIMEOUT_MS = 20 * 1000;  // 返事を待つ長さ
const FOLD_OVER = 10;          // これを超えたら、同じ種類を 1 行にまとめる
const UNKNOWN_ROWS = 4;        // 「分からない」をそのまま出す行の数。残りは畳む
const UNKNOWN_NOW = 'いまの状態は分かりません';

// ---- 返事から、出す物を決める（画面に触らない） ----

// readStamp は返事の時刻（RFC3339）を、書いてある時差のまま読む。見る人の PC の時差には直さない。
function readStamp(stamp) {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(stamp || '');
  if (!m) return null;
  const week = '日月火水木金土'[new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])).getUTCDay()];
  return { day: m[0].slice(0, 10), date: +m[2] + '月' + +m[3] + '日（' + week + '）', time: +m[4] + ':' + m[5] };
}

// clock は、今日なら「9:05」、違う日なら「12月22日（火）9:05」。
function clock(stamp, today) {
  const at = readStamp(stamp);
  if (!at) return '';
  const now = readStamp(today);
  return now && now.day === at.day ? at.time : at.date + at.time;
}

// later は、stamp の seconds 秒あとの時刻。時差は stamp のまま。
function later(stamp, seconds) {
  const zone = /([+-])(\d{2}):(\d{2})$/.exec(stamp);
  const offset = zone ? (zone[1] === '-' ? -1 : 1) * (+zone[2] * 60 + +zone[3]) * 60 : 0;
  return new Date(Date.parse(stamp) + (seconds + offset) * 1000).toISOString().slice(0, 19) + (zone ? zone[0] : 'Z');
}

function agoText(seconds) {
  const minutes = Math.floor(seconds / 60);
  if (minutes < 1) return '1 分以内';
  if (minutes < 60) return minutes + ' 分前';
  if (minutes < 24 * 60) return Math.floor(minutes / 60) + ' 時間前';
  return Math.floor(minutes / 60 / 24) + ' 日前';
}

// foldItems は件を行に分ける。10 件までは 1 件 1 行、超えたら同じ種類を 1 行にする。並びは返事のまま。
function foldItems(items) {
  if (items.length <= FOLD_OVER) return items.map((item) => [item]);
  const rows = new Map();
  for (const item of items) {
    const kind = item.state + '\n' + (item.kind_title || item.key);
    if (!rows.has(kind)) rows.set(kind, []);
    rows.get(kind).push(item);
  }
  return [...rows.values()];
}

// unknownTexts は、分からない所を文にする。1 台で理由が同じ項目と、項目も理由も同じ台は、1 つの文にまとめる。
function unknownTexts(places) {
  const byMachine = new Map();
  for (const p of places) {
    const key = JSON.stringify([p.machine.id, p.machine.name, p.note]);
    if (!byMachine.has(key)) byMachine.set(key, { name: p.machine.name, note: p.note, labels: [] });
    byMachine.get(key).labels.push(p.label);
  }
  const byReason = new Map();
  for (const g of byMachine.values()) {
    const key = JSON.stringify([g.labels, g.note]);
    if (!byReason.has(key)) byReason.set(key, { names: [], labels: g.labels, note: g.note });
    byReason.get(key).names.push(g.name);
  }
  return [...byReason.values()].map((g) => g.names.join('、') + ' の' + g.labels.join('・') + '。' + g.note + '。');
}

// lateText は、報告の止まっている台があることを、時刻の行に添える文。
function lateText(view, now) {
  const late = view.machines.filter((m) => m.last_report && m.cells.some((c) => c.check === 'report' && (c.state === 'act' || c.state === 'stopped')));
  if (late.length === 0) return '';
  if (late.length > 1) return '報告の止まっている台が ' + late.length + ' 台あります。';
  return late[0].name + 'だけ、最後の報告が ' + clock(late[0].last_report, now) + ' です。';
}

// checkedText は「最後に確かめた時刻」の行。now は、いまの時刻（later で作る）。
function checkedText(view, now) {
  if (!view.checked_at) return '最後の報告の時刻は分かりません。';
  const age = (Date.parse(now) - Date.parse(view.checked_at)) / 1000;
  const at = clock(view.checked_at, now) + '（' + agoText(age) + '）';
  return view.checked_late ? '最後の報告は ' + at + ' です。' : '最後に確かめた時刻 ' + at + '。';
}

// asked は、知らせの URL から開いた件か。rules は、その知らせが当たる決まりの ID。
function asked(item, rules) {
  return (item.alert_rules || []).some((id) => rules.includes(id));
}

// added は、組み込むアプリが足した件か。台の件と違い、見張りの状態が分からない間も、いまの時点の物が返る。
function added(item) {
  return item.key.startsWith('app:');
}

// lookOf は、描いた物が変わったかを比べる印。報告のたびに変わる時刻（画面には、見出しの下の行にだけ出す）は入れない。
function lookOf(view) {
  return view && [view.headline, view.watch, view.items.map((item) => ({ ...item, measured_at: '' })), view.unknown, view.ok_text, view.scope, view.counts, view.as_of];
}

// trouble は、返事を信じてよいか。'' なら信じる。login は、ログインが切れている。lost は、返事が古いか、まだ無い。
function trouble(view, elapsed, failure) {
  if (failure === 'login') return 'login';
  if (!view) return failure ? 'lost' : '';
  return elapsed > view.valid_sec ? 'lost' : '';
}

// ---- 画面 ----

// startMenus は、開いた一覧を、外を押したときと Esc で閉じる。どのページでも使う。
function startMenus() {
  document.addEventListener('click', (e) => {
    document.querySelectorAll('.menu[open], .nav__more[open]').forEach((d) => { if (!d.contains(e.target)) d.open = false; });
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') document.querySelectorAll('.menu[open], .nav__more[open]').forEach((d) => { d.open = false; });
  });
}

function startHome() {
  const page = document.body.dataset;
  const at = (id) => document.getElementById(id);
  const rules = (page.rules || '').split(' ').filter(Boolean);
  const opened = new Set();   // 開いている行
  let view = null;            // 最後の返事
  let failure = '';           // 最後に読み直したときの失敗。'' は成功
  let gotWall = 0, gotMono = 0;
  let loading = null;         // 走っている読み直し
  let tried = '';             // 「もう一度確かめる」を押した結果
  let drawn = '';             // 描いてある物の印
  let jumped = rules.length === 0;   // 知らせの件へ移ったか

  function make(tag, className, ...children) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    for (const child of children) if (child) node.append(child);
    return node;
  }

  // text は、日付・時刻・数と単位を、途中で割れないように包む。文字は文字のまま入れる（HTML として読まない）。
  function text(value) {
    const box = document.createDocumentFragment();
    for (const part of String(value).split(/(\d+月\d+日(?:（.）)?(?: ?\d+:\d\d)?|\d[\d.,:]* ?(?:件|台|日|時間|分|GB|%|つ)?)/)) {
      if (part) box.append(/^\d/.test(part) ? make('span', 'nb', part) : part);
    }
    return box;
  }

  function icon(name, className) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('class', className);
    svg.setAttribute('aria-hidden', 'true');
    const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
    use.setAttribute('href', '#' + name);
    svg.append(use);
    return svg;
  }

  // link の行き先は、返事の「?…」か、画面が持っている URL だけ。
  function link(label, href, className, row) {
    const a = make('a', className, label);
    a.href = href.startsWith('?') ? page.monitorBase + '/' + href : href;
    a.dataset.focus = [row || '', label, href].join(' ');
    return a;
  }

  function button(label, className, press) {
    const b = make('button', className, label);
    b.type = 'button';
    b.dataset.focus = label;
    b.addEventListener('click', press);
    return b;
  }

  function notice(iconName, title, detail, act) {
    return make('section', 'notice notice--unk', icon(iconName, 'icon'),
      make('div', 'notice__text', make('strong', '', text(title)), detail && make('p', '', text(detail))), act);
  }

  // retry は「もう一度確かめる」。押している間は押せなくし、駄目だったら、そう書く。
  function retry() {
    const asking = tried === 'asking';
    const b = button(asking ? '確かめています' : 'もう一度確かめる', 'btn btn--main', async () => {
      if (tried === 'asking') return;
      tried = 'asking';
      draw();
      await load();
      tried = failure ? 'failed' : '';
      draw();
    });
    if (asking) b.setAttribute('aria-disabled', 'true'); // disabled にすると、キーボードの選びが外れる
    b.dataset.focus = 'retry';
    return b;
  }

  const tags = { today: 'tag--1', soon: 'tag--2', later: 'tag--3' };
  const faces = { today: ' item--1', soon: ' item--2', later: '' };

  // itemRow は 1 行。rows が 2 件以上なら、同じ種類をまとめた行。
  function itemRow(rows, index, tight, main) {
    const first = rows[0], many = rows.length > 1;
    const parted = rows.some((item) => JSON.stringify(item.actions) !== JSON.stringify(first.actions)); // 行き先が分かれる
    const stopped = first.state === 'stopped';
    const isAsked = rows.some((item) => asked(item, rules));
    const key = first.state + ' ' + (many ? first.kind_title : first.key);
    const row = make('section', 'item' + (stopped ? ' item--stop' : faces[first.urgency] || '') + (isAsked ? ' item--asked' : ''));
    const heading = make('h2', '', text(many ? first.kind_title : first.title));
    if (many) heading.append(make('span', 'item__count', rows.length + ' 件'));
    if (isAsked) {
      heading.tabIndex = -1;
      heading.dataset.focus = 'title ' + key;
    }

    let detail = make('p', '', text(first.detail));
    if (many) {
      detail = make('ul', 'item__each');
      for (const item of rows) {
        detail.append(make('li', asked(item, rules) ? 'is-asked' : '', make('strong', '', text(item.title)), make('p', '', text(item.detail)),
          ...(parted && item.actions || []).slice(0, 1).map((a) => link(a.label, a.href, '', item.key))));
      }
    }
    let title = heading;
    if (tight) {
      detail.id = 'more-' + index;
      if (isAsked && !jumped) opened.add(key);
      const toggle = button('', 'btn btn--round', () => {
        if (!opened.delete(key)) opened.add(key);
        show();
      });
      function show() {
        const open = opened.has(key);
        detail.hidden = !open;
        toggle.setAttribute('aria-expanded', String(open));
        toggle.setAttribute('aria-label', open ? '説明を閉じる' : '説明を開く');
      }
      toggle.dataset.focus = 'more ' + key;
      toggle.setAttribute('aria-controls', detail.id);
      toggle.append(icon('i-down', 'icon icon--s'));
      show();
      title = make('div', 'item__title', heading, toggle);
    }

    let actions = first.actions || [];
    if (parted) {
      // 行き先が分かれるときは、開いた中の 1 件ずつに出す。台の件だけなら、一覧でも用が足りる。
      actions = rows.some(added) ? [] : [{ label: 'サーバーの一覧を見る', href: '?view=agents_overview' }];
    }
    const act = make('div', 'item__do');
    actions.slice(0, tight ? 1 : 2).forEach((a, i) => {
      act.append(link(a.label, a.href, i > 0 ? 'btn btn--text' : main ? 'btn btn--main' : 'btn', key));
    });
    row.append(
      make('p', 'item__when', make('span', 'tag ' + (stopped ? 'tag--stop' : tags[first.urgency] || 'tag--3'), first.when)),
      make('div', 'item__what', title, detail), act);
    return row;
  }

  function sumRow(tag, label, value, act) {
    return make('div', 'sum__row', make('p', '', label && make('span', 'tag ' + tag, label)), make('p', '', text(value)), act);
  }

  function sums(stale, now) {
    const out = [];
    let texts = unknownTexts(view.unknown);
    if (stale) {
      // 台の分は 1 行にする。足した項目の分は、いまの答えなので、そのまま出す。
      texts = unknownTexts(view.unknown.filter((p) => p.check.startsWith('app:')));
      if (view.counts.machines > 0) texts.unshift(view.counts.machines + ' 台とも、' + (view.as_of ? clock(view.as_of, now) + ' より後' : 'いま') + 'のことは分かりません。');
    }
    for (const side of [view.watch.receive, view.watch.notify]) {
      if (side && side.state === 'unknown') texts.push(side.text + '。');
    }
    const rows = texts.map((value, i) => sumRow('tag--unk', i === 0 && '分からない', value));
    out.push(...rows.slice(0, UNKNOWN_ROWS));
    if (rows.length > UNKNOWN_ROWS) {
      const rest = make('details', 'sum__more', make('summary', '', '分からない所を、あと ' + (rows.length - UNKNOWN_ROWS) + ' つ見る'), ...rows.slice(UNKNOWN_ROWS));
      rest.open = opened.has('unknown');
      rest.addEventListener('toggle', () => { if (rest.open) opened.add('unknown'); else opened.delete('unknown'); });
      rest.firstChild.dataset.focus = 'unknown';
      out.push(rest);
    }
    if (view.ok_text) {
      out.push(sumRow('tag--ok', '正常', view.ok_text + '。', link('サーバーの状態を見る', '?view=agents_overview', 'btn btn--text')));
    }
    return out;
  }

  function footText() {
    const out = [];
    if (view.scope.hidden_checks > 0) out.push('あなたの画面では見せていない項目が ' + view.scope.hidden_checks + ' つあります。');
    if (view.scope.unlisted > 0) out.push('見張りの設定に無く、報告も来ていない台が ' + view.scope.unlisted + ' 台あります。');
    return out.join('');
  }

  function elapsed() {
    // PC が眠っている間は、進まない時計がある。2 つの時計の、長い方を信じる。
    return view ? Math.max(Date.now() - gotWall, performance.now() - gotMono, 0) / 1000 : 0;
  }

  function setText(id, value) {
    const node = at(id);
    if (node.textContent !== value) node.replaceChildren(text(value));
  }

  // draw は、出す物が変わったときだけ描き直す。時刻の行だけは、いつも書き直す（描き直すと、押しかけのボタンや
  // 選んでいる文字が消える）。
  function draw() {
    const age = elapsed();
    const now = view ? later(view.generated_at, age) : '';
    const wrong = trouble(view, age, failure);
    const shown = wrong === 'login' ? null : view;
    const stale = !!shown && shown.headline.kind === 'stale';
    const focused = document.activeElement && document.activeElement.dataset.focus;
    const sign = JSON.stringify([wrong, now.slice(0, 10), lookOf(view), failure !== '', tried]);
    const same = sign === drawn;
    drawn = sign;
    const notices = [];
    let headline = '確かめています', checked = '';

    if (wrong === 'login') {
      notices.push(notice('i-unk', 'ログインが切れています', 'ログインし直すと、同じページに戻ります。',
        button('ログインし直す', 'btn btn--main', () => location.reload())));
    } else if (wrong === 'lost') {
      notices.push(notice('i-unk', view ? 'この画面の情報が、' + clock(view.generated_at, now) + ' から新しくなっていません' : '見張りから返事がありません',
        tried === 'failed' ? 'いま確かめましたが、返事がありません。' : 'いま止まっているサーバーがあっても、この画面には出ません。', retry()));
    } else if (stale) {
      notices.push(notice('i-unk', shown.watch.receive.text, 'いま止まっているサーバーがあっても、この画面には出ません。'));
    } else if (shown && shown.watch.receive.state === 'stopped') {
      notices.push(notice('i-unk', shown.watch.receive.text, '届いていない分は「分からない」に入れています。'));
    }
    if (shown && !wrong && shown.watch.notify && shown.watch.notify.state === 'stopped') {
      notices.push(notice('i-bell', shown.watch.notify.text, 'サーバーに異常が起きても、知らせは届きません。直るまでは、この画面で確かめてください。'));
    }
    const items = shown ? shown.items : [];
    if (shown && !wrong && !stale && rules.length > 0 && !items.some((item) => asked(item, rules))) {
      notices.push(notice('i-bell', '知らせ「' + page.ruleLabel + '」に当たる件は、下にありません',
        '直ったか、いまは分からないか、このページでは扱わない知らせです。', link('今までの画面で見る', page.oldScreen, 'btn')));
    }

    if (wrong) headline = UNKNOWN_NOW;
    else if (shown) headline = shown.headline.text;
    if (shown) {
      checked = checkedText(shown, now) + lateText(shown, now);
      const then = stale ? shown.as_of : wrong ? shown.generated_at : '';
      const old = stale ? items.filter((item) => !added(item)).length : items.length;
      if (then && old > 0) checked += '下は、' + clock(then, now) + ' の時点で手を打つことだった ' + old + ' 件です' + (old < items.length ? '（ほかは、' + (wrong ? clock(shown.generated_at, now) + ' の時点の物' : 'いまの物') + 'です）。' : '。');
      else if (items.length > FOLD_OVER) checked += '同じ種類は 1 行にまとめています。';
      if (!wrong && failure) checked += '新しい情報を読めませんでした。もう一度確かめています。';
      at('day').textContent = readStamp(now).date;
    }
    setText('headline', headline);
    setText('checked', checked);
    if (same) return;
    at('head').classList.toggle('head--calm', !!shown && !wrong && !stale && items.length === 0 && notices.length === 0);
    at('notices').replaceChildren(...notices);

    const tight = items.length > FOLD_OVER;
    const calm = !wrong && !stale;
    at('items').className = tight ? 'list list--tight' : 'list';
    at('items').hidden = items.length === 0;
    at('items').replaceChildren(...foldItems(items).map((rows, i) => itemRow(rows, i, tight, calm && i === 0)));
    at('sum').replaceChildren(...(shown && !wrong ? sums(stale, now) : []));
    at('foot').textContent = shown && !wrong ? footText() : '';

    if (focused) {
      const again = [...document.querySelectorAll('[data-focus]')].find((node) => node.dataset.focus === focused);
      if (again && again !== document.activeElement) again.focus({ preventScroll: true });
    }
    if (!jumped && shown && !wrong) {
      jumped = true;
      const target = document.querySelector('.item--asked');
      if (target) {
        target.scrollIntoView({ block: 'center' });
        target.querySelector('h2').focus({ preventScroll: true });
      }
    }
  }

  // load は読み直す。走っている間に呼ばれたら、その 1 回が終わるのを待つ。
  function load() {
    if (!loading) loading = ask().finally(() => { loading = null; });
    return loading;
  }

  async function ask() {
    if (tried !== 'asking') tried = '';
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(), TIMEOUT_MS);
    try {
      const sentWall = Date.now(), sentMono = performance.now();
      const answer = await fetch(page.monitorBase + '/?api=attention', {
        headers: { 'X-Requested-With': 'XMLHttpRequest' }, cache: 'no-store', credentials: 'same-origin', signal: stop.signal,
      });
      if (answer.status === 401) {
        failure = 'login';
        view = null;
      } else if (!answer.ok) {
        failure = 'error';
      } else {
        const got = await answer.json();
        if (!got.headline || !readStamp(got.generated_at)) throw new Error('unexpected answer');
        // 前と同じ返事（途中の写し）を、新しい物として数えない。
        if (!view || view.generated_at !== got.generated_at) { gotWall = sentWall; gotMono = sentMono; }
        view = got;
        failure = '';
      }
    } catch {
      failure = 'error';
    } finally {
      clearTimeout(timer);
    }
    draw();
  }

  // 戻ってきたとき（別のタブ・眠っていた PC）は、古くなっていれば先に「分かりません」に変えてから読み直す。
  function back() {
    if (document.visibilityState === 'hidden') return;
    draw();
    load();
  }

  document.addEventListener('visibilitychange', back);
  addEventListener('pageshow', (e) => { if (e.persisted) back(); });
  addEventListener('online', load);
  setInterval(load, REFRESH_MS);
  setInterval(draw, TICK_MS);
  load();
}

if (typeof document !== 'undefined') {
  startMenus();
  if (document.getElementById('headline')) startHome();
}
