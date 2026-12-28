import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const agent = 'alpha-vps-1';

function page(...files) {
  const nodes = {}, requests = [];
  const element = () => ({
    dataset: {}, hidden: true, focus() {}, querySelector: () => null,
    classList: { add() {}, toggle() {}, contains: () => false },
    addEventListener(type, fn) { this[type] = fn; },
  });
  const document = {
    ...element(), body: element(), readyState: 'loading', contains: () => false,
    getElementById: id => id.startsWith('wall-') ? (nodes[id] ??= element()) : nodes[id],
    querySelector: () => null,
  };
  const ctx = vm.createContext({
    ...element(), document, URL, Event, location: { origin: 'https://example.com' },
    innerWidth: 900, localStorage: { getItem: () => null }, setInterval(fn) { ctx.tick = fn; },
    fetch: url => new Promise(resolve => requests.push({
      params: new URL(url, ctx.location.origin).searchParams,
      async reply(data, ok = true) {
        resolve({ ok, status: ok ? 200 : 503, json: async () => data });
        await new Promise(setImmediate);
      },
    })),
  });
  ctx.parent = ctx.window = ctx;
  for (const file of files) {
    const path = new URL('../web/static/js/' + file + '.js', import.meta.url);
    vm.runInContext(readFileSync(path, 'utf8'), ctx, { filename: file });
  }
  return { ctx, nodes, requests, element };
}

function card(name, id, selected = agent) {
  const ui = page('shared_utils', 'shared', 'card_runtime', 'card_refresh', 'cards/' + name);
  const { ctx, nodes, element } = ui;
  ctx.HD_AGENT_ID = selected;
  const section = nodes[id] = { ...element(), id };
  const content = nodes[id + '-content'] = {
    classList: { contains: c => c === 'async-content', remove() {} }, closest: () => section,
    querySelector: () => null, querySelectorAll: () => [],
  };
  ctx.CardRegistry.autoLoadAll();
  return { ...ui, content, refresh: btn => ctx.refreshCard(id, btn) };
}

test('refresh distinguishes unavailable services from an empty report', async () => {
  const { content, requests, refresh } = card('services', 'sec-services');
  const missing = { services: {}, unavailable: true };
  await requests[0].reply(missing);
  const initial = content.innerHTML;
  assert.match(initial, /取得できません/);
  refresh();
  await requests[1].reply(missing);
  assert.equal(content.innerHTML, initial);
  refresh();
  await requests[2].reply({ services: {}, order: [] });
  assert.doesNotMatch(content.innerHTML, /取得できません/);
});

test('missing resource subcards finish loading without inventing zero traffic', async () => {
  const { nodes, requests } = card('resources', 'sec-resources');
  const parts = ['async-ssl', 'async-ssl-renew', 'res-async-disk-detail', 'res-async-db', 'res-async-nginx'];
  for (const id of parts) {
    const classes = new Set(['async-content', 'section-loading']);
    nodes[id] = { ...nodes['sec-resources-content'], classList: {
      contains: c => classes.has(c), remove: c => classes.delete(c),
    } };
  }
  await requests[0].reply({ cpu_pct: 0, mem_used: 0, mem_total: 1024 });
  await requests[1].reply({ unavailable: true });
  await requests[2].reply({ unavailable: true, access_today: 0 });
  for (const id of parts) {
    assert.equal(nodes[id].classList.contains('section-loading'), false, id);
    assert.match(nodes[id].innerHTML, /取得できません/, id);
  }
});

const series = [{ label: 'CPU', unit: '%', lines: [{ label: 'CPU', points: [{ t: '2026-01-01T12:00:00Z', v: 0 }] }] }];

async function graph() {
  const ui = card('resource_graph', 'sec-resource-graph');
  let choose;
  ui.content.querySelectorAll = q => q === '.rg-range-btn' ? [{
    getAttribute: () => '1h', addEventListener: (_, fn) => { choose = fn; },
  }] : [];
  await ui.requests[0].reply({ range: '1d', series });
  return { ...ui, choose };
}

test('graph range changes and refresh both keep the selected agent and range', async () => {
  const { content, requests, refresh, choose } = await graph();
  choose();
  await requests[1].reply({ range: '1h', empty: true });
  refresh();
  for (const { params } of requests.slice(1)) {
    assert.equal(params.get('agent'), agent);
    assert.equal(params.get('range'), '1h');
  }
  assert.match(content.innerHTML, /rg-range-btn/);
  await requests[2].reply({ range: '1h', series });
  assert.match(content.innerHTML, /rg-range-active" data-range="1h"/);
});

test('a late range response cannot overwrite newer graph data', async () => {
  const { content, requests, refresh, choose } = await graph();
  choose();
  refresh();
  await requests[2].reply({ range: '1h', series, generated_at: '2026-01-01T12:01:00Z' });
  await requests[1].reply({ range: '1h', series, generated_at: '2026-01-01T12:00:00Z' });
  assert.match(content.innerHTML, /生成: 2026-01-01T12:01/);
});

test('an old refresh error cannot mark the new range as failed', async () => {
  const { ctx, requests, refresh, choose } = await graph();
  ctx.setTimeout = () => {};
  const btn = { classList: { add() {}, remove() {} } };
  refresh(btn);
  choose();
  await requests[2].reply({ range: '1h', series });
  await requests[1].reply(null, false);
  assert.equal(btn.textContent, '更新');
  assert.equal(btn.disabled, false);
});

test('summary and list remember opposite include filters across switches', () => {
  const { ctx } = page('shared_utils', 'shared');
  const box = Object.assign(new EventTarget(), { checked: true });
  const row = { style: {}, getAttribute: k => k === 'data-wl' ? '1' : null, setAttribute() {} };
  const detail = { classList: { contains: () => false } };
  const content = {
    getAttribute: k => k === 'data-filter-count' ? 'off' : null,
    querySelectorAll: q => q === 'tbody tr' ? [row] : [],
    querySelector: q => q === '.nc-view-toggle' ? { querySelectorAll: () => [{}, detail] }
      : q === '.wl-include-cb' ? box : null,
  };
  ctx.saveCurrentViewFilter(content);
  detail.classList.contains = () => true;
  box.checked = false;
  ctx.saveCurrentViewFilter(content);
  ctx.setupCardFilter(content, content);
  assert.equal(row.style.display, 'none');
  ctx.restoreFilterState(content, ctx.getViewFilter(content, 'summary'));
  assert.equal(row.style.display, '');
  ctx.restoreFilterState(content, ctx.getViewFilter(content, 'detail'));
  assert.equal(row.style.display, 'none');
});

test('per-IP first and last times follow timestamps, including a late event', async () => {
  const { ctx, content, requests } = card('nginx_log', 'sec-nginx-log');
  const logs = ['12:00', '10:00', '11:00'].map(t =>
    ({ ip: '203.0.113.1', time: '2026-01-01T' + t + ':00Z', status: '200' }));
  await requests[0].reply({ logs });
  const cell = key => content.innerHTML.match(new RegExp('col-' + key + ' nowrap">([^<]+)'))[1];
  assert.equal(cell('first'), ctx.formatDisplayDateTime(logs[1].time));
  assert.equal(cell('last'), ctx.formatDisplayDateTime(logs[0].time));
});

test('health counts and reasons distinguish missing, stale and fresh data', async () => {
  const { content, requests } = card('vendor_server_health', 'vendor-server-health', '');
  const base = { agent_id: agent, label: 'alpha', ssl_unavailable: true, inventory_state: 'absent', backup_state: 'absent' };
  await requests[0].reply({ rows: [
    base,
    { ...base, agent_id: 'alpha-vps-2', has_data: true, last_seen_minutes: 2400, report_stale: true,
      ssl_unavailable: false, ssl_days: 2, ssl_expiry: '2026-01-03', inventory_state: 'stale',
      runtimes: [{ name: 'PHP', versions: ['8.1'] }] },
    { ...base, agent_id: 'alpha-vps-3', has_data: true, last_seen_minutes: 0,
      ssl_unavailable: false, ssl_days: 7, has_fail2ban: true, ban_active: 0 },
  ] });
  assert.match(content.innerHTML, /手を打つ物があるサーバー 1/);
  assert.match(content.innerHTML, /分からない所があるサーバー 2/);
  assert.match(content.innerHTML, /いま遮断中 0/);
  assert.match(content.innerHTML, /主な部品の版と入手先<\/b>届いていない/);
  assert.doesNotMatch(content.innerHTML, /あと 2 日|PHP 8\.1/);
});

const server = { agent_id: agent, label: 'alpha', status: 'ok', status_reason: '正常' };
const summary = { servers: [server], updated_time: '12:01', now_minute: 721, counts: { ok: 1, warn: 0, bad: 0 } };

test('late wall success and failure cannot replace a newer summary', async () => {
  const { ctx, nodes, requests } = page('wall');
  ctx.tick();
  ctx.tick();
  await requests[2].reply(summary);
  await requests[1].reply({ ...summary, updated_time: '12:00' });
  await requests[0].reply(null, false);
  assert.equal(nodes['wall-updated'].textContent, '12:01 更新');
  assert.equal(nodes['wall-net-banner'].hidden, true);
});

test('same-agent detail cannot roll back when refresh overtakes the first load', async () => {
  const { ctx, nodes, requests } = page('wall');
  await requests[0].reply(summary);
  ctx.document.click({ target: { closest: () => ({ dataset: { openAgent: agent } }) } });
  ctx.tick();
  await requests[2].reply({ server: { ...server, status: 'warn', status_reason: 'CPU 91%' } });
  await requests[1].reply({ server });
  assert.match(nodes['wall-detail-status-bar'].innerHTML, /CPU 91%/);
});

test('failed initial detail and refresh leave an error, then recover', async () => {
  const { ctx, nodes, requests } = page('wall');
  ctx.setTimeout = ctx.clearTimeout = () => {};
  await requests[0].reply(summary);
  ctx.document.click({ target: { closest: () => ({ dataset: { openAgent: agent } }) } });
  ctx.tick();
  await requests[2].reply(null, false);
  await requests[1].reply(null, false);
  assert.match(nodes['wall-detail-active'].innerHTML, /読み込めませんでした/);
  ctx.tick();
  await requests[3].reply({ server });
  assert.match(nodes['wall-detail-status-bar'].innerHTML, /正常/);
});

test('resizing after a failed refresh keeps the warning until recovery', async () => {
  const { ctx, nodes, requests } = page('wall');
  await requests[0].reply(summary);
  ctx.tick();
  await requests[1].reply(null, false);
  ctx.innerWidth = 480;
  ctx.resize();
  assert.equal(nodes['wall-net-banner'].hidden, false);
  ctx.tick();
  await requests[2].reply(summary);
  assert.equal(nodes['wall-net-banner'].hidden, true);
});

test('recent events use the wall clock and order events within a minute', async () => {
  const { ctx, nodes, requests } = page('wall');
  ctx.Date = class extends Date { getHours() { return 3; } getMinutes() { return 1; } };
  const login = { event: 'ssh_login', ts: '2026-01-01T11:59:01+09:00', minute_of_day: 719,
    time_display: '11:59', known_device: true, user: 'alpha' };
  const later = { ...login, ts: '2026-01-01T11:59:50+09:00', user: 'beta' };
  await requests[0].reply({ ...summary, servers: [{ ...server, today_events: [login, later] }] });
  assert.match(nodes['wall-servers'].innerHTML, /直近の入室 11:59/);
  assert.match(nodes['wall-recent'].innerHTML, /入室 beta.*入室 alpha/);
});
