(function () {
  'use strict';

  // CPU temperature display thresholds (°C). Display-only: these color
  // the 🌡 icon / metric value, they do not change server health status.
  const TEMP_WARN_C = 80;
  const TEMP_DANGER_C = 90;
  // A meter turns amber from here. Display-only as well.
  const METER_HIGH_PERCENT = 90;
  // Temperature chart scale (°C) mapped onto the chart's 0-100% axis.
  const TEMP_CHART_MIN_C = 30;
  const TEMP_CHART_MAX_C = 100;
  // The 24h chart breaks the line where no reading arrived for longer than this.
  const CHART_GAP_MINUTES = 90;

  function tempClass(tempC) {
    if (tempC == null) return '';
    if (tempC >= TEMP_DANGER_C) return ' temp-danger';
    if (tempC >= TEMP_WARN_C) return ' temp-warn';
    return '';
  }

  const body = document.body;
  const monitorBase = body.dataset.monitorBase || '/monitor';
  const csrfToken = body.dataset.csrf || '';

  const state = {
    view: 'overview', // 'overview' | 'detail' | 'settings'
    detailAgentId: '',
    detailOpener: null,
    forceCompact: body.dataset.compactDefault === '1', // ?compact=1 / ?mode=split
    density: 'wide', // 'compact' | 'wide'
    lastSuccessTime: '',
    summary: null,
    timerId: null,
  };

  const el = {
    netBanner: document.getElementById('wall-net-banner'),
    netLast: document.getElementById('wall-net-last'),
    backBtn: document.getElementById('wall-back-btn'),
    title: document.getElementById('wall-title'),
    updated: document.getElementById('wall-updated'),
    settingsBtn: document.getElementById('wall-settings-btn'),
    alertBanners: document.getElementById('wall-alert-banners'),
    overviewView: document.getElementById('wall-overview-view'),
    servers: document.getElementById('wall-servers'),
    fileWatches: document.getElementById('wall-file-watches'),
    siblingsCard: document.getElementById('wall-siblings-card'),
    siblings: document.getElementById('wall-siblings'),
    siblingsMeta: document.getElementById('wall-siblings-meta'),
    timelineLanes: document.getElementById('wall-timeline-lanes'),
    recent: document.getElementById('wall-recent'),
    toast: document.getElementById('wall-toast'),
    detailView: document.getElementById('wall-detail-view'),
    detailTitle: document.getElementById('wall-detail-title'),
    detailClose: document.getElementById('wall-detail-close'),
    detailStatusBar: document.getElementById('wall-detail-status-bar'),
    detailChart: document.getElementById('wall-detail-chart'),
    detailMetrics: document.getElementById('wall-detail-metrics'),
    detailActive: document.getElementById('wall-detail-active'),
    detailEvents: document.getElementById('wall-detail-events'),
    detailRetention: document.getElementById('wall-detail-retention'),
    settingsView: document.getElementById('wall-settings-view'),
    settingsForm: document.getElementById('wall-settings-form'),
    settingsTabs: document.getElementById('wall-settings-tabs'),
    settingsDevices: document.getElementById('wall-settings-devices'),
    settingsMsg: document.getElementById('wall-settings-msg'),
    tokenStatus: document.getElementById('wall-token-status'),
    ntfyTestBtn: document.getElementById('wall-ntfy-test-btn'),
    knownDevices: document.getElementById('wall-known-devices'),
    deviceAddForm: document.getElementById('wall-device-add-form'),
    deviceFormTitle: document.getElementById('wall-device-form-title'),
    deviceSubmitBtn: document.getElementById('wall-device-submit-btn'),
    deviceCancelBtn: document.getElementById('wall-device-cancel-btn'),
    iconPresets: document.getElementById('wall-icon-presets'),
    deviceMsg: document.getElementById('wall-device-msg'),
    popover: document.getElementById('wall-popover'),
    popoverTitle: document.getElementById('wall-popover-title'),
    popoverBody: document.getElementById('wall-popover-body'),
    popoverClose: document.getElementById('wall-popover-close'),
  };

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtDuration(sec) {
    sec = Number(sec) || 0;
    if (sec < 60) return sec + '秒';
    const m = Math.floor(sec / 60);
    if (m < 60) return m + '分';
    const h = Math.floor(m / 60);
    const rem = m % 60;
    return rem ? (h + '時間' + rem + '分') : (h + '時間');
  }

  function statusSymbol(st) {
    if (st === 'bad') return '✕';
    if (st === 'warn') return '▲';
    return '●';
  }

  function apiURL(api, params) {
    const u = new URL(monitorBase + '/', window.location.origin);
    u.searchParams.set('api', api);
    if (params) {
      Object.keys(params).forEach((k) => u.searchParams.set(k, params[k]));
    }
    return u.pathname + u.search;
  }

  async function apiGet(api, params) {
    const res = await fetch(apiURL(api, params), {
      credentials: 'same-origin',
      headers: { 'Accept': 'application/json' },
    });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return res.json();
  }

  async function apiPost(api, payload) {
    const res = await fetch(apiURL(api), {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        'X-CSRF-Token': csrfToken,
      },
      body: JSON.stringify(payload || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.message || data.error || ('HTTP ' + res.status));
    return data;
  }

  // The layout follows the pane width on its own: dragging the split divider
  // is the only control, so there is no layout button to understand.
  function applyDensity() {
    const next = state.forceCompact || window.innerWidth < 620 ? 'compact' : 'wide';
    const changed = state.density !== next;
    state.density = next;
    body.classList.toggle('is-compact', next === 'compact');
    return changed;
  }

  let toastTimer = null;
  function toast(text) {
    el.toast.textContent = text;
    el.toast.hidden = false;
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => { el.toast.hidden = true; }, 6000);
  }

  // 最初の画面で隠れているのは、設定を読めない人（vendor_staff 以外）。画面を切り替えても出さない。
  const settingsAllowed = !el.settingsBtn.hidden;

  // A slow refresh may finish after the next one. Accept it until a newer
  // result arrives, even when every request takes longer than the interval.
  let issued = 0;
  let settled = 0;
  function acceptUpdate(id) {
    if (id < settled) return false;
    settled = id;
    return true;
  }

  function setView(nextView, agentId, opener) {
    settled = ++issued; // Invalidate responses from the previous view.
    const wasDetail = state.view === 'detail';
    state.view = nextView;
    state.detailAgentId = agentId || '';
    // Detail is a modal over the overview: the overview (incl. the sibling
    // section) stays visible behind the backdrop.
    el.overviewView.hidden = nextView === 'settings';
    el.detailView.hidden = nextView !== 'detail';
    el.settingsView.hidden = nextView !== 'settings';
    document.body.classList.toggle('wall-modal-open', nextView === 'detail');
    el.backBtn.hidden = nextView !== 'settings';
    el.updated.hidden = nextView === 'settings';
    el.settingsBtn.hidden = nextView === 'settings' || !settingsAllowed;
    body.classList.toggle('is-settings', nextView === 'settings');
    if (nextView === 'overview') {
      renderHeadline(state.summary);
      refreshOverview();
      if (wasDetail && state.detailOpener && document.contains(state.detailOpener)) {
        state.detailOpener.focus();
      }
      state.detailOpener = null;
    } else if (nextView === 'detail') {
      if (opener) state.detailOpener = opener;
      el.detailClose.focus();
      loadDetail(state.detailAgentId, true);
    } else if (nextView === 'settings') {
      el.title.textContent = '設定';
      el.title.dataset.tone = '';
      window.scrollTo(0, 0);
      loadSettings();
    }
  }

  function buildSparkSVG(points, stale) {
    if (stale) {
      return '<svg class="wall-spark-svg" viewBox="0 0 100 24"><line x1="0" y1="12" x2="100" y2="12" class="wall-spark-stale" stroke-dasharray="4 4" stroke-width="2"/></svg>';
    }
    if (!points || points.length === 0) {
      return '<svg class="wall-spark-svg" viewBox="0 0 100 24"><line x1="0" y1="20" x2="100" y2="20" class="wall-spark-base" stroke-width="1.5"/></svg>';
    }
    const pts = points.length === 1 ? [points[0], points[0]] : points;
    const coords = pts.map((v, idx) => {
      const x = (idx / (pts.length - 1)) * 100;
      const clamped = Math.max(0, Math.min(100, Number(v) || 0));
      const y = 22 - (clamped / 100) * 19;
      return x.toFixed(1) + ',' + y.toFixed(1);
    }).join(' ');
    return '<svg class="wall-spark-svg" viewBox="0 0 100 24"><polyline class="wall-spark-line" fill="none" stroke-width="2" points="' + coords + '"/></svg>';
  }

  function fmtKB(kb) {
    if (kb == null) return '—';
    const gib = kb / 1048576;
    if (gib >= 10) return gib.toFixed(0) + ' GiB';
    if (gib >= 1) return gib.toFixed(1) + ' GiB';
    return Math.round(kb / 1024) + ' MiB';
  }

  function fmtBytes(bytes) {
    if (bytes == null) return '—';
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let v = Number(bytes);
    let i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return (i === 0 ? String(Math.round(v)) : v.toFixed(1)) + ' ' + units[i];
  }

  function fmtUptime(sec) {
    if (sec == null) return '—';
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return d + '日' + h + '時間';
    if (h > 0) return h + '時間' + m + '分';
    return m + '分';
  }

  function fmtRelative(iso) {
    if (!iso) return '—';
    const t = Date.parse(iso);
    if (Number.isNaN(t)) return '—';
    const sec = Math.max(0, Math.floor((Date.now() - t) / 1000));
    if (sec < 60) return sec + '秒前';
    if (sec < 3600) return Math.floor(sec / 60) + '分前';
    if (sec < 86400) return Math.floor(sec / 3600) + '時間前';
    return Math.floor(sec / 86400) + '日前';
  }

  function fmtCount(v) {
    return v == null ? '—' : String(v);
  }

  function isFileWatchBad(f) {
    return f.status === 'stale' || f.status === 'unreadable';
  }

  // Files watched by age ([[watch_files]]), one line each. Hidden entirely when the API omits
  // data.file_watches (none is configured).
  function renderFileWatches(data) {
    const files = data.file_watches || [];
    el.fileWatches.hidden = files.length === 0;
    el.fileWatches.innerHTML = files.map((f) => {
      const bad = isFileWatchBad(f);
      return '<div class="wall-file-watch ' + (bad ? 'bad' : f.status === 'ok' ? 'ok' : 'starting') + '">' +
        '<span class="wall-nm">' + esc(f.label) + '</span>' +
        '<span class="wall-st">' + (bad ? '✕ ' : '● ') + esc(f.text) + '</span></div>';
    }).join('');
  }

  // Sibling activity section. Hidden entirely when the API omits
  // data.siblings (no sibling_metrics.json on the server side).
  function renderSiblings(data) {
    const sib = data.siblings;
    if (!sib || !sib.siblings || sib.siblings.length === 0) {
      el.siblingsCard.hidden = true;
      el.siblings.innerHTML = '';
      return;
    }
    el.siblingsCard.hidden = false;
    const gen = sib.generated_at ? new Date(sib.generated_at) : null;
    const genTxt = gen && !Number.isNaN(gen.getTime())
      ? ('集計 ' + gen.toLocaleString('ja-JP', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit' }))
      : '';
    el.siblingsMeta.innerHTML = esc(genTxt) +
      (sib.stale ? ' <span class="wall-sib-stale">古い情報（2時間以上前）</span>' : '');
    // "In progress" is a column only when at least one source reported it.
    const hasProgress = sib.siblings.some((s) => s.in_progress != null);
    const cell = (v) => '<td>' + esc(fmtCount(v)) + '</td>';
    el.siblings.innerHTML = '<table class="wall-table' + (sib.stale ? ' is-stale' : '') + '"><thead><tr>' +
      '<th scope="col">名前</th><th scope="col">最終活動</th><th scope="col">今日</th><th scope="col">7日</th>' +
      (hasProgress ? '<th scope="col">進行中</th>' : '') + '<th scope="col">完了<small>（7日）</small></th></tr></thead><tbody>' +
      sib.siblings.map((s) =>
        '<tr><th scope="row">' + esc(s.name || s.id) + (s.note ? '<small>' + esc(s.note) + '</small>' : '') + '</th>' +
        '<td>' + esc(fmtRelative(s.last_activity_at)) + '</td>' +
        cell(s.activity_today) + cell(s.activity_7d) +
        (hasProgress ? cell(s.in_progress) : '') + cell(s.done_7d) + '</tr>'
      ).join('') + '</tbody></table>';
  }

  // Compact metrics grid for the detail panel. Rows appear only when the
  // agent reported the value (metrics fields are absent, never fake zero).
  function renderMetricsGrid(m) {
    if (!m) return '<div class="wall-muted">メトリクスはまだありません。</div>';
    const rows = [];
    const row = (label, value, cls) => rows.push(
      '<div class="wall-metric' + (cls || '') + '"><small>' + esc(label) + '</small><b>' + esc(value) + '</b></div>');
    if (m.load1 != null) {
      row('負荷', m.load1.toFixed(2) + ' / ' + (m.load5 != null ? m.load5.toFixed(2) : '—') +
        ' / ' + (m.load15 != null ? m.load15.toFixed(2) : '—'));
    }
    if (m.mem_used_kb != null) {
      row('メモリ実数', fmtKB(m.mem_used_kb) + ' / ' + fmtKB(m.mem_total_kb) +
        '（空き ' + fmtKB(m.mem_available_kb) + '）');
    }
    if (m.swap_percent != null) {
      row('スワップ', Math.round(m.swap_percent) + '%（' + fmtKB(m.swap_used_kb) +
        ' / ' + fmtKB(m.swap_total_kb) + '）');
    }
    if (m.disk_used_kb != null) {
      row('ディスク実数', fmtKB(m.disk_used_kb) + ' / ' + fmtKB(m.disk_total_kb) +
        '（空き ' + fmtKB(m.disk_available_kb) + '）');
    }
    if (m.uptime_seconds != null) row('稼働時間', fmtUptime(m.uptime_seconds));
    if (m.network_rx_bytes != null) {
      let net = '受信 ' + fmtBytes(m.network_rx_bytes) + ' / 送信 ' + fmtBytes(m.network_tx_bytes);
      if (m.network_interfaces && m.network_interfaces.length > 1) {
        net += '（' + m.network_interfaces.map((n) =>
          n.interface + ' ↓' + fmtBytes(n.rx_bytes) + ' ↑' + fmtBytes(n.tx_bytes)).join(' · ') + '）';
      }
      row('ネットワーク累計', net);
    }
    if (m.cpu_package_temp_c != null) {
      row('CPU温度', Math.round(m.cpu_package_temp_c) + '℃', tempClass(m.cpu_package_temp_c));
    }
    if (m.battery) {
      const b = m.battery;
      const parts = [];
      if (b.capacity_percent != null) parts.push(Math.round(b.capacity_percent) + '%');
      if (b.status) parts.push(b.status);
      if (b.cycle_count != null) parts.push('サイクル ' + b.cycle_count);
      if (b.health_percent != null) parts.push('劣化度 ' + Math.round(b.health_percent) + '%');
      if (parts.length > 0) row('バッテリー', parts.join(' · '));
    }
    return rows.length > 0 ? rows.join('') : '<div class="wall-muted">メトリクスはまだありません。</div>';
  }

  // The headline answers "is everything all right?" in one line.
  function renderHeadline(data) {
    const c = data && data.counts;
    if (!c) { el.title.textContent = 'サーバー監視'; el.title.dataset.tone = ''; return; }
    const total = (data.servers || []).length;
    const parts = [];
    // A watched file is not a machine, so count in "件" while one of them is bad.
    if (c.bad > 0) parts.push('異常 ' + c.bad + ((data.file_watches || []).some(isFileWatchBad) ? ' 件' : ' 台'));
    if (c.warn > 0) parts.push('注意 ' + c.warn + ' 台');
    if (parts.length > 0) {
      el.title.innerHTML = esc(parts.join('・')) + (c.ok > 0 ? ' <small>正常 ' + esc(c.ok) + ' 台</small>' : '');
    } else {
      el.title.textContent = total > 0 ? total + ' 台とも正常' : 'サーバー監視';
    }
    el.title.dataset.tone = c.bad > 0 ? 'bad' : c.warn > 0 ? 'warn' : total > 0 ? 'ok' : '';
  }

  function renderOverview(data) {
    state.summary = data;
    state.lastSuccessTime = data.updated_time || '';
    el.updated.textContent = (data.updated_time || '--:--') + ' 更新';
    renderHeadline(data);

    // Alert banners
    if (data.banner_enabled && data.alerts && data.alerts.length > 0) {
      el.alertBanners.hidden = false;
      el.alertBanners.innerHTML = data.alerts.map((a, idx) => {
        const regBtn = a.kind === 'unknown_ssh'
          ? '<button type="button" class="wall-btn wall-btn-sm" data-reg-alert="' + idx + '">知っている端末へ登録</button>'
          : '';
        return '<div class="wall-alert-bar">' +
          '<span>' + esc(a.message) + '</span>' +
          '<div class="wall-alert-bar-actions">' +
          regBtn +
          (a.agent_id ? '<button type="button" class="wall-btn wall-btn-sm" data-open-agent="' + esc(a.agent_id) + '">確認 ›</button>' : '') +
          '</div></div>';
      }).join('');
    } else {
      el.alertBanners.hidden = true;
      el.alertBanners.innerHTML = '';
    }

    renderFileWatches(data);
    renderSiblings(data);

    const servers = data.servers || [];
    if (servers.length === 0) {
      el.servers.innerHTML = '<div class="wall-empty">監視対象のサーバー報告がまだありません。heartpost エージェントから報告が届くと自動で表示されます。</div>';
      el.timelineLanes.innerHTML = '';
      el.recent.innerHTML = '';
      return;
    }

    el.servers.innerHTML = servers.map((s) => renderTile(s)).join('');
    renderTimeline(servers, data.now_minute || 0);
    renderRecent(servers);
  }

  function formatSessionActor(sess) {
    const icon = sess.known_device ? (sess.device_icon || '👤') : '⚠️';
    const color = sess.known_device ? (sess.device_color || 'blue') : 'red';
    const baseName = sess.device_label || sess.remote_host || sess.remote_ip || sess.local_user || 'SSH';
    const userSuffix = (sess.local_user && sess.local_user !== baseName) ? (' · ' + sess.local_user) : '';
    return { icon, color, text: baseName + userSuffix, shortText: baseName };
  }

  function renderSessionActorPills(sessions, compact) {
    if (!sessions || sessions.length === 0) return '';
    // Deduplicate identical actor labels so multi-channel SSH stays tidy.
    const map = new Map();
    sessions.forEach((sess) => {
      const a = formatSessionActor(sess);
      const key = a.color + '|' + a.icon + '|' + a.text;
      if (map.has(key)) map.get(key).count += 1;
      else map.set(key, { ...a, count: 1 });
    });
    const pills = [];
    map.forEach((a) => {
      const cnt = a.count > 1 ? (' ×' + a.count) : '';
      const label = compact ? (a.shortText + cnt) : (a.text + cnt);
      pills.push(
        '<span class="wall-actor-pill c-' + esc(a.color) + (compact ? ' sm' : '') + '">' +
          '<span class="wall-actor-dot"></span>' +
          '<span>' + esc(a.icon) + ' ' + esc(label) + '</span>' +
        '</span>'
      );
    });
    return pills.join('');
  }

  function formatMB(mb) {
    if (!mb || mb <= 0) return '';
    if (mb >= 1024) return (mb / 1024).toFixed(1) + 'GB';
    return Math.round(mb) + 'MB';
  }

  function formatAIState(p) {
    const role = p.role || '';
    const st = p.state || '';
    if (role === 'bridge' && st === 'active') {
      return { cls: 'st-bridge-active', label: '常駐・稼働' };
    }
    if (role === 'bridge' || st === 'bridge') {
      return { cls: 'st-bridge', label: '常駐待機' };
    }
    if (st === 'active') {
      return { cls: 'st-active', label: '稼働中' };
    }
    if (st === 'stale_idle') {
      return { cls: 'st-stale', label: '放置疑い' };
    }
    return { cls: 'st-idle', label: '待機中' };
  }

  function formatAIOrigin(origin) {
    if (!origin) return '';
    if (origin.startsWith('tty:')) return origin.slice(4);
    if (origin.startsWith('ssh:')) return 'SSH ' + origin.slice(4);
    if (origin === 'ssh') return 'SSH';
    if (origin.startsWith('tmux:')) return 'tmux:' + origin.slice(5);
    if (origin === 'tmux') return 'tmux';
    if (origin === 'background') return '背景';
    return origin;
  }

  function formatAIFreshness(p) {
    if (p.state === 'active') {
      if (p.cpu_delta_sec > 0) return '動作中 +' + p.cpu_delta_sec + 's';
      return '動作中 CPU ' + Math.round(p.cpu_percent || 0) + '%';
    }
    if (p.idle_sec >= 60) {
      return '無動作 ' + fmtDuration(p.idle_sec);
    }
    if (p.elapsed_sec > 0) {
      return '起動 ' + fmtDuration(p.elapsed_sec);
    }
    return '';
  }

  function renderAIProcessList(procs) {
    if (!procs || procs.length === 0) return '';
    const rows = procs.slice(0, 4).map((p) => {
      const st = formatAIState(p);
      const mem = formatMB(p.total_rss_mb || p.rss_mb);
      const orig = formatAIOrigin(p.origin);
      const child = p.child_count > 0 ? ('子' + p.child_count) : '';
      const fresh = formatAIFreshness(p);
      const meta = [p.user, orig, child].filter(Boolean).join(' · ');
      return '<div class="wall-ai-item ' + st.cls + '">' +
        '<span class="wall-ai-badge">' + esc(st.label) + '</span>' +
        '<span class="wall-ai-name" title="' + esc(p.summary || p.name) + '">' + esc(p.name) + (meta ? ' <small>' + esc(meta) + '</small>' : '') + '</span>' +
        '<span class="wall-ai-right">' +
          (mem ? '<span class="wall-ai-mem">' + esc(mem) + '</span>' : '') +
          (fresh ? '<span class="wall-ai-fresh">' + esc(fresh) + '</span>' : '') +
        '</span>' +
      '</div>';
    });
    if (procs.length > 4) {
      rows.push('<div class="wall-ai-more">ほか ' + (procs.length - 4) + ' 件（タップで詳細）</div>');
    }
    return '<div class="wall-ai-list">' + rows.join('') + '</div>';
  }

  function aiSummaryText(s) {
    if (!s.active_ai_count) return '';
    const parts = [];
    if (s.working_ai_count > 0) parts.push('稼働 ' + s.working_ai_count);
    if (s.stale_idle_ai_count > 0) parts.push('放置疑い ' + s.stale_idle_ai_count);
    if (s.idle_ai_count > 0) parts.push('待機 ' + s.idle_ai_count);
    if (s.bridge_ai_count > 0) parts.push('常駐 ' + s.bridge_ai_count);
    return 'AI ' + (parts.length > 0 ? parts.join('・') : s.active_ai_count + ' 本');
  }

  // One meter row: label, track, value.
  function renderMeter(label, value, stale) {
    const known = !stale && value != null;
    const v = known ? Math.max(0, Math.min(100, Math.round(value))) : 0;
    return '<span class="wall-meter' + (known && v >= METER_HIGH_PERCENT ? ' is-high' : '') + '">' +
      '<span class="wall-meter-label">' + esc(label) + '</span>' +
      '<span class="wall-meter-track"><span class="wall-meter-fill" style="width:' + v + '%"></span></span>' +
      '<span class="wall-meter-value">' + (known ? v + '%' : '—') + '</span></span>';
  }

  // 値が最後の連絡より古いとき（毎回は送られない項目）に、いつの値かを添える。
  function renderValueNotes(s) {
    const notes = [];
    if (s.metrics_note) notes.push('CPU・メモリは ' + s.metrics_note);
    if (s.activity_note) notes.push('入室は ' + s.activity_note);
    if (s.stale || notes.length === 0) return '';
    return '<span class="wall-sub">' + esc(notes.join(' ／ ')) + '</span>';
  }

  function renderTile(s) {
    const wide = state.density === 'wide';
    const sessions = s.active_ssh_sessions || [];
    const temp = s.metrics && s.metrics.cpu_package_temp_c;
    const chips = [];
    let extra = '';
    if (!s.stale) {
      if (s.unknown_ssh_count > 0 && s.latest_unknown_ssh) {
        chips.push('<span class="wall-chip bad">' + esc(s.latest_unknown_ssh.time_display) + ' 登録外の入室</span>');
      }
      chips.push(sessions.length > 0
        ? renderSessionActorPills(wide ? sessions : sessions.slice(0, 2), !wide)
        : s.unknown_ssh_count > 0 ? '' : renderRecentLoginPill(s));
      if (!wide && sessions.length > 2) chips.push('<span class="wall-chip">ほか ' + (sessions.length - 2) + '</span>');
      const ai = aiSummaryText(s);
      if (ai) chips.push('<span class="wall-chip' + (s.stale_idle_ai_count > 0 ? ' warn' : '') + '">' + esc(ai) + '</span>');
      if (temp != null && temp >= TEMP_WARN_C) {
        chips.push('<span class="wall-chip' + (temp >= TEMP_DANGER_C ? ' bad' : ' warn') + '">CPU ' + Math.round(temp) + '℃</span>');
      }
      if (wide) {
        if (s.sudo_today > 0) chips.push('<span class="wall-chip">sudo 今日 ' + s.sudo_today + '</span>');
        const live = sessions.find((x) => x.commands && x.commands.length > 0);
        extra = '<span class="wall-spark"><small>CPU 1時間</small>' + buildSparkSVG(s.cpu_spark, false) + '</span>' +
          (live ? '<span class="wall-live-cmds">' + esc((live.local_user || 'ssh') + ': ' + live.commands[0]) + '</span>' : '') +
          renderAIProcessList(s.active_ai_processes);
      }
      if (s.machine_syncs && s.machine_syncs.length > 0) {
        extra += '<span class="wall-sync">' + s.machine_syncs.map((m) =>
          '<span>' + esc((m.label || m.user || '連携') + ' ' + (m.last_time_display || '--:--')) + '</span>').join('') + '</span>';
      }
    }
    const chipHTML = chips.join('');
    return '<button type="button" class="wall-tile ' + esc(s.status || 'ok') + (s.stale ? ' is-stale' : '') + '" data-open-agent="' + esc(s.agent_id) + '">' +
      '<span class="wall-tile-head"><span class="wall-nm">' + esc(s.label) + '</span>' +
        (wide && s.subtitle ? '<span class="wall-sub">' + esc(s.subtitle) + '</span>' : '') +
        '<span class="wall-st">' + esc(s.status_reason) + '</span>' +
        (s.stale ? '<span class="wall-sub">最終連絡 ' + esc(s.last_seen_display) + '</span>' : '') + '</span>' +
      '<span class="wall-meters">' + renderMeter('CPU', s.cpu_percent, s.stale) +
        renderMeter('メモリ', s.mem_percent, s.stale) + renderMeter('ディスク', s.disk_percent, s.stale) + '</span>' +
      renderValueNotes(s) +
      (chipHTML ? '<span class="wall-chips">' + chipHTML + '</span>' : '') + extra +
    '</button>';
  }

  // A short SSH command can start and end between the agent's 1-minute
  // snapshots, so no live session is reported even though someone just
  // came in. Fall back to the latest login event of the last 15 minutes
  // and show it as a muted pill with its time (not "still inside").
  function renderRecentLoginPill(s) {
    const events = s.today_events || [];
    let latest = null;
    events.forEach((ev) => {
      if (ev.event === 'ssh_login' && ev.device_role !== 'machine' && (!latest || ev.minute_of_day >= latest.minute_of_day)) latest = ev;
    });
    if (!latest) return '';
    const ageMin = state.summary.now_minute - latest.minute_of_day; // Both in JST.
    if (ageMin < 0 || ageMin > 15) return '';
    const icon = latest.known_device ? (latest.device_icon || '👤') : '⚠️';
    const color = latest.known_device ? (latest.device_color || 'blue') : 'red';
    const label = latest.device_label || latest.host || latest.ip || latest.user || 'SSH';
    return '<span class="wall-actor-pill sm recent c-' + esc(color) + '" title="直近の入室 ' + esc(latest.time_display) + '">' +
      '<span class="wall-actor-dot"></span>' +
      '<span>' + esc(icon) + ' ' + esc(label) + ' ' + esc(latest.time_display) + '</span>' +
    '</span>';
  }

  const pct = (min) => (Math.max(0, Math.min(1440, min)) / 14.4).toFixed(2) + '%';

  function eventTone(ev) {
    if (ev.event === 'sudo') return 'c-amber';
    return ev.known_device ? 'c-' + (ev.device_color || 'blue') : 'c-red';
  }

  function eventWho(ev) {
    return ev.device_label || ev.host || ev.ip || ev.user || '';
  }

  // Dots are HTML, not a stretched SVG, so they stay round and large enough
  // to press at any pane width.
  function renderTimeline(servers, nowMin) {
    const axis = '<div class="wall-tl-lane wall-tl-axis"><span></span><div><span>0時</span><span>6時</span><span>12時</span><span>18時</span><span>24時</span></div></div>';
    el.timelineLanes.innerHTML = axis + servers.map((s, sIdx) => {
      const marks = ['<i class="wall-tl-now" style="left:' + pct(nowMin) + '"></i>'];
      (s.today_ai_spans || []).forEach((sp) => {
        marks.push('<i class="wall-tl-span" style="left:' + pct(sp.start_minute) + ';width:' +
          pct(Math.max(0, sp.end_minute - sp.start_minute)) + '" title="AI: ' + esc(sp.label) + '"></i>');
      });
      (s.today_events || []).forEach((ev, eIdx) => {
        if (ev.event !== 'ssh_login' && ev.event !== 'sudo') return;
        const tip = ev.time_display + ' ' + (ev.event === 'sudo' ? 'sudo ' + (ev.user || '') : '入室 ' + eventWho(ev));
        marks.push('<button type="button" class="wall-tl-dot ' + esc(eventTone(ev)) + '" style="left:' + pct(ev.minute_of_day) +
          '" data-tl-server="' + sIdx + '" data-tl-event="' + eIdx + '" title="' + esc(tip) + '" aria-label="' + esc(s.label + ' ' + tip) + '"></button>');
      });
      return '<div class="wall-tl-lane"><span class="wall-tl-lane-label">' + esc(s.label) + '</span>' +
        '<div class="wall-tl-track">' + marks.join('') + '</div></div>';
    }).join('');
  }

  // Latest events in words. Repeats of the same thing (same server, person
  // and kind in a row) fold into one line with a count.
  function renderRecent(servers) {
    const all = [];
    servers.forEach((s, sIdx) => (s.today_events || []).forEach((ev, eIdx) => {
      if ((ev.event === 'ssh_login' && ev.device_role !== 'machine') || ev.event === 'sudo') all.push({ s, sIdx, ev, eIdx });
    }));
    all.sort((a, b) => b.ev.minute_of_day - a.ev.minute_of_day || (b.ev.ts || '').localeCompare(a.ev.ts || ''));
    const rows = [];
    for (const x of all) {
      const key = [x.sIdx, x.ev.event, x.ev.user, eventWho(x.ev), x.ev.known_device].join('|');
      const last = rows[rows.length - 1];
      if (last && last.key === key) { last.count += 1; continue; }
      if (rows.length === 5) break;
      rows.push({ ...x, key, count: 1 });
    }
    el.recent.innerHTML = rows.length === 0 ? '<div class="wall-muted">今日はまだありません。</div>' : rows.map((r) => {
      const ev = r.ev;
      const what = ev.event === 'sudo'
        ? 'sudo ' + (ev.user || '')
        : (ev.known_device ? '入室 ' : ev.device_role === 'inactive' ? '休止経路の入室 ' : '登録外の入室 ') + eventWho(ev);
      return '<button type="button" class="wall-recent-row" data-tl-server="' + r.sIdx + '" data-tl-event="' + r.eIdx + '">' +
        '<time>' + esc(ev.time_display) + '</time><i class="wall-dot ' + esc(eventTone(ev)) + '"></i>' +
        '<span class="wall-recent-what">' + esc(what) + (r.count > 1 ? ' <small>' + r.count + ' 回</small>' : '') + '</span>' +
        '<span class="wall-recent-where">' + esc(r.s.label) + '</span></button>';
    }).join('');
  }

  function openEventPopover(server, ev) {
    const labelMap = { ssh_login: 'SSH 入室', ssh_logout: 'SSH 退室', sudo: 'sudo 実行', ai_start: 'AI 開始' };
    el.popoverTitle.textContent = server.label + ' — ' + (labelMap[ev.event] || ev.event) + ' (' + ev.time_display + ')';
    const lines = [];
    if (ev.user) lines.push('<div><b>利用者:</b> ' + esc(ev.user) + (ev.target_user ? ' → ' + esc(ev.target_user) : '') + '</div>');
    if (ev.remote_user) lines.push('<div><b>接続アカウント:</b> ' + esc(ev.remote_user) + '</div>');
    if (ev.host || ev.ip) {
      lines.push('<div><b>接続元:</b> ' + esc(ev.device_label || ev.host || ev.ip) + (ev.ip ? ' (' + esc(ev.ip) + ')' : '') + '</div>');
    }
    if (ev.command) lines.push('<div><b>コマンド:</b> <code>' + esc(ev.command) + '</code></div>');
    if (ev.event === 'ssh_login' && !ev.known_device) {
      const warnTxt = ev.device_role === 'inactive'
        ? '休止経路（' + esc(ev.device_label || ev.user || '') + '）からの入室です'
        : '登録外の端末からの入室です';
      lines.push('<div class="wall-text-bad">' + warnTxt + '</div>');
      if (ev.device_role !== 'inactive') {
        lines.push('<div><button type="button" class="wall-btn wall-btn-primary wall-btn-sm" id="wall-popover-reg">この端末を「知っている端末」へ登録</button></div>');
      }
    }
    el.popoverBody.innerHTML = lines.join('');
    const regBtn = document.getElementById('wall-popover-reg');
    if (regBtn) {
      regBtn.addEventListener('click', async () => {
        try {
          await apiPost('wall_known_device_add', {
            label: ev.host || ev.ip,
            match_host: ev.host || '',
            match_ip: ev.ip || '',
          });
          el.popover.hidden = true;
          refreshOverview();
        } catch (err) {
          toast('登録できませんでした: ' + err.message);
        }
      });
    }
    el.popover.hidden = false;
  }

  // S-02 Server Detail
  // The 15-second refresh keeps what is on screen until the new data is in,
  // so the sheet does not blink or lose its scroll position.
  async function loadDetail(agentId, first) {
    const id = ++issued;
    if (first) {
      const known = state.summary && (state.summary.servers || []).find((x) => x.agent_id === agentId);
      el.detailTitle.textContent = known ? known.label : '読み込み中...';
      [el.detailStatusBar, el.detailMetrics, el.detailChart, el.detailEvents].forEach((n) => { n.innerHTML = ''; });
      el.detailActive.innerHTML = '<div class="wall-muted">読み込み中...</div>';
    }
    try {
      const data = await apiGet('wall_detail', { agent: agentId });
      if (acceptUpdate(id)) renderDetail(data);
    } catch (err) {
      if (!acceptUpdate(id)) return;
      if (!el.detailStatusBar.innerHTML) el.detailActive.innerHTML = '<div class="wall-text-bad">読み込めませんでした: ' + esc(err.message) + '</div>';
      else toast('更新できませんでした: ' + err.message);
    }
  }

  function renderDetail(data) {
    const s = data.server;
    el.detailTitle.innerHTML = esc(s.label) + (s.subtitle ? ' <small>' + esc(s.subtitle) + '</small>' : '');
    el.detailStatusBar.className = 'wall-detail-status ' + (s.status || 'ok');
    el.detailStatusBar.innerHTML =
      '<div class="wall-st">' + esc(s.status_reason) + '</div>' +
      '<div class="wall-sub">最終連絡 ' + esc(s.last_seen_display) + '</div>' +
      '<div class="wall-meters">' + renderMeter('CPU', s.cpu_percent, s.stale) +
      renderMeter('メモリ', s.mem_percent, s.stale) + renderMeter('ディスク', s.disk_percent, s.stale) + '</div>' +
      (s.disk_summary ? '<div class="wall-sub">ディスク ' + esc(s.disk_summary) + '</div>' : '') +
      renderValueNotes(s);

    el.detailMetrics.innerHTML = renderMetricsGrid(s.metrics);
    el.detailChart.innerHTML = buildDetailChartSVG(data.cpu_24h || [], data.mem_24h || [], data.temp_24h || []);
    el.detailRetention.textContent = '保持 ' + (data.retention_days || 30) + ' 日';

    const activeRows = [];
    (data.ai_processes || []).forEach((p) => {
      const st = formatAIState(p);
      const mem = formatMB(p.total_rss_mb || p.rss_mb);
      const orig = formatAIOrigin(p.origin);
      const childTxt = p.child_count > 0 ? ('・子 ' + p.child_count + ' 本') : '';
      const fresh = formatAIFreshness(p);
      const metaParts = [
        p.name + '（' + p.user + '）',
        orig ? '[' + orig + ']' : '',
        childTxt ? childTxt.slice(1) : '',
      ].filter(Boolean).join(' ');
      const statsParts = [
        mem ? 'メモリ ' + mem : '',
        '起動 ' + fmtDuration(p.elapsed_sec),
        fresh,
        'CPU ' + Math.round(p.cpu_percent || 0) + '%',
      ].filter(Boolean).join(' · ');
      activeRows.push(
        '<div class="wall-row' + (p.state === 'stale_idle' ? ' hl' : '') + '">' +
          '<span class="wall-ai-badge ' + st.cls + '">' + esc(st.label) + '</span>' +
          '<span>' + esc(metaParts) + '</span>' +
          '<span class="wall-muted">' + esc(statsParts) + '</span>' +
          (p.summary ? '<div class="wall-row-cmd">' + esc(p.summary) + '</div>' : '') +
        '</div>'
      );
    });
    (data.sessions || []).forEach((sess) => {
      const a = formatSessionActor(sess);
      const cmds = (sess.commands || []).map((c) => '<div class="wall-row-cmd">' + esc(c) + '</div>').join('');
      const hl = sess.known_device ? '' : ' hl';
      const reg = sess.known_device ? '' :
        '<button type="button" class="wall-btn wall-btn-sm" data-reg-host="' + esc(sess.remote_host || '') + '" data-reg-ip="' + esc(sess.remote_ip || '') + '">登録する ›</button>';
      activeRows.push(
        '<div class="wall-row' + hl + '">' +
          '<span class="wall-k ' + (sess.known_device ? 'k-in' : 'k-bad') + '">入室</span>' +
          '<span>' + esc(fmtDuration(sess.elapsed_sec)) + '</span>' +
          '<span><span class="wall-actor-pill sm c-' + esc(a.color) + '"><span class="wall-actor-dot"></span>' + esc(a.icon + ' ' + a.text) + '</span></span>' +
          '<span>' + reg + '</span>' +
          cmds +
        '</div>'
      );
    });
    if (activeRows.length === 0) {
      activeRows.push('<div class="wall-muted">いま動いている SSH 接続・AI 作業はありません。</div>');
    }
    if (s.machine_syncs && s.machine_syncs.length > 0) {
      const syncItems = s.machine_syncs.map((m) =>
        esc((m.label || m.user || '連携') + ' 最終 ' + (m.last_time_display || '--:--') + '（今日 ' + m.count_today + '回）')
      ).join(' ／ ');
      activeRows.push('<div class="wall-muted">機械連携: ' + syncItems + '</div>');
    }
    el.detailActive.innerHTML = activeRows.join('');

    const evRows = (data.events || []).map((ev) => {
      let kClass = 'k-out', kText = ev.event, desc = '';
      if (ev.event === 'ssh_login') {
        kClass = ev.known_device ? 'k-in' : 'k-bad';
        if (ev.known_device) {
          kText = '入室';
        } else if (ev.device_role === 'inactive') {
          kText = '休止経路';
        } else {
          kText = '登録外';
        }
        desc = (ev.device_label || ev.host || ev.ip || '') + (ev.user ? ' · ' + ev.user : '');
      } else if (ev.event === 'ssh_logout') {
        kClass = 'k-out';
        kText = '退室';
        desc = (ev.device_label || ev.host || ev.ip || '') + (ev.user ? ' · ' + ev.user : '');
      } else if (ev.event === 'sudo') {
        kClass = 'k-sudo';
        kText = 'sudo';
        desc = (ev.user || '') + ': ' + (ev.command || '');
      }
      const reg = (ev.event === 'ssh_login' && !ev.known_device && ev.device_role !== 'inactive')
        ? '<button type="button" class="wall-btn wall-btn-sm" data-reg-host="' + esc(ev.host || '') + '" data-reg-ip="' + esc(ev.ip || '') + '">登録する ›</button>'
        : '';
      return '<div class="wall-row' + (ev.event === 'ssh_login' && !ev.known_device ? ' hl' : '') + '">' +
        '<span>' + esc(ev.time_display) + '</span>' +
        '<span class="wall-k ' + kClass + '">' + esc(kText) + '</span>' +
        '<span>' + esc(desc) + '</span>' +
        '<span>' + reg + '</span>' +
      '</div>';
    });
    el.detailEvents.innerHTML = evRows.length ? evRows.join('') : '<div class="wall-muted">記録はまだありません。</div>';
  }

  function buildDetailChartSVG(cpuPts, memPts, tempPts) {
    // Place each point by its age, not by its order. Readings can be missing (a failed
    // collection, a silent agent), and even spacing would stretch the last one up to "now".
    const toPolyline = (pts, color, scale) => {
      const lines = [];
      pts.forEach((p, idx) => {
        const x = 34 + (1 - Math.max(0, Math.min(1440, p.minutes_ago)) / 1440) * 432;
        const raw = Number(p.value) || 0;
        const v = Math.max(0, Math.min(100, scale ? scale(raw) : raw));
        const y = 190 - (v / 100) * 165;
        if (idx === 0 || pts[idx - 1].minutes_ago - p.minutes_ago > CHART_GAP_MINUTES) lines.push([]);
        lines[lines.length - 1].push([x, y]);
      });
      return lines.map((line) => {
        // A reading on its own becomes a short mark; a line with one point is not drawn.
        const arr = line.length === 1 ? [[line[0][0] - 1.5, line[0][1]], [line[0][0] + 1.5, line[0][1]]] : line;
        const coords = arr.map(([x, y]) => x.toFixed(1) + ',' + y.toFixed(1)).join(' ');
        return '<polyline class="' + color + '" fill="none" stroke-width="2.5" points="' + coords + '"/>';
      }).join('');
    };
    // Temperature uses its own °C scale mapped onto the % axis.
    const tempScale = (t) => ((t - TEMP_CHART_MIN_C) / (TEMP_CHART_MAX_C - TEMP_CHART_MIN_C)) * 100;
    const emptyText = (!cpuPts.length && !memPts.length && !tempPts.length)
      ? '<text x="240" y="110" text-anchor="middle" class="wall-chart-text" font-size="13">24時間の履歴データがまだありません</text>'
      : '';
    return '<svg viewBox="0 0 480 215">' +
      '<g class="wall-chart-grid"><line x1="34" y1="25" x2="466" y2="25"/><line x1="34" y1="80" x2="466" y2="80"/><line x1="34" y1="135" x2="466" y2="135"/><line x1="34" y1="190" x2="466" y2="190"/></g>' +
      '<g font-size="12" class="wall-chart-text"><text x="2" y="29">100%</text><text x="8" y="139">33%</text><text x="34" y="207">24時間前</text><text x="235" y="207">12時間前</text><text x="444" y="207">今</text></g>' +
      toPolyline(cpuPts, 'ln-cpu') +
      toPolyline(memPts, 'ln-mem') +
      toPolyline(tempPts, 'ln-temp', tempScale) +
      emptyText +
    '</svg>';
  }

  // S-06 Settings
  async function loadSettings() {
    el.settingsMsg.textContent = '';
    el.deviceMsg.textContent = '';
    try {
      const s = await apiGet('wall_settings');
      const f = el.settingsForm;
      f.notify_unknown_ssh.checked = !!s.notify_unknown_ssh;
      f.notify_offline.checked = !!s.notify_offline;
      f.notify_all_ssh.checked = !!s.notify_all_ssh;
      f.notify_sudo.checked = !!s.notify_sudo;
      f.notify_high_load_or_long_ai.checked = !!s.notify_high_load_or_long_ai;
      f.banner_enabled.checked = !!s.banner_enabled;
      f.offline_minutes.value = s.offline_minutes || 5;
      f.mem_warn_percent.value = s.mem_warn_percent || 85;
      f.cpu_warn_percent.value = s.cpu_warn_percent || 85;
      f.ai_warn_minutes.value = s.ai_warn_minutes || 120;
      f.retention_days.value = s.retention_days || 30;
      f.ntfy_enabled.checked = !!s.ntfy_enabled;
      f.ntfy_url.value = s.ntfy_url || '';
      f.ntfy_topic.value = s.ntfy_topic || '';
      f.ntfy_token_file.value = s.ntfy_token_file || '';
      f.ntfy_token.value = '';
      el.tokenStatus.textContent = s.has_ntfy_token ? '認証トークン: 設定済み' : '認証トークン: 未設定';
      renderKnownDevices(s.known_devices || []);
    } catch (err) {
      el.settingsMsg.textContent = '読み込み失敗: ' + err.message;
      el.settingsMsg.className = 'wall-msg err';
    }
  }

  let loadedKnownDevices = [];

  function resetDeviceForm() {
    const f = el.deviceAddForm;
    f.reset();
    f.edit_id.value = '';
    f.icon.value = '💻';
    f.color.value = 'blue';
    if (f.role) f.role.value = 'actor';
    syncIconPresetHighlight('💻');
    el.deviceFormTitle.textContent = '端末・印を追加';
    el.deviceSubmitBtn.textContent = '追加する';
    el.deviceCancelBtn.hidden = true;
  }

  function syncIconPresetHighlight(icon) {
    if (!el.iconPresets) return;
    el.iconPresets.querySelectorAll('[data-pick-icon]').forEach((b) => {
      b.classList.toggle('active', b.dataset.pickIcon === icon);
    });
  }

  function renderKnownDevices(list) {
    loadedKnownDevices = list || [];
    if (!loadedKnownDevices.length) {
      el.knownDevices.innerHTML = '<div class="wall-muted">まだ登録されていません。下のフォームか、異常帯の「登録する」から追加できます。</div>';
      return;
    }
    el.knownDevices.innerHTML = loadedKnownDevices.map((d) => {
      const icon = d.icon || '👤';
      const color = d.color || 'blue';
      const match = [d.match_host, d.match_ip, d.match_user ? ('user:' + d.match_user) : ''].filter(Boolean).join(' / ');
      const roleBadge = d.role === 'machine'
        ? ' <span class="wall-role-badge role-machine">機械連携</span>'
        : (d.role === 'inactive' ? ' <span class="wall-role-badge role-inactive">休止・出たら赤</span>' : '');
      return '<div class="wall-device-row">' +
        '<div>' +
          '<span class="wall-actor-pill sm c-' + esc(color) + '"><span class="wall-actor-dot"></span>' + esc(icon + ' ' + d.label) + '</span>' + roleBadge +
          '<div class="wall-muted" style="margin-top:3px">' + esc(match) + '</div>' +
        '</div>' +
        '<div class="wall-device-actions">' +
          '<button type="button" class="wall-btn wall-btn-sm" data-edit-device="' + esc(d.id) + '">印を変更</button>' +
          '<button type="button" class="wall-btn wall-btn-danger wall-btn-sm" data-del-device="' + esc(d.id) + '">削除</button>' +
        '</div>' +
      '</div>';
    }).join('');
  }

  async function refreshOverview() {
    if (state.view !== 'overview') return;
    const id = ++issued;
    try {
      const data = await apiGet('wall_summary');
      if (!acceptUpdate(id)) return;
      renderOverview(data);
      el.netBanner.hidden = true;
    } catch (err) {
      if (!acceptUpdate(id)) return;
      el.netLast.textContent = state.lastSuccessTime || '--:--';
      el.netBanner.hidden = false;
    }
  }

  // Event listeners
  el.backBtn.addEventListener('click', () => setView('overview'));
  el.detailClose.addEventListener('click', () => setView('overview'));
  el.detailView.addEventListener('click', (e) => {
    if (e.target === el.detailView) setView('overview');
  });
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    if (!el.popover.hidden) el.popover.hidden = true;
    else if (state.view === 'detail') setView('overview');
  });
  el.settingsBtn.addEventListener('click', () => {
    if (state.view === 'settings') setView('overview');
    else setView('settings');
  });
  el.settingsTabs.addEventListener('click', (e) => {
    const tab = e.target.closest('[data-settings-tab]');
    if (!tab) return;
    el.settingsTabs.querySelectorAll('[data-settings-tab]').forEach((b) => {
      b.setAttribute('aria-pressed', String(b === tab));
    });
    el.settingsForm.hidden = tab.dataset.settingsTab !== 'notify';
    el.settingsDevices.hidden = tab.dataset.settingsTab !== 'devices';
  });
  el.popoverClose.addEventListener('click', () => { el.popover.hidden = true; });
  el.popover.addEventListener('click', (e) => {
    if (e.target === el.popover) el.popover.hidden = true;
  });

  document.addEventListener('click', async (e) => {
    const openBtn = e.target.closest('[data-open-agent]');
    if (openBtn) {
      setView('detail', openBtn.dataset.openAgent, openBtn);
      return;
    }
    const dot = e.target.closest('[data-tl-event]');
    if (dot && state.summary) {
      const s = state.summary.servers[Number(dot.dataset.tlServer)];
      const ev = s && s.today_events && s.today_events[Number(dot.dataset.tlEvent)];
      if (s && ev) openEventPopover(s, ev);
      return;
    }
    const regAlert = e.target.closest('[data-reg-alert]');
    if (regAlert && state.summary) {
      const a = state.summary.alerts[Number(regAlert.dataset.regAlert)];
      if (a) {
        try {
          await apiPost('wall_known_device_add', {
            label: a.match_host || a.match_ip,
            match_host: a.match_host || '',
            match_ip: a.match_ip || '',
          });
          refreshOverview();
        } catch (err) {
          toast('登録できませんでした: ' + err.message);
        }
      }
      return;
    }
    const regBtn = e.target.closest('[data-reg-host],[data-reg-ip]');
    if (regBtn) {
      const host = regBtn.dataset.regHost || '';
      const ip = regBtn.dataset.regIp || '';
      try {
        await apiPost('wall_known_device_add', { label: host || ip, match_host: host, match_ip: ip });
        if (state.view === 'detail') loadDetail(state.detailAgentId);
        else refreshOverview();
      } catch (err) {
        toast('登録できませんでした: ' + err.message);
      }
      return;
    }
    const pickBtn = e.target.closest('[data-pick-icon]');
    if (pickBtn) {
      el.deviceAddForm.icon.value = pickBtn.dataset.pickIcon;
      syncIconPresetHighlight(pickBtn.dataset.pickIcon);
      return;
    }
    const editBtn = e.target.closest('[data-edit-device]');
    if (editBtn) {
      const d = loadedKnownDevices.find((x) => x.id === editBtn.dataset.editDevice);
      if (d) {
        const f = el.deviceAddForm;
        f.edit_id.value = d.id;
        f.label.value = d.label || '';
        f.icon.value = d.icon || '👤';
        f.color.value = d.color || 'blue';
        if (f.role) f.role.value = d.role || 'actor';
        f.match_host.value = d.match_host || '';
        f.match_ip.value = d.match_ip || '';
        f.match_user.value = d.match_user || '';
        syncIconPresetHighlight(f.icon.value);
        el.deviceFormTitle.textContent = '端末の印を編集';
        el.deviceSubmitBtn.textContent = '印を保存';
        el.deviceCancelBtn.hidden = false;
        f.label.focus();
      }
      return;
    }
    const delBtn = e.target.closest('[data-del-device]');
    if (delBtn) {
      // Two presses to delete: the first one only arms the button.
      if (delBtn.dataset.armed !== '1') {
        delBtn.dataset.armed = '1';
        delBtn.textContent = 'もう一度押すと削除';
        window.setTimeout(() => {
          delBtn.dataset.armed = '';
          delBtn.textContent = '削除';
        }, 4000);
        return;
      }
      try {
        await apiPost('wall_known_device_delete', { id: delBtn.dataset.delDevice });
        if (el.deviceAddForm.edit_id.value === delBtn.dataset.delDevice) resetDeviceForm();
        loadSettings();
      } catch (err) {
        el.deviceMsg.textContent = err.message;
        el.deviceMsg.className = 'wall-msg err';
      }
    }
  });

  el.deviceCancelBtn.addEventListener('click', resetDeviceForm);

  el.settingsForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = el.settingsForm;
    el.settingsMsg.textContent = '保存中...';
    el.settingsMsg.className = 'wall-msg';
    try {
      await apiPost('wall_settings_save', {
        notify_unknown_ssh: f.notify_unknown_ssh.checked,
        notify_offline: f.notify_offline.checked,
        notify_all_ssh: f.notify_all_ssh.checked,
        notify_sudo: f.notify_sudo.checked,
        notify_high_load_or_long_ai: f.notify_high_load_or_long_ai.checked,
        banner_enabled: f.banner_enabled.checked,
        offline_minutes: Number(f.offline_minutes.value) || 5,
        mem_warn_percent: Number(f.mem_warn_percent.value) || 85,
        cpu_warn_percent: Number(f.cpu_warn_percent.value) || 85,
        ai_warn_minutes: Number(f.ai_warn_minutes.value) || 120,
        retention_days: Number(f.retention_days.value) || 30,
        ntfy_enabled: f.ntfy_enabled.checked,
        ntfy_url: f.ntfy_url.value.trim(),
        ntfy_topic: f.ntfy_topic.value.trim(),
        ntfy_token_file: f.ntfy_token_file.value.trim(),
        ntfy_token: f.ntfy_token.value.trim(),
      });
      el.settingsMsg.textContent = '保存しました';
      f.ntfy_token.value = '';
      loadSettings();
    } catch (err) {
      el.settingsMsg.textContent = err.message;
      el.settingsMsg.className = 'wall-msg err';
    }
  });

  el.ntfyTestBtn.addEventListener('click', async () => {
    el.settingsMsg.textContent = '送信中...';
    el.settingsMsg.className = 'wall-msg';
    try {
      const res = await apiPost('wall_ntfy_test', {});
      el.settingsMsg.textContent = res.message || '送信しました';
    } catch (err) {
      el.settingsMsg.textContent = err.message;
      el.settingsMsg.className = 'wall-msg err';
    }
  });

  el.deviceAddForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = el.deviceAddForm;
    el.deviceMsg.textContent = '';
    const editId = f.edit_id.value.trim();
    const payload = {
      id: editId,
      label: f.label.value.trim(),
      icon: f.icon.value.trim(),
      color: f.color.value,
      role: f.role ? f.role.value : 'actor',
      match_host: f.match_host.value.trim(),
      match_ip: f.match_ip.value.trim(),
      match_user: f.match_user.value.trim(),
    };
    try {
      await apiPost(editId ? 'wall_known_device_update' : 'wall_known_device_add', payload);
      resetDeviceForm();
      el.deviceMsg.textContent = editId ? '印を更新しました' : '追加しました';
      el.deviceMsg.className = 'wall-msg';
      loadSettings();
    } catch (err) {
      el.deviceMsg.textContent = err.message;
      el.deviceMsg.className = 'wall-msg err';
    }
  });

  window.addEventListener('resize', () => {
    const changed = applyDensity();
    if (changed && state.summary && state.view === 'overview') {
      renderOverview(state.summary);
    }
  });

  // Inside a split screen the parent page draws a reload button over the
  // top right corner; the header keeps clear of it.
  if (window.parent !== window) body.classList.add('is-embedded');
  applyDensity();
  refreshOverview();
  state.timerId = window.setInterval(() => {
    if (state.view === 'overview') refreshOverview();
    else if (state.view === 'detail' && state.detailAgentId) loadDetail(state.detailAgentId);
  }, 15000);
})();
