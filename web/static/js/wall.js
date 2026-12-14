(function () {
  'use strict';

  // CPU temperature display thresholds (°C). Display-only: these color
  // the 🌡 icon / metric value, they do not change server health status.
  const TEMP_WARN_C = 80;
  const TEMP_DANGER_C = 90;
  // Temperature chart scale (°C) mapped onto the chart's 0-100% axis.
  const TEMP_CHART_MIN_C = 30;
  const TEMP_CHART_MAX_C = 100;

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
    layoutMode: body.dataset.compactDefault === '1' ? 'compact' : 'auto', // 'auto' | 'compact' | 'wide'
    density: 'wide', // 'narrow' | 'compact' | 'wide'
    lastSuccessTime: '',
    summary: null,
    timerId: null,
  };

  const el = {
    netBanner: document.getElementById('wall-net-banner'),
    netLast: document.getElementById('wall-net-last'),
    backBtn: document.getElementById('wall-back-btn'),
    title: document.getElementById('wall-title'),
    counts: document.getElementById('wall-counts'),
    countOk: document.getElementById('wall-count-ok'),
    countWarn: document.getElementById('wall-count-warn'),
    countBad: document.getElementById('wall-count-bad'),
    updated: document.getElementById('wall-updated'),
    compactBtn: document.getElementById('wall-compact-btn'),
    settingsBtn: document.getElementById('wall-settings-btn'),
    alertBanners: document.getElementById('wall-alert-banners'),
    overviewView: document.getElementById('wall-overview-view'),
    servers: document.getElementById('wall-servers'),
    siblingsCard: document.getElementById('wall-siblings-card'),
    siblings: document.getElementById('wall-siblings'),
    siblingsMeta: document.getElementById('wall-siblings-meta'),
    timelineLanes: document.getElementById('wall-timeline-lanes'),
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

  function computeDensity() {
    const w = window.innerWidth;
    if (state.layoutMode === 'wide') return 'wide';
    if (state.layoutMode === 'compact') return w < 360 ? 'narrow' : 'compact';
    // Auto responsive density driven by actual pane/viewport width
    if (w < 360) return 'narrow';
    if (w < 620) return 'compact';
    return 'wide';
  }

  function applyCompactMode() {
    const next = computeDensity();
    const changed = state.density !== next;
    state.density = next;
    body.dataset.density = next;
    body.classList.toggle('is-compact', next === 'compact' || next === 'narrow');
    body.classList.toggle('is-narrow', next === 'narrow');
    el.compactBtn.classList.toggle('active', state.layoutMode !== 'auto');
    if (state.layoutMode === 'auto') {
      el.compactBtn.textContent = next === 'narrow' ? '🔹 自動(小)' : next === 'compact' ? '☰ 自動(中)' : '⊞ 自動(大)';
    } else if (state.layoutMode === 'compact') {
      el.compactBtn.textContent = '☰ 1行固定';
    } else {
      el.compactBtn.textContent = '⊞ タイル固定';
    }
    return changed;
  }

  function setView(nextView, agentId, opener) {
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
    el.counts.hidden = nextView === 'settings';
    if (nextView === 'overview') {
      el.title.textContent = 'サーバー監視';
      refreshOverview();
      if (wasDetail && state.detailOpener && document.contains(state.detailOpener)) {
        state.detailOpener.focus();
      }
      state.detailOpener = null;
    } else if (nextView === 'detail') {
      if (opener) state.detailOpener = opener;
      el.detailClose.focus();
      loadDetail(state.detailAgentId);
    } else if (nextView === 'settings') {
      el.title.textContent = '通知の設定';
      loadSettings();
    }
  }

  function buildSparkSVG(points, strokeColor, stale) {
    if (stale) {
      return '<svg class="wall-spark-svg" viewBox="0 0 100 24"><line x1="0" y1="12" x2="100" y2="12" stroke="#5c3a3a" stroke-dasharray="4 4" stroke-width="2"/></svg>';
    }
    if (!points || points.length === 0) {
      return '<svg class="wall-spark-svg" viewBox="0 0 100 24"><line x1="0" y1="20" x2="100" y2="20" stroke="#2c3440" stroke-width="1.5"/></svg>';
    }
    const pts = points.length === 1 ? [points[0], points[0]] : points;
    const coords = pts.map((v, idx) => {
      const x = (idx / (pts.length - 1)) * 100;
      const clamped = Math.max(0, Math.min(100, Number(v) || 0));
      const y = 22 - (clamped / 100) * 19;
      return x.toFixed(1) + ',' + y.toFixed(1);
    }).join(' ');
    return '<svg class="wall-spark-svg" viewBox="0 0 100 24"><polyline fill="none" stroke="' + strokeColor + '" stroke-width="2" points="' + coords + '"/></svg>';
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
    el.siblings.innerHTML = sib.siblings.map((s) =>
      '<div class="wall-sib-row' + (sib.stale ? ' is-stale' : '') + '">' +
        '<span class="wall-sib-name">' + esc(s.name || s.id) + '</span>' +
        '<span>最終活動 ' + esc(fmtRelative(s.last_activity_at)) + '</span>' +
        '<span>今日 ' + esc(fmtCount(s.activity_today)) + ' / 7日 ' + esc(fmtCount(s.activity_7d)) + '</span>' +
        '<span>進行中 ' + esc(fmtCount(s.in_progress)) + ' / 完了7日 ' + esc(fmtCount(s.done_7d)) + '</span>' +
        (s.note ? '<span class="wall-muted">' + esc(s.note) + '</span>' : '') +
      '</div>'
    ).join('');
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

  function renderOverview(data) {
    state.summary = data;
    state.lastSuccessTime = data.updated_time || '';
    el.netBanner.hidden = true;
    el.updated.textContent = (data.updated_time || '--:--') + (state.density === 'narrow' ? '' : ' 更新');
    if (state.density === 'narrow') {
      el.countOk.textContent = '● ' + (data.counts ? data.counts.ok : 0);
      el.countWarn.textContent = '▲ ' + (data.counts ? data.counts.warn : 0);
      el.countBad.textContent = '✕ ' + (data.counts ? data.counts.bad : 0);
    } else {
      el.countOk.textContent = '● 正常 ' + (data.counts ? data.counts.ok : 0);
      el.countWarn.textContent = '▲ 注意 ' + (data.counts ? data.counts.warn : 0);
      el.countBad.textContent = '✕ 異常 ' + (data.counts ? data.counts.bad : 0);
    }

    // Alert banners
    if (data.banner_enabled && data.alerts && data.alerts.length > 0) {
      el.alertBanners.hidden = false;
      el.alertBanners.innerHTML = data.alerts.map((a, idx) => {
        const icon = a.kind === 'unknown_ssh' ? '◆' : '✕';
        const regBtn = a.kind === 'unknown_ssh'
          ? '<button type="button" class="wall-btn wall-btn-sm" data-reg-alert="' + idx + '">知っている端末へ登録</button>'
          : '';
        return '<div class="wall-alert-bar">' +
          '<span>' + icon + ' ' + esc(a.message) + '</span>' +
          '<div class="wall-alert-bar-actions">' +
          regBtn +
          '<button type="button" class="wall-btn wall-btn-sm" data-open-agent="' + esc(a.agent_id) + '">確認 ›</button>' +
          '</div></div>';
      }).join('');
    } else {
      el.alertBanners.hidden = true;
      el.alertBanners.innerHTML = '';
    }

    renderSiblings(data);

    const servers = data.servers || [];
    if (servers.length === 0) {
      el.servers.innerHTML = '<div class="wall-empty">監視対象のサーバー報告がまだありません。heartpost エージェントから報告が届くと自動で表示されます。</div>';
      el.timelineLanes.innerHTML = '';
      return;
    }

    if (state.density === 'narrow') {
      el.servers.innerHTML = servers.map((s) => renderNarrowRow(s)).join('');
    } else if (state.density === 'compact') {
      el.servers.innerHTML = servers.map((s) => renderCompactRow(s)).join('');
    } else {
      el.servers.innerHTML = servers.map((s) => renderTile(s)).join('');
    }
    renderTimeline(servers, data.now_minute || 0);
  }

  function actorColorHex(color) {
    if (color === 'green') return '#8ee6ad';
    if (color === 'purple') return '#c59bff';
    if (color === 'amber') return '#ffd666';
    if (color === 'red') return '#ff8a80';
    return '#7fb3ff';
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
      return { cls: 'st-bridge-active', dot: '🔵', label: '常駐・稼働' };
    }
    if (role === 'bridge' || st === 'bridge') {
      return { cls: 'st-bridge', dot: '🔵', label: '常駐待機' };
    }
    if (st === 'active') {
      return { cls: 'st-active', dot: '🟢', label: '稼働中' };
    }
    if (st === 'stale_idle') {
      return { cls: 'st-stale', dot: '🔴', label: '放置疑い' };
    }
    return { cls: 'st-idle', dot: '🟡', label: '待機中' };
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
        '<span class="wall-ai-badge">' + st.dot + ' ' + esc(st.label) + '</span>' +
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

  function renderCompactAISummary(s) {
    if (s.stale) return '古い情報';
    if (!s.active_ai_count) return '';
    const parts = [];
    if (s.working_ai_count > 0) parts.push('🟢' + s.working_ai_count);
    if (s.stale_idle_ai_count > 0) parts.push('🔴' + s.stale_idle_ai_count);
    if (s.idle_ai_count > 0) parts.push('🟡' + s.idle_ai_count);
    if (s.bridge_ai_count > 0) parts.push('🔵' + s.bridge_ai_count);
    const mem = formatMB(s.total_ai_rss_mb);
    if (parts.length > 0) {
      return '🤖 ' + parts.join(' ') + (mem ? ' (' + mem + ')' : '');
    }
    return '🤖 ' + (s.longest_ai_sec ? fmtDuration(s.longest_ai_sec) : s.active_ai_count + '本');
  }

  function renderMachineSyncLine(s, compact) {
    if (s.stale || !s.machine_syncs || s.machine_syncs.length === 0) return '';
    const parts = s.machine_syncs.map((m) => {
      const t = m.last_time_display || '';
      const cnt = !compact && m.count_today > 0 ? (' (' + m.count_today + ')') : '';
      return (m.label || m.user || '連携') + (t ? ' ' + t : '') + cnt;
    });
    const cls = compact ? 'wall-machine-sync compact' : 'wall-machine-sync';
    return '<div class="' + cls + '" title="機械連携の最終成功時刻">🔄 ' + esc(parts.join(' · ')) + '</div>';
  }

  function renderTile(s) {
    const stClass = esc(s.status || 'ok');
    const cpuTxt = s.stale || s.cpu_percent == null ? '—' : Math.round(s.cpu_percent) + '%';
    const memTxt = s.stale || s.mem_percent == null ? '—' : Math.round(s.mem_percent) + '%';
    const sparkColor = s.status === 'warn' ? '#ffd666' : '#8ee6ad';
    const memColor = s.status === 'warn' ? '#ffd666' : '#7fb3ff';

    let actorsHTML = '';
    if (!s.stale && s.active_ssh_sessions && s.active_ssh_sessions.length > 0) {
      actorsHTML = '<div class="wall-actors">' + renderSessionActorPills(s.active_ssh_sessions, false) + '</div>';
    }

    let aiListHTML = '';
    if (!s.stale && s.active_ai_processes && s.active_ai_processes.length > 0) {
      aiListHTML = renderAIProcessList(s.active_ai_processes);
    }

    const icons = [];
    if (s.stale) {
      icons.push('<span class="wall-ic alert">古い情報です。止まっているかもしれません</span>');
    } else {
      if (s.unknown_ssh_count > 0 && s.latest_unknown_ssh) {
        const uMsg = s.latest_unknown_ssh.device_role === 'inactive'
          ? ('◆ ' + esc(s.latest_unknown_ssh.time_display) + ' 休止経路（' + esc(s.latest_unknown_ssh.device_label || s.latest_unknown_ssh.user || '') + '）から入室')
          : ('◆ ' + esc(s.latest_unknown_ssh.time_display) + ' 登録外の端末から入室');
        icons.push('<span class="wall-ic alert">' + uMsg + '</span>');
      }
      if (s.active_ai_count > 0 && !aiListHTML) {
        const dur = s.longest_ai_sec ? ('・' + fmtDuration(s.longest_ai_sec)) : '';
        icons.push('<span class="wall-ic ai">🤖 AI ' + s.active_ai_count + ' 本' + esc(dur) + '</span>');
      } else if (s.total_ai_rss_mb > 0) {
        icons.push('<span class="wall-ic ai">🤖 AI 計 ' + esc(formatMB(s.total_ai_rss_mb)) + '</span>');
      }
      if (s.active_ssh_count === 0) {
        icons.push('<span class="wall-ic">👤 入室 0</span>');
      }
      if (s.sudo_today > 0) {
        icons.push('<span class="wall-ic">🛡 sudo 今日 ' + s.sudo_today + '</span>');
      }
      if (s.metrics && s.metrics.cpu_package_temp_c != null) {
        icons.push('<span class="wall-ic' + tempClass(s.metrics.cpu_package_temp_c) + '">🌡 CPU ' +
          Math.round(s.metrics.cpu_package_temp_c) + '℃</span>');
      }
      if (s.metrics && s.metrics.battery && s.metrics.battery.capacity_percent != null) {
        icons.push('<span class="wall-ic">🔋 ' + Math.round(s.metrics.battery.capacity_percent) + '%</span>');
      }
    }

    let liveCmdHTML = '';
    if (!s.stale && s.active_ssh_sessions && s.active_ssh_sessions.length > 0) {
      const cmds = [];
      s.active_ssh_sessions.forEach((sess) => {
        if (sess.commands && sess.commands.length > 0) {
          cmds.push((sess.local_user || 'ssh') + ': ' + sess.commands[0]);
        }
      });
      if (cmds.length > 0) {
        liveCmdHTML = '<div class="wall-live-cmds">&gt; ' + esc(cmds[0]) + '</div>';
      }
    }

    return '<button type="button" class="wall-tile ' + stClass + '" data-open-agent="' + esc(s.agent_id) + '">' +
      '<div class="wall-th">' +
        '<div><div class="wall-nm">' + esc(s.label) + '</div>' +
          (s.subtitle ? '<div class="wall-sub">' + esc(s.subtitle) + '</div>' : '') +
        '</div>' +
        '<div class="wall-st">' + statusSymbol(s.status) + ' ' + esc(s.status_reason) + '</div>' +
      '</div>' +
      '<div class="wall-seen">最終連絡 ' + esc(s.last_seen_display) + '</div>' +
      '<div class="wall-sparks' + (s.stale ? ' is-stale' : '') + '">' +
        '<div class="wall-spark-box"><small>CPU 1時間</small><b>' + cpuTxt + '</b>' + buildSparkSVG(s.cpu_spark, sparkColor, s.stale) + '</div>' +
        '<div class="wall-spark-box"><small>メモリ</small><b>' + memTxt + '</b>' + buildSparkSVG(s.mem_spark, memColor, s.stale) + '</div>' +
      '</div>' +
      actorsHTML +
      liveCmdHTML +
      aiListHTML +
      '<div class="wall-icons">' + icons.join('') + '</div>' +
      renderMachineSyncLine(s, false) +
    '</button>';
  }

  function renderNarrowRow(s) {
    const stClass = esc(s.status || 'ok') + (s.stale ? ' is-stale' : '');
    const cpuMem = s.stale
      ? '—'
      : ((s.cpu_percent != null ? Math.round(s.cpu_percent) + '%' : '—') + '/' +
         (s.mem_percent != null ? Math.round(s.mem_percent) + '%' : '—'));
    const badges = [];
    if (s.stale) {
      badges.push('<span class="wall-mini-ic bad" title="連絡途絶">📡</span>');
    } else {
      if (s.active_ai_count > 0) {
        let aiCls = 'ai';
        let aiIcon = '🤖';
        if (s.stale_idle_ai_count > 0) { aiCls = 'ai-stale'; aiIcon = '🔴'; }
        else if (s.working_ai_count > 0) { aiCls = 'ai-active'; aiIcon = '🟢'; }
        else if (s.bridge_ai_count === s.active_ai_count) { aiCls = 'ai-bridge'; aiIcon = '🔵'; }
        const tip = renderCompactAISummary(s);
        badges.push('<span class="wall-mini-ic ' + aiCls + '" title="' + esc(tip) + '">' + aiIcon + (s.active_ai_count > 1 ? s.active_ai_count : '') + '</span>');
      }
      if (s.active_ssh_sessions && s.active_ssh_sessions.length > 0) {
        const seen = new Set();
        s.active_ssh_sessions.forEach((sess) => {
          const a = formatSessionActor(sess);
          const k = a.color + '|' + a.icon;
          if (!seen.has(k)) {
            seen.add(k);
            badges.push('<span class="wall-mini-ic c-' + esc(a.color) + '" title="' + esc(a.text) + '">' + esc(a.icon) + '</span>');
          }
        });
      }
      if (s.unknown_ssh_count > 0 && badges.every((b) => !b.includes('⚠️'))) {
        badges.push('<span class="wall-mini-ic c-red" title="見覚えのない入室">⚠️</span>');
      }
    }
    return '<button type="button" class="wall-row-narrow ' + stClass + '" data-open-agent="' + esc(s.agent_id) + '">' +
      '<span class="wall-rn-st" title="' + esc(s.status_reason) + '">' + statusSymbol(s.status) + '</span>' +
      '<span class="wall-rn-name">' + esc(s.label) + '</span>' +
      '<span class="wall-rn-metric">' + esc(cpuMem) + '</span>' +
      '<span class="wall-rn-icons">' + badges.join('') + '</span>' +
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
    const now = new Date();
    const ageMin = (now.getHours() * 60 + now.getMinutes()) - latest.minute_of_day;
    if (ageMin < 0 || ageMin > 15) return '';
    const icon = latest.known_device ? (latest.device_icon || '👤') : '⚠️';
    const color = latest.known_device ? (latest.device_color || 'blue') : 'red';
    const label = latest.device_label || latest.host || latest.ip || latest.user || 'SSH';
    return '<span class="wall-actor-pill sm recent c-' + esc(color) + '" title="直近の入室 ' + esc(latest.time_display) + '">' +
      '<span class="wall-actor-dot"></span>' +
      '<span>' + esc(icon) + ' ' + esc(label) + ' ' + esc(latest.time_display) + '</span>' +
    '</span>';
  }

  function renderCompactRow(s) {
    const stClass = esc(s.status || 'ok') + (s.stale ? ' is-stale' : '');
    const sparkColor = s.status === 'warn' ? '#ffd666' : '#8ee6ad';
    const aiTxt = renderCompactAISummary(s);
    let sshHTML = '';
    if (!s.stale) {
      if (s.active_ssh_sessions && s.active_ssh_sessions.length > 0) {
        sshHTML = renderSessionActorPills(s.active_ssh_sessions.slice(0, 2), true);
      } else {
        sshHTML = renderRecentLoginPill(s) || '<span class="wall-rc-ci">👤0</span>';
      }
    }
    const syncTitle = (!s.stale && s.machine_syncs && s.machine_syncs.length > 0)
      ? s.machine_syncs.map((m) => (m.label || m.user) + ' ' + (m.last_time_display || '')).join(' · ')
      : '';
    return '<button type="button" class="wall-row-compact ' + stClass + '" data-open-agent="' + esc(s.agent_id) + '"' +
      (syncTitle ? ' title="機械連携: ' + esc(syncTitle) + '"' : '') + '>' +
      '<span class="wall-rc-name">' + esc(s.label) + '</span>' +
      '<span class="wall-rc-st">' + statusSymbol(s.status) + ' ' + esc(s.status_reason) + '</span>' +
      '<span class="wall-rc-spark">' + buildSparkSVG(s.cpu_spark, sparkColor, s.stale) + '</span>' +
      '<span class="wall-rc-ci">' + esc(aiTxt) + '</span>' +
      '<span class="wall-rc-ci wall-rc-ci-extra">' + sshHTML + '</span>' +
      (syncTitle ? '<span class="wall-rc-sync">🔄 ' + esc(syncTitle) + '</span>' : '') +
    '</button>';
  }

  function renderTimeline(servers, nowMin) {
    const axis = '<div class="wall-tl-axis"><span>0時</span><span>6時</span><span>12時</span><span>18時</span><span>24時</span></div>';
    const nowX = Math.max(2, Math.min(898, (nowMin / 1440) * 900)).toFixed(1);
    const lanes = servers.map((s, sIdx) => {
      const shapes = [];
      shapes.push('<line x1="0" y1="14" x2="900" y2="14" stroke="#2c3440" stroke-width="2"/>');
      shapes.push('<line x1="' + nowX + '" y1="2" x2="' + nowX + '" y2="26" stroke="#3f4c5e" stroke-dasharray="2 2" stroke-width="1.5"/>');
      (s.today_ai_spans || []).forEach((sp) => {
        const x1 = (sp.start_minute / 1440) * 900;
        const x2 = Math.max(x1 + 8, (sp.end_minute / 1440) * 900);
        shapes.push('<rect x="' + x1.toFixed(1) + '" y="8" width="' + (x2 - x1).toFixed(1) + '" height="12" rx="6" fill="#5b3f8f"><title>AI: ' + esc(sp.label) + '</title></rect>');
      });
      (s.today_events || []).forEach((ev, eIdx) => {
        const cx = Math.max(6, Math.min(894, (ev.minute_of_day / 1440) * 900));
        if (ev.event === 'ssh_login' && !ev.known_device) {
          const d = 'M' + cx.toFixed(1) + ',6 L' + (cx + 7).toFixed(1) + ',14 L' + cx.toFixed(1) + ',22 L' + (cx - 7).toFixed(1) + ',14 Z';
          shapes.push('<path class="wall-tl-dot" data-tl-server="' + sIdx + '" data-tl-event="' + eIdx + '" d="' + d + '" fill="#ff8a80"/>');
        } else if (ev.event === 'sudo') {
          shapes.push('<circle class="wall-tl-dot" data-tl-server="' + sIdx + '" data-tl-event="' + eIdx + '" cx="' + cx.toFixed(1) + '" cy="14" r="5" fill="#ffd666"/>');
        } else if (ev.event === 'ssh_login') {
          const fill = actorColorHex(ev.device_color || 'blue');
          const tip = ev.time_display + ' ' + (ev.device_icon || '👤') + ' ' + (ev.device_label || ev.host || ev.ip || ev.user || '');
          shapes.push('<circle class="wall-tl-dot" data-tl-server="' + sIdx + '" data-tl-event="' + eIdx + '" cx="' + cx.toFixed(1) + '" cy="14" r="5" fill="' + fill + '"><title>' + esc(tip) + '</title></circle>');
        }
      });
      return '<div class="wall-tl-lane">' +
        '<span class="wall-tl-lane-label" title="' + esc(s.label) + '">' + esc(s.label) + '</span>' +
        '<svg class="wall-tl-svg" viewBox="0 0 900 28" preserveAspectRatio="none">' + shapes.join('') + '</svg>' +
      '</div>';
    }).join('');
    el.timelineLanes.innerHTML = axis + lanes;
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
      lines.push('<div style="color:#ff8a80;font-weight:700">' + warnTxt + '</div>');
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
          alert('登録失敗: ' + err.message);
        }
      });
    }
    el.popover.hidden = false;
  }

  // S-02 Server Detail
  async function loadDetail(agentId) {
    el.detailTitle.textContent = '読み込み中...';
    el.detailActive.innerHTML = '<div class="wall-muted">読み込み中...</div>';
    el.detailEvents.innerHTML = '';
    try {
      const data = await apiGet('wall_detail', { agent: agentId });
      renderDetail(data);
    } catch (err) {
      el.detailTitle.textContent = '読み込み失敗';
      el.detailActive.innerHTML = '<div class="wall-muted">' + esc(err.message) + '</div>';
    }
  }

  function renderDetail(data) {
    const s = data.server;
    el.detailTitle.textContent = s.label + (s.subtitle ? ' ・ ' + s.subtitle : '');
    el.detailStatusBar.innerHTML =
      '<span class="wall-pill p-' + esc(s.status) + '">' + statusSymbol(s.status) + ' ' + esc(s.status_reason) + '</span>' +
      '<span>最終連絡: ' + esc(s.last_seen_display) + '</span>' +
      (s.cpu_percent != null ? '<span>CPU: ' + Math.round(s.cpu_percent) + '%</span>' : '') +
      (s.mem_percent != null ? '<span>メモリ: ' + Math.round(s.mem_percent) + '%</span>' : '') +
      (s.disk_percent != null ? '<span>ディスク: ' + Math.round(s.disk_percent) + '%</span>' : '');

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
          '<span class="wall-ai-badge ' + st.cls + '">' + st.dot + ' ' + esc(st.label) + '</span>' +
          '<span>' + esc(metaParts) + '</span>' +
          '<span class="wall-muted">' + esc(statsParts) + '</span>' +
          (p.summary ? '<div class="wall-row-cmd">' + esc(p.summary) + '</div>' : '') +
        '</div>'
      );
    });
    (data.sessions || []).forEach((sess) => {
      const a = formatSessionActor(sess);
      const cmds = (sess.commands || []).map((c) => '<div class="wall-row-cmd">&gt; ' + esc(c) + '</div>').join('');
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
      activeRows.push('<div class="wall-machine-sync detail">🔄 機械連携: ' + syncItems + '</div>');
    }
    el.detailActive.innerHTML = activeRows.join('');

    const evRows = (data.events || []).map((ev) => {
      let kClass = 'k-out', kText = ev.event, desc = '';
      if (ev.event === 'ssh_login') {
        kClass = ev.known_device ? 'k-in' : 'k-bad';
        if (ev.known_device) {
          kText = (ev.device_icon || '👤') + ' 入室';
        } else if (ev.device_role === 'inactive') {
          kText = '◆ 休止経路';
        } else {
          kText = '◆ 未登録';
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
    const toPolyline = (pts, color, scale) => {
      if (!pts.length) return '';
      const arr = pts.length === 1 ? [pts[0], pts[0]] : pts;
      const coords = arr.map((p, idx) => {
        const x = 34 + (idx / (arr.length - 1)) * 432;
        const raw = Number(p.value) || 0;
        const v = Math.max(0, Math.min(100, scale ? scale(raw) : raw));
        const y = 190 - (v / 100) * 165;
        return x.toFixed(1) + ',' + y.toFixed(1);
      }).join(' ');
      return '<polyline fill="none" stroke="' + color + '" stroke-width="2.5" points="' + coords + '"/>';
    };
    // Temperature uses its own °C scale mapped onto the % axis.
    const tempScale = (t) => ((t - TEMP_CHART_MIN_C) / (TEMP_CHART_MAX_C - TEMP_CHART_MIN_C)) * 100;
    const emptyText = (!cpuPts.length && !memPts.length && !tempPts.length)
      ? '<text x="240" y="110" text-anchor="middle" fill="#6b7785" font-size="13">24時間の履歴データがまだありません</text>'
      : '';
    return '<svg viewBox="0 0 480 215">' +
      '<g stroke="#232b36"><line x1="34" y1="25" x2="466" y2="25"/><line x1="34" y1="80" x2="466" y2="80"/><line x1="34" y1="135" x2="466" y2="135"/><line x1="34" y1="190" x2="466" y2="190"/></g>' +
      '<g font-size="10" fill="#6b7785"><text x="2" y="29">100%</text><text x="8" y="139">33%</text><text x="34" y="207">24時間前</text><text x="235" y="207">12時間前</text><text x="444" y="207">今</text></g>' +
      toPolyline(cpuPts, '#ffd666') +
      toPolyline(memPts, '#7fb3ff') +
      toPolyline(tempPts, '#ff8a65', tempScale) +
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
    try {
      const data = await apiGet('wall_summary');
      renderOverview(data);
    } catch (err) {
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
    if (e.key === 'Escape' && state.view === 'detail') setView('overview');
  });
  el.settingsBtn.addEventListener('click', () => {
    if (state.view === 'settings') setView('overview');
    else setView('settings');
  });
  el.compactBtn.addEventListener('click', () => {
    if (state.layoutMode === 'auto') state.layoutMode = 'compact';
    else if (state.layoutMode === 'compact') state.layoutMode = 'wide';
    else state.layoutMode = 'auto';
    applyCompactMode();
    if (state.summary && state.view === 'overview') renderOverview(state.summary);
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
    const dot = e.target.closest('.wall-tl-dot');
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
          alert('登録失敗: ' + err.message);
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
        alert('登録失敗: ' + err.message);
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
    const changed = applyCompactMode();
    if (changed && state.summary && state.view === 'overview') {
      renderOverview(state.summary);
    }
  });

  applyCompactMode();
  refreshOverview();
  state.timerId = window.setInterval(() => {
    if (state.view === 'overview') refreshOverview();
    else if (state.view === 'detail' && state.detailAgentId) loadDetail(state.detailAgentId);
  }, 15000);
})();
