// heartdesk カード: Agent 一覧 (vendor-agents)
// 依存: shared.js の escHtml / getAppBase / formatCount、card_runtime.js の CardRegistry

(function() {
	'use strict';

	var CARD_ID = 'vendor-agents';
	var sortKey = 'agent_id';
	var sortAsc = true;

	// ローカル esc は廃止し正準 escHtml に統一。
	var esc = (typeof window !== 'undefined' && window.escHtml) ? window.escHtml : function(s) { return String(s == null ? '' : s); };

	// ローカル doFetch を撤去し共通 loadJsonCard に統一。
	function load(el) {
		window.loadJsonCard(el, 'vendor_agents', renderVendorAgents, { includeAgent: false });
	}

	// Agent の版（agent_build）と Monitor の版との比べ。値はサーバーで形を確かめてから届く。
	var BUILD_LABEL = {
		same: 'Monitor と同じ',
		different: 'Monitor と違う',
		unknown: '分からない',
		monitor_unknown: '比べられない'
	};

	function buildCell(a) {
		var state = Object.prototype.hasOwnProperty.call(BUILD_LABEL, a.build_state) ? a.build_state : 'unknown';
		var notes = [];
		if (a.build_modified) notes.push('変更あり');
		if (a.build_heartpost) notes.push('heartpost ' + esc(a.build_heartpost));
		return '<span class="vag-build vag-build-' + state + '">' + esc(BUILD_LABEL[state]) + '</span>'
			+ (a.build_revision ? ' <span class="mono">' + esc(a.build_revision) + '</span>' : '')
			+ (notes.length ? '<div class="vag-build-note">' + notes.join('・') + '</div>' : '');
	}

	function escList(ids) {
		var out = [];
		for (var i = 0; i < ids.length; i++) out.push(esc(ids[i]));
		return out.join('、');
	}

	// 配り漏れの Agent を、表を見なくても上に名指しで出す。
	function buildBanner(data) {
		var diff = (data && data.build_different) || [];
		var unknown = (data && data.build_unknown) || [];
		if (!diff.length && !unknown.length) return '';
		var monitorRev = data.monitor_revision ? '（<span class="mono">' + esc(data.monitor_revision) + '</span>）' : '';
		var html = '<div class="vag-build-banner">';
		if (diff.length) {
			html += '<p class="vag-build-banner-line vag-build-banner-different">Monitor' + monitorRev + ' と版が違う Agent が '
				+ diff.length + ' つあります: ' + escList(diff) + '</p>';
		}
		if (unknown.length) {
			html += '<p class="vag-build-banner-line vag-build-banner-unknown">版が分からない Agent が '
				+ unknown.length + ' つあります（版を報告しない古い Agent か、まだ報告が届いていない）: ' + escList(unknown) + '</p>';
		}
		return html + '</div>';
	}

	function renderVendorAgents(el, data) {		if (data && data.error) {
			el.innerHTML = '<p class="section-error">' + esc(data.error) + '</p>';
			return;
		}

		var agents = (data && data.agents) || [];

		var countEl = document.getElementById(CARD_ID + '-count');
		if (countEl) countEl.textContent = agents.length + ' エージェント';

		if (!agents.length) {
			el.innerHTML = '<p class="empty">Agent データがありません</p>';
			return;
		}

		// ソート
		agents = agents.slice().sort(function(a, b) {
			var va = a[sortKey] || '';
			var vb = b[sortKey] || '';
			if (sortKey === 'minutes_ago') {
				va = a.has_data ? a.minutes_ago : 999999;
				vb = b.has_data ? b.minutes_ago : 999999;
				return sortAsc ? va - vb : vb - va;
			}
			if (va < vb) return sortAsc ? -1 : 1;
			if (va > vb) return sortAsc ? 1 : -1;
			return 0;
		});

		var cols = [
			{key: 'agent_id', label: 'Agent ID'},
			{key: 'tenant_id', label: 'テナント'},
			{key: 'label', label: 'ラベル'},
			{key: 'agent_type', label: 'タイプ'},
			{key: 'minutes_ago', label: '最終報告'},
			{key: 'status', label: '状態'},
			{key: 'build_state', label: '版'},
		];

		var html = buildBanner(data) + '<div class="table-scroll"><table class="log-table vag-table"><thead><tr>';
		for (var ci = 0; ci < cols.length; ci++) {
			var col = cols[ci];
			var indicator = '';
			if (sortKey === col.key) indicator = sortAsc ? ' ▲' : ' ▼';
			html += '<th class="vag-sortable" data-key="' + esc(col.key) + '">' + esc(col.label) + indicator + '</th>';
		}
		html += '</tr></thead><tbody>';

		for (var i = 0; i < agents.length; i++) {
			var a = agents[i];
			var statusClass = 'vag-status-' + (a.status || 'unknown');
			var lastReport = a.has_data
				? esc(a.received_at) + ' (' + a.minutes_ago + '分前)'
				: '—';
			html += '<tr>'
				+ '<td class="mono">' + esc(a.agent_id || '') + '</td>'
				+ '<td class="mono">' + esc(a.tenant_id || '') + '</td>'
				+ '<td>' + esc(a.label || '') + '</td>'
				+ '<td class="mono">' + esc(a.agent_type || '') + '</td>'
				+ '<td class="mono">' + lastReport + '</td>'
				+ '<td><span class="vag-status ' + statusClass + '">' + esc(a.status || 'unknown') + '</span></td>'
				+ '<td>' + buildCell(a) + '</td>'
				+ '</tr>';
		}
		html += '</tbody></table></div>';
		el.innerHTML = html;

		// ソートヘッダーのイベント
		el.querySelectorAll('.vag-sortable').forEach(function(th) {
			th.style.cursor = 'pointer';
			th.addEventListener('click', function() {
				var key = th.dataset.key;
				if (sortKey === key) {
					sortAsc = !sortAsc;
				} else {
					sortKey = key;
					sortAsc = true;
				}
				renderVendorAgents(el, data);
			});
		});
	}

	CardRegistry.register('VendorAgents', {
		cardKey:    'VENDOR_AGENTS',
		fallbackId: CARD_ID,
		apiFallback: 'vendor_agents',
		wrap: function(el, data) {
			if (data && data.agents) {
				renderVendorAgents(el, data);
			} else {
				load(el);
			}
		},
		screens: 'monitor'
	});
})();
