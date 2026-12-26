// heartdesk カード: サーバーの設定の変化 (sec-state-changes)
// 依存: shared.js の escHtml / getAppBase、card_runtime.js の CardRegistry
//
// 端末が送った設定の写し（入れる人・鍵・受け口・定時の仕事など）を前と比べて分かった変化を、
// 新しい順に出す。「今の状態」は開いたときだけ読む。

(function() {
	'use strict';

	var CARD_ID = 'sec-state-changes';
	var ITEMS_SHOWN = 200;

	var esc = (typeof window !== "undefined" && window.escHtml) ? window.escHtml : function(s) { return String(s == null ? "" : s); };

	function base() {
		return typeof getAppBase === 'function' ? getAppBase() : '/monitor';
	}

	function currentAgent() {
		return (typeof HD_AGENT_ID !== 'undefined' && HD_AGENT_ID) ? HD_AGENT_ID : '';
	}

	function getJSON(api, agent) {
		var url = base() + '/?api=' + encodeURIComponent(api);
		if (agent) url += '&agent=' + encodeURIComponent(agent);
		return fetch(url, { credentials: 'same-origin' }).then(function(r) {
			if (!r.ok) throw new Error('HTTP ' + r.status);
			return r.json();
		});
	}

	var WHO_CLASS = { attended: 'vsh-ok', automatic: 'vsh-ok', stranger: 'vsh-down', unattended: 'vsh-down', unknown: 'vsh-unk' };

	function whoCell(c) {
		if (c.kind === 'first_seen' || c.kind === 'stopped') return '<span class="vsh-na">-</span>';
		var cls = WHO_CLASS[c.attendance] || 'vsh-unk';
		var html = '<span class="vsh-st ' + cls + '">' + esc(c.attendance_label) + '</span>';
		if (c.by && c.by.length > 0) html += '<br><small>' + esc(c.by.join('、')) + '</small>';
		if (c.strangers && c.strangers.length > 0) html += '<br><small class="stc-stranger">' + esc(c.strangers.join('、')) + '</small>';
		return html;
	}

	function whatCell(c) {
		if (c.kind === 'first_seen') {
			return esc(c.section_label) + '<br><small>' + esc(c.kind_label) + '（' + Number(c.items || 0) + ' 件）</small>';
		}
		if (c.kind === 'stopped') return '<b>' + esc(c.kind_label) + '</b><br><small>変化が多すぎるため、日付が変わるまで記録しません</small>';
		if (c.kind === 'too_many') {
			return '<b>変化が多すぎるため、中身を並べていません</b>（' + Number(c.items || 0) + ' 件）<br><small>' + esc((c.counts_text || []).join('、')) + '</small>';
		}
		var values = [];
		if (c.kind !== 'added') values.push('前: ' + esc(c.before || '（空）'));
		if (c.kind !== 'removed') values.push('後: ' + esc(c.after || '（空）'));
		return esc(c.section_label) + '<br><b>' + esc(c.name) + '</b> が' + esc(c.kind_label)
			+ '<br><small class="stc-value">' + values.join('<br>') + '</small>';
	}

	function whenCell(c) {
		var html = esc(c.observed_display);
		if (c.window_display) html += '<br><small>その前に見たのは ' + esc(c.window_display) + '</small>';
		if (c.received_display) html += '<br><small>あとから届いた報告（' + esc(c.received_display) + '）</small>';
		return html;
	}

	function renderList(box, data, withServer) {
		var html = '';
		if (data.unreadable && data.unreadable.length > 0) {
			html += '<p class="section-error">記録を読めなかったサーバー: ' + esc(data.unreadable.join('、')) + '</p>';
		}
		if (data.no_destination && data.no_destination.length > 0) {
			html += '<p class="section-error">知らせ先がありません: ' + esc(data.no_destination.join('、')) + '（通知設定で、受け取る人を決めてください）</p>';
		}
		var rows = data.changes || [];
		if (rows.length === 0) {
			box.innerHTML = html + '<p class="empty">変化の記録はまだありません（設定の写しを送る端末だけが対象です）</p>';
			return;
		}
		html += '<div class="vsh-table-wrap"><table class="vsh-table stc-table"><thead><tr><th>見た時刻</th>'
			+ (withServer ? '<th>サーバー</th>' : '')
			+ '<th>変わったこと</th><th>だれかいたか</th></tr></thead><tbody>';
		rows.forEach(function(c) {
			html += '<tr><td>' + whenCell(c) + '</td>'
				+ (withServer ? '<td>' + esc(c.agent_label) + '</td>' : '')
				+ '<td>' + whatCell(c) + '</td><td>' + whoCell(c) + '</td></tr>';
		});
		html += '</tbody></table></div>';
		if (data.limited) html += '<p class="vcc-hint">新しい ' + rows.length + ' 件だけを出しています。これより古い記録も残っています。</p>';
		box.innerHTML = html;
	}

	function renderCurrent(box, data) {
		if (data.status === 'error') {
			box.innerHTML = '<p class="section-error">今の状態を読めませんでした</p>';
			return;
		}
		if (data.status !== 'ok') {
			box.innerHTML = '<p class="empty">このサーバーからは、設定の写しがまだ届いていません</p>';
			return;
		}
		var html = '';
		(data.failing || []).forEach(function(f) { html += '<p class="section-error">取れていない: ' + esc(f) + '</p>'; });
		(data.gaps || []).forEach(function(g) { html += '<p class="section-error">' + esc(g) + '</p>'; });
		(data.sections || []).forEach(function(s) {
			var names = Object.keys(s.items || {}).sort();
			html += '<details class="stc-section"><summary>' + esc(s.label) + '（' + names.length + ' 件） '
				+ '<span class="vsh-st ' + (s.status === 'ok' ? 'vsh-ok' : 'vsh-warn') + '">' + esc(s.status_label) + '</span></summary>'
				+ '<p class="vcc-hint">中身を取れた時刻: ' + esc(s.observed_display || 'まだ取れていない')
				+ (s.confirmed_display ? ' ／ 変わっていないと確かめた時刻: ' + esc(s.confirmed_display) : '')
				+ (s.source ? ' ／ 読んだ所: ' + esc(s.source) : '')
				+ (s.error_code ? ' ／ 理由: ' + esc(s.error_code) : '') + '</p>';
			if (names.length > 0) {
				html += '<div class="vsh-table-wrap"><table class="vsh-table stc-table"><tbody>';
				names.slice(0, ITEMS_SHOWN).forEach(function(n) {
					html += '<tr><td>' + esc(n) + '</td><td class="stc-value">' + esc(s.items[n]) + '</td></tr>';
				});
				html += '</tbody></table></div>';
				if (names.length > ITEMS_SHOWN) html += '<p class="vcc-hint">ほか ' + (names.length - ITEMS_SHOWN) + ' 件</p>';
			}
			html += '</details>';
		});
		if (data.unnamed_logouts > 0) {
			html += '<p class="vcc-hint">入れなかった相手の切断: 今日 ' + Number(data.unnamed_logouts) + ' 件（入室の記録には並べず、数だけを残しています）</p>';
		}
		box.innerHTML = html;
	}

	function showError(box, err) {
		box.innerHTML = '<p class="section-error">読み込みに失敗しました: ' + esc(err.message) + '</p>';
	}

	function render(el, data) {
		var agent = currentAgent();
		el.innerHTML = '<div class="vcc-form"><label>見る範囲 <select class="stc-scope">'
			+ (agent ? '<option value="one">このサーバー</option>' : '')
			+ '<option value="all">すべてのサーバー</option></select></label></div>'
			+ '<div class="stc-list"></div>'
			+ (agent ? '<details class="stc-current"><summary>今の状態</summary><div class="stc-current-body"></div></details>' : '');
		var list = el.querySelector('.stc-list');
		renderList(list, data, !agent);

		el.querySelector('.stc-scope').addEventListener('change', function(ev) {
			var all = ev.target.value === 'all';
			list.innerHTML = '<p class="section-loading">読み込み中...</p>';
			getJSON('state_changes', all ? '' : agent)
				.then(function(d) { renderList(list, d, all); })
				.catch(function(err) { showError(list, err); });
		});
		var current = el.querySelector('.stc-current');
		if (current) {
			current.addEventListener('toggle', function() {
				if (!current.open || current.dataset.loaded === '1') return;
				current.dataset.loaded = '1';
				var box = current.querySelector('.stc-current-body');
				box.innerHTML = '<p class="section-loading">読み込み中...</p>';
				getJSON('state_current', agent)
					.then(function(d) { renderCurrent(box, d); })
					.catch(function(err) { current.dataset.loaded = ''; showError(box, err); });
			});
		}
	}

	CardRegistry.register('StateChanges', {
		cardKey:    'STATE_CHANGES',
		fallbackId: CARD_ID,
		apiFallback: 'state_changes',
		render: render,
		screens: '*'
	});
})();
