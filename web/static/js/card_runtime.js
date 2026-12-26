// heartdesk カードランタイム: CardRegistry
// 各カードの loadSection 呼び出しを宣言的に登録し、
// DOMContentLoaded で一括実行するための土台。
//
// 利用例:
//   CardRegistry.register('BanHeatmap', {
//     cardKey: 'BAN_HEATMAP',        // HD_CARD_IDS のキー
//     fallbackId: 'sec-ban-heatmap', // HD_CARD_IDS に無い場合のフォールバック
//     apiFallback: 'ban_heatmap',    // HD_CARD_APIS に無い場合のフォールバック
//     render: renderBanHeatmap,      // function(el, data)
//     screens: '*',                  // 'monitor' / 'server_detail' / '*'（省略時は '*'）
//     wrap: function(el, data) { ... } // 任意。render の代わりに呼ばれるカスタム loadSection ハンドラ
//   });
//
//   CardRegistry.autoLoadAll();      // DOMContentLoaded で呼び出す
//
// 非依存: loadSection / getMonitorCardId / getMonitorCardAPI は shared.js 側で定義済み。
// 非依存: HD_CARD_IDS / HD_CARD_APIS は layout.html で先行定義済み。

(function(global) {
	'use strict';

	var entries = [];

	function currentScreen() {
		// server_detail 画面では HD_AGENT_ID が非空文字で先行注入されている。
		// monitor 画面では空文字（layout.html 経由 or monitor_page.js のガード）。
		if (typeof global.HD_AGENT_ID !== 'undefined' && global.HD_AGENT_ID) {
			return 'server_detail';
		}
		return 'monitor';
	}

	function matchesScreen(screens, screen) {
		if (!screens || screens === '*') return true;
		if (typeof screens === 'string') return screens === screen;
		if (Array.isArray(screens)) return screens.indexOf(screen) >= 0;
		return true;
	}

	function resolveCardId(entry) {
		if (entry.cardKey && typeof getMonitorCardId === 'function') {
			return getMonitorCardId(entry.cardKey, entry.fallbackId || '');
		}
		return entry.fallbackId || '';
	}

	function resolveApi(entry, cardId) {
		if (typeof getMonitorCardAPI === 'function') {
			return getMonitorCardAPI(cardId, entry.apiFallback || '');
		}
		return entry.apiFallback || '';
	}

	function register(rendererName, spec) {
		if (!spec || typeof spec !== 'object') return;
		if (!spec.render && !spec.wrap) {
			// どちらもない登録はスキップ（呼び出し側の定義ミス検知用）
			console.warn('[CardRegistry] "' + rendererName + '" には render または wrap が必要です');
			return;
		}
		entries.push({
			name: rendererName,
			cardKey: spec.cardKey || '',
			fallbackId: spec.fallbackId || '',
			apiFallback: spec.apiFallback || '',
			// sectionId を直接指定したい場合（例: async-backups のような固定ルート要素）は
			// sectionId を渡す。未指定の場合は cardId + '-content' を組み立てる。
			sectionId: spec.sectionId || '',
			render: spec.render || null,
			wrap: spec.wrap || null,
			screens: spec.screens || '*'
		});
	}

	// 端末の見張りのカード（外へ出た通信・家の網）の、同じ所。上に、端末ごとの様子（数えられているか・覚えて
	// いる途中か・抜けが無いか・この 24 時間に気づいたこと）と、見る範囲の切り替えを出す。
	//
	// spec: cardKey / cardId / api = カードと API の名前、count(a) = 端末 1 台の、覚えている数の文、
	//       subject = 覚えている物、silent = 覚え終わるまで知らせない物、quietNote = 長く届いていない時の添え書き、
	//       body(data, withServer, esc) = 下の表の HTML
	function registerWatch(rendererName, spec) {
		function esc(s) {
			return global.escHtml ? global.escHtml(s) : String(s == null ? '' : s);
		}

		function get(agent) {
			var url = (typeof getAppBase === 'function' ? getAppBase() : '/monitor') + '/?api=' + spec.api;
			if (agent) url += '&agent=' + encodeURIComponent(agent);
			return fetch(url, { credentials: 'same-origin' }).then(function(r) {
				if (!r.ok) throw new Error('HTTP ' + r.status);
				return r.json();
			});
		}

		function agentBlock(a, withServer) {
			var ok = a.status === 'ok';
			var html = '<p>' + (withServer ? '<b>' + esc(a.agent_label) + '</b> ' : '')
				+ '<span class="vsh-st ' + (ok ? 'vsh-ok' : 'vsh-down') + '">' + (ok ? '数えられている' : '数えられていない' + (a.reason ? '（' + esc(a.reason) + '）' : '')) + '</span> '
				+ spec.count(a) + ' ／ 最後に届いた時刻 ' + esc(a.received_display) + '</p>';
			if (a.learning) {
				html += '<p class="vcc-hint">' + (a.learn_until_display ? spec.subject + 'を覚えている途中です（' + esc(a.learn_until_display) + ' まで）。それまでは' : 'まだ 1 度も数えられていません。数えられるようになってから、' + spec.subject + 'を覚え始めます。覚え終わるまでは') + '、' + spec.silent + 'を知らせません。</p>';
			}
			if (a.quiet) {
				html += '<p class="section-error">1 時間以上、届いていません。' + spec.quietNote + '</p>';
			}
			(a.gaps || []).forEach(function(g) { html += '<p class="section-error">' + esc(g) + '</p>'; });
			if (a.notices && a.notices.length > 0) {
				html += '<details class="stc-section" open><summary>この 24 時間に気づいたこと（' + a.notices.length + ' 件）</summary><ul>';
				a.notices.forEach(function(n) { html += '<li>' + esc(n) + '</li>'; });
				html += '</ul></details>';
			}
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
			(data.agents || []).forEach(function(a) { html += agentBlock(a, withServer); });
			box.innerHTML = html + spec.body(data, withServer, esc);
		}

		register(rendererName, {
			cardKey: spec.cardKey,
			fallbackId: spec.cardId,
			apiFallback: spec.api,
			screens: '*',
			render: function(el, data) {
				var agent = global.HD_AGENT_ID || '';
				el.innerHTML = '<div class="vcc-form"><label>見る範囲 <select class="stc-scope">'
					+ (agent ? '<option value="one">このサーバー</option>' : '')
					+ '<option value="all">すべてのサーバー</option></select></label></div>'
					+ '<div class="stc-list"></div>';
				var list = el.querySelector('.stc-list');
				renderList(list, data, !agent);
				el.querySelector('.stc-scope').addEventListener('change', function(ev) {
					var all = ev.target.value === 'all';
					list.innerHTML = '<p class="section-loading">読み込み中...</p>';
					get(all ? '' : agent)
						.then(function(d) { renderList(list, d, all); })
						.catch(function(err) { list.innerHTML = '<p class="section-error">読み込みに失敗しました: ' + esc(err.message) + '</p>'; });
				});
			}
		});
	}

	function autoLoadAll() {
		if (typeof loadSection !== 'function') {
			console.error('[CardRegistry] loadSection が未定義です（shared.js の読み込み順を確認してください）');
			return;
		}
		var screen = currentScreen();
		for (var i = 0; i < entries.length; i++) {
			var e = entries[i];
			if (!matchesScreen(e.screens, screen)) continue;
			var cardId = resolveCardId(e);
			if (!cardId && !e.sectionId) continue;
			var api = resolveApi(e, cardId);
			var contentId = e.sectionId || (cardId + '-content');
			var handler = e.wrap || e.render;
			loadSection(api, contentId, handler);
		}
	}

	function list() {
		// デバッグ用: 登録済みエントリを読み取り専用でコピーして返す
		return entries.slice();
	}

	function clear() {
		// テスト/ホットリロード用途
		entries.length = 0;
	}

	global.CardRegistry = {
		register: register,
		registerWatch: registerWatch,
		autoLoadAll: autoLoadAll,
		list: list,
		clear: clear
	};
})(window);
