// heartdesk カード: CVE で当たる台を調べる (vendor-cve-check)
// 依存: shared.js の escHtml / getAppBase、card_runtime.js の CardRegistry
//
// CVE 番号を入れると、各台がその脆弱性に当たるかを出す。判定は Monitor が Ubuntu 公式の
// データと各台のパッケージの一覧を突き合わせて行う。「分からない」を「当たらない」に見せない。

(function() {
	'use strict';

	var CARD_ID = 'vendor-cve-check';

	var esc = (typeof window !== "undefined" && window.escHtml) ? window.escHtml : function(s) { return String(s == null ? "" : s); };

	function base() {
		return typeof getAppBase === 'function' ? getAppBase() : '/monitor';
	}

	var STATUS = {
		vulnerable_no_fix:    { cls: 'vsh-down', text: '当たる・修正版なし' },
		fix_available:        { cls: 'vsh-down', text: '当たる・修正版あり（未導入）' },
		installed_not_active: { cls: 'vsh-warn', text: '修正版は入ったが再起動待ち' },
		fixed:                { cls: 'vsh-ok',   text: '直っている' },
		not_affected:         { cls: 'vsh-ok',   text: '当たらない' },
		unknown:              { cls: 'vsh-unk',  text: '分からない' }
	};

	var REASON = {
		no_entry_for_release:   'Ubuntu のデータに、この OS の版で当たるパッケージが載っていない（Ubuntu がまだ調べ終えていない CVE は載っていないことがある）',
		package_not_installed:  '当たるパッケージが入っていない',
		no_inventory:           'パッケージの一覧が届いていない',
		inventory_unreadable:   'パッケージの一覧の記録を読めなかった',
		inventory_invalid:      'パッケージの一覧の形が読めない',
		inventory_stale:        'パッケージの一覧が古い（2 時間より前）',
		os_unknown:             'OS の版が分からない',
		not_ubuntu:             'Ubuntu ではない',
		kernel_unknown:         '動いているカーネルが分からない',
		packages_incomplete:    'パッケージの一覧が欠けている',
		package_source_missing: '元のパッケージ名が届いていない（Agent の設定 inventory_package_sources）',
		version_unreadable:     '版を読めないパッケージがある',
		source_unreachable:     'Ubuntu のデータに届かなかった',
		source_invalid:         'Ubuntu のデータを読めなかった',
		source_not_found:       'Ubuntu のデータにこの CVE が無い（番号の誤りか、まだ載っていない）'
	};

	function statusCell(status) {
		var s = STATUS[status] || STATUS.unknown;
		// 色の札は「サーバー健全性」のカードと同じ物を使う。
		return '<span class="vsh-st ' + s.cls + '">' + esc(s.text) + '</span>';
	}

	function packagesCell(pkgs) {
		if (!pkgs || pkgs.length === 0) return '';
		return pkgs.map(function(p) {
			var s = STATUS[p.status] || STATUS.unknown;
			var line = esc(p.source) + (p.kernel ? '（動いているカーネル）' : '')
				+ ' ' + esc(p.installed)
				+ (p.fixed ? ' → 直った版 ' + esc(p.fixed) : ' → 直った版なし')
				+ (p.pro_only ? '（Ubuntu Pro のみ）' : '')
				+ ' : ' + esc(s.text);
			return '<div class="vcc-pkg">' + line + '</div>';
		}).join('');
	}

	function render(el, data) {
		if (!data) {
			el.innerHTML = '<p class="section-error">結果を読めませんでした</p>';
			return;
		}
		if (data.error === 'invalid_cve') {
			el.innerHTML = '<p class="section-error">CVE 番号の形ではありません（例: CVE-2024-6387）</p>';
			return;
		}
		if (data.error) {
			el.innerHTML = '<p class="section-error">' + esc(data.error) + '</p>';
			return;
		}
		var head = '<p class="vcc-source">' + esc(data.cve) + ' ／ データ元: '
			+ '<a href="' + esc(data.source_url) + '" target="_blank" rel="noopener noreferrer">Ubuntu（OSV）</a>';
		if (data.source_modified) head += ' ／ データの更新: ' + esc(data.source_modified);
		if (data.fetched_at) head += ' ／ 取得: ' + esc(data.fetched_at);
		head += '</p>';
		if (data.source_error) {
			head += '<p class="section-error">' + esc(REASON['source_' + data.source_error] || data.source_error)
				+ '。どの台も「分からない」としています。</p>';
		}
		var rows = data.rows || [];
		if (rows.length === 0) {
			el.innerHTML = head + '<p class="empty">対象エージェントがありません</p>';
			return;
		}
		var html = head + '<table class="vsh-table vcc-table"><thead><tr>'
			+ '<th>サーバー</th><th>判定</th><th>パッケージ</th><th>一覧の受け取り</th>'
			+ '</tr></thead><tbody>';
		rows.forEach(function(row) {
			var reason = row.reason ? '<br><small>' + esc(REASON[row.reason] || row.reason) + '</small>' : '';
			html += '<tr>'
				+ '<td>' + esc(row.label) + '</td>'
				+ '<td>' + statusCell(row.status) + reason + '</td>'
				+ '<td>' + packagesCell(row.packages) + '</td>'
				+ '<td>' + (row.inventory_at ? esc(row.inventory_at) : '<span class="vsh-na">-</span>') + '</td>'
				+ '</tr>';
		});
		html += '</tbody></table>';
		el.innerHTML = html;
	}

	function run(el, cve) {
		el.dataset.vccResult = '1';
		el.innerHTML = '<p class="section-loading">調べています...</p>';
		var url = base() + '/?api=vendor_cve_check&cve=' + encodeURIComponent(cve);
		fetch(url, { credentials: 'same-origin' })
			.then(function(r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
			.then(function(data) { render(el, data); })
			.catch(function(err) {
				el.innerHTML = '<p class="section-error">読み込みに失敗しました: ' + esc(err.message) + '</p>';
			});
	}

	function bind(el) {
		var form = document.getElementById('vendor-cve-check-form');
		var input = document.getElementById('vendor-cve-check-input');
		if (!form || !input || form.dataset.bound === '1') return;
		form.dataset.bound = '1';
		form.addEventListener('submit', function(ev) {
			ev.preventDefault();
			var cve = String(input.value || '').trim();
			if (cve) run(el, cve);
		});
	}

	CardRegistry.register('VendorCVECheck', {
		cardKey:    'VENDOR_CVE_CHECK',
		fallbackId: CARD_ID,
		apiFallback: 'vendor_cve_check',
		wrap: function(el) {
			// カードを開いたときの読み込み（番号なし）は、Monitor 側で番号の形の検査に止まり、
			// 外へは問い合わせない。結果は「調べる」を押したときだけ出す。
			bind(el);
			if (el.dataset.vccResult !== '1') {
				el.innerHTML = '<p class="vcc-hint">ニュースで見た CVE 番号を入れると、各台が当たるかを出します。</p>';
			}
		},
		screens: 'monitor'
	});
})();
