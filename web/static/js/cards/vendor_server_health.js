// heartdesk カード: サーバー健全性 (vendor-server-health)
// 全部のサーバーの守りの状態（最後の報告・直しの残り・主な部品の版・証明書・攻撃・バックアップ）を
// 1 行 1 台で並べる。各マスは「大丈夫・手を打つ物がある・分からない・届いていない」のどれか。
// 取れていない・古い値を「なし」「0 件」に見せないことがいちばん大事な所。
// 依存: shared.js の escHtml / getAppBase、card_runtime.js の CardRegistry

(function() {
	'use strict';

	var CARD_ID = 'vendor-server-health';

	// ローカル esc は廃止し正準 escHtml に統一。
	var esc = (typeof window !== "undefined" && window.escHtml) ? window.escHtml : function(s) { return String(s == null ? "" : s); };

	function base() {
		return typeof getAppBase === 'function' ? getAppBase() : '/monitor';
	}

	// ローカル doFetch を撤去し共通 loadJsonCard に統一。
	function load(el) {
		window.loadJsonCard(el, 'vendor_server_health', render, { includeAgent: false });
	}

	// 状態の順位（行の並べ替えとまとめの帯に使う）
	var RANK = { down: 3, warn: 2, unk: 1, absent: 0, ok: 0 };

	// cell は 1 マス分: st（ok / warn / down / unk / absent）・text・note（小さい補足）
	function cell(st, text, note) {
		return { st: st, text: text, note: note || '' };
	}

	function cellHtml(c) {
		return '<span class="vsh-st vsh-' + c.st + '">' + esc(c.text)
			+ (c.note ? '<small>' + esc(c.note) + '</small>' : '') + '</span>';
	}

	function ago(minutes) {
		if (minutes < 60) return Math.max(0, minutes) + ' 分前';
		if (minutes < 48 * 60) return Math.floor(minutes / 60) + ' 時間前';
		return Math.floor(minutes / (24 * 60)) + ' 日前';
	}

	// "2006-01-02 15:04:05" を "12/18 01:48" にする
	function shortTime(s) {
		var m = /^\d{4}-(\d{2})-(\d{2}) (\d{2}):(\d{2})/.exec(s || '');
		return m ? (Number(m[1]) + '/' + Number(m[2]) + ' ' + m[3] + ':' + m[4]) : (s || '');
	}

	var ORIGIN = { sury: 'sury', ubuntu: 'Ubuntu', other: 'その他' };

	function lastSeenCell(row) {
		if (!row.has_data) return cell('unk', '届いていない');
		if (row.report_stale) return cell('unk', ago(row.last_seen_minutes), '報告が古い');
		return cell('ok', ago(row.last_seen_minutes));
	}

	function updatesCell(row) {
		if (!row.has_updates_data) return cell('absent', '届いていない');
		if (row.update_list_failed) return cell('unk', '取れなかった', row.update_list_error);
		if (row.report_stale || row.update_list_stale) {
			return cell('unk', '分からない', row.update_list_last
				? '一覧が古い（' + shortTime(row.update_list_last) + '）'
				: '一覧を取り直していない');
		}
		var notes = [];
		var others = row.update_count - row.security_count;
		if (others > 0) notes.push('ほかの更新 ' + others + ' 件');
		if (row.kernel_outdated) notes.push('カーネルの更新あり');
		if (row.held_count > 0) notes.push('止めてある部品 ' + row.held_count);
		if (row.security_count > 0) return cell('warn', row.security_count + ' 件', notes.join('・'));
		return cell('ok', 'なし', notes.join('・'));
	}

	function runtimeText(rt) {
		return rt.name + ' ' + (rt.versions || []).join(' / ')
			+ (rt.origin ? '（' + (ORIGIN[rt.origin] || rt.origin) + '）' : '');
	}

	function runtimesCell(row) {
		switch (row.inventory_state) {
		case 'absent':
			return cell('absent', '届いていない');
		case 'invalid':
			return cell('unk', '読めない');
		}
		var list = row.runtimes || [];
		var php = list.filter(function(rt) { return rt.name === 'PHP'; })[0];
		var rest = list.filter(function(rt) { return rt.name !== 'PHP'; }).map(runtimeText).join('・');
		if (row.report_stale || row.inventory_state === 'stale') {
			return cell('unk', '分からない', '構成の報告が古い');
		}
		if (!php) {
			if (row.containers_unavailable) return cell('unk', 'PHP は見つからない', 'Docker の中は見ていない' + (rest ? '・' + rest : ''));
			return cell('ok', list.length ? list.map(runtimeText)[0] : '見つからない', rest && list.length > 1 ? list.slice(1).map(runtimeText).join('・') : '');
		}
		return cell('ok', runtimeText(php), rest);
	}

	function sslCell(row) {
		if (row.ssl_unavailable) return cell('absent', '届いていない');
		if (row.ssl_failed) return cell('unk', '分からない', '証明書を読めなかった');
		if (row.report_stale) return cell('unk', '分からない', '報告が古い');
		var st = row.ssl_days <= 7 ? 'down' : (row.ssl_days <= 30 ? 'warn' : 'ok');
		return cell(st, 'あと ' + row.ssl_days + ' 日', row.ssl_expiry);
	}

	function attackCell(row) {
		if (row.fail2ban_failed) return cell('unk', '分からない', '遮断の状態を取れなかった');
		if (!row.has_fail2ban) return cell('absent', '届いていない');
		if (row.report_stale) return cell('unk', '分からない', '報告が古い');
		return cell('ok', 'いま遮断中 ' + row.ban_active);
	}

	function backupCell(row) {
		switch (row.backup_state) {
		case 'absent':
			return cell('absent', '届いていない');
		case 'failed':
			return cell('unk', '分からない', 'バックアップの一覧を読めなかった');
		case 'empty':
			return cell('warn', 'ファイルが無い');
		case 'stale':
			return cell('warn', shortTime(row.backup_latest), '36 時間より前');
		}
		return cell('ok', shortTime(row.backup_latest));
	}

	function rowCells(row) {
		return [lastSeenCell(row), updatesCell(row), runtimesCell(row), sslCell(row), attackCell(row), backupCell(row)];
	}

	function rowRank(cells) {
		return cells.reduce(function(m, c) { return Math.max(m, RANK[c.st] || 0); }, 0);
	}

	function detailHtml(row) {
		var parts = [];
		parts.push('<div><b>最後の報告</b>' + esc(row.last_seen_at || '届いていない') + '</div>');
		var sec = row.security_list || [];
		var secBody;
		if (!row.has_updates_data) {
			secBody = '届いていない';
		} else if (row.update_list_failed || row.report_stale || row.update_list_stale) {
			secBody = '分からない（' + esc(updatesCell(row).note || '一覧を読めなかった') + '）';
		} else if (sec.length) {
			secBody = '<ul>' + sec.map(function(l) { return '<li>' + esc(l) + '</li>'; }).join('') + '</ul>';
		} else {
			secBody = 'なし';
		}
		parts.push('<div><b>セキュリティの更新</b>' + secBody
			+ (row.update_list_last ? '<small>一覧の最終取得 ' + esc(row.update_list_last) + '</small>' : '')
			+ (row.kernel_outdated ? '<small>カーネル ' + esc(row.kernel_current) + ' → ' + esc(row.kernel_latest) + '</small>' : '')
			+ (row.held_count > 0 ? '<small>止めてある部品: ' + esc((row.held_packages || []).join(', ')) + '</small>' : '')
			+ '</div>');
		var rts = row.runtimes || [];
		parts.push('<div><b>主な部品の版と入手先</b>'
			+ (rts.length && !row.report_stale && row.inventory_state !== 'stale'
				? '<ul>' + rts.map(function(rt) { return '<li>' + esc(runtimeText(rt)) + '</li>'; }).join('') + '</ul>' : esc(runtimesCell(row).text))
			+ '<small>入手先は部品の版の文字からの見立て</small>'
			+ (row.containers_unavailable ? '<small>Docker のコンテナを読めなかった（中の部品は見ていない）</small>' : '')
			+ '</div>');
		parts.push('<div><b>証明書</b>' + (row.ssl_unavailable || row.ssl_failed || row.report_stale ? esc(sslCell(row).text) : esc(row.ssl_expiry || '') + '（あと ' + esc(String(row.ssl_days)) + ' 日）') + '</div>');
		parts.push('<div><b>バックアップ</b>' + (row.backup_latest ? '最新のファイル ' + esc(row.backup_latest) : esc(backupCell(row).text)) + '</div>');
		return '<div class="vsh-detail">' + parts.join('') + '</div>';
	}

	function render(el, data) {
		var rows = data && data.rows ? data.rows : [];
		if (rows.length === 0) {
			el.innerHTML = '<p class="empty">対象エージェントがありません</p>';
			return;
		}

		var items = rows.map(function(row, i) {
			var cells = rowCells(row);
			return { row: row, cells: cells, rank: rowRank(cells), i: i };
		});
		// 手を打つ物がある行、分からない行を上に（同じ順位は元の並び）
		items.sort(function(a, b) { return (b.rank - a.rank) || (a.i - b.i); });

		var needAction = items.filter(function(it) { return it.rank >= RANK.warn; }).length;
		var unknown = items.filter(function(it) {
			return it.cells.some(function(c) { return c.st === 'unk'; });
		}).length;

		var html = '<div class="vsh-summary">'
			+ '<span class="vsh-st vsh-plain">サーバー ' + items.length + '</span>'
			+ '<span class="vsh-st vsh-warn">手を打つ物があるサーバー ' + needAction + '</span>'
			+ '<span class="vsh-st vsh-unk">分からない所があるサーバー ' + unknown + '</span>'
			+ '</div>';

		html += '<div class="vsh-table-wrap"><table class="vsh-table">'
			+ '<thead><tr>'
			+ '<th>サーバー</th>'
			+ '<th>最後に連絡が来た</th>'
			+ '<th>直しの残り</th>'
			+ '<th>PHP など（版・入手先）</th>'
			+ '<th>証明書の期限</th>'
			+ '<th>攻撃</th>'
			+ '<th>バックアップ</th>'
			+ '</tr></thead><tbody>';

		var monitorBase = base();
		items.forEach(function(it) {
			var row = it.row;
			var tenantLink = monitorBase + '/?agent=' + encodeURIComponent(row.agent_id);
			var detailId = 'vsh-detail-' + it.i;
			html += '<tr>'
				+ '<td class="vsh-name"><a href="' + esc(tenantLink) + '" class="vsh-agent-link">' + esc(row.label) + '</a>'
				+ '<button type="button" class="vsh-more" aria-expanded="false" aria-controls="' + detailId + '">理由</button></td>'
				+ it.cells.map(function(c) { return '<td>' + cellHtml(c) + '</td>'; }).join('')
				+ '</tr>'
				+ '<tr id="' + detailId + '" class="vsh-detail-row" hidden><td colspan="7">' + detailHtml(row) + '</td></tr>';
		});

		html += '</tbody></table></div>'
			+ '<div class="vsh-legend">'
			+ '<span class="vsh-st vsh-ok">大丈夫</span>'
			+ '<span class="vsh-st vsh-warn">手を打つ物がある</span>'
			+ '<span class="vsh-st vsh-down">急ぐ</span>'
			+ '<span class="vsh-st vsh-unk">分からない（取れていない・古い）</span>'
			+ '<span class="vsh-st vsh-absent">届いていない（集めていない設定か、まだ届いていない）</span>'
			+ '</div>';
		el.innerHTML = html;

		el.querySelectorAll('.vsh-more').forEach(function(btn) {
			btn.addEventListener('click', function() {
				var target = document.getElementById(btn.getAttribute('aria-controls'));
				if (!target) return;
				var open = target.hasAttribute('hidden');
				if (open) target.removeAttribute('hidden'); else target.setAttribute('hidden', '');
				btn.setAttribute('aria-expanded', open ? 'true' : 'false');
			});
		});
	}

	CardRegistry.register('VendorServerHealth', {
		cardKey:    'VENDOR_SERVER_HEALTH',
		fallbackId: CARD_ID,
		apiFallback: 'vendor_server_health',
		wrap: function(el, data) {
			if (data && data.rows) {
				render(el, data);
			} else {
				load(el);
			}
		},
		screens: 'monitor'
	});
})();
