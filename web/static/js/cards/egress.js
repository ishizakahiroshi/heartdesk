// heartdesk カード: 外へ出た通信 (sec-egress)
// 依存: card_runtime.js の CardRegistry.registerWatch、shared.css の stc-*（変化のカードと同じ表）
//
// 端末が外へ出した通信の、覚えた相手を、初めて見た時刻の新しい順に出す。上には、端末ごとの様子
// （覚えている途中か・抜けが無いか・この 24 時間に気づいたこと）を出す。

(function() {
	'use strict';

	function addressCell(p, esc) {
		var html = esc(p.address);
		if (p.inside) html += '<br><small>家や会社の網の中</small>';
		else if (p.peer) html += '<br><small>' + esc(p.peer) + ' をまとめて覚えています</small>';
		return html;
	}

	CardRegistry.registerWatch('Egress', {
		cardKey:   'EGRESS',
		cardId:    'sec-egress',
		api:       'egress_peers',
		count:     function(a) { return '覚えている相手 ' + Number(a.peers || 0) + ' 組'; },
		subject:   '相手',
		silent:    '初めての相手',
		quietNote: 'その間に通信が無かったという意味ではありません。',
		body: function(data, withServer, esc) {
			var rows = data.peers || [];
			if (rows.length === 0) {
				return '<p class="empty">外へ出た通信の記録はまだありません（外へ出た通信を数えて送る端末だけが対象です）</p>';
			}
			var html = '<div class="vsh-table-wrap"><table class="vsh-table stc-table"><thead><tr>'
				+ (withServer ? '<th>サーバー</th>' : '')
				+ '<th>相手</th><th>番号</th><th>利用者</th><th>プログラム</th><th>初めて見た時刻</th><th>最後に見た時刻</th><th>1 時間の最大</th></tr></thead><tbody>';
			rows.forEach(function(p) {
				html += '<tr>' + (withServer ? '<td>' + esc(p.agent_label) + '</td>' : '')
					+ '<td>' + addressCell(p, esc) + '</td>'
					+ '<td class="vsh-name">' + esc(p.port) + '<br><small>' + esc(p.proto) + (p.port_word ? '<br>' + esc(p.port_word) : '') + '</small></td>'
					+ '<td>' + esc(p.user) + '</td><td>' + esc(p.program || '-') + '</td>'
					+ '<td>' + esc(p.first_display) + '</td><td>' + esc(p.last_display) + '</td>'
					+ '<td>' + esc(p.max_display || '-') + (p.span_display ? '<br><small>' + esc(p.span_display) + '</small>' : '') + '</td></tr>';
			});
			html += '</tbody></table></div>';
			if (data.limited) {
				html += '<p class="vcc-hint">初めて見た時刻の新しい ' + rows.length + ' 組だけを出しています（全部で ' + Number(data.total) + ' 組）。</p>';
			}
			return html;
		}
	});
})();
