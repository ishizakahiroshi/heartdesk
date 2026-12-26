// heartdesk カード: 家の網 (sec-lan-watch)
// 依存: card_runtime.js の CardRegistry.registerWatch、shared.css の stc-*（変化のカードと同じ表）
//
// 家の網につながっている 1 台のサーバーが数えた、ほかの機器の動きを出す。起きたことの新しい順と、
// 出来事のあった機器の一覧。何も起こしていない機器は、出てこない。

(function() {
	'use strict';

	CardRegistry.registerWatch('LanWatch', {
		cardKey: 'LAN_WATCH',
		cardId:  'sec-lan-watch',
		api:     'lan_watch',
		count: function(a) {
			return '台帳にある機器 ' + Number(a.listed || 0) + ' 台 ／ 出来事のあった、台帳に無い機器 ' + Number(a.unlisted || 0) + ' 台';
		},
		subject:    '機器',
		silent:     '台帳に無い機器',
		quietNote:  'その間に何も無かったという意味ではありません。',
		body: function(data, withServer, esc) {
			var server = withServer ? '<th>サーバー</th>' : '';
			function cell(row) { return withServer ? '<td>' + esc(row.agent_label) + '</td>' : ''; }
			var events = data.events || [], devices = data.devices || [];
			if (events.length === 0 && devices.length === 0) {
				return '<p class="empty">家の網で起きたことの記録はまだありません（家の網を見張っているサーバーだけが対象です）</p>';
			}
			var html = '<div class="vsh-table-wrap"><table class="vsh-table stc-table"><thead><tr>' + server + '<th>時刻</th><th>起きたこと</th></tr></thead><tbody>';
			events.forEach(function(e) {
				html += '<tr>' + cell(e) + '<td class="vsh-name">' + esc(e.ts_display) + '</td><td>' + esc(e.text) + '</td></tr>';
			});
			html += '</tbody></table></div>';
			if (data.cut) {
				html += '<p class="vcc-hint">記録が多いので、新しい分だけを調べました。もっと前の分は、ここに出ていないことがあります。</p>';
			}
			html += '<details class="stc-section"><summary>出来事のあった機器（' + Number(data.devices_total || 0) + ' 台）</summary>'
				+ '<div class="vsh-table-wrap"><table class="vsh-table stc-table"><thead><tr>' + server
				+ '<th>機器</th><th>種類</th><th>初めて出来事があった日</th><th>調べて回る動き</th><th>使っていない入り口</th></tr></thead><tbody>';
			devices.forEach(function(d) {
				html += '<tr>' + cell(d) + '<td class="vsh-name">' + esc(d.device) + '</td><td>' + esc(d.kind) + '</td><td>' + esc(d.first) + '</td>'
					+ '<td>' + Number(d.sweeps || 0) + ' 回</td><td>' + Number(d.knocks || 0) + ' 回</td></tr>';
			});
			html += '</tbody></table></div></details>';
			if (devices.length < Number(data.devices_total || 0)) {
				html += '<p class="vcc-hint">機器は ' + devices.length + ' 台だけを出しています。</p>';
			}
			return html;
		}
	});
})();
