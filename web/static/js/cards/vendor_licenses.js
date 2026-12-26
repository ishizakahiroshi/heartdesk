// heartdesk カード: ライセンス管理 (vendor-licenses)
// 依存: shared.js の escHtml / getAppBase / getCsrfToken、card_runtime.js の CardRegistry

(function() {
	'use strict';

	var CARD_ID  = 'vendor-licenses';
	var COUNT_ID = CARD_ID + '-count';

	// ローカル esc は廃止し正準 escHtml に統一。
	var esc = (typeof window !== 'undefined' && window.escHtml) ? window.escHtml : function(s) { return String(s == null ? '' : s); };

	function base() {
		return typeof getAppBase === 'function' ? getAppBase() : '/monitor';
	}

	function postAction(api, params, cb) {
		var body = new URLSearchParams(params).toString();
		fetch(base() + '/?api=' + api, {
			method: 'POST',
			headers: {
				'X-Requested-With': 'XMLHttpRequest',
				'Content-Type': 'application/x-www-form-urlencoded'
			},
			body: body
		})
			.then(function(r) { return r.json(); })
			.then(cb)
			.catch(function(e) { cb({ok: false, message: e.message}); });
	}

	// ローカル doFetch を撤去し共通 loadJsonCard に統一。
	function load(el) {
		window.loadJsonCard(el, 'vendor_licenses', render, { includeAgent: false });
	}

	function render(el, data) {
		if (data && data.error) {
			el.innerHTML = '<p class="section-error">' + esc(data.error) + '</p>';
			return;
		}
		var entries = (data && data.entries) || [];
		var countEl = document.getElementById(COUNT_ID);
		if (countEl) countEl.textContent = entries.length + ' 件';

		var activeTab = el._vlmTab || 'list';
		var html = buildTabs(activeTab) + '<div class="vlm-tab-body">';
		if (activeTab === 'list')   html += buildListTab(entries);
		if (activeTab === 'issue')  html += buildIssueTab(el._vlmIssueAgent || '');
		if (activeTab === 'revoke') html += buildRevokeTab(data || {}, el._vlmRevokeNotice || '');
		el._vlmIssueAgent = '';
		el._vlmRevokeNotice = '';
		html += '</div>';
		el.innerHTML = html;
		setupEvents(el, data, entries);
	}

	function buildTabs(active) {
		var tabs = [
			{id: 'list',   label: '一覧'},
			{id: 'issue',  label: '新規発行'},
			{id: 'revoke', label: '失効'}
		];
		var html = '<div class="vlm-tabs">';
		for (var i = 0; i < tabs.length; i++) {
			var t = tabs[i];
			html += '<button type="button" class="vlm-tab' + (active === t.id ? ' active' : '') + '" data-tab="' + t.id + '">' + t.label + '</button>';
		}
		return html + '</div>';
	}

	function buildListTab(entries) {
		if (!entries.length) return '<p class="empty">台帳エントリがありません</p>';
		var rows = '';
		for (var i = 0; i < entries.length; i++) {
			var e = entries[i];
			var cls = e.action === 'revoke' ? 'vdb-action-revoke' : (e.action === 'offline_issue' ? 'vlm-action-offline' : 'vdb-action-issue');
			rows += '<tr>'
				+ '<td class="mono">' + esc(e.ts) + '</td>'
				+ '<td><span class="' + cls + '">' + esc(e.action) + '</span></td>'
				+ '<td class="mono">' + esc(e.tenant_id) + '</td>'
				+ '<td class="mono">' + esc(e.agent_id) + '</td>'
				+ '<td class="mono">' + esc(e.key_prefix || '') + '</td>'
				+ '<td>' + esc(e.actor || '-') + '</td>'
				+ '<td>' + esc(e.reason || '') + '</td>'
				+ '</tr>';
		}
		return '<div class="table-scroll"><table class="log-table vlm-table">'
			+ '<thead><tr><th>日時</th><th>操作</th><th>テナント</th><th>Agent</th><th>キープレフィックス</th><th>操作者</th><th>備考</th></tr></thead>'
			+ '<tbody>' + rows + '</tbody>'
			+ '</table></div>';
	}

	function buildIssueTab(agentID) {
		return '<div class="vlm-form">'
			+ '<p class="vlm-note">失効中の Agent ID を発行すると、失効を解除し、次の報告からまた受け付けます。</p>'
			+ '<div class="vlm-form-row">'
			+ '<label>Agent ID</label>'
			+ '<input id="vlm-issue-agent" type="text" class="filter-input" placeholder="例: alpha-vps-host1" value="' + esc(agentID) + '">'
			+ '</div>'
			+ '<div class="vlm-form-actions">'
			+ '<button type="button" id="vlm-issue-btn" class="btn-primary btn-sm">発行</button>'
			+ '</div>'
			+ '<div id="vlm-issue-result"></div>'
			+ '</div>';
	}

	function buildRevokeTab(data, notice) {
		var agentList = data.revocable || [];
		var opts = '<option value="">Agent を選択...</option>';
		for (var j = 0; j < agentList.length; j++) {
			opts += '<option value="' + esc(agentList[j]) + '">' + esc(agentList[j]) + '</option>';
		}
		return '<div class="vlm-form">'
			+ '<p class="vlm-note">失効すると、この heartdesk は、その Agent からの報告（集約用の鍵で届くものも）を受け付けません。再起動しても続きます。見張りも止まり、「報告が止まっている」の警告はいつもどおり出ます。</p>'
			+ '<p class="vlm-note">押し間違えたときは、［新規発行］で同じ Agent ID を発行すると、次の報告からまた受け付けます。鍵が漏れたときは、発行する前に secrets.toml の [agent_keys] と [aggregator_agent_keys] の鍵と、サーバー側の鍵を新しい値に替えてください（ライセンスキーは同じ値になります）。</p>'
			+ '<div class="vlm-form-row">'
			+ '<label>Agent ID</label>'
			+ '<select id="vlm-revoke-agent" class="filter-select">' + opts + '</select>'
			+ '</div>'
			+ '<div class="vlm-form-row">'
			+ '<label>失効理由</label>'
			+ '<input id="vlm-revoke-reason" type="text" class="filter-input" placeholder="任意">'
			+ '</div>'
			+ '<div class="vlm-form-actions">'
			+ '<button type="button" id="vlm-revoke-btn" class="btn-secondary btn-sm vlm-btn-revoke">失効実行</button>'
			+ '</div>'
			+ '<div id="vlm-revoke-result">' + (notice ? '<p class="vlm-result-ok">' + esc(notice) + '</p>' : '') + '</div>'
			+ buildRevokedList(data.revoked || [])
			+ '</div>';
	}

	function buildRevokedList(revoked) {
		if (!revoked.length) return '<p class="empty">失効中の Agent はありません</p>';
		var rows = '';
		for (var i = 0; i < revoked.length; i++) {
			var a = revoked[i];
			rows += '<tr>'
				+ '<td class="mono">' + esc(a.agent_id) + '</td>'
				+ '<td class="mono">' + esc(a.revoked_at) + '</td>'
				+ '<td>' + esc(a.actor || '-') + '</td>'
				+ '<td>' + esc(a.reason || '') + '</td>'
				+ '<td><button type="button" class="btn-secondary btn-sm vlm-reissue" data-agent="' + esc(a.agent_id) + '">再発行して戻す</button></td>'
				+ '</tr>';
		}
		return '<div class="table-scroll"><table class="log-table vlm-table">'
			+ '<thead><tr><th>失効中の Agent</th><th>日時</th><th>操作者</th><th>理由</th><th></th></tr></thead>'
			+ '<tbody>' + rows + '</tbody>'
			+ '</table></div>';
	}

	function setupEvents(el, data, entries) {
		// タブ切替
		el.querySelectorAll('.vlm-tab').forEach(function(btn) {
			btn.addEventListener('click', function() {
				el._vlmTab = btn.dataset.tab;
				render(el, data);
			});
		});

		// 発行ボタン
		var issueBtn = el.querySelector('#vlm-issue-btn');
		if (issueBtn) {
			issueBtn.addEventListener('click', function() {
				var agentEl = el.querySelector('#vlm-issue-agent');
				var agentID = agentEl ? agentEl.value.trim() : '';
				if (!agentID) { showResult(el, '#vlm-issue-result', false, 'agent_id を入力してください'); return; }
				issueBtn.disabled = true;
				postAction('vendor_license_issue', {agent_id: agentID}, function(res) {
					issueBtn.disabled = false;
					if (res.ok) {
						showIssueKey(el, res);
						// リスト更新
						fetch(base() + '/?api=vendor_licenses')
							.then(function(r) { return r.json(); })
							.then(function(d) { data = d; entries = d.entries || []; });
					} else {
						showResult(el, '#vlm-issue-result', false, res.message || '発行に失敗しました');
					}
				});
			});
		}

		// 「再発行して戻す」は、Agent ID を入れた新規発行の欄を開く（発行は、そこで押すまで行わない）。
		el.querySelectorAll('.vlm-reissue').forEach(function(btn) {
			btn.addEventListener('click', function() {
				el._vlmTab = 'issue';
				el._vlmIssueAgent = btn.dataset.agent;
				render(el, data);
			});
		});

		// 失効ボタン
		var revokeBtn = el.querySelector('#vlm-revoke-btn');
		if (revokeBtn) {
			revokeBtn.addEventListener('click', function() {
				var agentEl  = el.querySelector('#vlm-revoke-agent');
				var reasonEl = el.querySelector('#vlm-revoke-reason');
				var agentID  = agentEl  ? agentEl.value.trim()  : '';
				var reason   = reasonEl ? reasonEl.value.trim() : '';
				if (!agentID) { showResult(el, '#vlm-revoke-result', false, 'Agent を選択してください'); return; }
				confirmRevoke(agentID).then(function(ok) {
					if (!ok) return;
					revokeBtn.disabled = true;
					postAction('vendor_license_revoke', {agent_id: agentID, reason: reason}, function(res) {
						revokeBtn.disabled = false;
						if (!res.ok) { showResult(el, '#vlm-revoke-result', false, res.message || '失効できませんでした'); return; }
						// 読み直しで消えないように、結果の文は読み直したあとの画面に出す。
						el._vlmRevokeNotice = res.message || '失効しました';
						load(el);
					});
				});
			});
		}
	}

	function confirmRevoke(agentID) {
		var msg = agentID + ' からの報告を、今から受け付けなくします。このサーバーの見張りも止まります。よろしいですか？（戻すときは、同じ Agent ID を発行し直します）';
		if (typeof window.confirmModal === 'function') return window.confirmModal(msg);
		return Promise.resolve(confirm(msg));
	}

	function showResult(el, selector, ok, msg) {
		var r = el.querySelector(selector);
		if (!r) return;
		r.innerHTML = '<p class="' + (ok ? 'vlm-result-ok' : 'section-error') + '">' + esc(msg) + '</p>';
	}

	function showIssueKey(el, res) {
		var r = el.querySelector('#vlm-issue-result');
		if (!r) return;
		r.innerHTML = '<div class="vlm-key-result">'
			+ (res.reinstated ? '<p class="vlm-result-ok">失効を解除しました。次の報告から受け付けます。</p>' : '')
			+ '<p class="vlm-key-once-notice">⚠️ このキーは一度だけ表示されます。必ずコピーしてください。</p>'
			+ '<div class="vlm-key-box"><code id="vlm-key-text">' + esc(res.license_key || '') + '</code></div>'
			+ '<button type="button" id="vlm-key-copy" class="btn-secondary btn-sm" style="margin-top:6px">クリップボードにコピー</button>'
			+ '</div>';
		var copyBtn = r.querySelector('#vlm-key-copy');
		if (copyBtn) {
			copyBtn.addEventListener('click', function() {
				var txt = res.license_key || '';
				if (navigator.clipboard) {
					navigator.clipboard.writeText(txt).then(function() { copyBtn.textContent = 'コピーしました'; });
				} else {
					var ta = document.createElement('textarea');
					ta.value = txt;
					document.body.appendChild(ta);
					ta.select();
					document.execCommand('copy');
					document.body.removeChild(ta);
					copyBtn.textContent = 'コピーしました';
				}
			});
		}
	}

	CardRegistry.register('VendorLicenses', {
		cardKey:    'VENDOR_LICENSES',
		fallbackId: CARD_ID,
		apiFallback: 'vendor_licenses',
		wrap: function(el, data) {
			if (data && data.entries) {
				render(el, data);
			} else {
				load(el);
			}
		},
		screens: 'monitor'
	});
})();
