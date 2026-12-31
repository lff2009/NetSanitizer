'use strict';
'require view';
'require rpc';
'require poll';

var callStatus = rpc.declare({ object: 'netsanitizer', method: 'status' });
var callLogs = rpc.declare({ object: 'netsanitizer', method: 'logs', params: [ 'lines', 'filter' ] });

function semRow(h) {
	var action = h.action === 'shadow' ? _('影子') : (h.action === 'drop' ? _('删除') : (h.action || '—'));
		return E('tr', {}, [
			E('td', {}, h.time || '—'),
			E('td', {}, h.host || '—'),
			E('td', { title: h.path || '' }, h.path || '—'),
			E('td', {}, h.score != null ? Number(h.score).toFixed(2) : '—'),
			E('td', {}, action),
			E('td', {}, h.engine || '—'),
			E('td', { title: (h.reasons || []).join(',') }, (h.reasons || []).join(',') || '—')
		]);
}

function semSummary(st) {
	return _('语义') + ': JSON ' + (st.semantic_json || 0) +
		' / ' + _('候选') + ' ' + (st.semantic_candidates || 0) +
		' / ' + _('影子') + ' ' + (st.semantic_shadow || 0) +
		' / ' + _('强规则') + ' ' + (st.semantic_strong || 0) +
		' / ' + _('删除') + ' ' + (st.semantic_dropped || 0) +
		' / ' + _('跳过') + ' ' + (st.semantic_skipped || 0);
}

function semTableBody(st) {
	var rows = st.semantic_recent || [];
	if (!rows.length)
		return [E('tr', {}, [E('td', { colspan: '7' }, _('暂无候选；影子模式下只有评分达到阈值才会记录。'))])];
	return rows.map(semRow);
}

function ensureTheme() {
	if (document.getElementById('nsz-theme-css'))
		return;
	document.head.appendChild(E('link', {
		id: 'nsz-theme-css',
		rel: 'stylesheet',
		href: '/luci-static/resources/view/netsanitizer/theme.css'
	}));
}
document.head.appendChild(E('link', { rel: 'stylesheet', href: '/luci-static/resources/netsanitizer/nav.css?v=20261219b' }));

return view.extend({
	load: function() {
		return Promise.all([
			callStatus().catch(function() { return {}; }),
			callLogs(400, '').catch(function() { return { log: '' }; })
		]);
	},

	render: function(data) {
		ensureTheme();
		var st = data[0] || {};
		var log = data[1] && data[1].log || '';
		var area = E('textarea', {
			id: 'netsanitizer-log',
			style: 'width:100%;height:360px;font-family:monospace;font-size:12px;padding:8px;box-sizing:border-box;',
			readonly: 'readonly',
			spellcheck: 'false'
		}, log);
		var semBody = E('tbody', {}, semTableBody(st));
		var semSum = E('p', { id: 'netsanitizer-sem-summary', class: 'cbi-value-description' }, semSummary(st));
		// 日志噪声（ALLOW/FAIL/YARA）一分钟就能把 200 行窗口刷满，净化记录会被
		// 挤出可视范围，看起来像“没有删除动作”。这里给服务端过滤开关。
		var curFilter = '';

		var refresh = function() {
			return Promise.all([
				callStatus().catch(function() { return {}; }),
				callLogs(400, curFilter).catch(function() { return { log: '' }; })
			]).then(function(d) {
				var s = d[0] || {};
				var text = (d[1] && d[1].log) || '';
				area.value = text;
				area.scrollTop = area.scrollHeight;
				var sum = document.getElementById('netsanitizer-log-summary');
				if (sum) {
					sum.textContent = _('解密') + ' ' + (s.decrypt || 0) +
						' / ' + _('直通') + ' ' + (s.passthrough || 0) +
						' / ' + _('阻断') + ' ' + (s.block || 0) +
						' / ' + _('失败') + ' ' + (s.tls_failures || 0) +
						' / ' + _('客户端取消') + ' ' + (s.client_aborts || 0) +
						' / ' + _('学习直通') + ' ' + (s.learned || 0);
				}
				semSum.textContent = semSummary(s);
				semBody.replaceChildren.apply(semBody, semTableBody(s));
			});
		};

		var filterSel = E('select', {
			class: 'cbi-input-select',
			style: 'min-width:170px;margin-left:8px;',
			change: function() {
				curFilter = this.value || '';
				refresh();
			}
		}, [
			E('option', { value: '' }, _('全部日志')),
			E('option', { value: 'clean' }, _('只看净化/删除')),
			E('option', { value: 'block' }, _('只看拦截'))
		]);

		poll.add(refresh, 5);

		return E('div', { class: 'cbi-map nsz-ui' }, [
			E('h2', {}, _('日志与诊断')),
			E('div', { class: 'cbi-map-descr' },
				_('实时查看边缘日志、最近语义候选与运行计数；日志只读，不会修改规则或拦截状态。')),
			E('div', { class: 'nsz-log-stats' }, [
				E('p', { id: 'netsanitizer-log-summary', class: 'cbi-value-description' },
					_('解密') + ' ' + (st.decrypt || 0) +
					' / ' + _('直通') + ' ' + (st.passthrough || 0) +
					' / ' + _('阻断') + ' ' + (st.block || 0) +
					' / ' + _('失败') + ' ' + (st.tls_failures || 0) +
					' / ' + _('客户端取消') + ' ' + (st.client_aborts || 0) +
					' / ' + _('学习直通') + ' ' + (st.learned || 0)),
				semSum,
				E('p', { class: 'cbi-value-description' },
					_('TLS 失败持续增加通常意味着证书固定、mTLS 或客户端未信任 CA。可到“解密策略”把域名加入直通列表。'))
			]),
			E('h3', {}, _('语义候选（最近）')),
			E('div', { class: 'cbi-section', style: 'overflow-x:auto;' }, [
				E('table', { class: 'table', style: 'width:100%;font-size:12px;' }, [
					E('thead', {}, [E('tr', {}, [
						E('th', {}, _('时间')),
						E('th', {}, _('主机')),
						E('th', {}, _('路径')),
						E('th', {}, _('分数')),
						E('th', {}, _('动作')),
						E('th', {}, _('引擎')),
						E('th', {}, _('原因'))
					])]),
					semBody
				])
			]),
			E('div', { class: 'cbi-section' }, [
				E('div', { style: 'margin-bottom:8px;' }, [
					E('strong', {}, _('运行日志')),
					E('span', { class: 'cbi-value-description', style: 'margin-left:8px;' },
						_('噪声大时选“只看净化/删除”，可直接看到 HTML-CLEAN / SEMANTIC / HIDE 记录')),
					filterSel
				]),
				area
			])
		]);
	}
});
