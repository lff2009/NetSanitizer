'use strict';
'require view';
'require rpc';
'require poll';
'require ui';

var callStatus = rpc.declare({ object: 'netsanitizer', method: 'status' });
var callProbe = rpc.declare({
	object: 'netsanitizer', method: 'probe',
	params: [ 'url', 'client', 'referer', 'method', 'dest' ]
});
var callBypass = rpc.declare({
	object: 'netsanitizer', method: 'bypass',
	params: [ 'host' ]
});

var STAGES = [
	[ 'total', '请求总耗时' ],
	[ 'tls', 'TLS 握手' ],
	[ 'tls_wait', 'ClientHello 等待' ],
	[ 'upstream', '上游首字节' ],
	[ 'match', '规则匹配' ],
	[ 'body', '响应体读取' ],
	[ 'rewrite', '内容改写' ]
];

function txt(v) {
	if (v === null || v === undefined || v === '')
		return '—';
	return String(v);
}

function ms(v) {
	if (!v)
		return '—';
	return (Math.round(parseFloat(v) * 10) / 10) + ' ms';
}

function pct(a, b) {
	var n = (a || 0) + (b || 0);
	if (!n)
		return '—';
	return (Math.round((a || 0) * 1000 / n) / 10) + '%';
}

function tag(text, cls) {
	return E('span', { class: 'nsz-tag ' + (cls || '') }, text);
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
		return callStatus().catch(function() { return {}; });
	},

	render: function(st) {
		ensureTheme();
		var self = this;
		var resultBox = E('div', { id: 'diag-result', class: 'diag-box' },
			E('div', { class: 'diag-muted' }, _('输入一个 URL，查看它会被哪条规则、哪个阶段处理。')));
		var latencyBox = E('div', { id: 'diag-latency' });
		var traceBox = E('div', { id: 'diag-traces' });
		var recentBox = E('div', { id: 'diag-recent' });

		var urlInput = E('input', {
			id: 'diag-url', type: 'text', class: 'cbi-input-text',
			placeholder: 'https://www.bilibili.com/video/BV...',
			style: 'width:100%;box-sizing:border-box;'
		});
		var clientInput = E('input', {
			id: 'diag-client', type: 'text', class: 'cbi-input-text',
			placeholder: _('客户端 IP（可选，用于策略判定）'),
			style: 'width:180px;'
		});
		var runBtn = E('button', { class: 'btn cbi-button cbi-button-action' }, _('体检'));

		var paintStatus = function(s) {
			s = s || {};
			var lat = s.latency || {};
			var rows = STAGES.map(function(it) {
				var v = lat[it[0]] || {};
				return E('tr', {}, [
					E('td', {}, it[1]),
					E('td', {}, txt(v.count)),
					E('td', {}, ms(v.p50_ms)),
					E('td', {}, ms(v.p95_ms)),
					E('td', {}, ms(v.p99_ms)),
					E('td', {}, ms(v.avg_ms)),
					E('td', {}, ms(v.max_ms))
				]);
			});
			latencyBox.replaceChildren(
				E('div', { class: 'diag-head' }, _('分阶段延迟（本次启动累计）')),
				E('table', { class: 'diag-table' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, _('阶段')), E('th', {}, _('样本')),
						E('th', {}, 'p50'), E('th', {}, 'p95'), E('th', {}, 'p99'),
						E('th', {}, _('平均')), E('th', {}, _('最大'))
					])),
					E('tbody', {}, rows)
				]),
				E('div', { class: 'diag-muted' },
					_('决策缓存命中') + ' ' + txt(s.cache_hits) +
					' / ' + _('未命中') + ' ' + txt(s.cache_misses) +
					' / ' + _('命中率') + ' ' + pct(s.cache_hits, s.cache_misses) +
					' / ' + _('缓存条目') + ' ' + txt(s.cache_size)),
				E('div', { class: 'diag-muted' },
					_('HTTP/3 MITM') + ' ' + txt(s.h3_requests) + ' ' + _('请求') +
					' / ' + txt(s.h3_conns) + ' ' + _('连接') +
					' / ' + txt(s.h3_errors) + ' ' + _('错误') +
					' / ' + txt(s.h3_passthrough) + ' ' + _('直通') +
					' / ' + txt(s.h3_handshake_failed) + ' ' + _('握手失败')),
				E('div', { class: 'diag-muted' },
					_('最近 H3 SNI') + ' ' + txt(s.h3_last_sni || '—') +
					(s.h3_last_reason ? ' (' + txt(s.h3_last_reason) + ')' : ''))
			);

			var traces = s.traces || [];
			var trows = traces.map(function(t) {
				return E('tr', {}, [
					E('td', {}, txt(t.time)),
					E('td', {}, txt(t.client)),
					E('td', {}, txt(t.proto || 'HTTP/2')),
					E('td', { title: t.url || '' }, txt(t.host)),
					E('td', {}, txt(t.action)),
					E('td', { title: t.rule || '' }, txt(t.rule)),
					E('td', {}, ms(t.total_ms)),
					E('td', {}, ms(t.match_ms)),
					E('td', {}, t.cache_hit ? _('命中') : '—')
				]);
			});
			traceBox.replaceChildren(
				E('div', { class: 'diag-head' }, _('最近请求（最多 30 条）')),
				trows.length ? E('table', { class: 'diag-table' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, _('时间')), E('th', {}, _('客户端')), E('th', {}, _('协议')), E('th', {}, _('域名')),
						E('th', {}, _('动作')), E('th', {}, _('规则')), E('th', {}, _('总耗时')),
						E('th', {}, _('匹配')), E('th', {}, _('缓存'))
					])),
					E('tbody', {}, trows)
				]) : E('div', { class: 'diag-muted' }, _('暂无请求样本。'))
			);

			var recent = s.recent || [];
			var rrows = recent.map(function(h) {
				return E('tr', {}, [
					E('td', {}, txt(h.time)),
					E('td', {}, txt(h.client)),
					E('td', { title: h.url || '' }, txt(h.host)),
					E('td', { title: h.rule || '' }, txt(h.rule)),
					E('td', {}, h.kind),
					E('td', {}, E('button', {
						class: 'btn cbi-button cbi-button-small',
						click: function() { self.bypass(h.host); }
					}, _('直通该域名')))
				]);
			});
			recentBox.replaceChildren(
				E('div', { class: 'diag-head' }, _('最近拦截')),
				rrows.length ? E('table', { class: 'diag-table' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, _('时间')), E('th', {}, _('客户端')), E('th', {}, _('域名')),
						E('th', {}, _('规则')), E('th', {}, _('类型')), E('th', {}, '')
					])),
					E('tbody', {}, rrows)
				]) : E('div', { class: 'diag-muted' }, _('暂无拦截记录。'))
			);
		};

		var showProbe = function(r) {
			if (!r || r.ok === false || r.ok === 0 || r.ok === '0') {
				resultBox.replaceChildren(
					E('div', { class: 'diag-head' }, _('体检失败')),
					E('div', { class: 'diag-error' }, txt(r && r.error))
				);
				return;
			}
			var cls = r.effective === 'block' ? 'nsz-tag-red' : 'nsz-tag-green';
			resultBox.replaceChildren(
				E('div', { class: 'diag-head' }, _('体检结果：') + txt(r.url)),
				E('div', { class: 'diag-kv' }, [
					E('span', {}, _('结论')), tag(txt(r.effective), cls),
					E('span', {}, _('策略')), E('b', {}, txt(r.policy_action) + ' · ' + txt(r.policy_reason)),
					E('span', {}, _('规则')), E('b', { title: r.rule || '' }, txt(r.rule)),
					E('span', {}, _('来源')), E('b', {}, txt(r.rule_source)),
					E('span', {}, _('摘要')), E('b', {}, txt(r.summary))
				]),
				(r.effective === 'block' && r.host) ? E('div', { class: 'diag-actions' },
					E('button', {
						class: 'btn cbi-button cbi-button-negative',
						click: function() { self.bypass(r.host); }
					}, _('把该域名加入直通名单'))
				) : ''
			);
		};

		var doProbe = function() {
			var url = (urlInput.value || '').trim();
			if (!url) {
				urlInput.focus();
				return;
			}
			runBtn.disabled = true;
			runBtn.textContent = _('体检中…');
			callProbe(url, (clientInput.value || '').trim(), '', 'GET', '').then(function(r) {
				showProbe(r);
			}).catch(function(e) {
				showProbe({ ok: false, error: String(e) });
			}).finally(function() {
				runBtn.disabled = false;
				runBtn.textContent = _('体检');
			});
		};
		runBtn.addEventListener('click', doProbe);
		urlInput.addEventListener('keydown', function(ev) {
			if (ev.key === 'Enter') doProbe();
		});

		poll.add(function() {
			return callStatus().then(function(s) { paintStatus(s); }).catch(function() {});
		}, 5);

		paintStatus(st);

		return E('div', { class: 'cbi-map diag-page nsz-ui' }, [
			E('style', {}, [
				'.diag-page{max-width:1100px}',
				'.diag-card{background:var(--background-color,#fff);border:1px solid rgba(127,127,127,.25);border-radius:10px;padding:14px 16px;margin:12px 0}',
				'.diag-head{font-weight:600;font-size:15px;margin-bottom:8px}',
				'.diag-muted{color:#888;font-size:12px;line-height:1.7}',
				'.diag-error{color:#c0392b}',
				'.diag-table{width:100%;border-collapse:collapse;font-size:12px}',
				'.diag-table th,.diag-table td{border-bottom:1px solid rgba(127,127,127,.15);padding:5px 6px;text-align:left;vertical-align:top}',
				'.diag-table th{font-weight:600;color:#666}',
				'.diag-table td{max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}',
				'.diag-kv{display:grid;grid-template-columns:72px 1fr;gap:6px 10px;font-size:13px}',
				'.diag-kv span{color:#777}',
				'.diag-actions{margin-top:10px}',
				'.nsz-tag{display:inline-block;padding:1px 7px;border-radius:10px;font-size:12px;background:#eee}',
				'.nsz-tag-red{background:#fdecea;color:#c0392b}',
				'.nsz-tag-green{background:#e8f6ee;color:#207a45}',
				'.diag-row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px}'
			].join('')),
			E('h2', {}, _('诊断中心')),
			E('p', { class: 'diag-muted' },
				_('用于回答“为什么这个网页被拦/为什么没过滤/为什么慢”。体检只读规则和策略，不会产生拦截，也不会改配置。')),
			E('div', { class: 'diag-card' }, [
				E('div', { class: 'diag-head' }, _('URL 体检')),
				E('div', { class: 'diag-row' }, [ urlInput, clientInput, runBtn ]),
				resultBox
			]),
			E('div', { class: 'diag-card' }, latencyBox),
			E('div', { class: 'diag-card' }, traceBox),
			E('div', { class: 'diag-card' }, recentBox)
		]);
	},

	bypass: function(host) {
		host = (host || '').trim();
		if (!host)
			return;
		if (!confirm(_('把 ') + host + _(' 加入直通名单？该域名将不再解密过滤，服务会重启一次。')))
			return;
		return callBypass(host).then(function(r) {
			if (r && (r.ok === true || r.ok === 1)) {
				ui.addNotification(null, E('p', {}, _('已加入直通名单：') + host), 'info');
			} else {
				ui.addNotification(null, E('p', {}, _('操作失败：') + txt(r && r.error)), 'error');
			}
		}).catch(function(e) {
			ui.addNotification(null, E('p', {}, _('操作失败：') + String(e)), 'error');
		});
	}
});
