'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require ui';

var callGuardStatus = rpc.declare({ object: 'netsanitizer', method: 'guardstatus' });
var callInit = rpc.declare({
	object: 'rc',
	method: 'init',
	params: [ 'name', 'action' ],
	expect: { result: false }
});

function actionBtn(self, actionName, label, css) {
	return E('button', {
		class: 'btn cbi-button ' + (css || ''),
		click: ui.createHandlerFn(self, function() {
			return callInit('netsanitizer-guard', actionName).then(function() {
				ui.addNotification(null, E('p', {}, _('已提交：') + label));
				setTimeout(function() { location.reload(); }, 1200);
			});
		})
	}, label);
}

function num(v) {
	if (v == null || v === '')
		return '—';
	return String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

function statusHtml(st) {
	st = st || {};
	var running = st.running === true || st.running === 1;
	var mode = st.mode || st.uci_mode || 'shadow';
	var badge = running
		? '<span style="display:inline-block;padding:2px 8px;border-radius:6px;background:#e8f7ee;color:#0f8a4d;font-weight:600">运行中</span>'
		: '<span style="display:inline-block;padding:2px 8px;border-radius:6px;background:#eef1f6;color:#6b7285;font-weight:600">未运行</span>';
	var enforce = st.enforce_active
		? '<span style="display:inline-block;margin-left:6px;padding:2px 8px;border-radius:6px;background:#e8f0fe;color:#1a56b0">enforce 已生效</span>'
		: '<span style="display:inline-block;margin-left:6px;padding:2px 8px;border-radius:6px;background:#fff7e6;color:#b45309">仅观察/未生效</span>';
	var lines = [
		'<div style="font-size:13px;line-height:1.9">' + badge + enforce + '</div>',
		'<div style="font-size:12px;color:#6b7285;line-height:1.9">' +
			'模式 <b>' + mode + '</b>　运行 ' + num(st.uptime_s) + ' 秒　' +
			'ClientHello ' + num(st.sni_found) + ' / ' + num(st.client_hellos) + '　' +
			'命中排队 ' + num(st.enforced_queued) + '　写入 ' + num(st.enforced_applied) +
		'</div>',
		'<div style="font-size:12px;color:#6b7285;line-height:1.9">' +
			'would_block ' + num(st.would_block) + '　nft 错误 ' + num(st.nft_errors) +
			'　flow ' + num(st.flows) + '　解析错误 ' + num(st.parse_errors) +
		'</div>'
	];
	if (st.nft_errors)
		lines.push('<div style="font-size:12px;color:#c0392b">nft 写入失败后 guard 已退回 shadow；修复表和权限后重启服务。</div>');
	return lines.join('');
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
	handleSaveApply: function(ev, mode) {
		return this.super('handleSaveApply', [ev, mode]).then(function() {
			return callInit('netsanitizer-guard', 'restart').catch(function() { return; });
		}).then(function() {
			ui.addNotification(null, E('p', {}, _('配置已保存，guard 已重启。')), 'info');
			setTimeout(function() { location.reload(); }, 1200);
		});
	},

	load: function() {
		return Promise.all([
			uci.load('netsanitizer_guard'),
			callGuardStatus().catch(function() { return {}; })
		]);
	},

	render: function(data) {
		ensureTheme();
		var self = this;
		var st = data[1] || {};
		var m, s, o;

		m = new form.Map('netsanitizer_guard', _('TCP 阻断'),
			_('用 TLS SNI 判定广告域名，把命中的单条连接五元组写入 nftables，在 TCP 层 RST/超时，不做 MITM 解密。保存并应用后 procd 自动重启 guard。'));

		s = m.section(form.NamedSection, 'main', 'main');
		s.anonymous = true;

		o = s.option(form.DummyValue, '_guard_status', _('当前状态'));
		o.rawhtml = true;
		o.default = statusHtml(st);

		o = s.option(form.Flag, 'enabled', _('启用 TCP 阻断'));
		o.default = '0';
		o.rmempty = false;
		o.description = _('关闭后进程退出，并立即删除 inet netsanitizer_guard 表；已排队的五元组不会继续阻断。');

		o = s.option(form.ListValue, 'mode', _('模式'));
		o.value('shadow', _('shadow（只记录 would_block）'));
		o.value('enforce', _('enforce（写入 nft 并 RST）'));
		o.default = 'shadow';
		o.description = _('enforce 需要先有 nft 表和集合；启动时 init 会自动装载表，失败则不启动 guard。建议先用 shadow 观察误报。');

		o = s.option(form.Value, 'iface', _('抓包接口'));
		o.default = 'br-lan';
		o.placeholder = 'br-lan';
		o.description = _('一般填 LAN 网桥；只抓 IPv4 TCP 80/443。');

		o = s.option(form.Value, 'nft_timeout', _('阻断超时（秒）'));
		o.datatype = 'range(1,300)';
		o.default = '15';
		o.description = _('单个五元组在 nft 集合中的存活时间；重复命中会刷新。');

		o = s.option(form.Value, 'rules_dir', _('规则目录'));
		o.default = '/etc/netsanitizer/rules.d';
		o.description = _('启动时由 netsanitizer-guard export 重新生成域名 feed。');

		o = s.option(form.Value, 'feed', _('域名 feed'));
		o.default = '/tmp/netsanitizer-guard/domains.txt';

		o = s.option(form.Value, 'log', _('命中日志'));
		o.default = '/tmp/netsanitizer-guard/guard.jsonl';

		o = s.option(form.Value, 'status', _('状态文件'));
		o.default = '/tmp/netsanitizer-guard/status.json';

		o = s.option(form.Value, 'nft_table', _('nft 表名'));
		o.default = 'netsanitizer_guard';
		o.datatype = 'string';
		o.description = _('只允许字母、数字和下划线；必须与 netsanitizer-guard.nft 一致。');

		o = s.option(form.Value, 'nft_set', _('nft 集合名'));
		o.default = 'block_flow';
		o.datatype = 'string';

		return m.render().then(function(node) {
			node.classList.add('nsz-ui');
			return E('div', {}, [
				node,
				E('div', { class: 'cbi-section' }, [
					E('h3', {}, _('服务控制')),
					E('p', { class: 'cbi-value-description' },
						_('“停止”会同时删除 nft 表，已排队的五元组立即失效，可作为一键 kill switch。修改上方配置后，请先“保存并应用”，再点“重启”。')),
					E('div', {}, [
						actionBtn(self, 'start', _('启动'), 'cbi-button-positive'),
						' ',
						actionBtn(self, 'stop', _('停止 / 解除阻断'), 'cbi-button-negative'),
						' ',
						actionBtn(self, 'restart', _('重启'), '')
					])
				])
			]);
		});
	}
});
