'use strict';
'require view';
'require rpc';
'require ui';

var callComponents = rpc.declare({ object: 'netsanitizer', method: 'components' });
var callRestart = rpc.declare({
	object: 'netsanitizer', method: 'component_restart', params: [ 'target' ]
});

var ROWS = [
	[ 'dns', 'Go 边缘 / DNS 快筛', '向 Go 边缘发 HUP，热重载规则，不中断监听' ],
	[ 'rust', 'Rust sidecar（规则/CSS/语义）', '结束 netsanitizer-engine，由 procd 重新拉起，约 5–10 秒' ],
	[ 'flow', '流量观察（flow）', '结束 netsanitizer-flow-rs，由 procd 重新拉起；只采集流快照，不拦截' ],
	[ 'dfi', 'DFI 深度流检测', '结束 netsanitizer-dfi（兼容 netsanitizer-dfi-rs），由 procd 重新拉起；恢复流分类与拦截联动约 5–10 秒' ],
	[ 'guard', 'TCP 阻断（guard）', '结束 netsanitizer-guard，由 procd 重新拉起并重建 nft 规则' ],
	[ 'media', '媒体旁路（media-tap）', '结束 netsanitizer-media-tap，由 procd 重新拉起；只影响视频采样，不影响拦截和网页' ],
	[ 'ips', 'IPS（公开 IP 情报）', '结束 netsanitizer-ips，由 procd 重新拉起；重新下载名单并重建 nft 表需数秒' ],
	[ 'yara', 'YARA-X（有界内容检测）', '结束 netsanitizer-yara，由 procd 重新拉起；重新编译规则约 1–3 秒' ]
];

function restart(target, label) {
	if (!confirm(_('确定单独重启「%s」？').format(label)))
		return;

	return callRestart(target).then(function(res) {
		if (res && res.ok) {
			ui.addNotification(null, E('p', {}, _('已下发重启：%s（PID %s）').format(target, res.pid || '—')), 'info');
			window.setTimeout(function() { location.reload(); }, 2500);
		}
		else {
			ui.addNotification(null, E('p', {}, _('重启失败：%s').format((res && res.error) || 'unknown')), 'error');
		}
	}).catch(function(e) {
		ui.addNotification(null, E('p', {}, _('请求失败：%s').format(e)), 'error');
	});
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
		return callComponents().catch(function() { return { components: {} }; });
	},

	render: function(res) {
		ensureTheme();
		var comps = (res && res.components) || {};
		var rows = ROWS.map(function(r) {
			var c = comps[r[0]] || {};
			return E('tr', { class: 'tr' }, [
				E('td', { class: 'td' }, E('strong', {}, _(r[1]))),
				E('td', { class: 'td' }, c.running
					? E('span', { class: 'ifacebadge active' }, [ E('span', {}, 'running'), ' ', E('span', {}, 'PID ' + (c.pid || '—')) ])
					: E('span', { class: 'ifacebadge' }, _('stopped'))),
				E('td', { class: 'td' }, _(r[2])),
				E('td', { class: 'td' }, E('button', {
					class: 'btn cbi-button cbi-button-action',
					click: function() { restart(r[0], r[1]); }
				}, _('单独重启')))
			]);
		});

		var tableRows = [
			E('tr', { class: 'tr' }, [
				E('th', { class: 'th' }, _('组件')),
				E('th', { class: 'th' }, _('状态')),
				E('th', { class: 'th' }, _('动作说明')),
				E('th', { class: 'th' }, _('操作'))
			])
		];
		rows.forEach(function(row) { tableRows.push(row); });

		return E('div', { class: 'cbi-map nsz-ui' }, [
			E('h2', {}, _('组件控制')),
			E('div', { class: 'cbi-map-descr' },
				_('Go 边缘统一接收 TLS/HTTP/H3，按请求类型分发给 DNS 快筛、Rust 规则/CSS/语义、DFI 与 guard。按组件独立重启，不重启整个 NetSanitizer；DNS 走 HUP 热重载，Rust sidecar 重启期间由 Go 内置引擎兜底。')),
			E('div', { class: 'cbi-section' }, [
				E('table', { class: 'table' }, tableRows),
				E('div', { style: 'margin-top:12px' },
					E('button', {
						class: 'btn cbi-button',
						click: function() { location.reload(); }
					}, _('刷新状态')))
			]),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, _('联动开关')),
				E('p', {}, _('DNS/Guard → TCP 重置：默认关闭。开启后由 /usr/bin/netsanitizer-intel-sync --apply 写入 inet netsanitizer_intel，仅对 br-lan、TCP 80/443、180 秒短时生效。')),
				E('p', {}, _('命令行：uci set netsanitizer.main.intel_enabled=1; uci commit netsanitizer; /usr/bin/netsanitizer-intel-sync --apply'))
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null
});
