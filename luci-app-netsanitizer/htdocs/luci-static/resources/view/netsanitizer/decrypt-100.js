'use strict';
'require view';
'require uci';
'require rpc';
'require ui';

var callListRead = rpc.declare({ object: 'netsanitizer', method: 'listread', params: [ 'target' ] });
var callListWrite = rpc.declare({ object: 'netsanitizer', method: 'listwrite', params: [ 'target', 'content' ] });
var callInit = rpc.declare({
	object: 'rc',
	method: 'init',
	params: [ 'name', 'action' ],
	expect: { result: false }
});

var BOOL_KEYS = [ 'strip_alt_svc', 'pinning_learn' ];
var VALUE_KEYS = [ 'decrypt_mode', 'ech_mode', 'quic_mode',
	'pinning_threshold', 'passthrough_ttl', 'leaf_ttl', 'cert_algo', 'cert_cache' ];

var CSS2 = `
.nsz2-page .nsz2-panel { background:#fff; border:1px solid #e6e9f0; border-radius:12px; padding:14px 16px; margin-bottom:14px; }
.nsz2-page .nsz2-panel-title { font-size:14px; font-weight:600; color:#1f2430; margin-bottom:4px; }
.nsz2-page .nsz2-hint { font-size:11.5px; color:#8b93a7; margin-bottom:8px; }
.nsz2-page .nsz2-grid { display:grid; grid-template-columns:1fr 1fr; gap:14px; }
.nsz2-page .nsz2-grid .nsz2-panel { margin-bottom:0; }
@media (max-width:900px) { .nsz2-page .nsz2-grid { grid-template-columns:1fr; } }
.nsz2-page .nsz2-sub { font-size:12px; color:#8b93a7; margin:0 0 14px; }
.nsz2-page .cbi-value { padding:6px 0; }
.nsz2-page .cbi-value-title { width:180px; }
.nsz2-page .nsz2-two { display:grid; grid-template-columns:1fr 1fr; gap:0 24px; }
@media (max-width:900px) { .nsz2-page .nsz2-two { grid-template-columns:1fr; } }
`;

function ensureCSS() {
	if (document.getElementById('nsz2-style'))
		return;
	document.head.appendChild(E('style', { id: 'nsz2-style' }, [ CSS2 ]));
}

function selectRow(label, key, current, options, description) {
	var sel = E('select', { class: 'cbi-input-select', id: 'opt-' + key },
		options.map(function(o) {
			return E('option', { value: o[0], selected: (current === o[0]) ? 'selected' : null }, o[1]);
		}));
	return E('div', { class: 'cbi-value' }, [
		E('label', { class: 'cbi-value-title', for: 'opt-' + key }, label),
		E('div', { class: 'cbi-value-field' }, [
			sel,
			description ? E('div', { class: 'cbi-value-description' }, description) : ''
		])
	]);
}

function flagRow(label, key, current, description) {
	var on = (current === '1' || current === 'true' || current === 'on');
	return E('div', { class: 'cbi-value' }, [
		E('label', { class: 'cbi-value-title', for: 'opt-' + key }, label),
		E('div', { class: 'cbi-value-field' }, [
			E('input', { type: 'checkbox', id: 'opt-' + key, checked: on ? 'checked' : null }),
			description ? E('div', { class: 'cbi-value-description' }, description) : ''
		])
	]);
}

function textRow(label, key, current, placeholder, description) {
	return E('div', { class: 'cbi-value' }, [
		E('label', { class: 'cbi-value-title', for: 'opt-' + key }, label),
		E('div', { class: 'cbi-value-field' }, [
			E('input', {
				type: 'text',
				class: 'cbi-input-text',
				id: 'opt-' + key,
				value: current || '',
				placeholder: placeholder || ''
			}),
			description ? E('div', { class: 'cbi-value-description' }, description) : ''
		])
	]);
}

function area(id, title, value, hint) {
	return E('div', { class: 'nsz2-panel' }, [
		E('div', { class: 'nsz2-panel-title' }, title),
		hint ? E('div', { class: 'nsz2-hint' }, hint) : '',
		E('textarea', {
			id: id,
			style: 'width:100%;height:260px;font-family:ui-monospace,Menlo,monospace;font-size:12px;padding:10px;box-sizing:border-box;border:1px solid #e2e6ef;border-radius:8px;resize:vertical;',
			spellcheck: 'false'
		}, value || '')
	]);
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
		ensureCSS();
		return Promise.all([
			uci.load('netsanitizer'),
			callListRead('passthrough').catch(function() { return { content: '' }; }),
			callListRead('decrypt').catch(function() { return { content: '' }; })
		]);
	},

	render: function(data) {
		ensureTheme();
		ensureCSS();
		var cur = function(k, d) {
			var v = uci.get('netsanitizer', 'main', k);
			return (v == null || v === '') ? d : v;
		};
		var pass = data[1] && data[1].content || '';
		var dec = data[2] && data[2].content || '';

		return E('div', { class: 'cbi-map nsz2-page nsz-ui' }, [
			E('h2', {}, _('解密策略')),
			E('p', { class: 'nsz2-sub' },
				_('这里只保留解密协议、证书固定与强制名单；DNS 接管、上游 HTTP/2/3、uTLS、证书嗅探、mTLS 和上游代理已统一放到“基本设置 → DNS / 上游”。')),

			E('div', { class: 'nsz2-panel' }, [
				E('div', { class: 'nsz2-panel-title' }, _('协议处置')),
				E('div', { class: 'nsz2-two' }, [
					selectRow(_('默认策略'), 'decrypt_mode', cur('decrypt_mode', 'smart'), [
						[ 'smart', _('智能（按规则命中域名解密）') ],
						[ 'all', _('全部解密') ],
						[ 'url-only', _('仅 URL 级过滤') ]
					], _('smart 只解密规则集里有域名锚点的广告/统计域名及 decrypt.list；普通站点直通，可能漏掉第一方页面里的通用路径规则。要过滤所有站点请选 all。')),
					selectRow(_('ECH 处置'), 'ech_mode', cur('ech_mode', 'dns-strip'), [
						[ 'dns-strip', _('DNS 清洗（推荐）') ],
						[ 'block', _('阻断 ECH 握手') ],
						[ 'passthrough', _('放行不解密') ]
					], _('ECH 无法被中间人解密，只能阻止协商或放行。')),
selectRow(_('QUIC 处置'), 'quic_mode', cur('quic_mode', 'block'), [
	[ 'block', _('阻断 UDP/443（回退 HTTP/2）') ],
	[ 'mitm', _('HTTP/3 MITM（终止并过滤）') ],
	[ 'sniff', _('旁路识别 SNI（只观察）') ],
	[ 'passthrough', _('放行') ]
], _('MITM 需要客户端信任 NetSanitizer CA；开启后 nft 把 UDP/443 转到本机 H3 端口，TCP 响应会宣告 h3。sniff 只旁路解析 QUIC Initial 的 SNI，不阻断 UDP/443，结果写入 /tmp/netsanitizer-flow/quic-sni.json（只观察，不参与拦截）。Go 暂不支持服务端 ECH 解密，遇到真实 ECH 的站点仍会回退 TCP。')),
]),
E('div', { class: 'nsz2-hint' }, _('DNS 接管模式、监听地址、快筛与缓存已统一放到“基本设置 → DNS”。'))
]),

E('div', { class: 'nsz2-panel' }, [
	E('div', { class: 'nsz2-panel-title' }, _('证书与兼容')),
	E('div', { class: 'nsz2-two' }, [
		flagRow(_('证书固定自动直通'), 'pinning_learn', cur('pinning_learn', '1'),
			_('同一域名连续握手失败达到阈值后，临时改为直通。')),
		textRow(_('失败阈值'), 'pinning_threshold', cur('pinning_threshold', '5'), '5',
			_('10 分钟窗口内的握手失败次数，越小越快自动直通、越不伤应用兼容性。')),
		textRow(_('学习直通有效期'), 'passthrough_ttl', cur('passthrough_ttl', '4h'), '4h',
			_('支持 4h、30m 这类 Go Duration 写法。')),
		textRow(_('叶证书有效期'), 'leaf_ttl', cur('leaf_ttl', '168h'), '168h',
			_('动态签发的站点证书有效期，默认 7 天。')),
		selectRow(_('叶证书密钥算法'), 'cert_algo', cur('cert_algo', 'auto'), [
			[ 'auto', _('自动（按客户端能力选择）') ],
			[ 'ecdsa', _('ECDSA（P-256，推荐）') ],
			[ 'rsa', _('RSA 2048（兼容旧客户端）') ]
		], _('auto 会按客户端 signature_algorithms 选择 ECDSA 或 RSA；根 CA 始终为 ECDSA P-384。切换后重启服务。')),
		textRow(_('叶证书缓存条数'), 'cert_cache', cur('cert_cache', '4096'), '4096',
			_('内存中缓存的动态叶证书数量，范围 16~65536；调大可减少重复签发，但占用更多内存。'))
	])
]),

			E('div', { class: 'nsz2-grid' }, [
				area('passthrough-list', _('强制直通域名'), pass,
					_('每行一个后缀。用于证书固定、mTLS、金融/政务站点。')),
				area('decrypt-list', _('强制解密域名'), dec,
					_('每行一个后缀。用于第一方域名下发广告、需要深度过滤的站点。'))
			]),

			E('div', { class: 'cbi-page-actions' }, [
				E('button', {
					class: 'btn cbi-button cbi-button-positive',
					click: ui.createHandlerFn(this, 'handleSave')
				}, _('保存并重启'))
			])
		]);
	},

	handleSave: function() {
		VALUE_KEYS.forEach(function(k) {
			var el = document.getElementById('opt-' + k);
			// 数值/时长留空表示沿用默认值。
			if (el && (el.value !== '' || k === 'client_certs'))
				uci.set('netsanitizer', 'main', k, el.value);
		});
		BOOL_KEYS.forEach(function(k) {
			var el = document.getElementById('opt-' + k);
			if (el)
				uci.set('netsanitizer', 'main', k, el.checked ? '1' : '0');
		});

		var pass = document.getElementById('passthrough-list').value;
		var dec = document.getElementById('decrypt-list').value;

		return uci.save()
			.then(function() {
				return callListWrite('passthrough', pass);
			})
			.then(function() {
				return callListWrite('decrypt', dec);
			})
			.then(function() {
				return callInit('netsanitizer', 'restart').catch(function() { return; });
			})
			.then(function() {
				ui.addNotification(null, E('p', {}, _('已保存，NetSanitizer 正在重启。')), 'info');
			})
			.catch(function(err) {
				ui.addNotification(null, E('p', {}, _('保存失败：') + err), 'error');
			});
	}
});
