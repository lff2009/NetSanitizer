'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require ui';

var callInit = rpc.declare({
	object: 'rc',
	method: 'init',
	params: [ 'name', 'action' ],
	expect: { result: false }
});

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
			return callInit('netsanitizer', 'restart').catch(function() { return; });
		}).then(function() {
			ui.addNotification(null, E('p', {}, _('页面引擎配置已保存，NetSanitizer 已重启。')), 'info');
			setTimeout(function() { location.reload(); }, 1200);
		});
	},

	load: function() {
		return uci.load('netsanitizer');
	},

	render: function() {
		ensureTheme();
		/* 所有选项都保留，防止 depends 隐藏时保存丢值 */
		form.Value.prototype.isActive = function() { return true; };
		form.Flag.prototype.isActive = function() { return true; };
		form.ListValue.prototype.isActive = function() { return true; };

		var m, s, o;
		m = new form.Map('netsanitizer', _('页面引擎'),
			_('页面端反拦截、交互行为观察与潜在特征影子模型。默认 shadow，只统计不改变放行/阻断。'));

		s = m.section(form.NamedSection, 'main', 'main');
		s.anonymous = true;

		o = s.option(form.Flag, 'anti_adblock', _('启用动态反拦截引擎'));
		o.default = '1';
		o.retain = true;
		o.description = _('注入统一页面代理，识别 aclib、ferocitycandour、blockadblock 等动态 loader，并统计 about:blank iframe。');

		o = s.option(form.ListValue, 'anti_mode', _('反拦截模式'));
		o.value('shadow', _('shadow（只观察）'));
		o.value('enforce', _('enforce（命中明确 loader 时返回 surrogate）'));
		o.default = 'shadow';
		o.retain = true;
		o.description = _('enforce 只对明确的 loader 路径返回惰性 JS，不会整域阻断；出现页面破损先切回 shadow。');

		o = s.option(form.Flag, 'behavior_guard', _('启用交互行为观察'));
		o.default = '1';
		o.retain = true;
		o.description = _('统计 DOM 突变、遮挡层几何、点击后/停留后广告节点和空正文页面；只上报聚合计数，不上报页面文本、选择器或用户标识。遮挡层只记录面积比例和 z-index。');

		o = s.option(form.Flag, 'page_auto_enforce', _('影子模式达阈值自动转 enforce'));
		o.default = '1';
		o.retain = true;
		o.description = _('按站点累计 anti/behavior/latent 风险分；达到阈值且至少 3 条混合证据后，只对该站点启用 surrogate 替换和页面 enforce，不影响 URL/DFI 的全局放行。页面破损会扣分并抑制升级。');

		o = s.option(form.Value, 'page_enforce_score', _('自动升级风险分阈值'));
		o.datatype = 'range(3,20)';
		o.default = '6';
		o.retain = true;
		o.description = _('建议 6：约等于 2 次 anti 加 1 次反拦截遮挡，或 3 次明确 loader；阈值越低越激进。');

		o = s.option(form.Value, 'page_enforce_window', _('风险证据窗口（秒）'));
		o.datatype = 'range(60,3600)';
		o.default = '600';
		o.retain = true;
		o.description = _('窗口外的旧证据自动衰减；enforce 有效期固定 30 分钟，避免一次性异常永久生效。');

		o = s.option(form.Value, 'page_event_log', _('页面事件日志'));
		o.default = '/tmp/netsanitizer-page-events.jsonl';
		o.retain = true;
		o.description = _('AutoFR 候选器的输入；8MB 自动滚动为 .1。');

		o = s.option(form.Flag, 'latent', _('启用潜在特征影子模型'));
		o.default = '1';
		o.retain = true;
		o.description = _('AdVersa 类 URL/HTML 哈希特征只做影子打分，不改变 URL/DFI 决策；模型缺失时使用内置保守启发式。');

		o = s.option(form.ListValue, 'latent_mode', _('潜在特征模式'));
		o.value('shadow', _('shadow（只记录）'));
		o.default = 'shadow';
		o.retain = true;

		o = s.option(form.Value, 'latent_model', _('潜在特征模型文件'));
		o.default = '/etc/netsanitizer/latent.model.json';
		o.retain = true;
		o.description = _('离线训练的 dim/weights JSON；缺失时退回启发式。当前不提供自动在线训练。');

		o = s.option(form.Value, 'latent_threshold', _('潜在特征阈值'));
		o.datatype = 'range(0.1,0.99)';
		o.default = '0.72';
		o.retain = true;

		return m.render().then(function(node) {
			node.classList.add('nsz-ui');
			return node;
		});
	}
});
