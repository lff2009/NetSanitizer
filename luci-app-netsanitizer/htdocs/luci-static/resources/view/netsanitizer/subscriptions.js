'use strict';
'require view';
'require rpc';
'require ui';
'require uci';

var callSubUpdate = rpc.declare({ object: 'netsanitizer', method: 'subupdate', params: [ 'name' ] });
var callSubResult = rpc.declare({ object: 'netsanitizer', method: 'subresult', params: [ 'name' ] });
var callSubStats = rpc.declare({ object: 'netsanitizer', method: 'substats' });
var callRulesPack = rpc.declare({ object: 'netsanitizer', method: 'rulespack' });
var callSubConfig = rpc.declare({ object: 'netsanitizer', method: 'subconfig', params: [ 'auto', 'hours', 'path' ] });
var callListRead = rpc.declare({ object: 'netsanitizer', method: 'listread', params: [ 'target' ] });
var callListWrite = rpc.declare({ object: 'netsanitizer', method: 'listwrite', params: [ 'target', 'content' ] });
var callReload = rpc.declare({ object: 'netsanitizer', method: 'reload' });var callReloadResult = rpc.declare({ object: 'netsanitizer', method: 'reloadresult' });

var CSS = `
.adks { --line:#e6e9f0; --text:#1f2430; --muted:#8b93a7; }
.adks * { box-sizing:border-box; }
.adks-head { display:flex; align-items:center; justify-content:space-between; gap:12px; margin:0 0 6px; flex-wrap:wrap; }
.adks-title { font-size:21px; font-weight:650; color:var(--text); margin:0; }
.adks-desc { color:var(--muted); font-size:12px; margin:0 0 16px; line-height:1.6; }
.adks-card { background:#fff; border:1px solid var(--line); border-radius:12px; overflow:hidden; margin-bottom:16px; }
.adks-card-head { display:flex; align-items:center; justify-content:space-between; gap:8px; padding:12px 16px; border-bottom:1px solid var(--line); background:#fafbfe; }
.adks-card-title { font-size:14px; font-weight:600; color:var(--text); }
.adks-scroll { overflow-x:auto; }
.adks-table { width:100%; min-width:860px; table-layout:fixed; border-collapse:collapse; font-size:12.5px; }
.adks-table th { text-align:left; font-weight:600; color:#6b7285; background:#f7f9fc; padding:9px 12px; border-bottom:1px solid var(--line); white-space:nowrap; }
.adks-table td { padding:8px 12px; border-bottom:1px solid #f1f3f7; vertical-align:middle; }
.adks-table tr:last-child td { border-bottom:none; }
.adks-table input[type=text], .adks-table select {
	width:100%; min-width:0; padding:5px 8px; border:1px solid #dfe3ec; border-radius:6px;
	font-size:12px; color:#333a4a; background:#fff;
}
.adks-table input[type=text]:focus, .adks-table select:focus { border-color:#3b6ef5; outline:none; }
.adks-table th.w-enable, .adks-table td.w-enable { width:52px; text-align:center; }
.adks-table th.w-name, .adks-table td.w-name { width:196px; }
.adks-table th.w-kind, .adks-table td.w-kind { width:88px; }
.adks-table th.w-ops, .adks-table td.w-ops { width:126px; text-align:right; }
.adks-table td.w-ops .btn { margin-left:6px; }
.adks-url { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11.5px; }
.adks-meta { font-size:11px; color:var(--muted); margin-top:4px; line-height:1.5; }
.adks-meta-main { display:block; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.adks-meta-sub { display:block; color:var(--muted); opacity:.85; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.adks-meta.warn { color:#b45309; }
.adks-meta .warn-inline { display:block; color:#b45309; }
.adks-empty { padding:26px 16px; color:var(--muted); font-size:12.5px; text-align:center; }
.adks-foot { display:flex; flex-wrap:wrap; align-items:center; gap:8px; padding:12px 16px; border-top:1px solid var(--line); }
.adks-foot .spacer { flex:1; }
.adks-tip { font-size:11.5px; color:var(--muted); line-height:1.7; padding:0 16px 14px; }
.adks-editor { padding:12px 16px 0; }
.adks-quick { display:flex; gap:8px; padding:12px 16px 0; flex-wrap:wrap; align-items:center; }
.adks-quick input {
	flex:1; min-width:240px; padding:7px 10px; border:1px solid #dfe3ec; border-radius:7px;
	font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:#333a4a; background:#fff;
}
.adks-quick input:focus { border-color:#3b6ef5; outline:none; }
.adks-editor textarea {
	width:100%; min-height:230px; resize:vertical; padding:10px 12px;
	border:1px solid #dfe3ec; border-radius:8px; background:#fbfcfe;
	font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; line-height:1.6; color:#333a4a;
}
.adks-editor textarea:focus { border-color:#3b6ef5; outline:none; background:#fff; }
.adks-editor-foot { display:flex; align-items:center; gap:10px; padding:10px 16px 14px; }
.adks-editor-foot .spacer { flex:1; }
.adks-count { font-size:11.5px; color:var(--muted); }
.adks-pack { padding:14px 16px 16px; }
.adks-pack-grid { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:10px; }
.adks-pack-item { border:1px solid var(--line); border-radius:9px; background:#fbfcfe; padding:9px 11px; min-width:0; }
.adks-pack-k { font-size:11px; color:var(--muted); margin-bottom:4px; }
.adks-pack-v { font-size:16px; font-weight:650; color:var(--text); line-height:1.35; word-break:break-all; }
.adks-pack-sub { font-size:10.5px; color:var(--muted); margin-top:3px; line-height:1.45; }
.adks-pack-meta { display:flex; flex-wrap:wrap; gap:7px 16px; padding-top:11px; font-size:11.5px; color:var(--muted); line-height:1.6; }
.adks-pack-fp { padding-top:11px; font-size:11.5px; color:var(--muted); }
.adks-pack-fp-label { margin-bottom:5px; }
.adks-pack-fp code { display:block; font-size:10.5px; line-height:1.5; color:#475063; background:#f3f6fb; border:1px solid #e7ecf5; border-radius:5px; padding:6px 9px; word-break:break-all; }
.adks-pack-meta code { font-size:10.5px; color:#475063; background:#f3f6fb; border-radius:4px; padding:1px 4px; }
.adks-chip { display:inline-flex; align-items:center; gap:5px; border:1px solid #e3e8f1; border-radius:999px; padding:3px 9px; background:#fff; font-size:11px; color:#5d667a; }
.adks-chip.warn { border-color:#f1d6b4; background:#fff8ef; color:#a75b0b; }
.adks-pack-foot { display:flex; align-items:center; gap:8px; padding:10px 16px 14px; border-top:1px solid var(--line); margin-top:12px; }
.adks-pack-foot .spacer { flex:1; }
.adks-auto { padding:14px 16px 16px; display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:12px 18px; }
.adks-field { display:flex; flex-direction:column; gap:6px; min-width:0; }
.adks-field-label { font-size:12px; font-weight:600; color:var(--text); }
.adks-field select { padding:6px 9px; border:1px solid #dfe3ec; border-radius:7px; font-size:12px; background:#fff; color:#333a4a; }
.adks-field select:focus { border-color:#3b6ef5; outline:none; }
.adks-field-hint { font-size:11px; color:var(--muted); line-height:1.55; }
.adks-switch { display:inline-flex; align-items:center; gap:8px; font-size:12px; color:var(--text); user-select:none; cursor:pointer; }
.adks-switch input { width:16px; height:16px; accent-color:#3b6ef5; }
.adks-page { max-width:1320px; margin:0 auto; }
.adks-auto-note { grid-column:1 / -1; padding-top:10px; border-top:1px solid #f1f3f7; display:flex; flex-wrap:wrap; gap:6px 14px; align-items:center; font-size:11.5px; color:var(--muted); }
.adks-auto-foot { grid-column:1 / -1; display:flex; align-items:center; gap:10px; padding-top:4px; border-top:1px solid #f1f3f7; margin-top:4px; }
.adks-auto-foot .spacer { flex:1; }
@media (max-width:760px) { .adks-pack-grid { grid-template-columns:repeat(2,minmax(0,1fr)); } .adks-auto { grid-template-columns:1fr; } }
`;

function ensureCSS() {
	if (document.getElementById('adks-style'))
		return;
	document.head.appendChild(E('style', { id: 'adks-style' }, [ CSS ]));
}

function countLines(text) {
	if (!text)
		return 0;
	return text.split('\n').filter(function(l) {
		l = l.trim();
		return l && l.charAt(0) !== '#';
	}).length;
}

/* 订阅规则文件的生成时间：后端给 "YYYY-MM-DD HH:MM"，窄列里放全格式会被折成两行，
   这里压成"今天 09:17" / "12-28 03:17"，跨年才保留年份。 */
function shortTime(mtime) {
	var s = (mtime || '').trim();
	var m = s.match(/^(\d{4})-(\d{2})-(\d{2})\s+(\d{2}:\d{2})$/);
	if (!m) return s;
	var now = new Date();
	var pad = function(n) { return (n < 10 ? '0' : '') + n; };
	var today = now.getFullYear() + '-' + pad(now.getMonth() + 1) + '-' + pad(now.getDate());
	if (m[1] + '-' + m[2] + '-' + m[3] === today) return _('今天 ') + m[4];
	if (String(now.getFullYear()) === m[1]) return m[2] + '-' + m[3] + ' ' + m[4];
	return s;
}

var SEMANTIC_TEMPLATE = JSON.stringify([
	{
		"_comment": '站点内匹配 goto=ad 的数组元素整条删除',
		site: 'template.example',
		match: { goto: 'ad' },
		drop: true
	},
	{
		"_comment": 'match 多字段是“同时满足”；"*" 表示字段非空；/正则/ 忽略大小写',
		site: 'template.example',
		match: { ad_type: '*' },
		remove: ['ad_info']
	},
	{
		"_comment": 'remove 删除命中对象里的字段；site 写成 "*" 才会对所有站点生效',
		site: 'template.example',
		match: { is_ad: true },
		remove: ['ad', 'ad_list', 'ads']
	}
], null, 2);

var CUSTOM_TEMPLATE = [
	'# ==== NetSanitizer 自定义规则语法模板（以下均为注释，去掉行首 # 才生效）====',
	'# hosts：0.0.0.0 ads.example.com',
	'# 裸域名：ads.example.com',
	'# ABP：||ads.example.com^',
	'# 例外：@@||ok.example.com^',
	'# 通配：||*.ads.example.com^',
	'# 正则：/ad\\d+\\.example\\.com/',
	'# 类型限定：||ads.example.com^$script,image',
	'# 空白视频：||ads.example.com^$mp4',
	'# HLS 广告分片：||ads.example.com/seg/*.ts',
	'# DASH 广告分片：||ads.example.com/seg/*.m4s',
	'# 注意：不要直接封 .m3u8/.mpd，整个清单被封会导致正片无法播放；请按广告分片的域名或路径拦截。',
	'# CSS 隐藏：example.com##.ad-banner',
	'# 自定义 CSS：example.com#$#.ad-banner{display:none!important}',
	'# scriptlet：example.com##+js(set-constant, adFlag, false)',
	'# ==== 模板结束 ===='
].join('\n');

function semanticSummary(text) {
	try {
		var rules = JSON.parse(text || '[]');
		if (!Array.isArray(rules))
			return _('必须是 JSON 数组');
		return _('规则 ') + rules.length + _(' 条');
	} catch (e) {
		return _('JSON 无效');
	}
}

function safeJson(v) {
	if (v && typeof v === 'object')
		return v;
	if (typeof v !== 'string' || !v.trim())
		return {};
	try { return JSON.parse(v) || {}; } catch (e) { return {}; }
}

function fmtNum(v) {
	var n = Number(v || 0);
	return n.toLocaleString ? n.toLocaleString('zh-CN') : String(n);
}

function fmtBytes(v) {
	var n = Number(v || 0);
	if (n >= 1024 * 1024 * 1024)
		return (n / 1024 / 1024 / 1024).toFixed(1) + ' GB';
	if (n >= 1024 * 1024)
		return (n / 1024 / 1024).toFixed(1) + ' MB';
	if (n >= 1024)
		return (n / 1024).toFixed(0) + ' KB';
	return String(n) + ' B';
}

function fmtTime(v) {
	if (!v)
		return '—';
	var d = new Date(v);
	if (isNaN(d.getTime()))
		return String(v);
	function p(n) { return n < 10 ? '0' + n : String(n); }
	return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' '
		+ p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
}

function packCard(pack, view) {
	pack = pack || {};
	var meta = safeJson(pack.meta);
	var yara = safeJson(pack.yara);
	var ips = safeJson(pack.ips);
	var counts = meta.counts || {};
	var fp = String(meta.fingerprint || '');
	var yaraErrors = Number(yara.compile_errors || 0) + Number(yara.errors || 0) + Number(yara.reload_errors || 0);
	var ipsErrors = Array.isArray(ips.errors) ? ips.errors.length : Number(ips.errors || 0);
	var total = Number(counts.total_rules || 0);

	function item(k, v, sub) {
		return E('div', { class: 'adks-pack-item' }, [
			E('div', { class: 'adks-pack-k' }, k),
			E('div', { class: 'adks-pack-v' }, v),
			sub ? E('div', { class: 'adks-pack-sub' }, sub) : ''
		]);
	}

	var chips = [
		E('span', { class: 'adks-chip' }, _('域名 ') + fmtNum(counts.domain_rules)),
		E('span', { class: 'adks-chip' }, _('网络 ') + fmtNum(counts.network_rules)),
		E('span', { class: 'adks-chip' }, _('CSS ') + fmtNum(counts.css_rules)),
		E('span', { class: 'adks-chip' + (yaraErrors ? ' warn' : '') },
			_('YARA ') + fmtNum(yara.rules) + _(' 条 / ') + fmtNum(yara.rule_files) + _(' 文件') +
			(yaraErrors ? _(' · 错误 ') + yaraErrors : '')),
		E('span', { class: 'adks-chip' + (ipsErrors ? ' warn' : '') },
			_('IPS ') + fmtNum(ips.lists) + _(' CIDR / shadow ') + fmtNum(ips.shadow_lists) +
			(ipsErrors ? _(' · 错误 ') + ipsErrors : '')),
		E('span', { class: 'adks-chip' }, _('IPS feed 命中 ') + fmtNum(ips.feed_match))
	];
	var srcDelta = Number(pack.source_files || 0) - Number(meta.files || 0);
	var stale = String(pack.stale_files || '').split(',').filter(Boolean);
	if (srcDelta > 0 || stale.length)
		chips.push(E('span', {
			class: 'adks-chip warn',
			title: stale.length ? _('晚于快照：') + stale.join('、') : _('源目录文件数多于快照')
		}, stale.length
			? _('快照后更新：') + stale.slice(0, 2).join('、') + (stale.length > 2 ? _(' 等 ') + stale.length + _(' 个') : '')
			: _('源目录多 ') + srcDelta + _(' 个文件，快照尚未包含')));

	var rebuildBtn = E('button', {
		class: 'btn cbi-button',
		click: function(ev) {
			ev.preventDefault();
			if (!view || rebuildBtn.disabled)
				return;
			rebuildBtn.disabled = true;
			rebuildBtn.textContent = _('重建中…');
			view.reloadRules().then(function(ok) {
				if (ok) {
					ui.addNotification(null, E('p', {}, _('快照已重建，页面即将刷新。')), 'info');
					setTimeout(function() { location.reload(); }, 900);
					return;
				}
				rebuildBtn.disabled = false;
				rebuildBtn.textContent = _('重建快照');
			}).catch(function() {
				rebuildBtn.disabled = false;
				rebuildBtn.textContent = _('重建快照');
			});
		}
	}, _('重建快照'));

	return E('div', { class: 'adks-card' }, [
		E('div', { class: 'adks-card-head' }, [
			E('div', { class: 'adks-card-title' }, _('规则包指纹')),
			E('span', { style: 'font-size:11.5px;color:#8b93a7' }, _('构建时生成 · 用于比对每次更新'))
		]),
		E('div', { class: 'adks-pack' }, [
			E('div', { class: 'adks-pack-grid' }, [
				item(_('规则集 ID'), meta.ruleset_id || '—', _('快照指纹已落盘')),
				item(_('规则条目'), fmtNum(total), _('域/网络/CSS 合计')),
				item(_('生成时间'), fmtTime(meta.generated_at), _('最近一次构建')),
				item(_('规则源'), fmtNum(meta.files) + _(' 个'), fmtBytes(meta.bytes) + _(' · 目录 ') + fmtNum(pack.source_files) + _(' 个 / ') + fmtNum(pack.source_kb) + ' KB')
			]),
			E('div', { class: 'adks-pack-fp' }, [
				E('div', { class: 'adks-pack-fp-label' }, _('完整指纹')),
				E('code', {}, fp || _('暂无'))
			]),
			E('div', { class: 'adks-pack-meta' }, [
				E('span', {}, _('快照文件 ') + fmtNum(meta.files) + _(' 个 · 源目录 ') + fmtNum(pack.source_files) + _(' 个')),
				E('span', {}, _('YARA 扫描 ') + fmtNum(yara.scans) + _(' 次 · 命中 ') + fmtNum(yara.hits)),
				E('span', {}, _('IPS 事件 ') + fmtNum(ips.events) + _(' · 当前封禁 ') + fmtNum(ips.bans))
			]),
			E('div', { class: 'adks-pack-meta' }, chips)
		]),
		E('div', { class: 'adks-pack-foot' }, [
			E('span', { class: 'adks-count' }, _('热重载失败时旧快照继续服务；快照后有更新时，点“重建快照”才会进入活动规则。')),
			E('span', { class: 'spacer' }),
			E('button', {
				class: 'btn cbi-button',
				click: function(ev) {
					ev.preventDefault();
					if (!fp) return;
					try {
						navigator.clipboard.writeText(fp);
						ui.addNotification(null, E('p', {}, _('规则包指纹已复制。')), 'info');
					} catch (e) {
						ui.addNotification(null, E('p', {}, _('复制失败，请手动选择指纹。')), 'warning');
					}
				}
			}, _('复制指纹')),
			rebuildBtn,
			E('button', {
				class: 'btn cbi-button cbi-button-action',
				click: function(ev) { ev.preventDefault(); location.reload(); }
			}, _('刷新状态'))
		])
	]);
}

function ensureTheme() {
	if (document.getElementById('nsz-theme-css'))
		return;
	document.head.appendChild(E('link', {
		id: 'nsz-theme-css',
		rel: 'stylesheet',
		href: '/luci-static/resources/view/netsanitizer/theme.css?v=20261231e'
	}));
}
document.head.appendChild(E('link', { rel: 'stylesheet', href: '/luci-static/resources/netsanitizer/nav.css?v=20261219b' }));

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('netsanitizer'),
			callSubStats().catch(function() { return { sources: [] }; }),
			callListRead('custom').catch(function() { return { content: '' }; }),
			callListRead('semantic').catch(function() { return { content: '' }; }),
			callRulesPack().catch(function() { return {}; })
		]);
	},

	render: function(data) {
		ensureTheme();
		ensureCSS();

		this.stats = {};
		this.lastRes = {};
		// rpc.declare 的 expect 会把 {"sources": [...]} 直接拆成数组，这里两种形态都兼容
		var srcList = Array.isArray(data[1]) ? data[1] : ((data[1] && data[1].sources) || []);
		srcList.forEach(function(s) {
			if (s && s.name)
				this.stats[s.name] = s;
		}, this);
		// 自动更新（cron /usr/sbin/netsanitizer-subupdate）的单源结果，失败时把原因带到界面上，
		// 否则后台更新被缩水守卫拒收后界面只会一直显示“未编译”，看不出为什么。
		var resList = (data[1] && data[1].results) || [];
		resList.forEach(function(s) {
			if (s && s.name)
				this.lastRes[s.name] = s;
		}, this);

		this.customText = typeof data[2] === 'string' ? data[2] : ((data[2] && data[2].content) || '');
		this.semText = typeof data[3] === 'string' ? data[3] : ((data[3] && data[3].content) || '');
		if (!this.semText.trim())
			this.semText = '[]';
		this.drafts = [];
		this.removed = [];

		uci.sections('netsanitizer', 'source').forEach(function(sec) {
			// LuCI 里 section 的真实 ID 存在 '.name'，直接读 sec.name 会拿到 undefined
			var sid = sec['.name'] || sec.name;
			this.drafts.push({
				sid: sid,
				label: sec.label || sid,
				kind: sec.kind || 'remote',
				url: sec.url || '',
				path: sec.path || 'none',
				refresh: sec.refresh || '24h',
				enabled: sec.enabled !== '0',
				isNew: false
			});
		}, this);

		this.tableBody = E('tbody', {});
		this.renderRows();

		this.customBox = E('textarea', {
			placeholder: '# 一行一条，支持 hosts / 裸域名 / ||example.com^ / @@例外\n0.0.0.0 ads.example.com\nexample.org\n||tracker.io^\n@@ok.example.com',
			spellcheck: 'false'
		}, this.customText);
		this.customCount = E('span', { class: 'adks-count' },
			_('有效规则 ') + countLines(this.customText) + _(' 条'));
		this.customBox.addEventListener('input', function() {
			this.customCount.textContent = _('有效规则 ') + countLines(this.customBox.value) + _(' 条');
		}.bind(this));

		this.quickInput = E('input', {
			type: 'text',
			placeholder: '输入一条规则，例如：||ads.example.com^$script 或 example.com##.ad-banner',
			spellcheck: 'false'
		});

		this.semBox = E('textarea', {
			placeholder: '[\n  { "site": "example.com", "match": { "goto": "ad" }, "drop": true }\n]',
			spellcheck: 'false',
			style: 'min-height:180px'
		}, this.semText);
		this.semCount = E('span', { class: 'adks-count' }, semanticSummary(this.semText));
		this.semBox.addEventListener('input', function() {
			this.semCount.textContent = semanticSummary(this.semBox.value);
		}.bind(this));

		/* 全局定时更新设置 */
		var autoOn = (uci.get('netsanitizer', 'main', 'sub_auto') || '1') !== '0';
		var autoHours = String(uci.get('netsanitizer', 'main', 'sub_hours') || '12');
		var autoPath = uci.get('netsanitizer', 'main', 'sub_path') || 'auto';

		this.subAutoBox = E('input', { type: 'checkbox' });
		this.subAutoBox.checked = autoOn;
		this.subAutoBox.addEventListener('change', function() { this.syncAutoState(); }.bind(this));

		var hourValues = [ '6', '12', '24', '48' ];
		if (hourValues.indexOf(autoHours) < 0)
			hourValues.push(autoHours);
		this.subHoursSel = E('select', {}, hourValues.map(function(v) {
			return E('option', { value: v }, v + ' ' + _('小时'));
		}));
		this.subHoursSel.value = autoHours;
		this.subHoursSel.addEventListener('change', function() { this.syncAutoState(); }.bind(this));

		this.subPathSel = E('select', {}, [
			E('option', { value: 'auto' }, _('自动（直连/代理测速取快）')),
			E('option', { value: 'direct' }, _('强制直连')),
			E('option', { value: 'proxy' }, _('走上游代理'))
		]);
		this.subPathSel.value = autoPath;
		this.subPathSel.addEventListener('change', function() { this.syncAutoState(); }.bind(this));
		this.subAutoState = E('span', { class: 'adks-field-hint' }, '');
		this.subPathHint = E('span', { class: 'adks-field-hint' }, '');
		this.subLastInfo = E('span', { class: 'adks-field-hint' }, _('上次更新：—'));

		/* 立即更新：以开关形式放在控制面板里，打开即触发一次全量更新，
		 * 完成后自动回弹到关闭状态，避免把它误当成"常开"设置项。 */
		this.subNowBox = E('input', { type: 'checkbox' });
		this.subNowState = E('span', { class: 'adks-field-hint' },
			_('打开即下载全部已启用源并热重载，完成后自动关闭'));
		this.subNowBox.addEventListener('change', function() {
			this.handleUpdateNow();
		}.bind(this));
		this.syncAutoState();
		this.updateSubLastInfo();

		return E('div', { class: 'cbi-map adks nsz-ui adks-page' }, [
			E('div', { class: 'adks-head' }, [
				E('h2', { class: 'adks-title' }, _('规则管理')),
				E('span', { style: 'font-size:11.5px;color:#8b93a7' },
					_('共 ') + this.drafts.length + _(' 条'))
			]),
			E('p', { class: 'adks-desc' },
				_('内置 8 个常用广告 / 追踪规则源，可逐条启用、改地址或删除。下方“自定义规则”支持单条快速添加、批量编辑和语法模板；更新订阅时只保留可做后缀匹配的域名，通配与正则规则会被丢弃。')),
			packCard(data[4], this),

			E('div', { class: 'adks-card' }, [
				E('div', { class: 'adks-card-head' }, [
					E('div', { class: 'adks-card-title' }, _('订阅列表')),
					E('span', { style: 'font-size:11.5px;color:#8b93a7' },
						_('更新周期由下方“自动更新”统一调度'))
				]),
				E('div', { class: 'adks-scroll' }, [
					E('table', { class: 'adks-table' }, [
						E('thead', {}, [
							E('tr', {}, [
								E('th', { class: 'w-enable' }, _('启用')),
								E('th', { class: 'w-name' }, _('名称')),
								E('th', {}, _('订阅地址 / 本地路径')),
								E('th', { class: 'w-ops' }, _('操作'))
							])
						]),
						this.tableBody
					])
				]),
				E('div', { class: 'adks-foot' }, [
					E('button', {
						class: 'btn cbi-button cbi-button-add',
						click: ui.createHandlerFn(this, 'handleAdd')
					}, _('新增规则源')),
					E('span', { class: 'spacer' }),
					E('button', {
						class: 'btn cbi-button cbi-button-action',
						click: ui.createHandlerFn(this, 'handleSave')
					}, _('保存')),
					E('button', {
						class: 'btn cbi-button cbi-button-apply',
						click: ui.createHandlerFn(this, 'handleUpdateAll')
					}, _('立即更新全部'))
				])
			]),

			E('p', { class: 'adks-tip' },
				_('“立即更新全部”会逐个下载已启用的规则源，写成 /etc/netsanitizer/rules.d/60-<配置名>.txt，然后重建规则快照并热重载；旧规则持续服务，请求不会中断。也可以在行内单独更新某一条。')),

			E('div', { class: 'adks-card' }, [
				E('div', { class: 'adks-card-head' }, [
					E('div', { class: 'adks-card-title' }, _('自动更新')),
					E('span', { style: 'font-size:11.5px;color:#8b93a7' }, _('cron 每小时检查，按间隔节流'))
				]),
				E('div', { class: 'adks-auto' }, [
					E('div', { class: 'adks-field' }, [
						E('span', { class: 'adks-field-label' }, _('自动更新开关')),
						E('label', { class: 'adks-switch' }, [
							this.subAutoBox,
							E('span', {}, _('启用定时更新'))
						]),
						this.subAutoState
					]),
					E('div', { class: 'adks-field' }, [
						E('span', { class: 'adks-field-label' }, _('立即更新')),
						E('label', { class: 'adks-switch' }, [
							this.subNowBox,
							E('span', {}, _('立即更新全部'))
						]),
						this.subNowState
					]),
					E('div', { class: 'adks-field' }, [
						E('span', { class: 'adks-field-label' }, _('更新间隔')),
						this.subHoursSel,
						E('span', { class: 'adks-field-hint' }, _('至少间隔，cron 每小时第 17 分检查一次。'))
					]),
					E('div', { class: 'adks-field' }, [
						E('span', { class: 'adks-field-label' }, _('更新线路')),
						this.subPathSel,
						this.subPathHint
					]),
					E('div', { class: 'adks-auto-note' }, [ this.subLastInfo ]),
					E('div', { class: 'adks-auto-foot' }, [
						E('button', {
							class: 'btn cbi-button cbi-button-save',
							click: ui.createHandlerFn(this, 'handleSaveSub')
						}, _('保存自动更新设置')),
						E('span', { class: 'adks-field-hint' },
							_('保存后立即生效，下次 cron 触发即按新设置执行。'))
					])
				])
			]),

			E('div', { class: 'adks-card' }, [
				E('div', { class: 'adks-card-head' }, [
					E('div', { class: 'adks-card-title' }, _('自定义规则')),
					E('span', { style: 'font-size:11.5px;color:#8b93a7' },
						_('保存到 /etc/netsanitizer/rules.d/99-custom.txt'))
				]),
				E('div', { class: 'adks-quick' }, [
					this.quickInput,
					E('button', {
						class: 'btn cbi-button cbi-button-add',
						click: ui.createHandlerFn(this, 'handleQuickAdd')
					}, _('添加规则'))
				]),
				E('div', { class: 'adks-editor' }, [ this.customBox ]),
				E('div', { class: 'adks-editor-foot' }, [
					this.customCount,
					E('button', {
						class: 'btn cbi-button',
						click: ui.createHandlerFn(this, 'handleInsertTemplate')
					}, _('插入语法模板')),
					E('span', { class: 'spacer' }),
					E('button', {
						class: 'btn cbi-button cbi-button-apply',
						click: ui.createHandlerFn(this, 'handleSaveCustom')
					}, _('保存并生效'))
				]),
				E('p', { class: 'adks-tip' },
					_('支持 hosts（0.0.0.0 域名）、裸域名、ABP 写法 ||域名^、@@ 例外、通配 *.example.com 与 /正则/；以 # 开头的行视为注释。HLS/DASH 清单不要直接封 .m3u8/.mpd，否则正片也会失效；模板给出的是广告分片 URL 写法。保存后热重载规则快照，无需重启。')),
				E('details', { style: 'padding:0 16px 14px;font-size:11.5px;color:#6b7285' }, [
					E('summary', { style: 'cursor:pointer;color:#3b6ef5;font-weight:600' },
						_('语法说明与模板')),
					E('pre', {
						style: 'margin:8px 0 0;padding:10px 12px;background:#f7f9fc;border:1px solid #e6e9f0;border-radius:8px;white-space:pre-wrap;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;line-height:1.7'
					}, CUSTOM_TEMPLATE)
				])
			]),

			E('div', { class: 'adks-card' }, [
				E('div', { class: 'adks-card-head' }, [
					E('div', { class: 'adks-card-title' }, _('内容语义自定义规则')),
					E('span', { style: 'font-size:11.5px;color:#8b93a7' },
						_('保存到 /etc/netsanitizer/semantic.rules.json'))
				]),
				E('p', { class: 'adks-tip', style: 'padding-top:10px' },
					_('match 里的多个字段是“同时满足”；值支持精确值、/正则/、"*" 表示非空，字段名支持 a.b 路径。drop=true 删除命中的数组元素；remove 删除命中对象里的字段。保存后只热加载 Rust sidecar 语义规则，不重启服务。')),
				E('div', { class: 'adks-editor' }, [ this.semBox ]),
				E('div', { class: 'adks-editor-foot' }, [
					this.semCount,
					E('button', {
						class: 'btn cbi-button',
						click: ui.createHandlerFn(this, 'handleInsertSemanticTemplate')
					}, _('插入示例规则')),
					E('span', { class: 'spacer' }),
					E('button', {
						class: 'btn cbi-button cbi-button-apply',
						click: ui.createHandlerFn(this, 'handleSaveSemantic')
					}, _('保存并热加载'))
				]),
				E('details', { style: 'padding:0 16px 14px;font-size:11.5px;color:#6b7285' }, [
					E('summary', { style: 'cursor:pointer;color:#3b6ef5;font-weight:600' },
						_('语法说明与示例模板')),
					E('pre', {
						style: 'margin:8px 0 0;padding:10px 12px;background:#f7f9fc;border:1px solid #e6e9f0;border-radius:8px;white-space:pre-wrap;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;line-height:1.7'
					}, SEMANTIC_TEMPLATE)
				])
			])
		]);
	},

	renderRows: function() {
		if (!this.tableBody)
			return;

		if (!this.drafts.length) {
			this.tableBody.replaceChildren(
				E('tr', {}, [
					E('td', { colspan: '4', class: 'adks-empty' },
						_('还没有规则源，点击下方“新增规则源”添加。'))
				])
			);
			return;
		}

		this.tableBody.replaceChildren.apply(this.tableBody, this.drafts.map(function(d) {
			var self = this;
			var st = this.stats[d.sid];

			/* 地址一栏通吃：http(s):// 视为远程订阅，其余视为本地文件路径，类型不再单独占一列 */
			function applyAddr(v) {
				v = (v || '').trim();
				if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) {
					d.kind = 'remote';
					d.url = v;
					d.path = 'none';
				}
				else {
					d.kind = 'local';
					d.path = v || 'none';
					d.url = '';
				}
				self.renderRows();
			}

			var addrCell = E('input', {
				type: 'text',
				class: d.kind === 'local' ? '' : 'adks-url',
				value: d.kind === 'local' ? ((d.path && d.path !== 'none') ? d.path : '') : d.url,
				placeholder: _('https://…/rules.txt 或 /etc/netsanitizer/custom.list'),
				change: function(ev) { applyAddr(ev.target.value); }
			});

			var lr = (this.lastRes && this.lastRes[d.sid]) || null;
			var meta;
			if (st) {
				// 主行只放"多少条 + 作用层"，保证窄屏也单行不折断；
				// 生成时间单独一行并缩写（今天/本年内），避免 "2026-12-31" 与 "09:17"
				// 被拆成两行，或在窄列里溢出压到订阅地址列上。
				meta = E('div', { class: 'adks-meta', title: (st.lines || '0') + _(' 条规则') + (st.mtime ? ' · ' + st.mtime : '') }, [
					E('span', { class: 'adks-meta-main' },
						(st.lines || '0') + _(' 条规则')
						+ (st.scope === 'dns' ? _(' · 仅 DNS 层') : '')),
					st.mtime ? E('span', { class: 'adks-meta-sub' }, _('生成于 ') + shortTime(st.mtime)) : ''
				]);
				// 文件在、但最近一次自动更新失败：规则是旧的，得让人看见
				if (lr && lr.ok !== 'true' && lr.ok !== '1' && lr.ok !== true)
					meta.appendChild(E('span', { class: 'adks-meta warn-inline' },
						_('上次自动更新失败：') + (lr.error || 'unknown')));
			} else if (d.enabled) {
				meta = E('div', { class: 'adks-meta warn' },
					lr && (lr.ok === 'false' || lr.ok === '0' || lr.ok === false)
						? _('未编译（上次更新失败：') + (lr.error || 'unknown') + _('）')
						: _('未编译（点“更新”生成规则）'));
			} else {
				meta = E('div', { class: 'adks-meta' }, _('已停用（启用后点“更新”生成规则）'));
			}

			return E('tr', {}, [
				E('td', { class: 'w-enable' }, [
					E('input', {
						type: 'checkbox',
						checked: d.enabled ? 'checked' : null,
						change: function(ev) { d.enabled = ev.target.checked; }
					})
				]),
				E('td', { class: 'w-name' }, [
					E('input', {
						type: 'text', value: d.label,
						change: function(ev) { d.label = ev.target.value.trim(); }
					}),
					meta
				]),
				E('td', { class: 'w-addr' }, [ addrCell ]),
				E('td', { class: 'w-ops' }, [
					E('button', {
						class: 'btn cbi-button cbi-button-action',
						click: ui.createHandlerFn(self, 'handleUpdateOne', d)
					}, _('更新')),
					E('button', {
						class: 'btn cbi-button cbi-button-remove',
						click: ui.createHandlerFn(self, 'handleRemove', d)
					}, _('删除'))
				])
			]);
		}, this));

		/* 更新时间统一放在“自动更新”卡片里，列表行内不再逐条显示 */
		this.updateSubLastInfo();
	},

	updateSubLastInfo: function() {
		if (!this.subLastInfo)
			return;
		var latest = '', stats = this.stats || {};
		Object.keys(stats).forEach(function(k) {
			var t = stats[k] && stats[k].mtime;
			if (t && String(t) > latest)
				latest = String(t);
		});
		this.subLastInfo.textContent = latest
			? _('上次更新：') + latest + _(' · 各源最新时间')
			: _('上次更新：—（还没有下载记录，点“立即更新全部”）');
	},

	persist: function() {
		this.drafts.forEach(function(d) {
			if (d.isNew) {
				d.sid = uci.add('netsanitizer', 'source');
				d.isNew = false;
			}
		}, this);

		this.drafts.forEach(function(d) {
			uci.set('netsanitizer', d.sid, 'label', d.label || d.sid);
			uci.set('netsanitizer', d.sid, 'kind', d.kind);
			uci.set('netsanitizer', d.sid, 'url', d.kind === 'remote' ? d.url : '');
			uci.set('netsanitizer', d.sid, 'path', d.kind === 'local' ? (d.path || 'none') : 'none');
			uci.set('netsanitizer', d.sid, 'refresh', d.refresh);
			uci.set('netsanitizer', d.sid, 'enabled', d.enabled ? '1' : '0');
		}, this);

		this.removed.forEach(function(sid) {
			uci.remove('netsanitizer', sid);
		}, this);
	},

	handleAdd: function() {
		this.drafts.push({
			sid: '',
			label: _('新规则源'),
			kind: 'remote',
			url: '',
			path: 'none',
			refresh: '24h',
			enabled: true,
			isNew: true
		});
		this.renderRows();
	},

	handleRemove: function(d) {
		var idx = this.drafts.indexOf(d);
		if (idx >= 0)
			this.drafts.splice(idx, 1);
		if (!d.isNew)
			this.removed.push(d.sid);
		this.renderRows();
	},

	handleSave: function() {
		this.persist();
		return uci.save().then(function() {
			ui.addNotification(null, E('p', {}, _('规则源配置已保存。修改地址后请点“立即更新全部”重新下载。')), 'info');
		}).catch(function(e) {
			ui.addNotification(null, E('p', {}, _('保存失败：') + e), 'error');
		});
	},

	syncAutoState: function() {
		var on = !!(this.subAutoBox && this.subAutoBox.checked);
		if (this.subHoursSel)
			this.subHoursSel.disabled = !on;
		if (this.subPathSel)
			this.subPathSel.disabled = !on;
		if (this.subAutoState)
			this.subAutoState.textContent = on
				? _('每小时检查一次，距上次成功更新满 ') + this.subHoursSel.value + _(' 小时后才真正下载。')
				: _('当前为手动更新模式，仅“立即更新全部”会下载。');
		if (this.subPathHint)
			this.subPathHint.textContent = on
				? _('自动：直连与上游代理各测 128KB 取更快者；也可固定线路。')
				: _('线路设置在重新启用后生效。');
	},

	handleSaveSub: function() {
		var hours = parseInt(this.subHoursSel.value, 10);
		if (isNaN(hours))
			hours = 12;
		return callSubConfig(this.subAutoBox.checked ? '1' : '0', hours, this.subPathSel.value).then(function(res) {
			if (!res || res.ok !== 1 && res.ok !== true)
				throw new Error((res && res.error) || _('服务端未确认保存'));
			return uci.load('netsanitizer');
		}).then(function() {
			ui.addNotification(null, E('p', {}, _('自动更新设置已保存。')), 'info');
		}).catch(function(e) {
			ui.addNotification(null, E('p', {}, _('保存失败：') + e), 'error');
		});
	},

	handleInsertTemplate: function() {
		var cur = this.customBox ? this.customBox.value.replace(/\s+$/, '') : '';
		if (cur.indexOf('# ==== NetSanitizer 自定义规则语法模板') >= 0) {
			ui.addNotification(null, E('p', {}, _('模板已在编辑器中。')), 'info');
			return;
		}
		this.customBox.value = (cur ? cur + '\n\n' : '') + CUSTOM_TEMPLATE + '\n';
		this.customText = this.customBox.value;
		this.customCount.textContent = _('有效规则 ') + countLines(this.customText) + _(' 条');
		ui.addNotification(null, E('p', {}, _('语法模板已插入，去掉示例行首的 # 即可启用。')), 'info');
	},

	handleQuickAdd: function() {
		var rule = this.quickInput ? this.quickInput.value.trim() : '';
		if (!rule) {
			ui.addNotification(null, E('p', {}, _('请先输入一条规则。')), 'warning');
			return;
		}
		if (rule.indexOf('\n') >= 0) {
			ui.addNotification(null, E('p', {}, _('一次只能添加一条规则，多行规则请用下方编辑器。')), 'warning');
			return;
		}

		var cur = this.customBox.value.replace(/\s+$/, '');
		var exists = cur.split('\n').some(function(line) {
			return line.trim() === rule;
		});
		if (exists) {
			ui.addNotification(null, E('p', {}, _('这条规则已经在自定义规则里。')), 'info');
			return;
		}

		this.customBox.value = cur ? cur + '\n' + rule : rule;
		this.customText = this.customBox.value;
		this.customCount.textContent = _('有效规则 ') + countLines(this.customText) + _(' 条');
		this.quickInput.value = '';
		ui.addNotification(null, E('p', {}, _('已添加规则，正在保存并热重载。')), 'info');
		return this.handleSaveCustom();
	},

	handleSaveCustom: function() {
		var self = this;
		var text = this.customBox ? this.customBox.value : '';

		return callListWrite('custom', text).then(function(res) {
			if (!res || res.ok !== true) {
				ui.addNotification(null, E('p', {},
					_('自定义规则保存失败：') + ((res && res.error) || _('热重载失败，旧规则仍在生效'))), 'error');
				return;
			}
			self.customText = text;
			ui.addNotification(null, E('p', {},
				_('自定义规则已保存（') + countLines(text) + _(' 条有效规则），正在热重载。')), 'info');
			return self.reloadRules();
		}).catch(function(e) {
			ui.addNotification(null, E('p', {}, _('保存失败：') + e), 'error');
		});
	},

	handleInsertSemanticTemplate: function() {
		var cur = this.semBox ? this.semBox.value.trim() : '';
		var tpl = JSON.parse(SEMANTIC_TEMPLATE);
		var next;

		if (!cur || cur === '[]') {
			next = SEMANTIC_TEMPLATE;
		}
		else {
			try {
				var arr = JSON.parse(cur);
				if (!Array.isArray(arr)) {
					ui.addNotification(null, E('p', {}, _('当前内容不是 JSON 数组，无法追加示例。')), 'error');
					return;
				}
				next = JSON.stringify(arr.concat(tpl), null, 2);
			} catch (e) {
				ui.addNotification(null, E('p', {}, _('当前 JSON 无效，先修正或清空后再插入示例。')), 'error');
				return;
			}
		}

		this.semBox.value = next;
		this.semText = next;
		this.semCount.textContent = semanticSummary(next);
		ui.addNotification(null, E('p', {},
			_('已插入示例规则（site 为 template.example，不会影响真实站点；按需改成目标站点后保存）')), 'info');
	},

	handleSaveSemantic: function() {
		var self = this;
		var text = this.semBox ? this.semBox.value : '[]';

		return callListWrite('semantic', text).then(function(res) {
			if (!res || res.ok !== true) {
				ui.addNotification(null, E('p', {},
					_('语义规则保存失败：') + ((res && res.error) || _('未知错误'))), 'error');
				return;
			}
			self.semText = text;
			ui.addNotification(null, E('p', {},
				_('语义规则已保存（') + semanticSummary(text) + _('），已热加载，新请求立即生效。')), 'info');
		}).catch(function(e) {
			ui.addNotification(null, E('p', {}, _('保存失败：') + e), 'error');
		});
	},

	waitSource: function(name) {
		var tries = 0;
		return new Promise(function(resolve) {
			var tick = function() {
				callSubResult(name).then(function(res) {
					if (res && res.pending) {
						if (++tries >= 120) {
							resolve({ ok: false, error: 'timeout' });
							return;
						}
						setTimeout(tick, 1500);
						return;
					}
					resolve(res || { ok: false, error: 'no result' });
				}).catch(function() {
					resolve({ ok: false, error: 'rpc failed' });
				});
			};
			tick();
		});
	},

	waitReload: function(tries) {
		var self = this;
		return callReloadResult().then(function(res) {
			if (res && res.pending) {
				if (tries >= 90)
					return { ok: false, error: 'timeout' };
				return new Promise(function(resolve) {
					setTimeout(function() {
						resolve(self.waitReload(tries + 1));
					}, 1500);
				});
			}
			return res || { ok: false, error: 'no result' };
		});
	},

	reloadRules: function() {
		var self = this;
		return callReload().then(function(res) {
			if (!res || res.ok !== true) {
				ui.addNotification(null, E('p', {},
					_('热重载启动失败：') + ((res && res.error) || _('未知错误'))), 'error');
				return false;
			}
			return self.waitReload(0).then(function(r) {
				if (!r || r.ok !== true) {
					ui.addNotification(null, E('p', {},
						_('热重载失败：') + ((r && r.error) || _('未知错误'))), 'error');
					return false;
				}
				ui.addNotification(null, E('p', {},
					_('规则已热重载（') + (r.rules || '?') + _(' 条），无需重启。')), 'info');
				return true;
			});
		}).catch(function(e) {
			ui.addNotification(null, E('p', {}, _('热重载失败：') + e), 'error');
			return false;
		});
	},

	handleUpdateOne: function(d) {
		var self = this;
		this.persist();
		return uci.save().then(function() {
			return callSubUpdate(d.sid).then(function(res) {
				if (!res || res.ok !== true) {
					ui.addNotification(null, E('p', {},
						(d.label || d.sid) + _(' 更新失败：') + ((res && res.error) || 'unknown')), 'error');
					return;
				}
				return self.waitSource(d.sid).then(function(r) {
					if (!r || r.ok !== true) {
						ui.addNotification(null, E('p', {},
							(d.label || d.sid) + _(' 更新失败：') + ((r && r.error) || 'unknown')), 'error');
						return;
					}
					ui.addNotification(null, E('p', {},
						(d.label || d.sid) + _(' 已更新：') + r.lines + _(' 条规则')), 'info');
					self.stats[d.sid] = { name: d.sid, lines: r.lines, mtime: _('刚刚') };
					self.renderRows();
					return self.reloadRules();
				});
			});
		});
	},

	/* 控制面板里的“立即更新”开关：打开即跑一次全量更新，结束后自动回弹。 */
	handleUpdateNow: function() {
		var self = this;
		if (!this.subNowBox.checked) {
			this.subNowState.textContent = _('打开即下载全部已启用源并热重载，完成后自动关闭');
			return Promise.resolve();
		}
		this.subNowState.textContent = _('正在更新…（逐个下载并热重载）');
		return Promise.resolve(this.handleUpdateAll()).then(function() {
			self.subNowBox.checked = false;
			self.subNowState.textContent = _('本次立即更新已结束');
			if (typeof self.updateSubLastInfo === 'function')
				self.updateSubLastInfo();
		}).catch(function(e) {
			self.subNowBox.checked = false;
			self.subNowState.textContent = _('立即更新失败：') + (e && e.message ? e.message : e);
		});
	},

	handleUpdateAll: function() {
		var self = this;
		this.persist();

		var enabled = this.drafts.filter(function(d) { return d.enabled; });
		if (!enabled.length) {
			ui.addNotification(null, E('p', {}, _('没有启用的规则源。')), 'warning');
			return;
		}

		var okCount = 0, failCount = 0, total = 0;

		return uci.save().then(function() {
			var chain = Promise.resolve();

			enabled.forEach(function(d) {
				chain = chain.then(function() {
					return callSubUpdate(d.sid).then(function(res) {
						if (!res || res.ok !== true)
							return { ok: false, error: (res && res.error) || 'unknown' };
						return self.waitSource(d.sid);
					}).then(function(r) {
						if (r && r.ok === true) {
							okCount++;
							total += parseInt(r.lines || '0', 10) || 0;
							self.stats[d.sid] = { name: d.sid, lines: r.lines, mtime: _('刚刚') };
						} else {
							failCount++;
							ui.addNotification(null, E('p', {},
								(d.label || d.sid) + _(' 更新失败：') + ((r && r.error) || 'unknown')), 'error');
						}
					}).catch(function() { failCount++; });
				});
			});

			return chain;
		}).then(function() {
			self.renderRows();
			ui.addNotification(null, E('p', {},
				_('更新完成：成功 ') + okCount + _(' 个，失败 ') + failCount +
				_(' 个，合计 ') + total + _(' 条规则。')), okCount ? 'info' : 'warning');
			if (okCount)
				return self.reloadRules();
		});
	}
});
