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

var callAdkStatus = rpc.declare({ object: 'netsanitizer', method: 'status' });
var callYaraStatus = rpc.declare({ object: 'netsanitizer', method: 'yara_status' });
var callYaraRules = rpc.declare({ object: 'netsanitizer', method: 'yara_rules_list' });
var callYaraRuleGet = rpc.declare({ object: 'netsanitizer', method: 'yara_rule_get', params: [ 'name', 'scope' ] });
var callYaraRuleCheck = rpc.declare({ object: 'netsanitizer', method: 'yara_rule_check', params: [ 'source' ] });
var callYaraRuleSave = rpc.declare({ object: 'netsanitizer', method: 'yara_rule_save', params: [ 'name', 'source' ] });
var callYaraRuleDelete = rpc.declare({ object: 'netsanitizer', method: 'yara_rule_delete', params: [ 'name' ] });
var callYaraRuleToggle = rpc.declare({ object: 'netsanitizer', method: 'yara_rule_toggle', params: [ 'name', 'enabled' ] });
var callYaraRuleTest = rpc.declare({ object: 'netsanitizer', method: 'yara_rule_test', params: [ 'source', 'sample' ] });


var SETTINGS_CSS = `
.nsz-settings { --nsz-primary:#3b6ef5; --nsz-line:#e4eaf4; --nsz-text:#1f2430; --nsz-muted:#8590a5; }
.nsz-settings.nsz-page { max-width:1320px; margin:0 auto; }
.nsz-settings > h2, .nsz-settings > .cbi-map-descr { display:none !important; }
/* 顶部信息条：与概览页同一套视觉语言 */
.nsz-hero { display:flex; align-items:center; gap:14px; flex-wrap:wrap; margin:0 0 16px; padding:18px 20px; border:1px solid #dfe6f3; border-radius:18px; background:linear-gradient(135deg,#fff 0%,#f5f9ff 60%,#fbfdff 100%); box-shadow:0 10px 28px rgba(35,60,110,.07); }
.nsz-hero-logo { width:40px; height:40px; flex:0 0 auto; display:block; filter:drop-shadow(0 4px 10px rgba(37,99,235,.22)); }
.nsz-hero-main { flex:1 1 200px; min-width:0; }
.nsz-hero-title { font-size:20px; font-weight:700; letter-spacing:-.02em; color:#1f2430; line-height:1.25; }
.nsz-hero-sub { margin-top:3px; font-size:11.5px; color:#8792a6; line-height:1.6; }
.nsz-hero-chips { display:flex; flex-wrap:wrap; gap:7px; align-items:center; }
.nsz-chip { display:inline-flex; align-items:center; gap:6px; padding:4px 10px; border:1px solid #e3e8f2; border-radius:999px; background:#fff; font-size:11.5px; color:#5a6579; box-shadow:0 1px 2px rgba(30,55,100,.04); }
.nsz-chip::before { content:''; width:6px; height:6px; border-radius:50%; background:#a9b3c6; }
.nsz-chip.ok { color:#0f7b3f; border-color:#cfeadd; background:#f2fbf6; }
.nsz-chip.ok::before { background:#17a34a; }
.nsz-chip.off { color:#b42318; border-color:#f3d6d2; background:#fef5f4; }
.nsz-chip.off::before { background:#e5484d; }
.nsz-chip.plain::before { display:none; }
/* 卡片与分页签 */
.nsz-settings .cbi-section { background:#fff; border:1px solid var(--nsz-line); border-radius:16px; box-shadow:0 2px 10px rgba(31,49,83,.035); padding:0; overflow:hidden; }
.nsz-settings .cbi-section-node { padding:0 18px 6px; }
.nsz-tabs { display:flex; flex-wrap:wrap; overflow:visible; gap:7px; margin:0; padding:10px 18px; list-style:none; border-bottom:1px solid #edf1f7; background:linear-gradient(180deg,#fff,#fbfcff); border-radius:16px 16px 0 0; }
.nsz-tabs::-webkit-scrollbar { height:0; display:none; }
.nsz-tabs li { flex:0 0 auto; padding:5px 11px; border:1px solid #e1e7f2; border-radius:999px; cursor:pointer; font-size:12px; line-height:1.35; background:#f8fafc; color:#5c6880; white-space:nowrap; transition:background .15s ease, border-color .15s ease, box-shadow .15s ease, color .15s ease; }
.nsz-tabs li:hover { background:#f1f5fd; border-color:#c9d6ee; color:#2f5fe0; }
.nsz-tabs li.active { background:linear-gradient(135deg,#4b7cff,#2f5fe0); border-color:#2f5fe0; color:#fff; box-shadow:0 4px 12px rgba(47,95,224,.25); }
.nsz-pane { display:none; }
.nsz-pane.active { display:block; }
/* 表单行 */
.nsz-settings .cbi-value { display:grid; grid-template-columns:minmax(140px,210px) minmax(0,1fr); gap:16px; align-items:start; padding:12px 0; border-bottom:1px solid #f2f5fa; }
.nsz-settings .cbi-value:last-child { border-bottom:none; }
.nsz-settings .cbi-value-title { text-align:left; width:auto; padding:0; font-size:12.8px; font-weight:600; color:#2b3446; line-height:1.6; }
.nsz-settings .cbi-value-field { min-width:0; max-width:720px; display:flex; flex-direction:column; gap:6px; }
.nsz-settings .cbi-value-description { font-size:11.5px; line-height:1.65; color:#8792a6; margin:0; max-width:700px; }
.nsz-settings .cbi-value-field .cbi-input-text,
.nsz-settings .cbi-value-field .cbi-input-select,
.nsz-settings .cbi-value-field .cbi-input-password { width:100%; max-width:520px; height:32px; padding:0 10px; border:1px solid #dbe3f0; border-radius:8px; background:#fff; font-size:12.5px; color:#283247; box-shadow:inset 0 1px 2px rgba(20,40,80,.03); }
.nsz-settings .cbi-value-field textarea { width:100%; max-width:720px; min-height:80px; padding:8px 10px; border:1px solid #dbe3f0; border-radius:8px; background:#fff; font-size:12.5px; line-height:1.6; color:#283247; box-shadow:inset 0 1px 2px rgba(20,40,80,.03); }
.nsz-settings .cbi-value-field .cbi-input-text:focus,
.nsz-settings .cbi-value-field .cbi-input-select:focus,
.nsz-settings .cbi-value-field .cbi-input-password:focus,
.nsz-settings .cbi-value-field textarea:focus { outline:none; border-color:#6b93ff; box-shadow:0 0 0 3px rgba(59,110,245,.12); }
.nsz-settings .cbi-checkbox { display:flex; align-items:center; min-height:22px; }
.nsz-settings .cbi-value-field input[type="checkbox"],
.nsz-settings .cbi-value-field input[type="radio"] { margin-top:0; vertical-align:middle; }
.nsz-settings .cbi-button { border-radius:8px; }
.nsz-settings .cbi-page-actions { margin:14px 0 0; padding:0; }
/* YARA 规则管理器 */
.nsz-yara-panel { margin:4px 0 10px; }
.nsz-yara-bar { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin:0 0 10px; }
.nsz-yara-pill { display:inline-flex; align-items:center; gap:5px; padding:3px 9px; border-radius:999px; font-size:11.5px; border:1px solid #e2e8f2; background:#f8fafc; color:#5a6579; }
.nsz-yara-pill.ok { color:#0f7b3f; border-color:#cfeadd; background:#f2fbf6; }
.nsz-yara-pill.off { color:#b42318; border-color:#f3d6d2; background:#fef5f4; }
.nsz-yara-pill.warn { color:#9a6700; border-color:#f0dfb5; background:#fff9e8; }
.nsz-yara-kv { font-size:11.5px; color:#68748a; }
.nsz-yara-table { width:100%; border-collapse:collapse; font-size:12px; }
.nsz-yara-table th, .nsz-yara-table td { padding:7px 8px; border-bottom:1px solid #eef2f8; text-align:left; vertical-align:middle; }
.nsz-yara-table th { color:#8792a6; font-weight:600; background:#fbfcff; }
.nsz-yara-table td.name { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; color:#26324a; }
.nsz-yara-table tr:hover td { background:#fafcff; }
.nsz-yara-badge { display:inline-block; padding:1px 6px; border-radius:5px; font-size:10.5px; background:#eef3ff; color:#3157c8; }
.nsz-yara-badge.core { background:#f1f2f4; color:#667085; }
.nsz-yara-badge.off { background:#fef5f4; color:#b42318; }
.nsz-yara-actions { display:flex; gap:6px; flex-wrap:wrap; }
.nsz-yara-actions .btn { padding:2px 8px; font-size:11.5px; line-height:1.5; }
.nsz-yara-empty { padding:18px 10px; color:#8792a6; font-size:12px; text-align:center; }
.nsz-yara-editor input[type="text"] { width:100%; box-sizing:border-box; height:32px; padding:0 9px; border:1px solid #dbe3f0; border-radius:7px; }
.nsz-yara-editor textarea { width:100%; box-sizing:border-box; border:1px solid #dbe3f0; border-radius:7px; padding:8px 9px; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px; line-height:1.55; color:#26324a; background:#fbfcff; }
.nsz-yara-editor label { display:block; margin:9px 0 4px; font-size:11.5px; color:#5f6b80; font-weight:600; }
.nsz-yara-result { margin-top:8px; padding:8px 9px; border-radius:7px; background:#0f172a; color:#d7e3ff; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:11px; line-height:1.5; white-space:pre-wrap; max-height:150px; overflow:auto; display:none; }
@media (max-width:760px) {
	.nsz-hero { padding:15px 16px; }
	.nsz-hero-title { font-size:18px; }
	.nsz-hero-sub { display:none; }
	.nsz-settings .cbi-value { grid-template-columns:1fr; gap:7px; }
	.nsz-settings .cbi-value-title { font-size:12.5px; }
	.nsz-settings .cbi-value-field { max-width:100%; }
	.nsz-tabs { top:auto; position:relative; }
}
`;

document.head.appendChild(E('link', { rel: 'stylesheet', href: '/luci-static/resources/netsanitizer/nav.css?v=20261219b' }));

var YARA_TEMPLATE = [
	'// NetSanitizer 自定义 YARA 规则',
	'// meta.action: alert（只记录）/ block（阻断当前响应）/ ban_ip（升级封禁，慎用）',
	'// meta.scope: any / html / js / php / pdf / pe / elf / office / apk / archive / text / binary',
	'// meta.severity: low / medium / high / critical',
	'rule Custom_Example',
	'{',
	'    meta:',
	'        author = "user"',
	'        description = "自定义规则示例"',
	'        severity = "medium"',
	'        action = "alert"',
	'        scope = "any"',
	'    strings:',
	'        $a = "example" ascii nocase',
	'    condition:',
	'        $a',
	'}',
	''
].join('\n');

function yaraFmtSize(n) {
	n = parseInt(n, 10) || 0;
	if (n >= 1024 * 1024)
		return (n / 1024 / 1024).toFixed(1) + ' MB';
	if (n >= 1024)
		return (n / 1024).toFixed(1) + ' KB';
	return n + ' B';
}

function yaraFmtTime(t) {
	t = parseInt(t, 10) || 0;
	if (!t)
		return '—';
	var d = new Date(t * 1000);
	function p(n) { return (n < 10 ? '0' : '') + n; }
	return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' +
		p(d.getHours()) + ':' + p(d.getMinutes());
}

function yaraMsg(el, text, cls) {
	if (!el)
		return;
	el.className = 'nsz-yara-kv' + (cls ? ' ' + cls : '');
	el.textContent = text;
}

function yaraRenderStatus(el) {
	if (!el)
		return;
	yaraMsg(el, _('状态加载中…'));
	callYaraStatus().then(function(st) {
		st = st || {};
		el.innerHTML = '';
		var bar = E('div', { class: 'nsz-yara-bar' });
		bar.appendChild(E('span', { class: 'nsz-yara-pill ' + (st.running ? 'ok' : 'off') },
			st.running ? _('运行中') : _('未运行')));
		bar.appendChild(E('span', { class: 'nsz-yara-pill' }, _('模式 ') + (st.mode || 'shadow')));
		bar.appendChild(E('span', { class: 'nsz-yara-pill' }, _('规则 ') + (st.rules || 0) + ' / ' + _('文件 ') + (st.rule_files || 0)));
		bar.appendChild(E('span', { class: 'nsz-yara-pill' + ((st.compile_errors || 0) > 0 ? ' warn' : '') },
			_('编译错误 ') + (st.compile_errors || 0)));
		bar.appendChild(E('span', { class: 'nsz-yara-pill' }, _('扫描 ') + (st.scans || 0) + ' / ' + _('命中 ') + (st.hits || 0)));
		bar.appendChild(E('span', { class: 'nsz-yara-pill' }, _('阻断 ') + (st.blocked || 0)));
		bar.appendChild(E('span', { class: 'nsz-yara-pill' }, _('热重载 ') + (st.reloads || 0)));
		var btn = E('button', { class: 'btn', click: function() { yaraRenderStatus(el); } }, _('刷新'));
		bar.appendChild(btn);
		el.appendChild(bar);

		var rh = st.rule_hits || {};
		var keys = Object.keys(rh).sort(function(a, b) { return (rh[b] || 0) - (rh[a] || 0); }).slice(0, 8);
		if (keys.length) {
			var table = E('table', { class: 'nsz-yara-table' });
			table.appendChild(E('thead', {}, E('tr', {}, [
				E('th', {}, _('命中规则')),
				E('th', { style: 'width:90px' }, _('次数'))
			])));
			var tb = E('tbody');
			keys.forEach(function(k) {
				tb.appendChild(E('tr', {}, [
					E('td', { class: 'name' }, k),
					E('td', {}, String(rh[k] || 0))
				]));
			});
			table.appendChild(tb);
			el.appendChild(table);
		}
	}).catch(function(e) {
		yaraMsg(el, _('状态读取失败：') + (e && e.message ? e.message : e), 'nsz-yara-pill off');
	});
}

function yaraRefreshAll() {
	var st = document.getElementById('nsz-yara-status');
	if (st)
		yaraRenderStatus(st);
	var rl = document.getElementById('nsz-yara-rules');
	if (rl)
		yaraRenderRules(rl);
}

function yaraRenderRules(el) {
	if (!el)
		return;
	yaraMsg(el, _('规则加载中…'));
	callYaraRules().then(function(res) {
		res = res || {};
		var rules = res.rules || [];
		el.innerHTML = '';
		var bar = E('div', { class: 'nsz-yara-bar' });
		bar.appendChild(E('button', {
			class: 'btn cbi-button cbi-button-apply',
			click: function() { yaraOpenEditor(null); }
		}, _('新建规则')));
		bar.appendChild(E('button', {
			class: 'btn',
			click: function() { yaraRenderRules(el); }
		}, _('刷新列表')));
		bar.appendChild(E('span', { class: 'nsz-yara-kv' },
			_('用户规则目录：') + (res.user_dir || '/etc/netsanitizer/yara/user')));
		el.appendChild(bar);

		if (!rules.length) {
			el.appendChild(E('div', { class: 'nsz-yara-empty' }, _('还没有自定义规则')));
			return;
		}
		rules.sort(function(a, b) {
			if (a.scope != b.scope)
				return a.scope == 'user' ? -1 : 1;
			return String(a.name).localeCompare(String(b.name));
		});

		var table = E('table', { class: 'nsz-yara-table' });
		table.appendChild(E('thead', {}, E('tr', {}, [
			E('th', {}, _('规则文件')),
			E('th', { style: 'width:74px' }, _('来源')),
			E('th', { style: 'width:74px' }, _('状态')),
			E('th', { style: 'width:86px' }, _('大小')),
			E('th', { style: 'width:132px' }, _('更新时间')),
			E('th', { style: 'width:190px' }, _('操作'))
		])));
		var tb = E('tbody');
		rules.forEach(function(r) {
			var enabled = !!r.enabled;
			var isUser = r.scope == 'user';
			var act = E('td', { class: 'nsz-yara-actions' });
			act.appendChild(E('button', {
				class: 'btn',
				click: function() { yaraOpenEditor(r); }
			}, isUser ? _('编辑') : _('查看')));
			if (isUser) {
				act.appendChild(E('button', {
					class: 'btn',
					click: function() { yaraToggleRule(r, el); }
				}, enabled ? _('停用') : _('启用')));
				act.appendChild(E('button', {
					class: 'btn cbi-button-negative',
					click: function() { yaraDeleteRule(r, el); }
				}, _('删除')));
			}
			tb.appendChild(E('tr', {}, [
				E('td', { class: 'name' }, r.name),
				E('td', {}, E('span', { class: 'nsz-yara-badge' + (isUser ? '' : ' core') }, isUser ? _('用户') : _('内置'))),
				E('td', {}, E('span', { class: 'nsz-yara-badge' + (enabled ? '' : ' off') }, enabled ? _('启用') : _('停用'))),
				E('td', {}, yaraFmtSize(r.size)),
				E('td', {}, yaraFmtTime(r.mtime)),
				act
			]));
		});
		table.appendChild(tb);
		el.appendChild(table);
	}).catch(function(e) {
		yaraMsg(el, _('规则列表读取失败：') + (e && e.message ? e.message : e), 'nsz-yara-pill off');
	});
}

function yaraToggleRule(rule, listEl) {
	var next = rule.enabled ? 0 : 1;
	callYaraRuleToggle(rule.name, next).then(function(res) {
		if (!res || !res.ok)
			throw new Error(res && res.error ? res.error : _('操作失败'));
		ui.addNotification(null, E('p', {}, (next ? _('已启用 ') : _('已停用 ')) + rule.name), 'info');
		setTimeout(function() { yaraRenderRules(listEl); yaraRefreshAll(); }, (res.reload_in_ms || 2000) + 300);
	}).catch(function(e) {
		ui.addNotification(null, E('p', {}, _('操作失败：') + (e && e.message ? e.message : e)), 'error');
	});
}

function yaraDeleteRule(rule, listEl) {
	var foot = E('div', { class: 'right' }, [
		E('button', { class: 'btn', click: ui.hideModal }, _('取消')),
		E('button', {
			class: 'btn cbi-button-negative',
			click: function() {
				callYaraRuleDelete(rule.name).then(function(res) {
					if (!res || !res.ok)
						throw new Error(res && res.error ? res.error : _('删除失败'));
					ui.hideModal();
					setTimeout(function() {
						ui.addNotification(null, E('p', {}, _('已删除 ') + rule.name), 'info');
						yaraRenderRules(listEl);
						yaraRefreshAll();
					}, 150);
					setTimeout(function() { yaraRenderRules(listEl); yaraRefreshAll(); }, (res.reload_in_ms || 2000) + 300);
				}).catch(function(e) {
					ui.addNotification(null, E('p', {}, _('删除失败：') + (e && e.message ? e.message : e)), 'error');
				});
			}
		}, _('确认删除'))
	]);
	ui.showModal(_('删除 YARA 规则'), [
		E('p', {}, _('确认删除规则文件 "') + rule.name + _('"？删除后可在 ') +
			'/etc/netsanitizer/yara/user/.trash' + _(' 找回。')),
		foot
	]);
}

function yaraOpenEditor(rule) {
	if (rule) {
		callYaraRuleGet(rule.name, rule.scope).then(function(res) {
			if (!res || !res.ok)
				throw new Error(res && res.error ? res.error : _('读取失败'));
			yaraShowEditor(rule.name, res.source || '', rule.scope == 'core');
		}).catch(function(e) {
			ui.addNotification(null, E('p', {}, _('读取规则失败：') + (e && e.message ? e.message : e)), 'error');
		});
		return;
	}
	yaraShowEditor('', YARA_TEMPLATE, false);
}

function yaraShowEditor(name, source, readonly) {
	var nameAttrs = { type: 'text', value: name || '', placeholder: 'my-rule.yar' };
	var taAttrs = { rows: 18, spellcheck: 'false' };
	if (readonly) {
		nameAttrs.disabled = 'disabled';
		taAttrs.readonly = 'readonly';
	}
	var nameInput = E('input', nameAttrs);
	var ta = E('textarea', taAttrs, source || '');
	var sample = E('textarea', { rows: 4, placeholder: _('粘贴一段样例内容，用于测试当前规则是否命中') });
	var result = E('pre', { class: 'nsz-yara-result' });
	var msg = E('div', { class: 'nsz-yara-kv' });
	var body = E('div', { class: 'nsz-yara-editor' }, [
		E('label', {}, _('规则文件名（必须以 .yar 或 .yara 结尾）')),
		nameInput,
		E('label', {}, _('规则内容')),
		ta,
		E('label', {}, _('样例测试（可选，最多 64KB）')),
		sample,
		msg,
		result
	]);

	function showResult(obj) {
		if (obj && typeof obj.check === 'string') {
			try { obj.check = JSON.parse(obj.check); } catch (e) { /* keep raw */ }
		}
		result.style.display = 'block';
		result.textContent = JSON.stringify(obj, null, 2);
	}

	function check(save) {
		var src = ta.value || '';
		var n = (nameInput.value || '').trim();
		if (!src.trim()) {
			yaraMsg(msg, _('规则内容不能为空'), 'nsz-yara-pill off');
			return;
		}
		if (save && !n) {
			yaraMsg(msg, _('请填写规则文件名'), 'nsz-yara-pill off');
			return;
		}
		yaraMsg(msg, _('校验中…'));
		callYaraRuleCheck(src).then(function(res) {
			showResult(res);
			if (!res || !res.ok) {
				yaraMsg(msg, _('校验失败'), 'nsz-yara-pill off');
				return;
			}
			if (!save) {
				yaraMsg(msg, _('语法校验通过'), 'nsz-yara-pill ok');
				return;
			}
			return callYaraRuleSave(n, src).then(function(out) {
				if (!out || !out.ok)
					throw new Error(out && out.error ? out.error : _('保存失败'));
				ui.hideModal();
				setTimeout(function() {
					ui.addNotification(null, E('p', {}, _('已保存 ') + n + _('，规则将在约 2 秒内热重载')), 'info');
					yaraRefreshAll();
				}, 150);
				setTimeout(yaraRefreshAll, (out.reload_in_ms || 2000) + 300);
			});
		}).catch(function(e) {
			yaraMsg(msg, _('保存失败：') + (e && e.message ? e.message : e), 'nsz-yara-pill off');
		});
	}

	var foot = E('div', { class: 'right' }, []);
	if (!readonly) {
		foot.appendChild(E('button', { class: 'btn', click: function() { check(false); } }, _('校验')));
		foot.appendChild(E('button', {
			class: 'btn',
			click: function() {
				callYaraRuleTest(ta.value || '', sample.value || '').then(function(res) {
					showResult(res);
					yaraMsg(msg, res && res.hit ? _('样例命中') : _('样例未命中'), res && res.hit ? 'nsz-yara-pill warn' : 'nsz-yara-kv');
				}).catch(function(e) {
					yaraMsg(msg, _('测试失败：') + (e && e.message ? e.message : e), 'nsz-yara-pill off');
				});
			}
		}, _('测试样例')));
		foot.appendChild(E('button', {
			class: 'btn cbi-button cbi-button-apply',
			click: function() { check(true); }
		}, _('校验并保存')));
	}
	foot.appendChild(E('button', { class: 'btn', click: ui.hideModal }, _('关闭')));
	ui.showModal(readonly ? _('查看内置 YARA 规则') : (name ? _('编辑 YARA 规则') : _('新建 YARA 规则')), [ body, foot ]);
}

function yaraInit(node) {
	var st = node.querySelector('#nsz-yara-status');
	if (st)
		yaraRenderStatus(st);
	var rl = node.querySelector('#nsz-yara-rules');
	if (rl)
		yaraRenderRules(rl);
}


/* ===== 部署自检：比对安装包文件清单与磁盘实际文件 ===== */
var callDeployCheck = rpc.declare({ object: 'netsanitizer', method: 'deploycheck', params: [ 'refresh' ] });

function deployChip(text, ok) {
	var el = document.createElement('span');
	el.className = 'nsz-chip';
	el.textContent = text;
	el.style.cssText = 'display:inline-flex;align-items:center;gap:6px;padding:3px 9px;border:1px solid ' +
		(ok ? '#cfeadd' : '#e3e8f2') + ';border-radius:999px;background:' + (ok ? '#f2fbf6' : '#fff') +
		';font-size:11.5px;color:' + (ok ? '#0f7b3f' : '#5a6579');
	return el;
}

function deployTable(rows) {
	var tb = document.createElement('table');
	tb.className = 'nsz-table';
	tb.style.cssText = 'width:100%;border-collapse:collapse;font-size:12px;margin-top:6px;table-layout:fixed';
	var head = document.createElement('tr');
	[ [ _('类型'), '86px', '' ], [ _('文件'), '38%', 'mono' ], [ _('说明'), '', '' ] ].forEach(function(col) {
		var th = document.createElement('th');
		th.textContent = col[0];
		th.style.cssText = 'text-align:left;padding:6px 8px;border-bottom:1px solid #e8edf5;color:#8590a5;font-weight:600;' +
			(col[1] ? 'width:' + col[1] + ';' : '');
		head.appendChild(th);
	});
	tb.appendChild(head);
	rows.forEach(function(r) {
		var tr = document.createElement('tr');
		var c1 = document.createElement('td');
		c1.textContent = r.kind;
		c1.style.cssText = 'padding:6px 8px;border-bottom:1px solid #f2f5fa;color:' + r.cls + ';font-weight:600';
		var c2 = document.createElement('td');
		c2.textContent = r.path;
		c2.style.cssText = 'padding:6px 8px;border-bottom:1px solid #f2f5fa;font-family:ui-monospace,Menlo,Consolas,monospace;' +
			'word-break:break-all;color:#1f2430';
		var c3 = document.createElement('td');
		c3.textContent = r.reason;
		c3.style.cssText = 'padding:6px 8px;border-bottom:1px solid #f2f5fa;color:#6b768c';
		tr.appendChild(c1); tr.appendChild(c2); tr.appendChild(c3);
		tb.appendChild(tr);
	});
	return tb;
}

function deployInit(pane) {
	var card = document.createElement('div');
	card.style.cssText = 'margin:14px 18px 18px;padding:16px 18px 18px;border:1px solid #e4eaf4;border-radius:16px;' +
		'background:#fff;box-shadow:0 6px 20px rgba(35,60,110,.05)';

	var head = document.createElement('div');
	head.style.cssText = 'display:flex;align-items:center;gap:8px;flex-wrap:wrap';
	var title = document.createElement('div');
	title.style.cssText = 'font-size:14px;font-weight:700;color:#1f2430';
	title.textContent = _('部署自检');
	head.appendChild(title);

	var chips = document.createElement('div');
	chips.style.cssText = 'display:flex;gap:6px;flex-wrap:wrap;flex:1 1 auto';
	head.appendChild(chips);

	var btnCheck = document.createElement('button');
	btnCheck.className = 'btn cbi-button cbi-button-apply';
	btnCheck.textContent = _('立即检查');
	var btnCopy = document.createElement('button');
	btnCopy.className = 'btn cbi-button cbi-button-reset';
	btnCopy.textContent = _('复制问题清单');
	btnCopy.disabled = true;
	head.appendChild(btnCheck);
	head.appendChild(btnCopy);
	card.appendChild(head);

	var hint = document.createElement('div');
	hint.style.cssText = 'margin-top:7px;font-size:11.5px;color:#8590a5;line-height:1.65';
	hint.textContent = _('比对安装包文件清单与磁盘上的实际文件：缺失=该功能会直接失效；被替换=二进制或脚本与包内不一致；多出=不在清单内的手工文件。只读检查，不改动任何文件。');
	card.appendChild(hint);

	var out = document.createElement('div');
	out.style.cssText = 'margin-top:12px;font-size:12px;color:#8590a5';
	out.textContent = _('点“立即检查”开始。');
	card.appendChild(out);
	pane.appendChild(card);

	var lastProblems = [];

	function setChips(d) {
		chips.textContent = '';
		if (!d) {
			return;
		}
		var src = d.source === 'package-list' ? _('清单：安装包')
			: (d.source === 'opkg-db' ? _('清单：opkg 记录') : _('清单：不可用'));
		chips.appendChild(deployChip(src, d.source !== 'none'));
		chips.appendChild(deployChip(_('版本 ') + (d.package_version || '—')));
		if (typeof d.expected === 'number') {
			chips.appendChild(deployChip(_('应装 ') + d.expected));
		}
		chips.appendChild(deployChip(
			_('缺失 ') + (d.missing_count || 0) + _(' · 被替换 ') + (d.modified_count || 0) +
			_(' · 多出 ') + (d.extra_count || 0), !!d.ok));
	}

	function render(d) {
		out.textContent = '';
		out.style.cssText = 'margin-top:12px;font-size:12px;color:#1f2430';
		if (!d || d.error) {
			var err = document.createElement('div');
			err.style.cssText = 'font-size:12px;color:#c0362c';
			err.textContent = _('自检失败：') + ((d && d.error) || _('无返回'));
			out.appendChild(err);
			setChips(null);
			return;
		}
		setChips(d);
		var rows = [];
		(d.missing || []).forEach(function(x) { rows.push({ kind: _('缺失'), path: x.path, reason: x.reason, cls: '#c0362c' }); });
		(d.modified || []).forEach(function(x) { rows.push({ kind: _('被替换'), path: x.path, reason: x.reason, cls: '#b26a00' }); });
		(d.extra || []).forEach(function(x) { rows.push({ kind: _('多出'), path: x.path, reason: x.reason, cls: '#5a6579' }); });
		lastProblems = rows;

		var sum = document.createElement('div');
		sum.style.cssText = 'font-size:12.5px;font-weight:600;color:' + (d.ok ? '#0f7b3f' : '#c0362c');
		sum.textContent = d.ok
			? (_('全部一致：清单内 ') + d.expected + _(' 个文件都在位'))
			: (_('发现问题 ') + ((d.missing_count || 0) + (d.modified_count || 0)) + _(' 个'));
		out.appendChild(sum);

		if (rows.length) {
			out.appendChild(deployTable(rows));
		}
		if (d.source === 'none') {
			var nb = document.createElement('div');
			nb.style.cssText = 'margin-top:8px;font-size:11.5px;color:#b26a00';
			nb.textContent = _('没找到安装包文件清单（/etc/netsanitizer/package-files.lst 或 opkg 记录），只能列出“不在清单内”的手工文件；请用正式安装包重装以恢复清单。');
			out.appendChild(nb);
		}
		var foot = document.createElement('div');
		foot.style.cssText = 'margin-top:8px;font-size:11px;color:#9aa4b8';
		foot.textContent = _('检查时间 ') + (d.checked_at || '—');
		out.appendChild(foot);
		btnCopy.disabled = !rows.length;
	}

	function run(refresh) {
		btnCheck.disabled = true;
		out.style.cssText = 'margin-top:12px;font-size:12px;color:#8590a5';
		out.textContent = _('检查中…（要读一遍清单内文件的 md5，稍等）');
		callDeployCheck(refresh ? '1' : '0').then(function(d) {
			btnCheck.disabled = false;
			render(d);
		}).catch(function(e) {
			btnCheck.disabled = false;
			render({ error: (e && e.message) || _('rpc 调用失败') });
		});
	}

	btnCheck.addEventListener('click', function() { run(true); });
	btnCopy.addEventListener('click', function() {
		var text = lastProblems.map(function(r) { return r.kind + '\t' + r.path + '\t' + r.reason; }).join('\n');
		var done = function() { ui.addNotification(null, E('p', {}, _('问题清单已复制到剪贴板')), 'info'); };
		if (navigator.clipboard && navigator.clipboard.writeText) {
			navigator.clipboard.writeText(text).then(done).catch(function() { window.prompt(_('复制下面的清单'), text); });
		} else {
			window.prompt(_('复制下面的清单'), text);
		}
	});
}

return view.extend({
	handleSaveApply: function(ev, mode) {
		return this.super('handleSaveApply', [ev, mode]).then(function() {
			return callInit('netsanitizer', 'restart').catch(function() { return; });
		}).then(function() {
			ui.addNotification(null, E('p', {}, _('配置已保存，NetSanitizer 已重启。')), 'info');
			setTimeout(function() { location.reload(); }, 1200);
		});
	},

	/* 原生 handleSave 只写 UCI 并重渲染表单，会把下面的自定义分页/信息条
	   冲掉（表现为 18 个分组全部平铺）。保存成功后整页重载，恢复统一布局；
	   与“保存并应用”的区别是这里不重启服务。 */
	handleSave: function(ev) {
		return this.super('handleSave', [ev]).then(function() {
			setTimeout(function() { location.reload(); }, 400);
		});
	},

	load: function() {
		return uci.load('netsanitizer');
	},

	render: function() {
		/* 所有分组始终参与保存；隐藏只靠 CSS，不影响取值 */
		form.Value.prototype.isActive = function() { return true; };
		form.Flag.prototype.isActive = function() { return true; };

		/* 历史配置可能写入语义响应体上限 2048KB，而引擎内部硬上限是 512KB。
		   校验范围 64~512 不覆盖旧值会导致整页保存被拦截（“响应体上限包含无效值”），
		   这里把越界值就地收敛，保存后写回 512。 */
		var semKB = parseInt(uci.get('netsanitizer', 'main', 'semantic_max_kb'), 10);
		if (semKB > 512 || (semKB > 0 && semKB < 64))
			uci.set('netsanitizer', 'main', 'semantic_max_kb', '512');

		/* 上游代理总开关不再在页面初始化时 uci.set 预写。
		   原因：uci.set 只写 changes，而 LuCI 的 uci.get(config, section) 会把
		   changes 合并进 values 的同一对象（引用污染）。预写后 values 里凭空多出
		   upstream_proxy_enable，而磁盘配置并没有这个键；一旦该控件在保存时取不到
		   值走 remove 分支，就会 uci/delete 一个不存在的键，rpcd 直接返回
		   “ubus code 4 未找到资源”，整页保存失败。
		   现在依赖 option 的 default='1'（见 upstream_proxy_enable 定义），
		   前端显示与后端缺省一致，保存时按勾选状态正常写入 0/1，不再产生幽灵删除。 */

		var m, s, o, allOpts = [], optTab, activeTab = 'runtime';
		/* 标题行兜底：某些 LuCI 版本 rawhtml 不生效，<h3> 会变成纯文本，这里用 name 反查标题 */
		var tabTitles = {};
		var legacyMode = uci.get('netsanitizer', 'main', 'engine_mode') || 'go';
		var archDefault = uci.get('netsanitizer', 'main', 'arch_mode');
		var choiceDefault = uci.get('netsanitizer', 'main', 'engine_choice');
		if (!archDefault)
			archDefault = legacyMode === 'go' ? 'single' : 'dual';
		if (!choiceDefault) {
			if (legacyMode === 'rust' || legacyMode === 'dual')
				choiceDefault = 'both';
			else
				choiceDefault = 'go';
		}
		if (archDefault === 'single' && choiceDefault === 'both')
			choiceDefault = 'rust';

		/* tabbed map：非当前标签的选项默认会被 remove；逐个 option 标记 retain */
		function opt(s) {
			var o = s.option.apply(s, Array.prototype.slice.call(arguments, 1));
			o.retain = true;
			allOpts.push(o);
			return o;
		}

		/* 双保险：parse 时强制 retain，避免隐藏标签的选项被删除 */
		/* 只保存当前标签：其他标签的控件状态在隐藏时不可靠，直接跳过 */
		m = new form.Map('netsanitizer', _('基本设置'),
			_('NetSanitizer 运行参数。保存后需要重启服务生效。'));

		s = m.section(form.NamedSection, 'main', 'main');
		s.anonymous = true;

		/* 单页分组：每个“标签”用小标题分隔，所有控件始终在 DOM 内，保存不会丢值 */
		var tabSeen = false;
		function startTab(name, title) {
			if (!tabSeen) {
				tabSeen = true;
			} else {
				var h = s.option(form.DummyValue, '_hdr_' + name);
				h.rawhtml = true;
				h.default = '<h3 style="margin:18px 0 8px">' + title + '</h3>';
				tabTitles['_hdr_' + name] = title;
			}
			optTab = function() {
				var item = s.option.apply(s, arguments);
				allOpts.push(item);
				return item;
			};
		}
		startTab('runtime', _('运行'));

		o = optTab(form.Flag, 'enabled', _('启用服务'));
		o.default = '0';
		o.rmempty = false;
		o.description = _('关闭后进程退出，不再过滤任何流量。');

		o = optTab(form.ListValue, 'mode', _('运行模式'));
		o.value('transparent', _('透明代理'));
		o.value('explicit', _('显式代理'));
		o.default = 'transparent';
		o.description = _('透明代理需要 nft TPROXY 规则配合；显式代理用于调试。');

		o = optTab(form.ListValue, 'arch_mode', _('架构模式'));
		o.default = archDefault;
		o.value('single', _('单架构（只运行一种边缘组件）'));
		o.value('dual', _('双架构（Go 边缘 + Rust sidecar）'));
		o.description = _('单架构：只运行 Go 或兼容 Rust 边缘。双架构：Go 固定接收 TLS/HTTP/H3，Rust 以 sidecar 形式提供规则/CSS/语义；Go 按请求类型分发并兜底。');
		o.onchange = function(ev, section_id, value) {
			if (value !== 'single' || uci.get('netsanitizer', 'main', 'engine_choice') !== 'both')
				return;
			// 单架构 + 双引擎没有意义：保存前归一为 Rust 单引擎，避免 UCI 里留下无效组合。
			uci.set('netsanitizer', 'main', 'engine_choice', 'rust');
			var wrap = document.getElementById('cbi-netsanitizer-main-engine_choice');
			var sel = wrap ? wrap.querySelector('select') : null;
			if (sel)
				sel.value = 'rust';
		};

		o = optTab(form.ListValue, 'engine_choice', _('过滤引擎'));
		o.default = choiceDefault;
		o.value('go', _('Go 单引擎（内置规则/CSS/语义）'));
		o.value('rust', _('Rust 单引擎（兼容边缘）'));
		o.value('both', _('Go 边缘 + Rust sidecar（推荐）'));
		o.onchange = function(ev, section_id, value) {
			if (value !== 'both' || uci.get('netsanitizer', 'main', 'arch_mode') !== 'single')
				return;
			// 双引擎必须有两条边缘；选双引擎时把架构同步为双架构。
			uci.set('netsanitizer', 'main', 'arch_mode', 'dual');
			var wrap = document.getElementById('cbi-netsanitizer-main-arch_mode');
			var sel = wrap ? wrap.querySelector('select') : null;
			if (sel)
				sel.value = 'dual';
		};
		o.description = _('单架构 + Go：仅 Go 内置引擎。单架构 + Rust：兼容 Rust 边缘，Go 只做动作辅助。双架构 + Go：Go 边缘 + Rust 影子对拍。双架构 + Rust / Go+Rust：Go 固定边缘接收流量，Rust sidecar 负责规则/CSS/语义，Go 负责分发与兜底；旧回滚模式仅保留兼容。');

		startTab('dual', _('双架构（Go / Rust 边缘）'));

		var curOwner = uci.get('netsanitizer', 'main', 'edge_owner') || 'auto';
		o = optTab(form.ListValue, 'edge_owner', _('边缘归属'));
		o.default = curOwner;
		o.value('auto', _('自动（按架构模式 + 过滤引擎决定）'));
		o.value('go', _('强制 Go 边缘（Go 接收 TLS/H2/H3，Rust 仅 sidecar）'));
		o.value('rust', _('强制 Rust 边缘（Go 只做动作辅助 / 热备）'));
		o.description = _('决定“谁接收 TLS/H2/H3 生产流量”。auto：单架构→Go；双架构 + Go 引擎→Go（Rust 影子对拍）；双架构 + 双引擎→Rust 边缘接管；双架构 + Rust→Go 主边缘、Rust 热备。强制 Rust 需要 /usr/bin/netsanitizer-edge 存在且端口不冲突，否则启动时自动回落 Go 并写日志。切换后保存并重启服务生效；实际生效值写在 /tmp/netsanitizer-edge-active，启动日志的 edge plan 行也会打印。');

		o = optTab(form.Value, 'rust_edge_port', _('Rust 边缘 TCP 端口'));
		o.datatype = 'port';
		o.default = '28080';
		o.placeholder = '28080';
		o.description = _('仅 Rust 边缘生效：nft TPROXY 的目标端口随边缘归属自动切换。必须与 Go 监听端口、H3/DNS 端口互不冲突，冲突时清理函数会回落 Go 边缘。');

		o = optTab(form.Value, 'rust_edge_h3_port', _('Rust 边缘 HTTP/3 端口'));
		o.datatype = 'port';
		o.default = '28443';
		o.placeholder = '28443';
		o.description = _('仅 Rust 边缘生效：客户端 UDP/443 经 nft redirect 到该端口。Go 边缘用 quic_port（默认 18443）。');

		o = optTab(form.Value, 'dns_listen_edge', _('Rust 边缘 DNS 监听'));
		o.default = '127.0.0.1:15355';
		o.placeholder = '127.0.0.1:15355';
		o.description = _('仅 Rust 边缘生效：Rust 自带 DNS 服务的监听地址，dnsmasq 的上游与 nft 的 53 重定向都跟随它。Go 边缘用 dns_listen（默认 127.0.0.1:15353）。格式为 IP:端口。');

		o = optTab(form.Flag, 'app_scope_drop', _('丢弃 $app 作用域规则'));
		o.default = '0';
		o.rmempty = false;
		o.description = _('默认关闭（忽略 $app 作用域，规则照常生效）。开启后把带 $app 的阻断规则整条丢弃、带 $app 的例外规则同样丢弃，仅保留“明确按 App 双栈判定”的语义；用于规则集里 $app 标注与实际流量不符、出现误杀时。两端（Go / Rust）读取同一开关，保证判定一致。');

		o = optTab(form.Flag, 'rust_jsonprune', _('Rust 原生$jsonprune'));
		o.default = '1';
		o.rmempty = false;
		o.description = _('开启后由 Rust 边缘直接按 JSONPath 剪掉 JSON 响应里的广告字段（$.ads[*]、$..ads 等），不再经 Go 动作往返。个别站点被剪坏时关掉即可回退到 Go 响应动作路径。');

		o = optTab(form.Value, 'rust_workers', _('Rust 边缘 Tokio 线程数'));
		o.datatype = 'uinteger';
		o.default = '0';
		o.description = _('0 = 按 CPU 核数自动，上限 4。线程越多握手并发越高，但常驻内存也会增加；N100 这类 4 核机器保持自动即可。');

		o = optTab(form.Value, 'rust_blocking_threads', _('Rust 阻塞线程数'));
		o.datatype = 'uinteger';
		o.default = '8';
		o.description = _('证书解析、文件读取等阻塞任务的线程池大小（1~64，默认 8）。规则集很大时可适当加到 12 以减少加载期排队。');

		o = optTab(form.Value, 'rust_instances', _('Rust 边缘实例数（多进程）'));
		o.datatype = 'uinteger';
		o.default = '1';
		o.placeholder = '1';
		o.description = _('1 = 单进程（推荐，规则集与证书缓存只有一份）。2~4 = 多个 netsanitizer-edge 进程监听同一端口（SO_REUSEPORT），由内核按连接四元组分流，和 Go 的「实例数」同口径。代价是每个进程各自加载一份规则集（当前约 48k 条，单进程常驻约 155MB），2 实例约 310MB，且 DNS 只由实例 0 承担。握手是瓶颈时再开到 2。多进程下聚合状态由实例 0 写入 /tmp/netsanitizer-<端口>.status，概览计数为各实例之和。');

		o = optTab(form.Value, 'edge_shards', _('Rust 接收分片（SO_REUSEPORT）'));
		o.datatype = 'uinteger';
		o.default = '0';
		o.placeholder = '0';
		o.description = _('0 = 自动（等于 Tokio 线程数，上限 4），1 = 单 listener，2~8 = 同端口多 listener。多个 socket 由内核按连接四元组哈希分流，接受队列不再被单个 accept 任务串行化；规则集、计数器、证书缓存仍只有一份（不是多进程，不增加内存）。内核不支持时自动退化为单 listener。');

		o = optTab(form.Value, 'edge_h3_shards', _('Rust H3 socket 分片'));
		o.datatype = 'uinteger';
		o.default = '0';
		o.placeholder = '0';
		o.description = _('0 = 自动（min(2, 接收分片)），1~8 指定 QUIC UDP socket 个数。QUIC 握手（含叶证书签发）是 CPU 热点，多个 endpoint 可让握手并行；同一条连接固定落在同一个 socket，不会出现流乱序。');

		o = optTab(form.Flag, 'edge_auto_recover', _('Rust 边缘故障自动回切'));
		o.default = '0';
		o.rmempty = false;
		o.description = _('双架构下守卫常驻，两个方向都兜：Rust 连续 3 次不健康（端口不可连 / 状态 15 秒没更新 / DNS 探针失败）自动切 Go；Go 挂了或切换后自检不过而 Rust 健康，自动切回 Rust。本开关只控制“Rust 恢复后是否自动切回”：开启则 Rust 连续健康 6 个周期（约 18 秒）自动回切，关闭则保持 Go 接管直到手动执行 /usr/bin/netsanitizer-edge-apply rust。');

		o = optTab(form.Value, 'edge_supervisor_interval', _('边缘健康检查间隔（秒）'));
		o.datatype = 'uinteger';
		o.default = '3';
		o.description = _('1~30 秒，默认 3。间隔越短回切越快，但每次都会对 Rust/Go 边缘各做一次 TCP 探测。连续失败 3 次触发回切。');

		o = optTab(form.Value, 'listen', _('Go 监听地址'));
		o.default = '[::]:18080';
		o.placeholder = '[::]:18080';
		o.description = _('支持 IPv4/IPv6 双栈：[::] 表示同时监听 IPv4 和 IPv6，0.0.0.0 仅监听 IPv4。透明代理不要填 127.0.0.1；关闭 IPv4/IPv6 接管只影响 nft 规则，不改变这里的监听地址。');

		o = optTab(form.Value, 'instances', _('Go 实例数'));
		o.datatype = 'uinteger';
		o.default = '0';
		o.description = _('只作用于 Go 边缘：0 = 按 CPU 核数自动；多进程时每个实例一个端口。A/B 模式固定两个实例，分别监听 18080/18081，由 nft 的 ab_split 规则分流。Rust 边缘不读取此项：Rust 用“接收分片（SO_REUSEPORT）”在单进程内做多 socket 分流，见上方的 edge_shards / edge_h3_shards。');

		o = optTab(form.Value, 'quic_port', _('Go HTTP/3 MITM 端口'));
		o.datatype = 'port';
		o.default = '18443';
		o.description = _('只作用于 Go 边缘：仅在 quic_mode=mitm 时使用。当前 H3 由 Go 实例 0 接管 18443；旧 Rust 边缘回滚时才使用 28443。');

		o = optTab(form.ListValue, 'process_mode', _('Go 进程模型'));
		o.default = 'multi';
		o.value('multi', _('多进程（默认，故障隔离）'));
		o.value('single', _('单进程多监听（实验，省内存/共享连接池）'));
		o.value('ab', _('A/B 双进程独立端口（18080/18081）'));
		o.description = _('只作用于 Go 边缘；Rust 边缘固定单进程、不读取此项（Rust 用 edge_shards 在进程内做多 socket 分流）。单进程模式让一个 netsanitizerd 监听全部端口，规则、证书缓存和上游连接池只保留一份，适合 4GB 以上内存；A/B 模式让两个进程分别监听 18080/18081，nft 按 ab_split 把新连接分到 A/B，避免 SO_REUSEPORT 的内核四元组偏斜。');

		o = optTab(form.ListValue, 'ab_split', _('A/B 分流方式'));
		o.value('conn', _('按新建连接轮询（推荐，上游 NAT 下 50/50）'));
		o.value('client', _('按源 IP 固定（无上游 NAT 时保留客户端状态）'));
		o.value('dest', _('按目标 IP 固定（保留同站点进程状态）'));
		o.default = 'conn';
		o.description = _('仅 process_mode=ab 生效。NetSanitizer 挂在主路由后面时，IPv4 源地址已被主路由 NAT 成同一个地址，按源 IP 会全部落到 A；conn 按每条新连接轮询，保证 A/B 样本量接近。client 适合 NetSanitizer 直接作为客户端网关的拓扑；dest 按目标 IP 固定，能保留同一站点的证书/规则缓存，但不同站点流量可能不均。');

		o = optTab(form.ListValue, 'threads', _('Go 调度线程数'));
		o.value('0', _('自动（多线程，按 CPU 核数）'));
		o.value('1', _('单线程（最省内存/CPU）'));
		o.value('2', _('双线程'));
		o.value('4', _('四线程'));
		o.default = '0';
		o.description = _('每个 Go 实例内部的调度并发度；Rust sidecar 的并发由 Rust 页的 worker 线程控制，二者不要混淆。');

		o = optTab(form.ListValue, 'timezone', _('日志时区'));
		[ [ 'Asia/Shanghai', _('北京 / 上海（UTC+8，默认）') ],
		  [ 'Asia/Hong_Kong', _('香港（UTC+8）') ],
		  [ 'Asia/Taipei', _('台北（UTC+8）') ],
		  [ 'Asia/Tokyo', _('东京（UTC+9）') ],
		  [ 'Asia/Seoul', _('首尔（UTC+9）') ],
		  [ 'Asia/Singapore', _('新加坡（UTC+8）') ],
		  [ 'UTC', _('协调世界时 UTC') ],
		  [ 'Europe/London', _('伦敦（UTC+0/+1）') ],
		  [ 'America/New_York', _('纽约（UTC-5/-4）') ],
		  [ 'America/Los_Angeles', _('洛杉矶（UTC-8/-7）') ] ].forEach(function(t) {
			o.value(t[0], t[1]);
		});
		o.default = 'Asia/Shanghai';
		o.description = _('影响日志时间、拦截记录时间与分析刷新时间。程序内嵌时区库，不依赖路由器 /usr/share/zoneinfo。');

		o = optTab(form.Value, 'stats_days', _('统计保留天数'));
		o.default = '30';
		o.datatype = 'range(7,30)';
		o.description = _('概览按日累计统计的保留天数，范围 7~30 天；只影响统计历史，不影响拦截日志和规则。');

		/* ---- P0 流量观察（独立进程，只采集不拦截） ---- */
		startTab('flow', _('流量观察'));

		o = optTab(form.Flag, 'flow_enabled', _('启用独立流量观察引擎'));
		o.default = '0';
		o.rmempty = false;
		o.description = _('单独启动 netsanitizer-flow-rs，用 AF_PACKET 采集 br-lan 的流级特征（包长/间隔/突发/首包序列），不改写、不拦截任何流量。用于与 DECRYPT/PASS/ENGINE-BLOCK/DNS-BLOCK 日志做对比分析；默认关闭。');

		o = optTab(form.Value, 'flow_iface', _('采集接口'));
		o.default = 'br-lan';
		o.placeholder = 'br-lan';
		o.depends('flow_enabled', '1');
		o.description = _('一般填 LAN 网桥 br-lan；只采集该接口上至少一端属于本接口网段的流，并自动排除路由器自身地址产生的 DNS/SSH/LuCI 流量。');

		o = optTab(form.Value, 'flow_interval', _('快照周期'));
		o.default = '1s';
		o.placeholder = '1s';
		o.depends('flow_enabled', '1');
		o.description = _('latest.json/status.json 的刷新周期，Go duration 格式（1s、500ms、2s）。周期越短越实时，磁盘写入也越频繁。');

		o = optTab(form.Value, 'flow_tcp_idle', _('TCP 流空闲过期'));
		o.default = '3m';
		o.placeholder = '3m';
		o.depends('flow_enabled', '1');
		o.description = _('TCP 流超过该时长没有新包就视为关闭并移入 closed.jsonl；长连接下载可适当加大，过小会切碎统计。');

		o = optTab(form.Value, 'flow_udp_idle', _('UDP 流空闲过期'));
		o.default = '30s';
		o.placeholder = '30s';
		o.depends('flow_enabled', '1');
		o.description = _('UDP 无连接，只能按首包五元组和空闲时间归并；30s 适合 QUIC/视频，过大会让内存里积累过多短流。');

		o = optTab(form.Value, 'flow_max_flows', _('流表上限'));
		o.datatype = 'uinteger';
		o.default = '50000';
		o.depends('flow_enabled', '1');
		o.description = _('同时跟踪的 5 元组上限；超出后淘汰最久未更新的流。路由器内存小时降低到 20000–30000。');

		o = optTab(form.Value, 'flow_max_output', _('快照最多输出流数'));
		o.datatype = 'uinteger';
		o.default = '2000';
		o.depends('flow_enabled', '1');
		o.description = _('latest.json 按字节降序保留的流数，只影响快照体积和 DFI 输入量，不影响采集。');

		o = optTab(form.Value, 'flow_out_dir', _('输出目录'));
		o.default = '/tmp/netsanitizer-flow';
		o.placeholder = '/tmp/netsanitizer-flow';
		o.depends('flow_enabled', '1');
		o.description = _('latest.json（当前流）、status.json（采集统计）、closed.jsonl（已关闭流）。/tmp 重启即失，长期采样请改到持久目录。');

		/* ---- 防火墙接管 ---- */
		startTab('firewall', _('接管'));

		o = optTab(form.Flag, 'enabled', _('启用透明代理接管'));
		o.ucisection = 'firewall';
		o.default = '0';
		o.rmempty = false;
		o.description = _('开启后接管局域网内所有设备的流量（不只是本机），由路由器 nft 把命中端口重定向到 NetSanitizer。客户端未装 CA 时会大量报证书错误，请先安装证书。');

		o = optTab(form.Flag, 'filter_ipv4', _('启用 IPv4 接管'));
		o.default = '1';
		o.rmempty = false;
		o.description = _('关闭后不再为 IPv4 生成 TPROXY、QUIC 和 DoT 规则，IPv4 流量直连；IPv6 不受影响。适合 IPv4 已由上游处理或只想过滤 IPv6 的场景。');

		o = optTab(form.Flag, 'filter_ipv6', _('启用 IPv6 接管'));
		o.default = '1';
		o.rmempty = false;
		o.description = _('关闭后不再为 IPv6 生成 TPROXY、QUIC 和 DoT 规则，IPv6 流量直连；IPv4 不受影响。IPv6 不影响时建议保留，否则广告可能从 IPv6 绕过。');

		o = optTab(form.ListValue, 'redirect_mode', _('接管端口范围'));
		o.ucisection = 'firewall';
		o.value('web', _('仅 HTTP/HTTPS（80、443）'));
		o.value('all', _('全部 TCP 端口'));
		o.default = 'web';
		o.description = _('默认只接管 80/443，兼容性最好；选“全部 TCP 端口”会把任意 TCP 连接都导入 NetSanitizer，能过滤非标准端口的广告，但可能影响游戏、BT、内网穿透等应用。UDP 流量始终不经过 NetSanitizer，QUIC 由下方开关处理。');

		o = optTab(form.Value, 'quic_ports', _('QUIC 接管端口列表'));
		o.default = '443 2053 2083 2087 2096';
		o.description = _('空格分隔的 UDP 端口，H3 MITM 与“拒绝 QUIC”共用这份列表。默认覆盖 443 和 Cloudflare 备用端口 2053/2083/2087/2096，不含 UDP 8443：Agora/OOPZ 等语音会走 UDP 8443，按端口接管会把语音包当 H3 吞掉。只填 443 时其他备用端口上的 QUIC 会绕过 NetSanitizer。');

		o = optTab(form.Value, 'redirect_ports', _('TCP 接管端口列表'));
		o.ucisection = 'firewall';
		o.default = '80 443 8443 2053 2083 2087 2096';
		o.description = _('“仅 HTTP/HTTPS”之外可额外纳入的 TCP 端口，空格分隔，数字非法项会被 init 忽略。默认把 80/443 与 Cloudflare 备用端口一起接管，非标端口上的 HTTPS 也能进 MITM。');

		o = optTab(form.Flag, 'block_quic', _('拒绝 QUIC（UDP/443）'));
		o.default = '1';
		o.rmempty = false;
		o.description = _('保持开启时浏览器会回落到 HTTP/2，NetSanitizer 才能解密并过滤；关闭后可使用 HTTP/3，但 UDP/443 不经过 NetSanitizer。quic_mode=mitm 时此项被忽略（由 H3 MITM 接管 UDP/443）。');

		o = optTab(form.Flag, 'block_dot', _('阻断 DoT / DoQ（853）'));
		o.default = '1';
		o.rmempty = false;
		o.description = _('拒绝局域网发往 853/TCP、853/UDP 的加密 DNS，避免 Android 私人 DNS 绕过 NetSanitizer；路由器自身作为上游的加密 DNS 不受影响，私网目标放行。');

		/* ---- DNS / ECH / DoH ---- */
		startTab('dns', _('DNS'));

		o = optTab(form.ListValue, 'dns_mode', _('DNS 接管模式'));
		o.value('observe', _('只观察（不接管 dnsmasq）'));
		o.value('force', _('接管（dnsmasq 上游指向 NetSanitizer）'));
		o.default = 'observe';
		o.description = _('只有 force 模式才能剥离 ech/h3 alpn、阻断 DoH 端点并观察 CNAME 链；切换后重启服务。接管失败时 dnsmasq 会自动回退上游。');

		o = optTab(form.Value, 'dns_listen', _('DNS 监听地址'));
		o.default = '127.0.0.1:15353';
		o.placeholder = '127.0.0.1:15353';
		o.depends('dns_mode', 'force');
		o.description = _('内置 DNS 的监听地址，dnsmasq 会指向同一端口。一般不要修改；改端口后必须重启服务，确保 dnsmasq 的上游同步切换。');

		o = optTab(form.Flag, 'dns_prefilter', _('DNS 域名快筛（返回 NXDOMAIN）'));
		o.default = '0';
		o.description = _('开启：只对静态规则已命中的域名直接返回 NXDOMAIN，让广告请求根本不建立连接，不参与内容分析。关闭：DNS 只负责缓存、上游解析和 ECH 剥离，域名拦截交给 Rust/Go/MITM，DFI 只补未知流量。关闭会明显增加解密负载，纯 QUIC/直连流量可能漏拦。');

		o = optTab(form.Flag, 'dns_prefilter_aggressive', _('激进 DNS 快筛'));
		o.default = '0';
		o.depends('dns_prefilter', '1');
		o.description = _('即使规则里存在无域名锚点的路径例外，也允许按域名直接 NXDOMAIN；能多挡一部分请求，但可能误杀同域的正常页面或接口。默认关闭，先观察日志再启用。');

		o = optTab(form.Flag, 'dns_add_mac', _('DNS 日志记录客户端 MAC'));
		o.default = '1';
		o.depends('dns_mode', 'force');
		o.description = _('通过 dnsmasq EDNS 65001 带上请求方 MAC，最近拦截能显示真实局域网主机；只在 DNS 接管模式下生效，NetSanitizer 转发前会删除该字段。');

		o = optTab(form.Value, 'ech_grease_sites', _('ECH GREASE 兼容站点'));
		o.placeholder = 'example.com,another.com';
		o.description = _('逗号分隔的后缀。浏览器没拿到 ECHConfig 时会发 GREASE ECH，这类站点按普通 TLS 解密；把仍因 ECH 失败的站点填进来，避免被误判为真实 ECH 直通。');

		o = optTab(form.Flag, 'sni_block', _('SNI 前置阻断（高置信广告 host）'));
		o.default = '1';
		o.rmempty = false;
		o.description = _('在 TLS 握手前按精确 host 直接阻断，专门处理 HTTPDNS/证书固定导致 DNS 和 MITM 都失效的 App（如红果）。规则集里带 $sni 的纯 host 规则优先，sni_block.txt 作为手工应急覆盖；只接受精确 host，不支持通配符、路径或端口；client 规则仍可单设备放行。');

		o = optTab(form.Value, 'sni_block_file', _('SNI 阻断列表文件'));
		o.default = '/etc/netsanitizer/sni_block.txt';
		o.placeholder = '/etc/netsanitizer/sni_block.txt';
		o.depends('sni_block', '1');
		o.description = _('每行一个精确 host，可写 host 或 ||host^；@@host 为显式例外。修改后发送 SIGHUP 或重启 NetSanitizer 生效。不要加入正片、图片、登录、支付类域名。');

		o = optTab(form.Value, 'dns_upstream', _('上游 DNS 服务器'));
		o.placeholder = '223.5.5.5,119.29.29.29,1.1.1.1#53';
		o.description = _('可填多个，用逗号、空格或分号分隔；支持 ip、ip:53、ip#53、[IPv6]:53。留空则自动读取路由器 resolv.conf。');

		o = optTab(form.Flag, 'dns_ipv6', _('启用 IPv6 DNS'));
		o.default = '1';
		o.description = _('开启后追加下方 IPv6 上游服务器并缓存 AAAA 应答，IPv6 客户端可直接解析 v6 站点；关闭后 AAAA 仍可通过 IPv4 上游解析，只是不使用 IPv6 服务器、不缓存 AAAA。');

		o = optTab(form.Value, 'dns_ipv6_servers', _('IPv6 上游 DNS 服务器'));
		o.placeholder = '2400:3200::1,2402:4e00::,2606:4700:4700::1111';
		o.description = _('可填多个，用逗号、空格或分号分隔；支持 2400:3200::1、[2400:3200::1]:53、2400:3200::1#53。仅在“启用 IPv6 DNS”打开时生效；留空则自动从 resolv.conf 挑选 IPv6 nameserver。');

		o = optTab(form.Flag, 'dns_cache_ipv6', _('缓存 IPv6（AAAA）应答'));
		o.default = '1';
		o.description = _('把 AAAA 应答写入 DNS 缓存并按剩余 TTL 返回；仅在“启用 IPv6 DNS”和“启用 DNS 缓存”都打开时生效，关闭后 AAAA 每次回源，不占缓存条数。');

		o = optTab(form.Flag, 'dns_parallel', _('并行查询所有上游'));
		o.default = '1';
		o.description = _('同时向上游列表里的所有服务器发起查询，取最先返回的有效应答；关闭后按列表顺序逐个回退，适合排查某个上游异常。');

		/* 用列表控件（uci list）保存：一条一项，才不会因为多行 option 被截断只生效第一行 */
		o = optTab(form.DynamicList, 'dns_static_hosts', _('Hosts 列表（指定域名指向的服务器）'));
		o.placeholder = 'github.com 20.205.243.166';
		o.description = _('一条一项，格式“域名 地址”，一个域名可写多个地址（空格或逗号分隔，支持 IPv6），会一起下发给客户端由客户端按顺序尝试。域名按后缀匹配：填 github.com 会同时覆盖 api.github.com、codeload.github.com 等子域，写得更具体的域名（如 api.github.com）优先。命中的域名由路由器直接应答，不查询上游、不受上游污染影响。保存后会自动重启 dnsmasq（约 1~2 秒解析中断）才会生效。留空则关闭。');
		o.rmempty = true;

		o = optTab(form.TextValue, 'dns_race_hosts', _('并发校验 host 列表（防污染）'));
		o.rows = 5;
		o.placeholder = 'github.com\ngoogle.com\n*.twitter.com';
		o.description = _('每行一个域名，也可用逗号分隔；支持后缀匹配（填 github.com 会同时覆盖 api.github.com），*. 前缀等价于后缀。命中的域名会同时向所有上游并发查询，不再“谁先答就信谁”，并按票数与地址合法性挑选答案，专治返回抢答的污染 IP。留空则关闭该功能。');

		o = optTab(form.Flag, 'dns_race_validate', _('校验并发查询结果'));
		o.default = '1';
		o.description = _('开启：丢弃含私有/回环/保留地址（0.0.0.0、127.x、10.x、192.168.x、169.254.x 等）或被拨号证伪的应答，并要求两个上游答案一致才立即采用；关闭：只并发取最快，不做地址校验（更容易被污染）。');

		o = optTab(form.Value, 'dns_race_window', _('并发校验等票窗口（毫秒）'));
		o.default = '900';
		o.placeholder = '900';
		o.datatype = 'range(200,3000)';
		o.description = _('第二个上游的应答最多等这么久做交叉验证；两个上游答案一致会提前返回，所以正常情况几乎感觉不到延迟。跨境或有丢包的上游可适当调大。');

		o = optTab(form.TextValue, 'dns_race_doh', _('可信校验通道（DoH，终裁用）'));
		o.rows = 3;
		o.placeholder = 'https://dns.alidns.com/dns-query\nhttps://doh.pub/dns-query';
		o.description = _('逗号或换行分隔的 https DoH 地址。命中 host 列表的查询会和明文上游一起并发问这些加密解析器，拿到合法应答就以它为准：国内明文上游常两家一起投毒（实测 gist.github.com 被同时答成 2001::1），只靠票数不够。留空则只用明文投票。');

		o = optTab(form.Flag, 'doh_block', _('阻断 DoH 端点'));
		o.default = '1';
		o.description = _('对常见 DoH 域名返回 NXDOMAIN、在 MITM 层返回 503，迫使浏览器回落到系统 DNS；Firefox 的 use-application-dns.net 也会被拦截。');

		o = optTab(form.Value, 'doh_hosts', _('额外 DoH 域名'));
		o.placeholder = 'doh.example.com,another-doh.example.net';
		o.depends('doh_block', '1');
		o.description = _('逗号分隔，追加到内置列表；子域名自动包含。不要填普通网站域名，否则会阻断它的 HTTPS。');

		o = optTab(form.Flag, 'dns_cache', _('启用 DNS 缓存'));
		o.default = '1';
		o.description = _('缓存上游的 A/AAAA/CNAME 等正向应答，命中时按剩余 TTL 返回，减少重复查询和上游延迟。');

		o = optTab(form.Value, 'dns_cache_size', _('DNS 缓存条数'));
		o.default = '2048';
		o.placeholder = '2048';
		o.datatype = 'range(64,16384)';
		o.description = _('最多缓存的域名+类型条目数，范围 64~16384；超出后清理过期项再淘汰旧项。');

		o = optTab(form.Value, 'dns_cache_ttl', _('DNS 缓存最长 TTL（秒）'));
		o.default = '3600';
		o.placeholder = '3600';
		o.datatype = 'range(10,86400)';
		o.description = _('单条记录最多缓存多久；实际以应答里的最小 TTL 为准，超过该值会被截断。');

		/* ---- 内容管线 ---- */
		startTab('content', _('内容'));

		o = optTab(form.Value, 'max_body_kb', _('可改写响应体上限 (KB)'));
		o.datatype = 'uinteger';
		o.default = '2048';
		o.description = _('超过该体积只做 URL 级过滤，避免路由器内存被打爆。');

		o = optTab(form.Flag, 'inject_css', _('注入元素隐藏 CSS'));
		o.default = '1';
		o.description = _('把规则里的 ## 选择器拼成 CSS 注入页面；开启“CSS 命中节点直接删除”时同时尝试删除对应 DOM 节点，关闭时只做 display:none 隐藏。');

		o = optTab(form.Flag, 'dom_clean', _('DOM 广告容器清理'));
		o.default = '1';
		o.description = _('在解析后的 HTML 里删除 class/id 带强广告语义、且没有正文/搜索/播放器标记的小型容器。比宽 CSS 隐藏更不容易误伤页面骨架；异常时可关闭。');

		o = optTab(form.Flag, 'html_clean_css', _('CSS 命中节点直接删除'));
		o.default = '1';
		o.description = _('开启后，简单 CSS 选择器命中的节点会在 HTMLClean 阶段从 DOM 删除，而不只是注入 display:none。复杂选择器（:has、组合器）和页面骨架规则会自动跳过；出现空白页时先关闭此项。');

		o = optTab(form.Flag, 'rust_html_clean', _('Rust 流式 HTML 净化'));
		o.default = '1';
		o.description = _('Go 边缘把已解压的 HTML 交给 Rust sidecar，用简单强广告选择器单遍删除广告节点/脚本/iframe；复杂选择器和 \$\$ 规则仍由 Go 兜底。关闭后只走 Go 内置清理。');

		o = optTab(form.Flag, 'html_clean_shadow', _('HTML 净化影子模式'));
		o.default = '0';
		o.depends('rust_html_clean', '1');
		o.description = _('只统计 Rust 能删多少节点、不修改页面；用来验证选择器和误删风险，确认后再关闭。');

		o = optTab(form.Flag, 'scriptlets', _('注入 scriptlet 脚本'));
		o.default = '1';
		o.description = _('执行 ##+js(...) 与 #%#//scriptlet(...) 里的受限脚本（set-constant、prevent-fetch 等）；异常时可临时关闭。');

		o = optTab(form.Flag, 'raw_scriptlets', _('允许 #%# 裸 JS（高风险）'));
		o.default = '0';
		o.depends('scriptlets', '1');
		o.description = _('把 #%# 后面不是 //scriptlet(...) 的整段 JS 注入页面。只应在规则来源可信时开启，严格 CSP 站点会拦截。');

		o = optTab(form.Value, 'max_generic_css_kb', _('通用 CSS 上限 (KB)'));
		o.datatype = 'uinteger';
		o.default = '1500';

		o = optTab(form.Flag, 'decode_br', _('解码 Brotli'));
		o.default = '1';
		o.description = _('完整版原生解码 br；轻量版向上游只请求 gzip/deflate 做归一化。关闭则严格透传客户端编码偏好，可能漏改写 br 响应。');

		o = optTab(form.Flag, 'decode_zstd', _('解码 Zstd'));
		o.default = '1';
		o.description = _('源站返回 zstd 压缩时先解压再进入 HTML/JSON 内容管线；关闭后这类响应只做 URL 级过滤，避免额外 CPU 开销。');


		/* ---- HLS 清单过滤（独立引擎） ---- */
		startTab('hls', _('HLS / DASH'));

		o = optTab(form.Flag, 'hls_filter', _('启用 HLS / DASH 清单过滤'));
		o.default = '1';
		o.description = _('m3u8 由 Go 按 $hls 规则删除广告分片及 #EXTINF；MPD 交给 Rust 解析，剔除广告 Period / AdaptationSet 和非音视频轨道（字幕保留）。规则示例见 docs/HLS-ADS-RULES.md。');

		o = optTab(form.Flag, 'hls_skip_live', _('直播清单跳过删除'));
		o.default = '1';
		o.description = _('开启后先判断 #EXT-X-ENDLIST 与 #EXT-X-PLAYLIST-TYPE:VOD；没有结束标记的 Live 清单原样透传，避免删分片导致播放卡住或反复重试。关闭只建议用于纯点播站点。');

		o = optTab(form.TextValue, 'hls_custom_rules', _('HLS 自定义规则'));
		o.rows = 14;
		o.cols = 90;
		o.monospace = true;
		o.placeholder = _('每行一条完整规则，例如：\n||media.example.com^$hls=/\\/ads?\\//i\n||prism.a2d.tv/hls/media/*.m3u8?$hls=/prism-ads-cdn\\.a2d\\.tv\\//,domain=mtv.fi|tv4play.se\n||dash.example.com^$hls=/application\\/mp4/i');
		o.description = _('保存后写入 /etc/netsanitizer/rules.d/99-hls-custom.txt，重启 NetSanitizer 生效。m3u8 格式：||清单域名^$hls=/分片路径正则/i；MPD 会拿同一条正则去匹配 Period / AdaptationSet 的属性值、BaseURL、Representation id。DASH 只在清单域名处于全解密时生效；smart 模式直通的 CDN 不会被改写，给该清单域名补一条 $hls 规则可强制解密。可用 ,domain=站点1|站点2 限定站点；不要写 *$hls 全局规则；Live m3u8 默认跳过。可参考 docs/HLS-ADS-RULES.md。');

		/* ---- 交叉验证闭环 ---- */
		startTab('cross', _('交叉验证'));

		o = optTab(form.Flag, 'cross_enabled', _('启用多引擎交叉验证账本'));
		o.default = '1';
		o.description = _('记录 URL/DNS/DFI/HLS/语义/Go-Rust 各自的结论，统计同请求一致、DFI 补漏、HLS 确认和单引擎结论；只观察，不改变拦截决策。');

		o = optTab(form.Value, 'cross_focus', _('规则→DFI focus 队列'));
		o.default = '/tmp/netsanitizer-cross-focus.jsonl';
		o.description = _('URL 规则放行但看起来是媒体/清单的 host 会写入此 JSONL；netsanitizer-dfi 读取后优先复核对应流。留空则关闭 focus 队列。');

		/* ---- 内容过滤（Rust/Go） ---- */
		startTab('semantic', _('语义'));

		o = optTab(form.Flag, 'semantic', _('内容层过滤（Rust/Go）'));
		o.default = '1';
		o.description = _('在响应体里删除接口内嵌的原生广告对象（如 B 站推荐流），不会在页面上留下空白占位。仅对下方站点生效。');

		o = optTab(form.Value, 'semantic_sites', _('内容过滤站点'));
		o.default = 'bilibili.com';
		o.placeholder = 'bilibili.com';
		o.depends('semantic', '1');
		o.description = _('逗号分隔的域名后缀，子域名自动包含。只填确定支持的站点，避免误删接口字段。');

		o = optTab(form.Value, 'semantic_exclude_sites', _('排除站点'));
		o.placeholder = 'bank.example.com,pay.example.com';
		o.depends('semantic', '1');
		o.description = _('逗号分隔的域名后缀；即使把过滤站点设为 *，这些站点也不会做响应体改写。建议加入网银、支付、管理后台。');

		o = optTab(form.Value, 'semantic_exclude_paths', _('排除路径'));
		o.placeholder = '/api/config,/api/user/*,/graphql';
		o.depends('semantic', '1');
		o.description = _('逗号分隔的路径前缀，支持 * 通配；命中后跳过语义层，适合配置/登录/支付类接口。只影响响应体语义，不影响 URL/DNS 规则。');

		o = optTab(form.ListValue, 'semantic_level', _('启发过滤等级'));
		o.default = 'standard';
		o.depends('semantic', '1');
		o.value('conservative', _('保守（少误删）'));
		o.value('standard', _('标准（推荐）'));
		o.value('enhanced', _('增强（多抓弱特征）'));
		o.value('aggressive', _('激进（优先拦截）'));
		o.description = _('在“全局评分阈值”基础上调整启发门槛：保守 +0.05，增强 -0.08，激进 -0.15；站点阈值覆盖不受等级影响。切换后需重启 NetSanitizer 生效。');

		o = optTab(form.ListValue, 'semantic_mode', _('评分模式'));
		o.default = 'shadow';
		o.depends('semantic', '1');
		o.value('shadow', _('影子（只记录候选，不删除）'));
		o.value('enforce', _('强制（按阈值删除）'));
		o.description = _('影子模式只记录新增评分候选，原有规则照常生效；切换模式或阈值后需重启 NetSanitizer 生效。');

		o = optTab(form.Value, 'semantic_score', _('全局评分阈值'));
		o.default = '0.85';
		o.datatype = 'range(0.10,0.99)';
		o.depends('semantic', '1');
		o.description = _('0.85 偏保守；广告特征越强分数越高，超过阈值才删除。');

		o = optTab(form.Value, 'semantic_max_kb', _('响应体上限 (KB)'));
		o.default = '512';
		o.datatype = 'range(64,512)';
		o.depends('semantic', '1');
		o.description = _('只解析不超过该大小的 JSON；越小越省 CPU。上限 512KB，与 Rust 引擎内部上限一致。');

		o = optTab(form.Flag, 'semantic_html', _('同时处理首屏内联 JSON'));
		o.default = '1';
		o.depends('semantic', '1');
		o.description = _('除 XHR 返回的 JSON，还处理 HTML 里的 __NEXT_DATA__ / __INITIAL_STATE__ / __NUXT__ 等内联数据；不开时首屏广告只能靠 CSS 遮挡。');

		o = optTab(form.ListValue, 'semantic_action', _('数组命中后的动作'));
		o.default = 'remove';
		o.depends('semantic', '1');
		o.value('remove', _('直接删除（推荐）'));
		o.value('placeholder', _('保留空对象占位'));
		o.description = _('直接删除最干净；个别站点按数组下标渲染，删元素会错位时才用占位。切换后需重启 NetSanitizer 生效。');

		o = optTab(form.Flag, 'semantic_collapse', _('回收被剪空的广告容器'));
		o.default = '1';
		o.depends('semantic', '1');
		o.description = _('广告对象删掉后，如果外层容器（banner/promo 之类）变空，一并移除，避免前端渲染出空白块。');

		o = optTab(form.Value, 'semantic_site_thresholds', _('站点阈值覆盖'));
		o.placeholder = 'bilibili.com=0.8,qznovelvod.com=0.7';
		o.depends('semantic', '1');
		o.description = _('按域名后缀单独设阈值，逗号分隔。未列出的站点用全局阈值。');

		o = optTab(form.Value, 'semantic_site_modes', _('站点模式覆盖'));
		o.placeholder = 'fqnovel.com=shadow,bilibili.com=enforce';
		o.depends('semantic', '1');
		o.description = _('按域名后缀单独设 shadow/enforce，逗号分隔。未列出的站点用上面的评分模式；给新站点先设 shadow 可避免误删正片。');

		o = optTab(form.Value, 'semantic_model', _('评分模型文件'));
		o.placeholder = '/etc/netsanitizer/semantic.model.json';
		o.depends('semantic', '1');
		o.description = _('可选线性模型 JSON（bias + weights）；留空或文件不存在时用内置权重。');

		o = optTab(form.Value, 'semantic_rules', _('自定义语义规则文件'));
		o.default = '/etc/netsanitizer/semantic.rules.json';
		o.placeholder = '/etc/netsanitizer/semantic.rules.json';
		o.depends('semantic', '1');
		o.description = _('扩展语义规则 JSON；Go 内容层和共享 Rust sidecar 都读这个文件。留空则只使用内置判定。');

		o = optTab(form.Flag, 'semantic_learn', _('记录评分学习样本'));
		o.default = '0';
		o.depends('semantic', '1');
		o.description = _('把强规则命中的广告对象和同数组的难负样本写入 JSONL，供离线训练；只记录特征名，不记录正文。');

		o = optTab(form.Value, 'semantic_samples', _('学习样本文件'));
		o.placeholder = '/etc/netsanitizer/semantic-samples.jsonl';
		o.depends('semantic_learn', '1');
		o.description = _('多实例共享追加写；默认放 /etc 持久化，重启不丢。样本只含特征名，不含正文，积累过大时手动清理。');

		/* ---- DFI 流量行为模型（学习 / 拦截） ---- */
		startTab('dfi', _('DFI'));

		o = optTab(form.Flag, 'dfi_enabled', _('启用 DFI 流量分类'));
		/* 默认 1，与 uci 默认值和 config.go 的缺省一致：写成 0 时配置缺键会让
		   页面显示未勾选、实际后端按启用运行（显示与运行相反）。 */
		o.default = '1';
		o.rmempty = false;
		o.description = _('独立进程 netsanitizer-dfi 读取 P0 流快照，用包长/间隔/突发等形状特征给流打分。它不抓包、不改转发路径；拦截模式下才把高置信度域名交给 netsanitizerd 执行。需要同时启用“流量观察”。');

		o = optTab(form.ListValue, 'dfi_mode', _('工作模式'));
		o.default = 'auto';
		o.value('learn', _('学习（只打分和训练，不拦截）'));
		o.value('shadow', _('影子（记录 would-block，不拦截）'));
		o.value('auto', _('自动（先影子学习，达标后拦截）'));
		o.value('block', _('拦截（强制按域名拦截）'));
		o.description = _('推荐“自动”：先以影子模式积累样本，holdout 的 precision/recall/accuracy 达到及格线后自动切到拦截；运行中连续 2 分钟跌破及格线会退回影子。手动“拦截”会跳过及格线，仅在已确认模型质量时使用。');

		o = optTab(form.Value, 'dfi_interval', _('快照扫描周期'));
		o.default = '1s';
		o.placeholder = '1s';
		o.description = _('netsanitizer-dfi 读取 P0 latest.json 的间隔，支持 1s、2s、500ms；调大降低 CPU，但拦截发现会变慢。');

		o = optTab(form.Value, 'dfi_closed_interval', _('关闭流统计周期'));
		o.default = '30s';
		o.placeholder = '30s';
		o.description = _('closed.jsonl 的汇总周期，影响已关闭流的训练样本刷新频率；一般保持 30s。');

		o = optTab(form.Value, 'dfi_model', _('模型文件'));
		o.default = '/tmp/netsanitizer-dfi/model.json';
		o.description = _('在线学习保存的线性模型；停止/重启服务时 init 会同步到 /etc/netsanitizer/dfi-model.json，重启后自动恢复继续训练。');

		o = optTab(form.Flag, 'dfi_url_model_enabled', _('启用 URL 线性模型'));
		o.default = '1';
		o.rmempty = false;
		o.description = _('DFI 从 context.jsonl 学习 host/path 词法和字符 n-gram，产出精确到 host+path 的广告 URL 候选；不整域误杀，默认只影子记录。');

		o = optTab(form.ListValue, 'dfi_url_model_mode', _('URL 模型模式'));
		o.default = 'shadow';
		o.value('shadow', _('影子（只记录 would-block）'));
		o.value('enforce', _('执行（按 host+path 返回 403）'));
		o.description = _('只有模型 ready 且为 enforce 时才真正阻断；文档请求永远跳过。建议先影子观察候选准确性，再切执行。');

		o = optTab(form.Value, 'dfi_url_model', _('URL 模型文件'));
		o.default = '/tmp/netsanitizer-dfi/url-model.json';
		o.description = _('URL 级逻辑回归权重；停止/重启时 init 同步到 /etc/netsanitizer/dfi-url-model.json，重启后自动恢复。');

		o = optTab(form.Value, 'dfi_url_model_candidates', _('URL 候选文件'));
		o.default = '/tmp/netsanitizer-dfi/url-candidates.json';
		o.description = _('DFI 每 5 秒写出的候选表，netsanitizerd 每秒加载；条目按 host+path 精确匹配，30 分钟过期，最多 500 条。');

		o = optTab(form.Value, 'dfi_url_model_threshold', _('URL 概率阈值'));
		o.default = '0.90';
		o.datatype = 'ufloat';
		o.description = _('候选进入 URL 候选表的最低概率；越高越保守。建议 0.90 起步，误报多时上调到 0.95。');

		o = optTab(form.Value, 'dfi_url_model_min_samples', _('URL 最少样本'));
		o.default = '200';
		o.datatype = 'uinteger';
		o.description = _('URL 模型累计样本达到该数量才算 ready；未 ready 时即使 enforce 也不会阻断。');

		o = optTab(form.Value, 'dfi_url_model_min_positives', _('URL 最少正例'));
		o.default = '20';
		o.datatype = 'uinteger';
		o.description = _('URL 正例来自 HTML/语义/媒体修改命中；正例不足时模型容易把正常视频 URL 当广告。');

		o = optTab(form.Flag, 'dfi_url_model_learn', _('URL 模型在线学习'));
		o.default = '1';
		o.rmempty = false;
		o.description = _('关闭后只加载已有模型打分，不再更新权重；排查误报时可临时关闭，避免模型继续漂移。');

		o = optTab(form.Value, 'dfi_block', _('拦截下发文件'));
		o.default = '/tmp/netsanitizer-dfi/block.json';
		o.description = _('DFI 写出的高置信度域名列表；netsanitizerd 每 30 秒读取一次，按 host 后缀匹配返回 403。');

		o = optTab(form.Value, 'dfi_shadow_log', _('影子记录文件'));
		o.default = '/tmp/netsanitizer-dfi/shadow.jsonl';
		o.description = _('影子模式下记录 would-block 候选（host/IP/分数/概率/gate 结果），同一域名 10 分钟内去重；超过 32MB 自动轮转 .1。');

		o = optTab(form.Value, 'dfi_min_samples', _('最少训练样本'));
		o.default = '300';
		o.datatype = 'uinteger';
		o.description = _('累计样本达到该数量且正例也达标，模型才算 ready；调低会更快进入拦截，但误判风险更高。');

		o = optTab(form.Value, 'dfi_min_positives', _('最少正例'));
		o.default = '30';
		o.datatype = 'uinteger';
		o.description = _('正例来自现有引擎拦截过的域名 + DNS 映射；正例太少时模型学不到广告流形状，不建议提前开拦截。');

		o = optTab(form.Value, 'dfi_block_threshold', _('拦截概率阈值'));
		o.default = '0.88';
		// 允许高级调试使用更低阈值；常规建议 0.80~0.90，过低会明显增加误判。
		o.datatype = 'range(0.05,0.99)';
		o.description = _('模型概率超过该值、且启发式分数不低于最小分、并且能还原到具体域名时才下发拦截；只拦域名，不按裸 IP 盲杀。低于 0.50 仅建议临时调试，误判会明显增加。');

		o = optTab(form.Value, 'dfi_auto_min_holdout', _('及格线：holdout 最少样本'));
		o.default = '100';
		o.datatype = 'uinteger';
		o.description = _('自动模式切换拦截前，独立 holdout 至少要有这么多条评估样本；样本太少时指标波动大，不参与晋级。');

		o = optTab(form.Value, 'dfi_auto_min_precision', _('及格线：precision'));
		o.default = '0.85';
		o.datatype = 'range(0.50,1.00)';
		o.description = _('holdout 精确率下限。低于该值说明“判为广告的流里误判太多”，自动模式不会开启拦截。');

		o = optTab(form.Value, 'dfi_auto_min_recall', _('及格线：recall'));
		o.default = '0.50';
		o.datatype = 'range(0.00,1.00)';
		o.description = _('holdout 召回率下限，避免模型只挑最保守的少数样本、放过大部分广告流。');

		o = optTab(form.Value, 'dfi_auto_min_accuracy', _('及格线：accuracy'));
		o.default = '0.85';
		o.datatype = 'range(0.50,1.00)';
		o.description = _('holdout 整体准确率下限，作为 precision/recall 之外的兜底约束。');

		o = optTab(form.Value, 'dfi_min_score', _('最小可疑分'));
		o.default = '50';
		o.datatype = 'uinteger';
		o.description = _('启发式分数低于该值的流不进入拦截候选，也不参与高置信度投票；学习模式不受影响。');

		o = optTab(form.Value, 'dfi_top', _('Top 流数量'));
		o.default = '200';
		o.datatype = 'uinteger';
		o.description = _('DFI latest.json 中保留的可疑流条数，按分数/下行字节排序；只影响展示，不影响采集。');

		o = optTab(form.Value, 'dfi_learn_max', _('单轮最多训练'));
		o.default = '120';
		o.datatype = 'uinteger';
		o.description = _('每个快照周期最多新增多少条训练样本，避免 CPU 抖动；路由器性能弱可调低到 40~60。');

		o = optTab(form.Value, 'dfi_assoc_window', _('视频广告关联窗口'));
		o.default = '60s';
		o.description = _('同客户端、同端口/协议的流在这个短窗口内做流间关联，允许跨 CDN IP；候选按体量差、突发下载、播放间隙和前后位置打分，默认只观察。');

		o = optTab(form.Value, 'dfi_assoc_max', _('关联窗口最大流数'));
		o.default = '2000';
		o.datatype = 'uinteger';
		o.description = _('关联窗口最多保留多少条流；超过时丢弃最旧记录。默认 2000 条，足以覆盖一个客户端的短视频广告会话。');

		o = optTab(form.Flag, 'dfi_assoc_block', _('允许视频广告关联参与拦截'));
		o.default = '0';
		o.description = _('默认关闭。开启后仍需 DFI 处于拦截模式、模型 ready、关联分达到阈值，并且候选流能还原到具体域名；只按候选域名下发，不按裸 IP。');

		o = optTab(form.Flag, 'dfi_assoc_cross_ip', _('允许跨 IP 关联参与拦截'));
		o.default = '0';
		o.description = _('默认关闭。跨 CDN IP 的关联候选只在 latest.json 展示；开启且 dfi_assoc_block=1 时才允许进入 block 判断，误杀风险高于同 IP 关联。');

		o = optTab(form.Value, 'dfi_assoc_min_score', _('关联拦截最低分'));
		o.default = '80';
		o.datatype = 'uinteger';
		o.description = _('关联分低于该值的候选只观察、不下发拦截。建议先看 latest.json 的 associations 分布，再逐步调低。');

		o = optTab(form.Value, 'block_events', _('引擎拦截事件文件'));
		o.default = '/tmp/netsanitizer-block-events.jsonl';
		o.description = _('netsanitizerd 把网络规则/语义拦截写成 JSONL，DFI 用它和 DNS 映射构造弱正样本。CSS 隐藏和 DFI 自身命中会被过滤，避免自污染。');

		o = optTab(form.Value, 'dns_map', _('DNS 域名映射文件'));
		o.default = '/tmp/netsanitizer-dns-map.json';
		o.description = _('netsanitizerd 实例 0 每 30 秒导出 DNS 缓存里的域名 → IP；DFI 用 server IP 反查域名，才能按域名拦截而不是裸 IP。');

		/* ---- 媒体旁路（N100 VAAPI 影子采样） ---- */
		startTab('media', _('媒体旁路'));

		o = optTab(form.Flag, 'media_tap_enabled', _('启用媒体旁路采样'));
		o.default = '0';
		o.description = _('旁路只消费已解密的视频/MP4/HLS/DASH 候选，用 N100 核显低帧率采样，结论写入 verdicts.jsonl 供 DFI 参考；不修改 Score、不单独触发拦截。');

		o = optTab(form.Value, 'media_tap_chroot', _('ffmpeg 运行 chroot'));
		o.default = '/opt/alpine323';
		o.description = _('推荐 /opt/alpine323（Alpine 3.23 + ffmpeg 8.0.1），支持 H.264 与 HEVC-in-FLV；旧的 /opt/alpine 只有 ffmpeg 6.1，H.265 FLV 会返回 no decoder。');

		o = optTab(form.Value, 'media_tap_ffmpeg', _('chroot 内 ffmpeg 路径'));
		o.default = '/usr/bin/ffmpeg';
		o.description = _('相对 chroot 的路径；不要填宿主机路径。');

		o = optTab(form.Value, 'media_tap_device', _('VAAPI 渲染节点'));
		o.default = '/dev/dri/renderD128';
		o.description = _('N100 iGPU 的 render node；容器/VM 或 SR-IOV VF 切换后要重新确认。');

		o = optTab(form.Value, 'media_tap_jobs', _('并发采样任务数'));
		o.default = '1';
		o.datatype = 'range(1,4)';
		o.description = _('N100 四核建议 1；同时解码多条视频会挤占 TLS/HTTP 边缘 CPU。');

		o = optTab(form.Value, 'media_tap_fps', _('采样帧率'));
		o.default = '2';
		o.datatype = 'range(1,5)';
		o.description = _('每秒抽帧数；2 帧足够做 dHash 和场景变化，过高只增加解码开销。');

		o = optTab(form.Value, 'media_tap_seconds', _('单条采样时长（秒）'));
		o.default = '4';
		o.datatype = 'range(2,10)';

		o = optTab(form.Value, 'media_tap_timeout', _('单任务超时'));
		o.default = '25s';
		o.description = _('支持 25s、30s 写法；硬件和软件解码各自使用独立超时，避免一条慢流拖住队列。');

		o = optTab(form.Value, 'media_tap_spool', _('候选 spool'));
		o.default = '/tmp/netsanitizer-media/candidates.jsonl';
		o.description = _('MITM 响应头确认视频/清单后写入；spool 含 signed URL，权限为 0600。');

		o = optTab(form.Value, 'media_tap_out', _('采样结论 JSONL'));
		o.default = '/tmp/netsanitizer-media/verdicts.jsonl';

		o = optTab(form.Value, 'media_tap_status', _('引擎状态文件'));
		o.default = '/tmp/netsanitizer-media/status.json';

		o = optTab(form.Value, 'media_fingerprint_db', _('已知媒体指纹库'));
		o.default = '/etc/netsanitizer/media-fingerprints.jsonl';
		o.description = _('只有指纹命中才可能返回 ad；空库时只输出 unknown/suspect，不会误判正片。');

		/* ---- IPS 公开情报 + 行为封禁 ---- */
		startTab('ips', _('IPS'));

		o = optTab(form.Flag, 'ips_enabled', _('启用 IPS 侧车'));
		o.default = '1';
		o.rmempty = false;
		o.description = _('Rust 侧车只做公开 IP 名单匹配和轻量行为统计，实际丢包由独立 nft table 完成；不逐包送用户态，不影响转发路径。');

		o = optTab(form.ListValue, 'ips_mode', _('工作模式'));
		o.default = 'shadow';
		o.value('shadow', _('影子（只记录，不写 nft）'));
		o.value('enforce', _('执行（写 nft 封禁表）'));
		o.description = _('默认影子，先观察名单命中和误报。确认后再切执行；执行模式只封目标 IP 或异常源 IP，内网/网关/允许列表永不封。');

		o = optTab(form.Value, 'ips_list_urls', _('公开名单 URL'));
		o.placeholder = 'https://.../firehol_level1.netset,https://.../ipsum.txt';
		o.description = _('逗号分隔；支持 IPv4/IPv6 CIDR。下载失败保留上一次本地缓存。默认只启用 FireHOL level1 和 ipsum。');

		o = optTab(form.Value, 'ips_update_hours', _('名单更新周期（小时）'));
		o.default = '12';
		o.datatype = 'uinteger';
		o.description = _('默认 12 小时；路由器带宽/存储有限，不建议低于 4 小时。');

		o = optTab(form.Value, 'ips_max_list_cidrs', _('名单上限条目'));
		o.default = '200000';
		o.datatype = 'uinteger';
		o.description = _('超过后截断并在状态里记录 warnings；N100 上 20 万条前缀匹配内存占用可控。');

		o = optTab(form.Value, 'ips_allow_cidrs', _('永不封禁 CIDR'));
		o.placeholder = '192.168.100.0/24,10.0.0.0/8';
		o.description = _('逗号分隔；内网、网关、管理地址建议都放这里。代码另有内网/回环/链路本地保护。');

		o = optTab(form.Value, 'ips_ban_ttl', _('行为封禁时长（秒）'));
		o.default = '600';
		o.datatype = 'uinteger';

		o = optTab(form.Value, 'ips_ban_ttl_max', _('升级封禁上限（秒）'));
		o.default = '3600';
		o.datatype = 'uinteger';
		o.description = _('同一 IP 在窗口内重复触发时封禁时长翻倍，最多到这里；默认 1 小时。');

		o = optTab(form.Value, 'ips_strike_window', _('重复触发窗口（秒）'));
		o.default = '3600';
		o.datatype = 'uinteger';
		o.description = _('窗口内重复 offender 才升级 TTL；窗口外重新从基础时长开始。');

		o = optTab(form.Value, 'ips_shadow_list_urls', _('影子名单 URL'));
		o.placeholder = 'https://.../firehol_level2.netset';
		o.description = _('逗号分隔。影子名单只记录 shadow_feed_match，不写 nft、不封禁；用于评估新情报源再决定是否并入正式名单。');

		o = optTab(form.Flag, 'ips_baseline_enabled', _('启用客户端基线'));
		o.default = '1';
		o.rmempty = false;
		o.description = _('按源 IP 维护 EWMA 连接/SYN/端口基线；只对持续偏离自身基线的客户端记 would-ban，不按固定阈值误伤低流量设备。');

		o = optTab(form.Value, 'ips_baseline_factor', _('基线偏离倍数'));
		o.default = '4';
		o.datatype = 'ufloat';
		o.description = _('当前窗口超过基线 N 倍才触发；默认 4 倍，越低越敏感。');

		o = optTab(form.Value, 'ips_baseline_warmup', _('基线预热样本数'));
		o.default = '30';
		o.datatype = 'uinteger';
		o.description = _('每个源至少观察 N 个 10 秒窗口后才参与基线判定，避免启动误报。');

		o = optTab(form.Flag, 'ips_baseline_enforce', _('基线命中直接封禁'));
		o.default = '0';
		o.rmempty = false;
		o.description = _('默认关闭：基线命中只记录 would-ban。确认误报率后再打开；固定阈值命中始终按 ips_mode 执行。');

		o = optTab(form.Value, 'ips_max_bans', _('最大临时封禁数'));
		o.default = '200';
		o.datatype = 'uinteger';

		o = optTab(form.Value, 'ips_conn_rate', _('每分钟连接阈值'));
		o.default = '300';
		o.datatype = 'uinteger';

		o = optTab(form.Value, 'ips_syn_rate', _('每分钟 SYN 阈值'));
		o.default = '100';
		o.datatype = 'uinteger';

		o = optTab(form.Value, 'ips_port_scan_ports', _('每分钟不同端口阈值'));
		o.default = '40';
		o.datatype = 'uinteger';

		o = optTab(form.Value, 'ips_nft_table', _('nft 表名'));
		o.default = 'netsanitizer_ips';

		o = optTab(form.Value, 'ips_status', _('状态文件'));
		o.default = '/tmp/netsanitizer-ips/status.json';

		o = optTab(form.Flag, 'ips_block_outbound', _('出站阻断（仅精确前缀）'));
		o.default = '1';
		o.rmempty = false;
		o.description = _('入站按名单整段丢弃；出站只对 /24（IPv6 /64）及更精确的前缀生效，避免 FireHOL 里的运营商大网段误伤正常访问。');

		o = optTab(form.Flag, 'ips_list_block_outbound', _('公共情报参与出站阻断'));
		o.default = '0';
		o.rmempty = false;
		o.description = _('默认关闭。公开名单描述的是“谁在攻击”，不是“你不该访问谁”，用它做目的地址拦截会误伤正常站点；出站阻断只保留行为封禁（ban）与显式 C2。');

		o = optTab(form.Flag, 'ips_ban_outbound', _('行为封禁同时阻断出站访问'));
		o.default = '0';
		o.rmempty = false;
		o.description = _('默认关闭。开启后，被行为判定封禁的 IP 除了不能再连进来，内网也不能再主动访问它；一旦误判，表现就是“某个网站突然打不开”，排查成本高，建议先用影子模式观察。');

		o = optTab(form.Value, 'ips_max_nft_elements', _('落表熔断条目上限'));
		o.default = '60000';
		o.description = _('名单条目超过该值即拒绝下发 nft 规则并保持影子，避免一次异常名单把整条转发路径打穿。');

		/* ---- DNS 安全 + C2 外联异常（P0 影子） ---- */
		startTab('security', _('安全净化'));

		o = optTab(form.Flag, 'security_enabled', _('启用 DNS 安全观察'));
		o.default = '1';
		o.rmempty = false;
		o.description = _('在 DNS 转发路径上统计查询频率、随机标签、同一父域唯一子域、NXDOMAIN 比例和 DNS rebinding。只读查询元数据，不保存应答内容。');

		o = optTab(form.ListValue, 'security_mode', _('DNS 安全模式'));
		o.default = 'shadow';
		o.value('shadow', _('影子（只告警，不影响解析）'));
		o.value('block', _('阻断（高置信度返回 NXDOMAIN）'));
		o.description = _('默认影子。阻断只对 85 分以上的隧道/DGA/rebinding 生效；常见系统、CDN、视频站点父域在允许列表内，不会因随机子域被直接封。');

		o = optTab(form.Value, 'security_status', _('DNS 安全状态文件'));
		o.default = '/tmp/netsanitizer-security/dns.json';

		o = optTab(form.Value, 'security_events', _('安全事件文件'));
		o.default = '/tmp/netsanitizer-security/events.jsonl';
		o.description = _('DNS 与 C2 共用同一个 JSONL；同一客户端 30 秒内只写一条，避免高频查询刷爆磁盘。');

		o = optTab(form.Flag, 'security_c2_block', _('启用 C2 临时阻断'));
		o.default = '0';
		o.rmempty = false;
		o.description = _('默认关闭。只有周期心跳分达到上方“C2 最低心跳分”、目的 IP 信誉≥85、同 IP 事件≥6 且不在 SNI 白名单时才下发目标地址 TTL 阻断；不是封客户端。');

		o = optTab(form.Value, 'security_c2_block_ttl', _('C2 阻断时长（秒）'));
		o.default = '1800';
		o.datatype = 'range(300,86400)';
		o.description = _('默认 1800 秒；到期由 nft 的 timeout 自动解封，也可在概览页一键解封。');

		o = optTab(form.Value, 'security_c2_min_score', _('C2 最低心跳分'));
		o.default = '90';
		o.datatype = 'range(75,100)';
		o.description = _('低于该分数的周期外联只记录、不告警；稳定（抖动≤10%）的周期心跳才会达到 90。公有云/国内 IDC 小流量心跳默认被抑制。');

		o = optTab(form.Value, 'security_c2_min_reputation', _('C2 目的 IP 最低信誉分'));
		o.default = '85';
		o.datatype = 'range(50,100)';
		o.description = _('目的 IP 信誉分达到阈值才进入告警/阻断链路，用于减少 CDN 与云服务误报。');

		o = optTab(form.Value, 'security_c2_min_events', _('C2 同 IP 最少事件数'));
		o.default = '6';
		o.datatype = 'uinteger';
		o.description = _('同一目的 IP 在窗口内累计到该事件数才判定；默认 6，避免单次心跳即告警。');

		o = optTab(form.Flag, 'security_c2_allow_cloud_periodic', _('允许云主机/国内 IDC 周期心跳告警'));
		o.default = '0';
		o.rmempty = false;
		o.description = _('默认关闭：公有云及国内运营商 IDC 上的稳定小流量周期外联会被降级抑制。只有自建 C2 落在这些机房时才需要打开。');

		/* ---- YARA-X 有界内容检测 ---- */
		startTab('yara', _('YARA-X'));

		o = optTab(form.DummyValue, '_yara_runtime', _('运行状态'));
		o.rawhtml = true;
		o.default = '<div id="nsz-yara-status" class="nsz-yara-panel">状态加载中…</div>';
		o.description = _('显示侧车进程、规则数、扫描/命中/阻断、编译错误、热重载和命中最多的规则。');

		o = optTab(form.Flag, 'yara_enabled', _('启用 YARA-X 侧车'));
		o.default = '0';
		o.rmempty = false;
		o.description = _('只扫描已完整缓冲、类型/大小在界内的响应体；异步调用，超时、队列满、规则错误一律放行。默认关闭，开启后建议先影子观察。');

		o = optTab(form.ListValue, 'yara_mode', _('工作模式'));
		o.default = 'shadow';
		o.value('shadow', _('影子（命中只记录）'));
		o.value('enforce', _('执行（命中阻断当前响应）'));
		o.description = _('命中只阻断当前响应，不升级 host/CDN 封禁；默认影子，确认规则误报率后再切执行。');

		o = optTab(form.Value, 'yara_rules_dir', _('规则目录'));
		o.default = '/etc/netsanitizer/yara';
		o.description = _('递归读取 .yar/.yara；内置 core/ 只放高置信核心规则，用户规则另放目录。不要直接加载公共全量规则库。');

		o = optTab(form.Value, 'yara_max_kb', _('单次扫描上限（KB）'));
		o.default = '5120';
		o.datatype = 'uinteger';
		o.description = _('超过上限的响应直接跳过并计数；N100 上建议 2~5 MB，避免大文件拖慢响应。');

		o = optTab(form.Value, 'yara_timeout_ms', _('扫描超时（毫秒）'));
		o.default = '150';
		o.datatype = 'range(20,1000)';
		o.description = _('超时立即放行并记 timeout；不建议超过 300ms，避免拖慢首屏。');

		o = optTab(form.Value, 'yara_socket', _('Unix socket'));
		o.default = '/tmp/netsanitizer-yara.sock';

		o = optTab(form.Value, 'yara_status', _('状态文件'));
		o.default = '/tmp/netsanitizer-yara/status.json';

		o = optTab(form.DummyValue, '_yara_custom_rules', _('自定义规则'));
		o.rawhtml = true;
		o.default = '<div id="nsz-yara-rules" class="nsz-yara-panel">规则加载中…</div>';
		o.description = _('用户规则写入 /etc/netsanitizer/yara/user，保存前会先编译校验，通过后由侧车约 2 秒内热重载。' +
			'meta 可写 action=alert|block|ban_ip、severity=low|medium|high|critical、scope=any|html|js|php|pdf|pe|elf|office|apk|archive|text|binary。');

		/* ---- Rust sidecar / 兼容边缘 ---- */
		startTab('rust', _('Rust'));

		o = optTab(form.DummyValue, '_rust_scope', _('Rust 运行范围'));
		o.rawhtml = true;
		o.default = '<div style="font-size:12px;color:#6b7285;line-height:1.8">' +
			'当前 Go 固定边缘下，Rust 以 netsanitizer-engine serve sidecar 运行，负责规则/CSS/语义，不监听 TLS 边缘。' +
			'下面的 edge worker/blocking 仅在回滚到兼容 Rust 边缘时生效；sidecar 线程数在“Rust 决策引擎线程”里设置。' +
			'</div>';

		o = optTab(form.Value, 'rust_workers', _('Rust 边缘 worker 线程（兼容回滚）'));
		o.default = '0';
		o.placeholder = '0';
		o.datatype = 'range(0,4)';
		o.description = _('仅兼容 Rust 边缘回滚时生效；当前 Go 边缘不读取。0 = 自动（按 CPU 核数，最多 4）；1~4 固定。4 核 N100 建议 0 或 4，不建议超过 4。');

		o = optTab(form.Value, 'rust_blocking_threads', _('Rust blocking 线程（兼容回滚）'));
		o.default = '8';
		o.placeholder = '8';
		o.datatype = 'range(1,64)';
		o.description = _('仅兼容 Rust 边缘回滚时生效；当前 Go 边缘不读取。证书签发、文件读取等阻塞任务的上限，一般保持 8。');

		o = optTab(form.Value, 'engine_bin', _('Rust 决策引擎路径'));
		o.default = '/usr/bin/netsanitizer-engine';
		o.description = _('静态 musl 二进制；sidecar 未启动时 Go 内置引擎继续服务，不影响 Go 边缘。');

		o = optTab(form.Value, 'engine_workers', _('Rust 决策引擎线程'));
		o.default = '';
		o.placeholder = _('留空 = 按 CPU 核数');
		o.datatype = 'uinteger';
		o.description = _('netsanitizer-engine serve 的 --workers 数；与 edge 的 worker 不是同一层。留空按 CPU 核数，建议 2~4。');

		o = optTab(form.Value, 'engine_rules_dir', _('Rust 规则目录'));
		o.default = '/etc/netsanitizer/rules.d';
		o.description = _('与 Go 共用同一份 rules.d；启动时加载一次，SIGHUP 时重载。');

		o = optTab(form.Value, 'engine_timeout_ms', _('影子比对超时（毫秒）'));
		o.default = '500';
		o.datatype = 'uinteger';
		o.depends('arch_mode', 'dual');
		o.description = _('超过该时间只记录 timeout，不影响 Go 响应；仅在“双架构 + Go”影子对拍时使用。');

		o = optTab(form.Value, 'engine_primary_timeout_ms', _('Rust 单请求预算（毫秒）'));
		o.default = '250';
		o.datatype = 'range(50,500)';
		o.depends('arch_mode', 'dual');
		o.description = _('Go 调度给 Rust sidecar 的单次匹配预算；超时立即由 Go 内置引擎兜底。默认 250ms，B 站等并发突发场景更稳。');

		o = optTab(form.Value, 'engine_shadow_log', _('shadow 日志'));
		o.default = '/tmp/netsanitizer-shadow.jsonl';
		o.depends('arch_mode', 'dual');
		o.description = _('每行一个 JSON，含 match/css/rewrite 差异；单文件超过 32MB 滚动为 .1。仅“双架构 + Go”影子对拍时使用。');

		o = optTab(form.Value, 'engine_shadow_sample', _('采样率'));
		o.default = '1';
		o.datatype = 'uinteger';
		o.depends('arch_mode', 'dual');
		o.description = _('1=每个请求都对比；N=每 N 个请求抽 1 个。调大可降低路由器开销。仅“双架构 + Go”影子对拍时使用。');

			/* ---- 第三方 Cookie 与隐私 ---- */
		startTab('privacy', _('Cookie'));

	o = optTab(form.Flag, 'block_3p_cookies', _('拦截第三方 Cookie'));
	o.default = '0';
	o.description = _('按 Sec-Fetch-Site / Referer 判定跨站请求，删除其 Cookie 请求头与 Set-Cookie 响应头。默认关闭，避免影响支付、登录跳转；开启后可在下方放行必要站点。');

	o = optTab(form.Value, 'block_3p_allow', _('第三方 Cookie 白名单'));
	o.placeholder = 'pay.example.com,login.example.net';
	o.depends('block_3p_cookies', '1');
	o.description = _('逗号分隔的域名后缀，子域名自动包含。命中 $stealth=3p-cookie 例外规则的站点也会自动放行。');

		/* ---- 页面助手 ---- */
		startTab('pageassistant', _('助手'));

	o = optTab(form.Flag, 'assistant', _('注入页面助手'));
	o.default = '1';
	o.description = _('在解密后的 HTML 页面左下角注入 NetSanitizer 悬浮按钮（盾牌图标）。按快捷键进入选择模式，点选广告元素后可用滑块调整框选范围到父容器，支持预览、生成隐藏/域名/URL 规则；严格 CSP 页面可能拦截内联脚本。');

	o = optTab(form.Value, 'assistant_hotkey', _('唤起快捷键'));
	o.default = 'Alt+A';
	o.placeholder = 'Alt+A';
	o.depends('assistant', '1');
	o.description = _('格式：修饰键 + 主键，例如 Alt+A、Ctrl+Shift+K、Ctrl+Alt+F。只接受字母、数字和 + 号，非法值自动回退为 Alt+A。保存后刷新页面生效。');

	o = optTab(form.Value, 'assistant_rules', _('助手规则文件'));
	o.default = '/etc/netsanitizer/rules.d/99-assistant.txt';
	o.depends('assistant', '1');
	o.description = _('页面助手保存的规则统一写到这里，最多保留 2000 条；与手写规则共用同一重载流程。');

		/* ---- 页面端反拦截 / 行为 / 潜在特征 ---- */
		startTab('pageguard', _('页面引擎'));

	o = optTab(form.Flag, 'anti_adblock', _('启用动态反拦截引擎'));
	o.default = '1';
	o.description = _('注入统一页面代理，识别 aclib、ferocitycandour、adblock detector 等动态 loader，并统计 about:blank iframe。默认 shadow，只上报不修改 DOM。');

	o = optTab(form.ListValue, 'anti_mode', _('反拦截模式'));
	o.value('shadow', _('shadow（只观察）'));
	o.value('enforce', _('enforce（命中明确 loader 时返回 surrogate）'));
	o.default = 'shadow';
	o.depends('anti_adblock', '1');
	o.description = _('enforce 只对明确的 aclib / ferocitycandour / blockadblock 路径返回惰性 JS，不会整域阻断；出现页面破损先切回 shadow。');

	o = optTab(form.Flag, 'behavior_guard', _('启用交互行为观察'));
	o.default = '1';
	o.description = _('页面端统计 DOM 突变、遮挡层几何、点击后 / 停留后广告节点出现次数；只上报聚合计数，不上报页面文本、选择器或用户标识。');

	o = optTab(form.Flag, 'page_auto_enforce', _('影子模式达阈值自动转 enforce'));
	o.default = '1';
	o.description = _('按站点累计 anti/behavior/latent 风险分；达到阈值且至少 3 条混合证据后，只对该站点启用 surrogate 替换和页面 enforce，不影响 URL/DFI 的全局放行。');

	o = optTab(form.Value, 'page_enforce_score', _('自动升级风险分阈值'));
	o.datatype = 'range(3,20)';
	o.default = '6';
	o.description = _('建议 6：约等于 2 次 anti 加 1 次反拦截遮挡；阈值越低越激进。');

	o = optTab(form.Value, 'page_enforce_window', _('风险证据窗口（秒）'));
	o.datatype = 'range(60,3600)';
	o.default = '600';
	o.description = _('窗口外的旧证据自动衰减；enforce 有效期固定 30 分钟。');

	o = optTab(form.Value, 'page_event_log', _('页面事件日志'));
	o.default = '/tmp/netsanitizer-page-events.jsonl';
	o.description = _('AutoFR 候选器的输入；8MB 自动滚动为 .1，不写数据库。');

	o = optTab(form.Flag, 'latent', _('启用潜在特征影子模型'));
	o.default = '1';
	o.description = _('AdVersa 类 URL/HTML 哈希特征只做影子打分，不改变 URL/DFI 决策；模型文件不存在时使用内置保守启发式。');

	o = optTab(form.ListValue, 'latent_mode', _('潜在特征模式'));
	o.value('shadow', _('shadow（只记录）'));
	o.default = 'shadow';
	o.depends('latent', '1');

	o = optTab(form.Value, 'latent_model', _('潜在特征模型文件'));
	o.default = '/etc/netsanitizer/latent.model.json';
	o.depends('latent', '1');
	o.description = _('离线训练的 dim/weights JSON；缺失时退回启发式。当前不提供自动在线训练。');

	o = optTab(form.Value, 'latent_threshold', _('潜在特征阈值'));
	o.datatype = 'range(0.1,0.99)';
	o.default = '0.72';
	o.depends('latent', '1');

		/* ---- 上游与调试 ---- */
		startTab('upstream', _('上游'));

		o = optTab(form.Flag, 'upstream_proxy_enable', _('启用上游代理'));
		o.default = '1';
		o.description = _('总开关。关闭后代理地址保留但完全不使用，所有回源只走直连，等价于清空上游代理；修改后需重启服务生效。');

		o = optTab(form.Value, 'upstream_proxy', _('上游代理'));
		o.placeholder = 'http://127.0.0.1:7890';
		o.description = _('与 Clash/PassWall 共存时填写其本地混合端口，不要指向 NetSanitizer 自己的端口。');

		o = optTab(form.Flag, 'upstream_ip_route', _('按 IP 归属选择上游'));
		o.default = '0';
		o.description = _('开启后目标域名解析结果全部为中国大陆 IP 时直连，其余走上游代理；DNS 失败、空结果或国内外混合 IP 按国外处理。仅在上游代理已启用且地址非空时生效。');

		o = optTab(form.Value, 'upstream_cn_file', _('国内 IP 列表'));
		o.placeholder = '/etc/netsanitizer/cn_ip.txt';
		o.description = _('每行一个 CIDR，IPv4/IPv6 混合；随安装包提供，升级时保持覆盖。');

		o = optTab(form.Flag, 'upstream_h2', _('上游启用 HTTP/2'));
		o.default = '0';
		o.description = _('开启后优先用 h2 回源；源站返回 PROTOCOL_ERROR 时会自动降级到 HTTP/1.1。默认关闭，兼容性最好。');

		o = optTab(form.Flag, 'upstream_h3', _('上游 HTTP/3 回源'));
		o.default = '0';
		o.description = _('仅客户端走 H3 且允许国内直连时尝试；开启“按 IP 归属选择上游”后，只有国内 host 用 H3，国外 host 直接用经代理的 H2，避免 H3 回源失败。');

		o = optTab(form.Flag, 'upstream_utls', _('上游 Chrome TLS 指纹'));
		o.default = '0';
		o.description = _('用 uTLS 模拟 Chrome ClientHello；http 代理会先 CONNECT 再握手，https/socks 代理退回标准 Transport。默认关闭。');

		o = optTab(form.Flag, 'h2_fingerprint', _('HTTP/2 指纹近似'));
		o.default = '0';
		o.description = _('uTLS 回源时使用 Chrome 风格 SETTINGS、连接窗口和伪头顺序；是近似指纹，不替代完整浏览器帧序列。默认关闭。');

		o = optTab(form.Flag, 'upstream_cert', _('上游证书嗅探'));
		o.default = '0';
		o.description = _('签发叶证书前抓取源站证书的 CN/SAN/Organization/CRL/OCSP，仍由本地 CA 重签；每个新域名增加一次回源 TLS 握手。');

		o = optTab(form.Value, 'upstream_cert_ttl', _('上游证书缓存'));
		o.placeholder = '24h';
		o.description = _('上游证书元数据缓存时长，支持 24h、30m 写法；初次失败负缓存 5 分钟。');

		o = optTab(form.Value, 'upstream_cert_timeout', _('嗅探超时'));
		o.placeholder = '300ms';
		o.description = _('单次回源证书抓取超时；超时立即回退只按 SNI 签证书，不阻塞客户端握手。');

		o = optTab(form.Flag, 'site_watchdog', _('站点兼容看门狗'));
		o.default = '1';
		o.description = _('按 host 统计 TLS 失败、4xx/5xx 与 client_abort；10 分钟内超阈值后临时直通 15 分钟，到期自动恢复解密。');

		o = optTab(form.Flag, 'upstream_mitm_detect', _('上层 MITM 自动直通'));
		o.default = '1';
		o.description = _('识别 Bitdefender、AdGuard、Zscaler 等商用 TLS 中间盒签发者；命中后按 host 自动直通，避免 B 站这类多层 TLS 404。');

		o = optTab(form.Value, 'client_certs', _('上游客户端证书目录'));
		o.placeholder = '/etc/netsanitizer/client-certs';
		o.description = _('mTLS 站点用：目录下放 host.pem（证书+私钥）或 host.crt + host.key；未命中时仍按 pinning 学习直通。');

		o = optTab(form.Flag, 'request_client_cert', _('向客户端请求证书'));
		o.default = '0';
		o.description = _('只在需要识别客户端身份时开启；NetSanitizer 不校验证书，只透传给上游。TLS 1.3 仅覆盖初始握手。');

		o = optTab(form.Flag, 'unknown_alpn_passthrough', _('未知 ALPN 直通'));
		o.default = '1';
		o.description = _('DoT、私有 TLS 等非 h2/http1.1 ALPN 直接 splice 直通，避免按 HTTP 解坏。');

		o = optTab(form.ListValue, 'websocket_mode', _('WebSocket 处理'));
		o.value('auto', _('H1 Upgrade 隧道（推荐）'));
		o.value('off', _('不特殊处理'));
		o.default = 'auto';
		o.description = _('自动识别 Connection: Upgrade / Upgrade: websocket，101 后双向透传；H2 扩展 CONNECT 仍由客户端回落 H1。');

		o = optTab(form.Value, 'upstream_ca', _('额外上游 CA 文件'));
		o.placeholder = '/etc/netsanitizer/upstream-ca.pem';
		o.description = _('上游存在 TLS 中间人时，把其中间证书放到该文件以恢复校验。');

		o = optTab(form.Flag, 'upstream_insecure', _('跳过上游证书校验'));
		o.default = '0';
		o.description = _('不安全，仅在无法取得上游 CA 时临时使用。');

		o = optTab(form.ListValue, 'fail_mode', _('上游故障策略'));
		o.value('open', _('放行（可用性优先）'));
		o.value('closed', _('阻断（安全优先）'));
		o.default = 'open';

		o = optTab(form.Flag, 'verbose', _('详细日志'));
		o.default = '0';

		return m.render().then(function(node) {
			/* 纯前端分组：所有控件仍留在 DOM，保存走 LuCI 原生逻辑 */
			if (node && node.classList)
				node.classList.add('nsz-settings', 'nsz-page');

			/* 顶部信息条：与概览页保持同一套视觉 */
			var heroState = E('span', { class: 'nsz-chip plain' }, _('状态检测中'));
			var heroVer = E('span', { class: 'nsz-chip plain' }, _('版本 —'));
			var heroEngine = E('span', { class: 'nsz-chip plain' },
				_('引擎 ') + (uci.get('netsanitizer', 'main', 'engine_choice') || uci.get('netsanitizer', 'main', 'engine_mode') || 'go'));
			var hero = E('div', { class: 'nsz-hero' }, [
				E('img', {
					class: 'nsz-hero-logo',
					alt: 'NetSanitizer',
					src: '/luci-static/resources/netsanitizer/logo.svg?v=20261219a'
				}),
				E('div', { class: 'nsz-hero-main' }, [
					E('div', { class: 'nsz-hero-title' }, _('基本设置')),
					E('div', { class: 'nsz-hero-sub' },
						_('NetSanitizer 运行参数 · 保存并应用后自动重启服务，未应用的修改不会生效'))
				]),
				E('div', { class: 'nsz-hero-chips' }, [ heroState, heroEngine, heroVer ])
			]);
			node.insertBefore(hero, node.firstChild);

			callAdkStatus().then(function(st) {
				var down = !st || st.uptime === 'not running' || (!st.version && !st.rules);
				heroState.className = 'nsz-chip ' + (down ? 'off' : 'ok');
				heroState.textContent = down ? _('已停止') : _('运行中');
				heroEngine.textContent = _('引擎 ') + (st.engine_mode || uci.get('netsanitizer', 'main', 'engine_choice') || 'go');
				heroVer.textContent = _('版本 ') + (st.version || '—') +
					(st.rules ? _(' · 规则 ') + (st.rules || 0).toLocaleString() : '');
			}).catch(function() {
				heroState.className = 'nsz-chip off';
				heroState.textContent = _('已停止');
			});

			var sec = node.querySelector('.cbi-section-node') || node;
			var rows = [];
			for (var i = 0; i < sec.children.length; i++)
				if (sec.children[i].classList && sec.children[i].classList.contains('cbi-value'))
					rows.push(sec.children[i]);
			var groups = [], cur = null;
			for (var i = 0; i < rows.length; i++) {
				var row = rows[i], h = row.querySelector('h3');
				var hdrName = row.getAttribute('data-name') || '';
				/* 双判据：优先 <h3>，其次 name 前缀 _hdr_，避免标题行未被识别时
				   整段控件被并进上一个标签，出现“某个设置块整体消失”。 */
				if (h || hdrName.indexOf('_hdr_') === 0) {
					var hTitle = h ? h.innerText.trim() : (tabTitles[hdrName] || '');
					cur = { title: hTitle, pane: document.createElement('div') };
					cur.pane.className = 'nsz-pane';
					sec.insertBefore(cur.pane, row);
					row.style.display = 'none';
					cur.pane.appendChild(row);
					groups.push(cur);
				} else {
					if (!cur) {
						cur = { title: _('运行'), pane: document.createElement('div') };
						cur.pane.className = 'nsz-pane';
						sec.insertBefore(cur.pane, row);
						groups.push(cur);
					}
					cur.pane.appendChild(row);
				}
			}
			if (!groups.length) {
				/* 分组失败时退化为单页长表单，绝不整页空白 */
				try { yaraInit(node); } catch (e) {}
				return node;
			}
			/* 部署自检：独立标签页，只读扫描磁盘，点按钮才跑 */
			var deployPane = document.createElement('div');
			deployPane.className = 'nsz-pane';
			sec.appendChild(deployPane);
			groups.push({ title: _('部署自检'), pane: deployPane });
			try { deployInit(deployPane); } catch (e) {}

			var bar = document.createElement('ul');
			bar.className = 'nsz-tabs';
			groups.forEach(function(g, idx) {
				var li = document.createElement('li');
				li.textContent = g.title;
				li.className = idx === 0 ? 'active' : '';
				li.addEventListener('click', function() {
					for (var j = 0; j < groups.length; j++) {
						groups[j].pane.className = 'nsz-pane' + (j === idx ? ' active' : '');
						bar.children[j].className = j === idx ? 'active' : '';
					}
				});
				bar.appendChild(li);
			});
			groups[0].pane.className = 'nsz-pane active';
			sec.insertBefore(bar, groups[0].pane);
			var st = document.createElement('style');
			st.textContent = SETTINGS_CSS;
			sec.insertBefore(st, bar);
			try { yaraInit(node); } catch (e) { /* YARA 面板失败不影响其它区块 */ }
			return node;
		});
	}
});

