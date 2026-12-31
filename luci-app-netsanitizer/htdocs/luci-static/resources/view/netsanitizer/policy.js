'use strict';
'require view';
'require rpc';
'require ui';

var callPolicyList = rpc.declare({ object: 'netsanitizer', method: 'policylist' });
var callPolicyAction = rpc.declare({
	object: 'netsanitizer', method: 'policyaction',
	params: [ 'action', 'key' ]
});
var callPolicyRule = rpc.declare({
	object: 'netsanitizer', method: 'policyrule',
	params: [ 'key', 'rule' ]
});
var callPolicyReplay = rpc.declare({
	object: 'netsanitizer', method: 'policyreplay',
	params: [ 'key' ]
});
var callPolicyJudge = rpc.declare({
	object: 'netsanitizer', method: 'policyjudge',
	params: [ 'key' ]
});
var callPolicyAiResults = rpc.declare({ object: 'netsanitizer', method: 'policyai_results' });
var callPolicyAiRecalc = rpc.declare({ object: 'netsanitizer', method: 'policyai_recalc' });

function riskLevel(e) {
	var allows = Number(e.allows || 0), hits = Number(e.hits || 0);
	if (e.state !== 'promoted')
		return '';
	if (allows >= 5 && allows > hits * 3)
		return 'high';
	if (allows >= 3 && allows > hits * 2)
		return 'mid';
	return '';
}

function riskBadge(e) {
	var r = riskLevel(e);
	if (!r)
		return '';
	return E('span', {
		class: 'ifacebadge',
		style: 'margin-left:6px;background:' + (r === 'high' ? '#fde8e8' : '#fff4e5') + ';color:' + (r === 'high' ? '#b42318' : '#b45309'),
		title: _('晋级后放行次数偏高，建议回滚')
	}, r === 'high' ? _('高风险') : _('观察风险'));
}

function openReplay(e) {
	var box = E('div', { style: 'font-size:12px;color:#68738a' }, _('正在读取 DFI 允许样本…'));
	ui.showModal(_('规则回放 · ') + (e.host || e.key), [
		E('div', {}, [
			E('p', {}, _('目标：') + (e.host || '') + (e.path || '')),
			E('p', { class: 'cbi-map-descr' }, _('回放只读取近 6000 条 DFI 允许样本，不会修改策略。若样本显示目标仍在正常放行，说明该规则存在误杀风险。')),
			box
		]),
		E('div', { style: 'margin-top:12px;display:flex;justify-content:flex-end' }, [
			E('button', { class: 'btn cbi-button', click: function(ev) { ev.preventDefault(); ui.hideModal(); } }, _('关闭'))
		])
	]);
	callPolicyReplay(e.key).then(function(res) {
		if (!res || !res.ok) {
			box.replaceChildren(E('p', { style: 'color:#b42318' }, _('读取失败：') + ((res && res.error) || 'unknown')));
			return;
		}
		var lines = String(res.samples || '').split('\n').filter(function(x) { return x.trim(); });
		box.replaceChildren(
			E('div', { style: 'display:flex;gap:18px;flex-wrap:wrap;margin:6px 0 8px' }, [
				E('span', {}, _('近样本数 ') + String(res.count || 0)),
				E('span', {}, _('最近 ') + (res.last_time || '—')),
				E('span', {}, _('状态 ') + (e.state || '—')),
				E('span', {}, _('命中 / 放行 ') + String(e.hits || 0) + ' / ' + String(e.allows || 0))
			]),
			lines.length ? E('pre', { style: 'max-height:320px;overflow:auto;font-size:11px;line-height:1.5;background:#f7f9fc;border:1px solid #e6e9f0;border-radius:8px;padding:8px' }, lines.join('\n')) : E('p', {}, _('没有该目标的 DFI 允许样本。'))
		);
	}).catch(function(err) {
		box.replaceChildren(E('p', { style: 'color:#b42318' }, _('请求失败：') + err));
	});
}

function openJudge(e) {
	var box = E('div', { style: 'font-size:12px;color:#68738a;min-height:80px' }, _('正在本地判断…'));
	ui.showModal(_('本地模型判断 · ') + (e.host || e.key), [
		E('div', {}, [
			E('p', {}, _('目标：') + (e.host || '') + (e.path || '')),
			E('p', { class: 'cbi-map-descr' }, _('完全在路由器本地运行，不联网、不上传候选；只给建议，不自动改动候选状态。')),
			box
		]),
		E('div', { style: 'margin-top:12px;display:flex;justify-content:flex-end' }, [
			E('button', { class: 'btn cbi-button', click: function(ev) { ev.preventDefault(); ui.hideModal(); } }, _('关闭'))
		])
	]);
	callPolicyJudge(e.key).then(function(res) {
		if (!res || !res.ok) {
			box.replaceChildren(E('p', { style: 'color:#b42318' }, _('判断失败：') + ((res && res.error) || 'unknown')));
			return;
		}
		var r = res.data || res;
		var color = r.verdict === 'legit' ? '#0b7a45' : (r.verdict === 'ad' || r.verdict === 'tracker' ? '#b42318' : '#8a6d1d');
		var bg = r.verdict === 'legit' ? '#e8f6ee' : (r.verdict === 'ad' || r.verdict === 'tracker' ? '#fde8e8' : '#fff7e0');
		var reasons = (r.reasons || []).map(function(x) { return E('li', {}, x); });
		var contribs = Object.keys(r.contributions || {}).map(function(k) {
			return { key: k, value: Number(r.contributions[k] || 0) };
		}).sort(function(a, b) { return Math.abs(b.value) - Math.abs(a.value); }).slice(0, 6);
		var labels = {
			known_ad_host: _('已知广告域名'),
			known_benign: _('已知正常域名'),
			host_adword: _('Host 广告词'),
			path_adword: _('路径广告词'),
			score: _('DFI 评分'),
			probability: _('DFI 概率'),
			allow_ratio: _('放行比例'),
			hit_ratio: _('命中比例'),
			multi_source: _('多来源'),
			ready: _('可复核'),
			path_static: _('静态资源'),
			image_small: _('小图'),
			host_entropy: _('Host 随机度'),
			path_entropy: _('路径随机度'),
			reason_adword: _('原因广告词')
		};
		box.replaceChildren(
			E('div', { style: 'display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin:6px 0 10px' }, [
				E('span', { style: 'padding:3px 9px;border-radius:999px;background:' + bg + ';color:' + color + ';font-weight:600' }, r.label || r.verdict || '—'),
				E('strong', { style: 'font-size:18px;color:' + color }, String(r.score || 0) + _(' 分')),
				E('span', {}, _('模型概率 ') + Number(r.probability || 0).toFixed(2)),
				E('span', {}, _('置信度 ') + Math.round(Number(r.confidence || 0) * 100) + '%'),
				E('span', { class: 'nsz-inline-muted' }, r.model || '')
			]),
			E('div', { style: 'margin:6px 0' }, [
				E('strong', {}, _('判断依据')),
				reasons.length ? E('ul', { style: 'margin:4px 0 0 18px;padding:0;line-height:1.7' }, reasons) : E('p', {}, _('无可解释证据。'))
			]),
			contribs.length ? E('div', { style: 'margin-top:8px' }, [
				E('strong', {}, _('主要贡献')),
				E('table', { class: 'table', style: 'margin-top:4px;font-size:12px' }, [
					E('tr', { class: 'tr' }, [ E('th', { class: 'th' }, _('特征')), E('th', { class: 'th' }, _('贡献')) ])
				].concat(contribs.map(function(c) {
					return E('tr', { class: 'tr' }, [
						E('td', { class: 'td' }, labels[c.key] || c.key),
						E('td', { class: 'td', style: 'color:' + (c.value >= 0 ? '#b42318' : '#0b7a45') }, (c.value >= 0 ? '+' : '') + c.value.toFixed(2))
					]);
				})))
			]) : '',
			E('p', { class: 'cbi-map-descr', style: 'margin-top:10px' }, _('模型只做排序和降噪。如需采纳，请关闭窗口后使用“晋级”或“拒绝”；不会自动写入规则。'))
		);
	}).catch(function(err) {
		box.replaceChildren(E('p', { style: 'color:#b42318' }, _('请求失败：') + err));
	});
}


function aiBadge(ai) {
	if (!ai)
		return '';
	var color = ai.verdict === 'legit' ? '#0b7a45' : (ai.verdict === 'ad' || ai.verdict === 'tracker' ? '#b42318' : '#8a6d1d');
	var bg = ai.verdict === 'legit' ? '#e8f6ee' : (ai.verdict === 'ad' || ai.verdict === 'tracker' ? '#fde8e8' : '#fff7e0');
	return E('div', {
		style: 'margin-top:3px',
		title: (ai.model || '') + ' · ' + (ai.judged_at || '')
	}, [
		E('span', {
			style: 'display:inline-block;padding:1px 7px;border-radius:999px;font-size:11px;background:' + bg + ';color:' + color
		}, _('模型') + ' ' + (ai.label || ai.verdict || '—')),
		E('span', { class: 'nsz-inline-muted', style: 'margin-left:6px' }, Math.round(Number(ai.confidence || 0) * 100) + '%')
	]);
}

function stateBadge(state) {
	var map = {
		verified: [ _('观察中'), 'shadow' ],
		confirmed: [ _('已确认'), 'on' ],
		promoted: [ _('已晋级'), 'on' ],
		rejected: [ _('已拒绝'), 'off' ]
	};
	var m = map[state] || [ state || '—', 'off' ];
	return E('span', { class: 'ifacebadge ' + m[1] }, m[0]);
}

function act(action, key, label) {
	if (!confirm(_('确定%s「%s」？').format(label, key)))
		return;
	return callPolicyAction(action, key).then(function(res) {
		if (res && res.ok) {
			ui.addNotification(null, E('p', {}, _('%s 成功：%s').format(label, res.message || key)), 'info');
			window.setTimeout(function() { location.reload(); }, 900);
		} else {
			ui.addNotification(null, E('p', {}, _('%s 失败：%s').format(label, (res && res.error) || 'unknown')), 'error');
		}
	}).catch(function(e) {
		ui.addNotification(null, E('p', {}, _('请求失败：%s').format(e)), 'error');
	});
}

function openRuleEditor(e) {
	var defaultRule = (e.rule || '').trim() || ('||' + (e.host || '') + '^');
	var input = E('textarea', {
		style: 'width:100%;min-height:120px;box-sizing:border-box;font-family:monospace;font-size:13px'
	}, defaultRule);
	var saveBtn = E('button', {
		class: 'btn cbi-button cbi-button-apply',
		click: function(ev) {
			ev.preventDefault();
			var rule = input.value.trim();
			if (!rule) {
				ui.addNotification(null, E('p', {}, _('规则不能为空。')), 'error');
				return;
			}
			if (/[\r\n]/.test(rule)) {
				ui.addNotification(null, E('p', {}, _('规则只能填写一行。')), 'error');
				return;
			}
			saveBtn.disabled = true;
			callPolicyRule(e.key, rule).then(function(res) {
				if (res && res.ok) {
					ui.hideModal();
					ui.addNotification(null, E('p', {}, _('规则已保存：%s').format(res.message || e.key)), 'info');
					window.setTimeout(function() { location.reload(); }, 900);
				} else {
					saveBtn.disabled = false;
					ui.addNotification(null, E('p', {}, _('保存失败：%s').format((res && res.error) || 'unknown')), 'error');
				}
			}).catch(function(err) {
				saveBtn.disabled = false;
				ui.addNotification(null, E('p', {}, _('请求失败：%s').format(err)), 'error');
			});
		}
	}, _('保存'));
	var cancelBtn = E('button', {
		class: 'btn cbi-button',
		click: function(ev) {
			ev.preventDefault();
			ui.hideModal();
		}
	}, _('取消'));
	ui.showModal(_('编辑晋级规则'), [ E('div', {}, [
		E('p', {}, _('目标：') + (e.host || '') + (e.path || '')),
		E('p', { class: 'cbi-map-descr' }, _('只允许单行规则。保存后，导出已晋级规则时会使用这里的文本。')),
		input,
		E('div', { style: 'margin-top:12px;display:flex;gap:8px' }, [ saveBtn, cancelBtn ])
	]) ]);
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
			callPolicyList().catch(function() { return { data: '{}' }; }),
			callPolicyAiResults().catch(function() { return {}; })
		]).then(function(r) {
			return { list: r[0], ai: r[1] };
		});
	},

	render: function(res) {
		ensureTheme();
		res = res || {};
		var snap = {};
		try {
			snap = JSON.parse((res.list && res.list.data) || '{}') || {};
		} catch (e) {
			snap = {};
		}
		var aiSnap = res.ai || {};
		if (typeof aiSnap === 'string') {
			try { aiSnap = JSON.parse(aiSnap); } catch (e2) { aiSnap = {}; }
		}
		var aiMap = aiSnap.results || {};
		var entries = snap.entries || [];
		var rows = [
			E('tr', { class: 'tr' }, [
				E('th', { class: 'th' }, _('引擎 / 来源')),
				E('th', { class: 'th' }, _('Host / 路径')),
				E('th', { class: 'th' }, _('状态')),
				E('th', { class: 'th' }, _('命中 / 放行')),
				E('th', { class: 'th' }, _('评分')),
				E('th', { class: 'th' }, _('规则')),
				E('th', { class: 'th' }, _('操作'))
			])
		];
		if (!entries.length) {
			rows.push(E('tr', { class: 'tr' }, [
				E('td', { class: 'td', colspan: 7 }, _('暂无候选。DFI / YARA / IPS 产生可复核命中后会在这里出现。'))
			]));
		}
		entries.forEach(function(e) {
			var target = e.host + (e.path ? e.path : '');
			var promotable = e.promotable !== false;
			var canPromote = promotable && e.state !== 'promoted' && e.state !== 'rejected';
			var canReject = e.state !== 'rejected';
			rows.push(E('tr', { class: 'tr' }, [
				E('td', { class: 'td' }, [
					E('strong', {}, e.engine || '—'),
					e.sources && e.sources.length ? E('div', { class: 'nsz-inline-muted' }, _('来源 ') + e.sources.join(', ')) : ''
				]),
				E('td', { class: 'td' }, [
					E('div', {}, target),
					e.reason ? E('div', { class: 'nsz-inline-muted' }, e.reason) : ''
				]),
				E('td', { class: 'td' }, [
					stateBadge(e.state),
					riskBadge(e),
					e.auto ? E('span', { class: 'ifacebadge active', style: 'margin-left:6px' }, _('自动晋级')) : '',
					e.ready ? E('span', { class: 'ifacebadge active', style: 'margin-left:6px' }, _('可复核')) : '',
					!promotable ? E('span', { class: 'ifacebadge', style: 'margin-left:6px' }, _('仅证据')) : ''
				]),
				E('td', { class: 'td' }, String(e.hits || 0) + ' / ' + String(e.allows || 0)),
				E('td', { class: 'td' }, [
					E('div', {}, String(e.score || 0) + ' / ' + Number(e.probability || 0).toFixed(2)),
					aiBadge(aiMap[e.key])
				]),
				E('td', { class: 'td' }, E('code', {}, promotable ? (e.rule || ('||' + (e.host || '') + '^')) : _('无可阻断目标'))),
				E('td', { class: 'td' }, [
					E('button', {
						class: 'btn cbi-button',
						click: function(ev) { ev.preventDefault(); openJudge(e); }
					}, _('模型')),
					' ',
					E('button', {
						class: 'btn cbi-button',
						click: function(ev) { ev.preventDefault(); openReplay(e); }
					}, _('回放')),
					' ',
					e.state === 'promoted' ? E('button', {
						class: 'btn cbi-button cbi-button-apply',
						click: function(ev) { ev.preventDefault(); openRuleEditor(e); }
					}, _('编辑规则')) : '',
					e.state === 'promoted' ? ' ' : '',
					e.state === 'promoted' ? E('button', {
						class: 'btn cbi-button cbi-button-reset',
						click: function() { act('reject', e.key, _('回滚')); }
					}, _('回滚')) : '',
					canPromote ? E('button', {
						class: 'btn cbi-button cbi-button-apply',
						click: function() { act('promote', e.key, _('晋级')); }
					}, _('晋级')) : '',
					canPromote ? ' ' : '',
					canReject && e.state !== 'promoted' ? E('button', {
						class: 'btn cbi-button cbi-button-reset',
						click: function() { act('reject', e.key, _('拒绝')); }
					}, _('拒绝')) : ''
				])
			]));
		});

		var riskCount = entries.filter(function(e) { return riskLevel(e) !== ''; }).length;
		var aiCount = Object.keys(aiMap).length;

		return E('div', { class: 'cbi-map nsz-ui' }, [
			E('h2', {}, _('策略候选')),
			E('div', { class: 'cbi-map-descr' }, _('DFI / IPS / YARA 的命中先进入候选表。只有能生成明确指向该 host 的网络规则的候选才可晋级；semantic 等页面证据标记为“仅证据”，避免把视频页/API 路径升级成整域阻断。晋级后规则写入 /etc/netsanitizer/rules.d/95-policy-auto.list 并热重载；常驻安全阀每 60 秒检查一次，已晋级规则被显式例外大量放行时自动回滚，不依赖页面是否打开；DFI/HLS 的 host 级候选连续 2 天命中、至少 6 次、70 分且零放行时自动晋级，每天最多 3 条，出错按更严阈值自动回滚。每行“模型”按钮使用本地候选模型给出建议，不联网、不自动改状态。')),
			E('div', { class: 'cbi-section' }, [
				E('div', { class: 'cbi-section-node' }, [
					E('div', { style: 'display:flex;gap:18px;flex-wrap:wrap;margin-bottom:10px' }, [
						E('span', {}, _('候选 ') + String(snap.total || 0)),
						E('span', {}, _('已确认 ') + String(snap.confirmed || 0)),
						E('span', {}, _('可复核 ') + String(snap.ready || 0)),
						E('span', {}, _('模型结果 ') + String(aiCount)),
						E('span', {}, _('已晋级 ') + String(snap.promoted || 0)),
						E('span', { style: riskCount ? 'color:#b42318;font-weight:600' : '' }, _('风险晋级 ') + String(riskCount)),
						E('span', {}, _('已拒绝 ') + String(snap.rejected || 0))
					]),
					E('table', { class: 'table nsz-policy-table' }, rows),
					E('div', { style: 'margin-top:12px;display:flex;gap:8px' }, [
						E('button', { class: 'btn cbi-button', click: function() { location.reload(); } }, _('刷新')),
						E('button', {
							class: 'btn cbi-button',
							click: function(ev) {
								ev.preventDefault();
								ev.target.disabled = true;
								callPolicyAiRecalc().then(function(r) {
									if (r && r.ok) {
										ui.addNotification(null, E('p', {}, _('模型结果已重算 %s 条').format(r.total || 0)), 'info');
										window.setTimeout(function() { location.reload(); }, 800);
									} else {
										ev.target.disabled = false;
										ui.addNotification(null, E('p', {}, _('重算失败：%s').format((r && r.error) || 'unknown')), 'error');
									}
								}).catch(function(err) {
									ev.target.disabled = false;
									ui.addNotification(null, E('p', {}, _('请求失败：%s').format(err)), 'error');
								});
							}
						}, _('重算全部模型结果')),
						E('button', {
							class: 'btn cbi-button cbi-button-action',
							click: function() { act('export', '', _('导出已晋级规则')); }
						}, _('导出已晋级规则')),
						E('span', { class: 'cbi-map-descr' }, _('自动下发：/etc/netsanitizer/rules.d/95-policy-auto.list；手动导出：/tmp/netsanitizer-policy-rules.txt'))
					])
				])
			]),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, _('命令行复核')),
				E('p', {}, _('如果页面不可用，可直接在路由器执行：')),
				E('pre', {}, '/usr/bin/netsanitizer-policy list\n/usr/bin/netsanitizer-policy promote <key|host>\n/usr/bin/netsanitizer-policy setrule <key|host> "<规则>"\n/usr/bin/netsanitizer-policy apply -out /etc/netsanitizer/rules.d/95-policy-auto.list\n/usr/bin/netsanitizer-policy export -out /tmp/netsanitizer-policy-rules.txt\n/usr/bin/netsanitizer-policy-ai judge <key>\n/usr/bin/netsanitizer-policy-ai record <key>\n/usr/bin/netsanitizer-policy-ai recordall\n/usr/bin/netsanitizer-policy-ai export')
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
