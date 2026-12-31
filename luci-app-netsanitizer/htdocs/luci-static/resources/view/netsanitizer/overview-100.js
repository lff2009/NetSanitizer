'use strict';
'require view';
'require rpc';
'require ui';
'require poll';

// 界面构建号：必须与 /luci-static/resources/view/netsanitizer/ui-build.txt 保持一致。
// 浏览器对 luci-static 只有 ETag/Last-Modified、没有 Cache-Control，Chrome 会按
// 启发式缓存旧的 JS，导致部署后仍看到旧界面（例如新增的“守卫/SNI”引擎列显示为 —）。
// 这里主动拉一次服务端构建号做比对，不一致就在页面顶部给出强制刷新提示。
var UI_BUILD = '20261231-2210';

var callStatus = rpc.declare({ object: 'netsanitizer', method: 'status' });
// 内容层命中（HTML 净化 / 语义块删除 / CSS 注入）只落在 Go 主程序的状态文件里；
// 线上流量走 Rust 主边缘，status 读的是 Rust 状态，所以这里单独取一份合并进「最近拦截」。
var callContentHits = rpc.declare({ object: 'netsanitizer', method: 'content_hits' });
var callDfiStatus = rpc.declare({ object: 'netsanitizer', method: 'dfi_status' });
var callMediaStatus = rpc.declare({ object: 'netsanitizer', method: 'media_status' });
var callIpsStatus = rpc.declare({ object: 'netsanitizer', method: 'ips_status' });
var callYaraStatus = rpc.declare({ object: 'netsanitizer', method: 'yara_status' });
var callSecurityStatus = rpc.declare({ object: 'netsanitizer', method: 'security_status' });
var callSecurityActions = rpc.declare({ object: 'netsanitizer', method: 'security_actions' });
var callSecurityAction = rpc.declare({
	object: 'netsanitizer',
	method: 'security_action',
	params: [ 'action', 'key', 'note' ],
	expect: { ok: true }
});
var callHealth = rpc.declare({ object: 'netsanitizer', method: 'health' });
var callRulesAudit = rpc.declare({ object: 'netsanitizer', method: 'rulesaudit' });
var callRulesAuditRefresh = rpc.declare({ object: 'netsanitizer', method: 'rulesaudit_refresh' });
var callSecurityUnban = rpc.declare({ object: 'netsanitizer', method: 'security_unban', params: [ 'ip' ], expect: { ok: true } });
var callStatsDays = rpc.declare({
	object: 'netsanitizer',
	method: 'statsdays',
	params: [ 'days' ],
	expect: { ok: true }
});
var callInit = rpc.declare({
	object: 'rc',
	method: 'init',
	params: [ 'name', 'action' ],
	expect: { result: false }
});
var callSetMode = rpc.declare({
	object: 'netsanitizer',
	method: 'setmode',
	params: [ 'target', 'value' ],
	expect: { ok: true }
});
var callLearnedClear = rpc.declare({
	object: 'netsanitizer',
	method: 'learned_clear',
	expect: { ok: true }
});
var callLearnedStatus = rpc.declare({ object: 'netsanitizer', method: 'learned_status' });

var CSS = `
.nsz-stale { display:flex; align-items:center; gap:8px; margin:0 0 14px; padding:10px 14px; border-radius:10px; background:#fff7e6; border:1px solid #ffd591; color:#8a5a00; font-size:12.5px; line-height:1.55; }
.nsz-stale b { font-weight:650; }
.nsz-page { --nsz-primary:#3b6ef5; --nsz-line:#e6e9f0; --nsz-text:#1f2430; --nsz-muted:#8b93a7; }
.nsz-page * { box-sizing:border-box; }
.nsz-head { display:flex; align-items:center; justify-content:space-between; gap:12px; margin:0 0 16px; }
.nsz-title { display:flex; align-items:center; gap:10px; font-size:21px; font-weight:650; color:var(--nsz-text); margin:0; }
.nsz-logo { width:36px; height:36px; flex:0 0 auto; display:block; filter:drop-shadow(0 4px 10px rgba(37,99,235,.22)); }
.nsz-sub { color:var(--nsz-muted); font-size:12px; margin-top:6px; }
.nsz-pill { display:inline-flex; align-items:center; gap:6px; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:500; background:#eef1f6; color:#5b6273; }
.nsz-version { display:inline-flex; align-items:center; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:500; background:#f4f6fb; color:#66708a; border:1px solid #e3e8f2; }
.nsz-pill .dot { width:7px; height:7px; border-radius:50%; background:#9aa3b5; }
.nsz-pill.on { background:#e8f7ee; color:#0f8a4d; }
.nsz-pill.on .dot { background:#16a34a; box-shadow:0 0 0 3px rgba(22,163,74,.15); }
.nsz-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:16px; }
.nsz-kpi { background:#fff; border:1px solid var(--nsz-line); border-radius:12px; padding:14px 16px; min-height:92px; display:flex; flex-direction:column; justify-content:center; }
.nsz-kpi-label { font-size:12px; color:var(--nsz-muted); letter-spacing:.02em; }
.nsz-kpi-value { font-size:26px; font-weight:650; line-height:1.2; color:var(--nsz-text); margin-top:4px; font-variant-numeric:tabular-nums; }
.nsz-kpi-sub { font-size:11px; color:var(--nsz-muted); margin-top:2px; }
.nsz-kpi.accent-blue .nsz-kpi-value { color:#2f5fe0; }
.nsz-kpi.accent-red .nsz-kpi-value { color:#d63b3b; }
.nsz-kpi.accent-green .nsz-kpi-value { color:#0f8a4d; }
.nsz-card { background:#fff; border:1px solid var(--nsz-line); border-radius:12px; overflow:hidden; margin-bottom:16px; }
.nsz-card-head { display:flex; align-items:center; justify-content:space-between; padding:12px 16px; border-bottom:1px solid var(--nsz-line); }
.nsz-card-title { font-size:14px; font-weight:600; color:var(--nsz-text); }
.nsz-card-hint { font-size:11px; color:var(--nsz-muted); }
.nsz-table { width:100%; border-collapse:collapse; font-size:12.5px; }
.nsz-table th { text-align:left; font-weight:600; color:#6b7285; background:#f7f9fc; padding:8px 16px; border-bottom:1px solid var(--nsz-line); white-space:nowrap; }
.nsz-table td { padding:8px 16px; border-bottom:1px solid #f1f3f7; color:#333a4a; vertical-align:middle; }
.nsz-table tr:last-child td { border-bottom:none; }
.nsz-table td.host { font-weight:550; }
.nsz-table td.mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11.5px; color:#5c6478; }
.nsz-hits { table-layout:fixed; }
.nsz-hits th, .nsz-hits td { padding-left:8px; padding-right:8px; }
.nsz-hits th:nth-child(1) { width:72px; }
.nsz-hits th:nth-child(3) { width:25%; }
/* 引擎 / 类型两列：标签必须单行。11px 中文在 52~88px 的列宽里会被逐字折成
   「物理删/除」两行，看着像坏了；这里给足宽度并强制 nowrap，宽度按最长标签定。*/
.nsz-hits th:nth-child(4) { width:104px; }
.nsz-hits th:nth-child(5) { width:84px; }
.nsz-hits th:nth-child(4), .nsz-hits th:nth-child(5),
.nsz-hits td:nth-child(4), .nsz-hits td:nth-child(5) { white-space:nowrap; }
.nsz-hits td:nth-child(4) .nsz-tag,
.nsz-hits td:nth-child(5) .nsz-tag { white-space:nowrap; padding:1px 5px; font-size:10.5px; }
.nsz-hits th:nth-child(6) { width:112px; }
.nsz-hits td:nth-child(2) div, .nsz-hits td:nth-child(3) {
	overflow:hidden; text-overflow:ellipsis; white-space:nowrap;
}
/* 窄屏（<1000px）把时间/客户端/链路压窄，把宽度让给域名列；
   引擎/类型仍保持单行，标签本身不再缩小。*/
@media (max-width:1000px) {
	.nsz-hits th, .nsz-hits td { padding-left:6px; padding-right:6px; }
	.nsz-hits th:nth-child(1) { width:62px; }
	.nsz-hits th:nth-child(3) { width:22%; }
	.nsz-hits th:nth-child(4) { width:96px; }
	.nsz-hits th:nth-child(5) { width:78px; }
	.nsz-hits th:nth-child(6) { width:96px; }
	.nsz-hits th:nth-child(7) { width:46px; }
}
.nsz-tag { display:inline-block; padding:1px 7px; border-radius:6px; background:#eef1f6; color:#5b6273; font-size:11px; white-space:nowrap; }
.nsz-tag.rule { background:#fff1e6; color:#b45309; }
.nsz-tag.policy { background:#fdecec; color:#c0392b; }
.nsz-tag.css { background:#eaf7ef; color:#0f8a4d; }
.nsz-tag.semantic { background:#e8f0fe; color:#1a56b0; }
.nsz-tag.engine { background:#f3e8ff; color:#7c3aed; }
.nsz-tag.dfi { background:#e6fbfa; color:#0f766e; }
.nsz-tag.dns { background:#e8f1ff; color:#1d4ed8; }
.nsz-tag.sni { background:#fff0f0; color:#c2410c; }
.nsz-tag.hls { background:#fef3c7; color:#92400e; }
.nsz-hit-filters { display:flex; flex-wrap:wrap; gap:6px; padding:10px 16px; border-bottom:1px solid var(--nsz-line); }
.nsz-filter { display:inline-flex; align-items:center; gap:5px; height:26px; padding:0 9px; border:1px solid #dfe4ee; border-radius:999px; background:#f8fafc; color:#5b6273; font-size:11.5px; cursor:pointer; }
.nsz-filter:hover { border-color:#c5cfe8; background:#f1f5fb; }
.nsz-filter.active { border-color:var(--nsz-primary); background:var(--nsz-primary); color:#fff; }
.nsz-filter-count { min-width:14px; padding:0 4px; border-radius:999px; background:#e8edf7; color:#64708a; font-size:10.5px; text-align:center; font-variant-numeric:tabular-nums; }
.nsz-filter.active .nsz-filter-count { background:rgba(255,255,255,.22); color:#fff; }
.nsz-mini-btn { margin-top:5px; height:24px; padding:0 9px; border:1px solid #d9def0; border-radius:7px; background:#f7f9fc; color:#3b4a63; font-size:11px; cursor:pointer; }
.nsz-mini-btn:hover { background:#eef2fb; border-color:#c5cfe8; }
.nsz-mini-btn:disabled { opacity:.55; cursor:default; }
.nsz-empty { padding:22px 16px; color:var(--nsz-muted); font-size:12.5px; text-align:center; }
.nsz-engine-name { display:flex; flex-direction:column; gap:2px; }
.nsz-engine-name strong { font-size:13px; color:#252b38; font-weight:600; }
.nsz-engine-name span { font-size:11px; color:var(--nsz-muted); }
.nsz-state { display:inline-flex; align-items:center; gap:5px; padding:2px 8px; border-radius:6px; font-size:11px; font-weight:550; white-space:nowrap; }
.nsz-state .dot { width:6px; height:6px; border-radius:50%; background:#9aa3b5; }
.nsz-state.on { background:#e8f7ee; color:#0f8a4d; }
.nsz-state.on .dot { background:#16a34a; }
.nsz-state.shadow { background:#fff7e6; color:#b45309; }
.nsz-state.shadow .dot { background:#f59e0b; }
.nsz-state.off { background:#eef1f6; color:#6b7285; }
.nsz-state.error { background:#fdecec; color:#c0392b; }
.nsz-state.error .dot { background:#d63b3b; }
.nsz-engine-metrics { font-size:12.5px; color:#333a4a; font-variant-numeric:tabular-nums; }
.nsz-engine-detail { font-size:11.5px; color:#6b7285; line-height:1.5; margin-top:3px; word-break:break-word; overflow-wrap:anywhere; }
.nsz-engine-table th:nth-child(1) { width:21%; }
.nsz-engine-table th:nth-child(2) { width:15%; }
.nsz-engine-table th:nth-child(3) { width:30%; }
.nsz-tree { padding:10px 16px 6px; }
.nsz-tree details { border:1px solid var(--nsz-line); border-radius:10px; background:#fbfcfe; margin:0 0 10px; overflow:hidden; }
.nsz-tree details[open] { background:#fff; box-shadow:0 2px 10px rgba(29,41,75,.05); }
.nsz-tree summary { display:flex; align-items:center; gap:10px; padding:11px 14px; cursor:pointer; list-style:none; user-select:none; }
.nsz-tree summary::-webkit-details-marker { display:none; }
.nsz-tree-caret { display:inline-flex; width:16px; height:16px; align-items:center; justify-content:center; color:#61708f; font-size:12px; transition:transform .16s ease; }
.nsz-tree details[open] .nsz-tree-caret { transform:rotate(90deg); }
.nsz-tree-title { font-size:13px; font-weight:650; color:#252b38; }
.nsz-tree-count { padding:2px 8px; border-radius:999px; background:#eef2fa; color:#5270a8; font-size:10.5px; font-weight:600; }
.nsz-tree-desc { margin-left:auto; font-size:11.5px; color:var(--nsz-muted); }
.nsz-tree-body { border-top:1px solid var(--nsz-line); }
.nsz-tree .nsz-table th { background:#f5f8fd; }
.nsz-tree .nsz-table td { padding-top:10px; padding-bottom:10px; }
.nsz-tree details:not([open]) .nsz-tree-body { display:none; }
.nsz-cols { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
.nsz-cols .nsz-card { margin-bottom:16px; }
@media (max-width:900px) { .nsz-cols { grid-template-columns:1fr; } }
.nsz-bars { padding:10px 16px 14px; }
.nsz-bar-row { display:grid; grid-template-columns:1fr 90px 34px; gap:8px; align-items:center; padding:5px 0; }
.nsz-bar-label { font-size:12px; color:#333a4a; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.nsz-bar-track { height:6px; background:#f0f2f7; border-radius:4px; overflow:hidden; }
.nsz-bar-fill { height:100%; border-radius:4px; background:linear-gradient(90deg,#5b8bff,#3b6ef5); }
.nsz-bar-fill.warm { background:linear-gradient(90deg,#ffb066,#f59e0b); }
.nsz-bar-count { font-size:12px; color:#5b6273; text-align:right; font-variant-numeric:tabular-nums; }
.nsz-foot { display:flex; flex-wrap:wrap; align-items:center; gap:8px; border-top:1px solid var(--nsz-line); border-bottom:none !important; }
.nsz-foot .spacer { flex:1; }
.nsz-note { font-size:11.5px; color:var(--nsz-muted); }
.nsz-dl { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:10px 20px; padding:12px 16px; }
.nsz-dl .k { font-size:11.5px; color:var(--nsz-muted); }
.nsz-dl .v { font-size:12.5px; color:#333a4a; word-break:break-all; }
.nsz-scope { display:flex; align-items:center; gap:6px; font-size:12px; color:var(--nsz-muted); }
.nsz-scope select { height:28px; padding:0 26px 0 9px; border:1px solid var(--nsz-line); border-radius:8px; background:#fff; color:#333a4a; font-size:12px; appearance:none; -webkit-appearance:none;
	background-image:linear-gradient(45deg,transparent 50%,#8b93a7 50%),linear-gradient(135deg,#8b93a7 50%,transparent 50%);
	background-position:calc(100% - 15px) 12px, calc(100% - 10px) 12px; background-size:5px 5px,5px 5px; background-repeat:no-repeat; }
.nsz-scope select:focus { outline:none; border-color:var(--nsz-primary); }
/* --- layout polish r119p --- */
.nsz-page { max-width:1320px; margin:0 auto; }
.nsz-head { padding:20px 22px; border:1px solid #dfe6f3; border-radius:18px; background:linear-gradient(135deg,#fff 0%,#f5f9ff 60%,#fbfdff 100%); box-shadow:0 10px 28px rgba(35,60,110,.07); margin-bottom:18px; flex-wrap:wrap; }
.nsz-title { font-size:25px; font-weight:700; letter-spacing:-.02em; flex-wrap:wrap; }
.nsz-sub { font-size:12.5px; margin-top:7px; }
.nsz-version { background:#fff; border-color:#dde6f5; box-shadow:0 1px 2px rgba(30,55,100,.04); }
.nsz-pill { border:1px solid #e5e9f1; }
.nsz-pill.on { border-color:#cfecd9; }
.nsz-scope select { height:32px; background-color:#fff; }
.nsz-kpi-section { margin:0 0 18px; }
.nsz-section-head { display:flex; align-items:baseline; gap:10px; margin:0 2px 10px; }
.nsz-section-label { display:inline-flex; align-items:center; font-size:13px; font-weight:700; color:#2b3446; letter-spacing:.02em; }
.nsz-section-label::before { content:''; width:4px; height:14px; border-radius:3px; background:#3b6ef5; margin-right:8px; display:inline-block; }
.nsz-section-hint { font-size:11.5px; color:#98a1b5; }
.nsz-grid-hero { grid-template-columns:repeat(4,minmax(0,1fr)); gap:14px; margin-bottom:0; }
.nsz-grid-secondary { grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px; margin-bottom:0; }
.nsz-kpi { border-radius:15px; padding:16px 17px; min-height:104px; justify-content:flex-start; background:linear-gradient(180deg,#fff,#fbfcff); box-shadow:0 1px 2px rgba(30,48,80,.04); transition:transform .15s ease, box-shadow .15s ease, border-color .15s ease; }
.nsz-kpi:hover { transform:translateY(-1px); box-shadow:0 8px 20px rgba(30,60,120,.08); }
.nsz-kpi.accent-blue { border-top:3px solid #6a94ff; }
.nsz-kpi.accent-red { border-top:3px solid #f07b7b; }
.nsz-kpi.accent-green { border-top:3px solid #58c58b; }
.nsz-kpi-label { font-size:11.5px; font-weight:550; color:#68738a; }
.nsz-kpi-value { margin-top:8px; font-size:28px; font-weight:700; letter-spacing:-.02em; }
.nsz-kpi-sub { margin-top:5px; line-height:1.45; }
.nsz-kpi.hero { min-height:138px; padding:18px 19px; }
.nsz-kpi.hero .nsz-kpi-label { font-size:12.5px; color:#5d6a83; }
.nsz-kpi.hero .nsz-kpi-value { font-size:38px; margin-top:10px; }
.nsz-kpi.hero .nsz-kpi-sub { font-size:11.5px; }
.nsz-kpi.hero.accent-blue { background:linear-gradient(160deg,#fff 0%,#f2f7ff 100%); }
.nsz-kpi.hero.accent-red { background:linear-gradient(160deg,#fff 0%,#fff5f5 100%); }
.nsz-kpi.hero.accent-green { background:linear-gradient(160deg,#fff 0%,#f2fbf6 100%); }
.nsz-card { border-radius:16px; box-shadow:0 2px 10px rgba(31,49,83,.035); }
.nsz-card-head { padding:14px 18px; background:linear-gradient(180deg,#fff,#fbfcff); }
.nsz-card-title { font-size:14.5px; font-weight:650; }
.nsz-card-hint { max-width:60%; text-align:right; line-height:1.5; }
.nsz-table th { padding:10px 16px; font-size:11.5px; letter-spacing:.02em; color:#7d8799; background:#f6f8fc; }
.nsz-table td { padding:10px 16px; }
.nsz-table tbody tr:nth-child(even) { background:#fcfdff; }
.nsz-table tbody tr:hover { background:#f5f9ff; }
.nsz-engine-table { table-layout:fixed; }
.nsz-engine-table th:nth-child(1) { width:22%; }
.nsz-engine-table th:nth-child(2) { width:12%; }
.nsz-engine-table th:nth-child(3) { width:38%; }
.nsz-engine-table th:nth-child(4) { width:28%; }
.nsz-engine-table td:nth-child(1) { padding-right:10px; }
.nsz-engine-table td:nth-child(3) { line-height:1.6; }
.nsz-engine-table td:nth-child(4) { color:#7d8699; font-size:11.5px; line-height:1.6; }
.nsz-engine-name strong { font-size:12.8px; }
.nsz-state { border-radius:999px; padding:3px 8px; }
.nsz-tree { padding:14px 18px 8px; }
.nsz-tree details { border-radius:14px; background:#fff; border:1px solid #e3e9f4; border-left-width:4px; border-left-style:solid; border-left-color:#3b6ef5; margin:0 0 12px; box-shadow:0 1px 2px rgba(32,52,88,.035); }
.nsz-tree details[open] { box-shadow:0 8px 24px rgba(35,60,120,.08); }
.nsz-tree details.nsz-group-filter { border-left-color:#f0a23a; }
.nsz-tree details.nsz-group-security { border-left-color:#e05a5a; }
.nsz-tree summary { padding:13px 16px; gap:11px; }
.nsz-tree summary:hover { background:#f7f9fd; }
.nsz-tree-title { font-size:13.5px; }
.nsz-tree-count { background:#eff4ff; color:#3b6ef5; }
.nsz-group-filter .nsz-tree-count { background:#fff6e8; color:#b45309; }
.nsz-group-security .nsz-tree-count { background:#fdeeee; color:#c0392b; }
.nsz-tree-desc { color:#8e98ad; }
.nsz-tree-body { border-top-color:#e9eef7; }
.nsz-tree .nsz-table th { background:#f5f8fe; }
.nsz-filter { height:28px; border-radius:10px; background:#fff; }
.nsz-filter.active { box-shadow:0 4px 10px rgba(59,110,245,.22); }
.nsz-bar-row { padding:7px 0; }
.nsz-bar-track { height:7px; }
.nsz-card-head.nsz-foot { padding:12px 18px; background:#fbfcff; }
.nsz-sec-empty { margin-top:5px; font-size:11.5px; line-height:1.55; color:#98a1b5; text-align:left; }
.nsz-c2-meta-wrap { margin-top:3px; min-width:0; }
.nsz-c2-meta { display:flex; gap:5px; align-items:baseline; min-width:0; margin-top:2px; font-size:11px; line-height:1.45; }
.nsz-c2-meta-k { flex:none; color:#98a1b5; }
.nsz-c2-meta-v { min-width:0; color:#5b6b86; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.nsz-c2-meta-sni .nsz-c2-meta-v { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:10.5px; }
.nsz-card > #nsz-security,
.nsz-card > #nsz-cross,
.nsz-tabpanel > #nsz-cross { margin-top:0; padding:14px 18px 18px; }
.nsz-cross-meta { margin-top:14px; padding-top:12px; border-top:1px solid #edf1f7; }
.nsz-cross-meta .nsz-engine-detail { margin-top:0; padding:4px 0; }
.nsz-cross-meta .nsz-engine-detail:first-child { padding-top:0; }
.nsz-cross-meta .nsz-engine-detail:last-child { padding-bottom:0; }
/* --- decision trace / engine SLO r120 --- */
.nsz-hits th:nth-child(7) { width:54px; }
.nsz-hits td:nth-child(7) { text-align:right; }
.nsz-link { color:#3b6ef5; font-size:11.5px; cursor:pointer; white-space:nowrap; }
.nsz-link:hover { text-decoration:underline; }
.nsz-slo { padding:14px 18px 18px; }
.nsz-slo-row { display:grid; grid-template-columns:112px minmax(0,1fr) 82px 92px 120px; gap:10px; align-items:center; padding:7px 0; border-bottom:1px solid #f0f3f8; }
.nsz-slo-row:last-child { border-bottom:none; }
.nsz-slo-name { font-size:12px; font-weight:600; color:#2b3446; }
.nsz-slo-track { height:7px; border-radius:5px; background:#eef2f8; overflow:hidden; }
.nsz-slo-fill { height:100%; border-radius:5px; background:linear-gradient(90deg,#78a4ff,#3b6ef5); transition:width .45s cubic-bezier(.22,.61,.36,1); }
.nsz-slo-fill.warm { background:linear-gradient(90deg,#ffc26e,#f59e0b); }
.nsz-slo-fill.bad { background:linear-gradient(90deg,#ff9a9a,#d63b3b); }
.nsz-slo-num { font-size:11.5px; color:#68738a; font-variant-numeric:tabular-nums; text-align:right; }
.nsz-slo-sub { font-size:11px; color:#98a1b5; text-align:right; }
.nsz-trace-stack { display:flex; flex-direction:column; gap:10px; }
.nsz-trace-head { display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
.nsz-trace-kv { display:grid; grid-template-columns:96px 1fr; gap:6px 10px; font-size:12px; }
.nsz-trace-kv .k { color:#8b93a7; }
.nsz-trace-kv .v { color:#333a4a; word-break:break-all; }
.nsz-trace-card { border:1px solid #e6e9f0; border-radius:10px; padding:10px 12px; background:#fbfcfe; }
.nsz-trace-card h4 { margin:0 0 7px; font-size:12.5px; color:#2b3446; }
.nsz-trace-empty { color:#98a1b5; font-size:11.5px; }
.nsz-trace-table { width:100%; border-collapse:collapse; font-size:11.5px; }
.nsz-trace-table th, .nsz-trace-table td { padding:5px 7px; border-bottom:1px solid #edf1f7; text-align:left; }
.nsz-trace-table th { color:#7d8799; font-weight:600; background:#f7f9fc; }
@media (max-width:860px) {
	.nsz-grid-hero, .nsz-grid-secondary { grid-template-columns:repeat(2,minmax(0,1fr)); }
	.nsz-head { align-items:flex-start; }
}
@media (max-width:560px) {
	.nsz-grid-hero, .nsz-grid-secondary { grid-template-columns:1fr; }
	.nsz-kpi.hero { min-height:112px; }
	.nsz-card-hint { display:none; }
	.nsz-slo-row { grid-template-columns:92px minmax(0,1fr) 64px; gap:7px; }
	.nsz-slo-sub { display:none; }
	.nsz-trace-kv { grid-template-columns:76px minmax(0,1fr); }
}
/* --- grouped tabs / traffic panel r129 --- */
.nsz-tabcard .nsz-card-head { padding-bottom:0; border-bottom:none; }
.nsz-tabs { display:flex; flex-wrap:wrap; gap:6px; padding:10px 18px 0; border-bottom:1px solid var(--nsz-line); }
.nsz-tab { appearance:none; border:1px solid transparent; background:transparent; color:#7d8799; font-size:12px; font-weight:600; padding:8px 12px; border-radius:10px 10px 0 0; cursor:pointer; }
.nsz-tab:hover { color:#3b6ef5; background:#f4f8ff; }
.nsz-tab.active { color:#2f5fe0; background:#fff; border-color:#e6e9f0; border-bottom-color:#fff; margin-bottom:-1px; }
.nsz-tabpanel { padding:0; }
.nsz-tabpanel[hidden] { display:none !important; }
/* 错误与告警页签：整页留白 + 每块独立小卡片，内容不再贴卡片边缘 */
.nsz-diag { padding:14px 18px 16px; }
.nsz-diag > div { border:1px solid #edf0f6; border-radius:10px; background:#fcfdff; padding:0 0 4px; margin-bottom:10px; }
.nsz-diag > div:last-child { margin-bottom:0; }
.nsz-diag-title { font-weight:650; font-size:12.5px; color:#2b3446; margin:10px 14px 2px; }
.nsz-diag .nsz-dl { padding:4px 14px 10px; gap:8px 18px; }
.nsz-diag-extra { padding:2px 14px 8px; }
.nsz-diag-extra .nsz-warn { color:#b45309; background:#fef3c7; border-left:3px solid #f59e0b; border-radius:6px; padding:5px 10px; margin:4px 0; font-size:12px; }
.nsz-diag-extra .nsz-ok { color:#15803d; font-size:12px; margin:2px 0; }
.nsz-tab-toolbar { display:flex; justify-content:flex-end; padding:10px 18px 0; }
.nsz-traffic { padding:14px 18px 18px; display:grid; grid-template-columns:minmax(0,1fr) minmax(0,1.1fr); gap:18px; }
.nsz-traffic-col { min-width:0; }
.nsz-traffic-chart { grid-column:1/-1; }
.nsz-traffic-h { font-size:12px; font-weight:650; color:#2b3446; display:flex; justify-content:space-between; align-items:baseline; margin-bottom:9px; }
.nsz-traffic-h span { font-size:11px; font-weight:400; color:#98a1b5; }
.nsz-traffic-kpis { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:8px; margin-bottom:12px; }
.nsz-traffic-kpi { border:1px solid #e8edf6; border-radius:10px; padding:8px 10px; background:#fbfcff; }
.nsz-traffic-kpi b { display:block; font-size:17px; color:#243047; font-variant-numeric:tabular-nums; line-height:1.3; }
.nsz-traffic-kpi i { font-style:normal; font-size:10.5px; color:#98a1b5; }
.nsz-donut-wrap { display:flex; gap:14px; align-items:center; }
.nsz-donut { width:132px; height:132px; border-radius:50%; position:relative; flex:none; }
.nsz-donut::after { content:''; position:absolute; inset:21px; border-radius:50%; background:#fff; box-shadow:inset 0 0 0 1px #edf1f7; }
.nsz-donut-center { position:absolute; inset:0; display:flex; flex-direction:column; align-items:center; justify-content:center; z-index:1; }
.nsz-donut-center b { font-size:14px; color:#243047; }
.nsz-donut-center i { font-style:normal; font-size:10px; color:#98a1b5; margin-top:2px; }
.nsz-legend { flex:1; min-width:0; }
.nsz-legend-row { display:grid; grid-template-columns:10px minmax(0,1fr) 54px 36px; gap:7px; align-items:center; padding:4px 0; font-size:11.5px; color:#5b6b86; }
.nsz-legend-dot { width:8px; height:8px; border-radius:50%; }
.nsz-legend-name { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.nsz-legend-val, .nsz-legend-pct { text-align:right; font-variant-numeric:tabular-nums; }
.nsz-legend-pct { color:#98a1b5; }
.nsz-app-row { display:grid; grid-template-columns:96px minmax(0,1fr) 62px; gap:8px; align-items:center; padding:5px 0; font-size:11.5px; }
.nsz-app-name { color:#333a4a; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.nsz-app-track { height:7px; background:#f0f3f8; border-radius:5px; overflow:hidden; }
.nsz-app-fill { display:block; height:100%; min-width:2px; border-radius:5px; background:linear-gradient(90deg,#78a4ff,#3b6ef5); }
.nsz-app-val { text-align:right; color:#5b6b86; font-variant-numeric:tabular-nums; }
.nsz-spark { display:flex; align-items:flex-end; gap:2px; height:92px; padding-top:6px; border-bottom:1px solid #edf1f7; }
.nsz-spark-bar { flex:1; min-width:2px; background:linear-gradient(180deg,#8fb0ff,#3b6ef5); border-radius:2px 2px 0 0; min-height:2px; }
.nsz-spark-axis { display:flex; justify-content:space-between; margin-top:5px; font-size:10px; color:#98a1b5; }
.nsz-traffic-empty { padding:24px 18px; color:#98a1b5; font-size:12px; }
@media (max-width:900px) { .nsz-traffic { grid-template-columns:1fr; } }
`;

function ensureCSS() {
	if (document.getElementById('nsz-style'))
		return;
	document.head.appendChild(E('style', { id: 'nsz-style' }, [ CSS ]));
}

// 取服务端界面构建号：带随机 query 与 no-store，绕开任何一层缓存。
function fetchUiBuild() {
	return fetch('/luci-static/resources/view/netsanitizer/ui-build.txt?t=' + Date.now(), {
		cache: 'no-store'
	}).then(function(r) {
		return r.ok ? r.text() : '';
	}).then(function(t) {
		return String(t || '').trim();
	}).catch(function() {
		return '';
	});
}

function fmt(v) {
	if (v == null)
		return '—';
	return String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

// holdout 未达到评估样本数时，precision/recall 恒为 0；直接显示 0%/0%
// 会让人误以为模型跑偏。这里改成“待评估 正/总”，样本够了再显示 P/R。
function holdoutPR(dfi) {
	if (!dfi)
		return '—';
	if (!dfi.holdout_evaluation_ready)
		return _('待评估 ') + fmt(dfi.holdout_positives || 0) + '/' + fmt(dfi.holdout_samples || 0);
	return (dfi.holdout_precision || 0) + '%/' + (dfi.holdout_recall || 0) + '%';
}

// 后端把预检跳过原因、客户端中断分类输出成 map（如 {"type":24}），
// 直接打印会变成 JSON 噪音。这里统一翻译 + 按次数排序 + 截断显示。
// 标签延迟到渲染时再取 _()，避免模块加载阶段依赖 i18n。
function kvLabel(kind, key) {
	if (kind === 'skip') {
		if (key === 'head') return _('HEAD 请求');
		if (key === 'type') return _('非视频类型');
		if (key === 'range') return _('分片偏移');
		if (key === 'status') return _('状态码异常');
		if (key === 'size') return _('体积超限');
		if (key === 'read') return _('读取失败');
		if (key === 'empty') return _('空响应体');
	} else if (kind === 'abort') {
		if (key === 'tls') return _('TLS 握手');
		if (key === 'pre_request') return _('请求未完成');
		if (key === 'video') return _('视频流');
		if (key === 'image') return _('图片');
		if (key === 'api') return _('API 请求');
		if (key === 'upstream') return _('上游中断');
		if (key === 'client') return _('客户端断开');
		if (key === 'other') return _('其他资源');
	}
	return key;
}

function kvList(obj, kind, max) {
	var arr = [];
	Object.keys(obj || {}).forEach(function(k) {
		var v = Number(obj[k] || 0);
		if (v > 0)
			arr.push([ kvLabel(kind, k), v ]);
	});
	arr.sort(function(a, b) { return b[1] - a[1]; });
	if (max && arr.length > max)
		arr = arr.slice(0, max);
	return arr.map(function(p) { return p[0] + ' ' + fmt(p[1]); });
}

function fmtBytes(v) {
	v = Number(v || 0);
	if (v >= 1024 * 1024 * 1024)
		return (v / 1024 / 1024 / 1024).toFixed(v >= 10 * 1024 * 1024 * 1024 ? 0 : 1) + ' GB';
	if (v >= 1024 * 1024)
		return (v / 1024 / 1024).toFixed(v >= 10 * 1024 * 1024 ? 0 : 1) + ' MB';
	if (v >= 1024)
		return (v / 1024).toFixed(v >= 10 * 1024 ? 0 : 1) + ' KB';
	return Math.round(v) + ' B';
}

var tabState = {};

function tabCard(key, title, hint, tabs) {
	var active = Math.min(tabState[key] || 0, tabs.length - 1);
	var buttons = [];
	var panels = [];
	tabs.forEach(function(t, i) {
		var btn = E('button', {
			type: 'button',
			class: 'nsz-tab' + (i === active ? ' active' : '')
		}, [ t.label ]);
		var panel = E('div', {
			class: 'nsz-tabpanel',
			style: i === active ? '' : 'display:none'
		}, t.body);
		btn.addEventListener('click', function() {
			tabState[key] = i;
			buttons.forEach(function(b, n) { b.classList.toggle('active', n === i); });
			panels.forEach(function(p, n) { p.style.display = n === i ? '' : 'none'; });
		});
		buttons.push(btn);
		panels.push(panel);
	});
	return E('div', { class: 'nsz-card nsz-tabcard' }, [
		E('div', { class: 'nsz-card-head' }, [
			E('div', { class: 'nsz-card-title' }, title),
			E('div', { class: 'nsz-card-hint' }, hint)
		]),
		E('div', { class: 'nsz-tabs' }, buttons),
		E('div', { class: 'nsz-tab-panels' }, panels)
	]);
}

function trafficBody(t) {
	if (!t || (!t.total_bytes && !(t.active_flows || 0)))
		return E('div', { class: 'nsz-traffic-empty' }, _('还没有流量样本。等待 P0 流快照产生后会自动汇总协议与应用流量。'));
	var colors = [ '#3b6ef5', '#16a34a', '#f59e0b', '#8b5cf6', '#ef4444', '#14b8a6' ];
	var protocols = t.protocols || [];
	var total = Number(t.total_bytes || 0);
	var sum = protocols.reduce(function(a, p) { return a + Number(p.bytes || 0); }, 0);
	var acc = 0;
	var stops = protocols.map(function(p, i) {
		var start = sum ? acc * 100 / sum : 0;
		acc += Number(p.bytes || 0);
		var end = sum ? acc * 100 / sum : 0;
		return colors[i % colors.length] + ' ' + start.toFixed(2) + '% ' + end.toFixed(2) + '%';
	}).join(',');
	var donutStyle = 'background:conic-gradient(' + (stops || '#eef2f8 0 100%') + ')';

	var legend = protocols.map(function(p, i) {
		return E('div', { class: 'nsz-legend-row' }, [
			E('span', { class: 'nsz-legend-dot', style: 'background:' + colors[i % colors.length] }),
			E('span', { class: 'nsz-legend-name' }, p.name),
			E('span', { class: 'nsz-legend-val' }, fmtBytes(p.bytes)),
			E('span', { class: 'nsz-legend-pct' }, (Number(p.pct || 0)).toFixed(0) + '%')
		]);
	});

	var apps = t.apps || [];
	var maxApp = apps.reduce(function(a, p) { return Math.max(a, Number(p.bytes || 0)); }, 1);
	var appRows = apps.map(function(p) {
		return E('div', { class: 'nsz-app-row' }, [
			E('span', { class: 'nsz-app-name', title: p.name }, p.name),
			E('span', { class: 'nsz-app-track' }, [
				E('span', { class: 'nsz-app-fill', style: 'width:' + Math.max(2, Number(p.bytes || 0) * 100 / maxApp).toFixed(1) + '%' })
			]),
			E('span', { class: 'nsz-app-val' }, fmtBytes(p.bytes))
		]);
	});

	var buckets = t.buckets || [];
	var maxBucket = buckets.reduce(function(a, b) { return Math.max(a, Number(b.bytes || 0)); }, 1);
	var bars = buckets.map(function(b) {
		return E('span', {
			class: 'nsz-spark-bar',
			title: b.time + ' · ' + fmtBytes(b.bytes),
			style: 'height:' + Math.max(2, Number(b.bytes || 0) * 100 / maxBucket).toFixed(1) + '%'
		});
	});
	var axis = E('div', { class: 'nsz-spark-axis' }, [
		E('span', {}, buckets.length ? buckets[0].time : ''),
		E('span', {}, _('最近 30 分钟')),
		E('span', {}, buckets.length ? buckets[buckets.length - 1].time : '')
	]);

	return E('div', { class: 'nsz-traffic' }, [
		E('div', { class: 'nsz-traffic-col' }, [
			E('div', { class: 'nsz-traffic-kpis' }, [
				E('div', { class: 'nsz-traffic-kpi' }, [ E('b', {}, fmtBytes(total)), E('i', {}, _('本次累计') ) ]),
				E('div', { class: 'nsz-traffic-kpi' }, [ E('b', {}, fmt(t.active_flows || 0)), E('i', {}, _('活跃流') ) ]),
				E('div', { class: 'nsz-traffic-kpi' }, [ E('b', {}, fmtBytes(t.down_bytes)), E('i', {}, _('下载') ) ])
			]),
			E('div', { class: 'nsz-traffic-h' }, [ _('协议流量分布'), E('span', {}, t.updated_at ? _('更新 ') + t.updated_at : '') ]),
			E('div', { class: 'nsz-donut-wrap' }, [
				E('div', { class: 'nsz-donut', style: donutStyle }, [
					E('div', { class: 'nsz-donut-center' }, [
						E('b', {}, fmtBytes(total)), E('i', {}, _('累计') )
					])
				]),
				E('div', { class: 'nsz-legend' }, legend)
			])
		]),
		E('div', { class: 'nsz-traffic-col' }, [
			E('div', { class: 'nsz-traffic-h' }, [ _('应用流量 TOP'), E('span', {}, _('按 SNI / 目标地址归属') ) ]),
			appRows.length ? E('div', {}, appRows) : E('div', { class: 'nsz-sec-empty' }, _('暂无已识别应用流量'))
		]),
		E('div', { class: 'nsz-traffic-col nsz-traffic-chart' }, [
			E('div', { class: 'nsz-traffic-h' }, [ _('实时流量曲线'), E('span', {}, _('每分钟增量') ) ]),
			E('div', { class: 'nsz-spark' }, bars),
			axis
		])
	]);
}

function pct(part, total) {
	if (!total)
		return '—';
	return (part * 100 / total).toFixed(1).replace('.0', '') + '%';
}

function cleanRule(r) {
	if (!r)
		return '—';
	return r.replace(/^(0\.0\.0\.0|127\.0\.0\.1|::)\s+/, '').replace(/^rule:/, '');
}

function setText(id, v) {
	var el = document.getElementById(id);
	if (el)
		el.textContent = v;
}

function barList(items, warm) {
	if (!items || !items.length)
		return E('div', { class: 'nsz-empty' }, _('暂无数据'));

	var max = 1;
	items.forEach(function(it) { if (it.count > max) max = it.count; });

	return E('div', { class: 'nsz-bars' }, items.map(function(it) {
		var w = Math.max(4, Math.round(it.count * 100 / max));
		return E('div', { class: 'nsz-bar-row' }, [
			E('div', { class: 'nsz-bar-label', title: it.name }, cleanRule(it.name)),
			E('div', { class: 'nsz-bar-track' }, [
				E('div', { class: 'nsz-bar-fill' + (warm ? ' warm' : ''), style: 'width:' + w + '%' })
			]),
			E('div', { class: 'nsz-bar-count' }, fmt(it.count))
		]);
	}));
}

var HIT_FILTERS = [
	{ key: 'all',      label: _('全部') },
	{ key: 'dns',      label: 'DNS' },
	{ key: 'sni',      label: 'SNI' },
	{ key: 'rust',     label: _('Rust 规则') },
	{ key: 'go',       label: _('Go 规则') },
	{ key: 'semantic', label: _('语义') },
	{ key: 'css',      label: _('元素隐藏') },
	{ key: 'html',     label: _('HTML 删除') },
	{ key: 'dom',      label: _('DOM 防护') },
	{ key: 'dfi',      label: 'DFI' },
	{ key: 'hls',      label: 'HLS' },
	{ key: 'policy',   label: _('策略/其他') }
];

// 把 Go 内容层命中合并进 status.recent：Rust 主边缘的状态里只有 DNS/SNI 类事件，
// 净化引擎的删除动作只存在于 Go 侧，不合并的话「最近拦截」永远看不到删除记录。
var HIT_CONTENT_KINDS = { html: 1, css: 1, semantic: 1, dom: 1 };

function mergeContentHits(s, res) {
	var extra = (res && res.hits) || [];
	if (!s || !extra.length)
		return s;
	var seen = {};
	var out = [];
	function push(h) {
		if (!h)
			return;
		var k = String(h.time || '') + '|' + String(h.host || '') + '|' +
			String(h.rule || '') + '|' + String(h.kind || '');
		if (seen[k])
			return;
		seen[k] = true;
		out.push(h);
	}
	(s.recent || []).forEach(push);
	extra.forEach(function(h) {
		var kind = String((h && h.kind) || '').toLowerCase();
		var engine = String((h && h.engine) || '').toLowerCase();
		if (HIT_CONTENT_KINDS[kind] || engine === 'rust-html')
			push(h);
	});
	if (out.length > (s.recent || []).length) {
		out.sort(function(a, b) {
			return String(b.time || '').localeCompare(String(a.time || ''));
		});
		s.recent = out.slice(0, 20);
	}
	return s;
}

function hitCategory(h) {
	var kind = String((h && h.kind) || '').toLowerCase();
	var engine = String((h && h.engine) || '').toLowerCase();
	if (kind === 'dns' || kind === 'domain' || kind === 'dns-sec' || engine === 'dns')
		return 'dns';
	if (kind === 'sni')
		return 'sni';
	if (kind === 'dfi' || engine === 'dfi')
		return 'dfi';
	if (kind === 'hls' || engine === 'hls')
		return 'hls';
	if (kind === 'semantic')
		return 'semantic';
	if (kind === 'html' || engine === 'rust-html')
		return 'html';
	if (kind === 'dom' || engine === 'rust-dom')
		return 'dom';
	if (kind === 'css')
		return 'css';
	if (kind === 'policy')
		return /^\s*sni:/.test(String((h && h.rule) || '')) ? 'sni' : 'policy';
	if (kind === 'rule') {
		if (engine === 'rust')
			return 'rust';
		if (engine === 'go' || engine === 'go-quick')
			return 'go';
		return 'policy';
	}
	if (engine === 'rust')
		return 'rust';
	if (engine === 'go' || engine === 'go-quick')
		return 'go';
	return 'policy';
}

function hitFilterLabel(key) {
	for (var i = 0; i < HIT_FILTERS.length; i++)
		if (HIT_FILTERS[i].key === key)
			return HIT_FILTERS[i].label;
	return _('策略/其他');
}

function hitFilterCounts(hits) {
	hits = hits || [];
	var counts = {};
	HIT_FILTERS.forEach(function(f) { counts[f.key] = 0; });
	hits.forEach(function(h) {
		var c = hitCategory(h);
		if (counts[c] == null)
			counts[c] = 0;
		counts[c]++;
	});
	counts.all = hits.length;
	return counts;
}

function hitFilterNodes(hits, active, onSelect) {
	var counts = hitFilterCounts(hits);
	return HIT_FILTERS.map(function(f) {
		return E('button', {
			type: 'button',
			'data-key': f.key,
			class: 'nsz-filter' + (active === f.key ? ' active' : ''),
			click: function(ev) {
				ev.preventDefault();
				onSelect(f.key);
			}
		}, [
			f.label,
			E('span', { class: 'nsz-filter-count', id: 'nsz-filter-count-' + f.key }, fmt(counts[f.key] || 0))
		]);
	});
}

// 筛选按钮只在首次渲染时创建；轮询时只更新计数和 active，避免每 3 秒重建 DOM
// 导致用户点击落空或 selection 被重置。
function updateHitFilterBar(hits, active) {
	var counts = hitFilterCounts(hits);
	HIT_FILTERS.forEach(function(f) {
		var btn = document.querySelector('.nsz-filter[data-key="' + f.key + '"]');
		if (!btn)
			return;
		btn.classList.toggle('active', active === f.key);
		var cnt = document.getElementById('nsz-filter-count-' + f.key);
		if (cnt)
			cnt.textContent = fmt(counts[f.key] || 0);
	});
}

// 主动 DOM 防护的几何判据（不依赖域名），用于把 remove:overlay-full 之类翻成可读文字。
var DOM_REASON = {
	'iframe-full':      '全屏 iframe 插屏',
	'invisible-shield': '透明遮罩层',
	'svg-overlay':      'SVG 覆盖层',
	'overlay-full':     '全屏悬浮层',
	'float-ad':         '悬浮广告位'
};

function domRuleText(rule) {
	var r = String(rule || '');
	var act = '';
	var why = r;
	if (r.indexOf('remove:') === 0) { act = _('删除'); why = r.slice(7); }
	else if (r.indexOf('hide:') === 0) { act = _('隐藏'); why = r.slice(5); }
	else if (r.indexOf('would-') === 0) { act = _('观察'); why = r.slice(6); }
	return (act ? act + ' · ' : '') + (DOM_REASON[why] || why);
}

function hitTypeTag(h) {
	var kind = String((h && h.kind) || '').toLowerCase();
	if (kind === 'dom') {
		// rule 形如 remove:overlay-full / hide:float-ad / would-svg-overlay（shadow 期只观察）
		var _r = String((h && h.rule) || '');
		var _lbl = _r.indexOf('remove:') === 0 ? _('DOM 删除')
			: (_r.indexOf('hide:') === 0 ? _('DOM 隐藏') : _('DOM 观察'));
		return E('span', { class: 'nsz-tag css' }, _lbl);
	}
	if (kind === 'html') {
		// rule 形如 semantic:删22 隐5 data-ad*。只写「物理删除」会骗人：
		// 有的页面只隐藏（删0 隐3），必须按真实动作给标签。
		var _hr = String((h && h.rule) || '');
		// 老 HTML 净化器（Go 委派 rust-html）的 rule 是「HTML 净化 N 节点」，
		// 没有删/隐计数，别硬套成「净化观察」。
		if (_hr.indexOf('节点') >= 0)
			return E('span', { class: 'nsz-tag css' }, _('HTML 净化'));
		var _dm = /删\s*(\d+)/.exec(_hr);
		var _hm = /隐\s*(\d+)/.exec(_hr);
		if (_dm && Number(_dm[1]) > 0)
			return E('span', { class: 'nsz-tag css' }, _('物理删除'));
		if (_hm && Number(_hm[1]) > 0)
			return E('span', { class: 'nsz-tag css' }, _('CSS 隐藏'));
		return E('span', { class: 'nsz-tag css' }, _('净化观察'));
	}
	if (kind === 'css')
		return E('span', { class: 'nsz-tag css' }, _('隐藏'));
	if (kind === 'semantic')
		return E('span', { class: 'nsz-tag semantic' }, _('语义'));
	if (kind === 'dns' || kind === 'domain' || kind === 'dns-sec')
		return E('span', { class: 'nsz-tag dns' }, kind === 'dns-sec' ? _('DNS安全') : 'DNS');
	if (kind === 'dfi')
		return E('span', { class: 'nsz-tag dfi' }, 'DFI');
	if (kind === 'hls')
		return E('span', { class: 'nsz-tag hls' }, 'HLS');
	if (kind === 'sni' || (kind === 'policy' && /^\s*sni:/.test(String((h && h.rule) || ''))))
		return E('span', { class: 'nsz-tag sni' }, 'SNI');
	return E('span', { class: 'nsz-tag ' + (kind === 'rule' ? 'rule' : 'policy') },
		kind === 'rule' ? _('规则') : _('策略'));
}

function recentTable(hits, active, status) {
	hits = hits || [];
	if (active && active !== 'all')
		hits = hits.filter(function(h) { return hitCategory(h) === active; });
	if (!hits.length)
		return E('div', { class: 'nsz-empty' },
			active && active !== 'all'
				? _('当前筛选（') + hitFilterLabel(active) + _('）没有拦截记录。')
				: _('还没有拦截记录。开启透明代理并让设备走代理后，这里会实时出现被过滤的请求。'));

	return E('table', { class: 'nsz-table nsz-hits' }, [
		E('thead', {}, [
			E('tr', {}, [
				E('th', {}, _('时间')),
				E('th', {}, _('域名 / 网址')),
				E('th', {}, _('命中规则')),
				E('th', {}, _('引擎')),
				E('th', {}, _('类型')),
				E('th', {}, _('客户端')),
				E('th', {}, _('链路'))
			])
		]),
		E('tbody', {}, hits.map(function(h) {
			return E('tr', { style: 'cursor:pointer', click: function(ev) {
				if (ev && ev.target && ev.target.closest && ev.target.closest('.nsz-link'))
					ev.preventDefault();
				openDecision(h, status);
			} }, [
				E('td', { class: 'mono' }, h.time || '—'),
				E('td', { class: 'host', title: h.url || h.host }, [
					E('div', {}, h.host || '—'),
					h.url && h.url !== 'https://' + h.host + '/' ?
						E('div', { class: 'mono' }, h.url) : ''
				]),
				E('td', { class: 'mono', title: h.rule },
					String(h.kind || '').toLowerCase() === 'dom' ? domRuleText(h.rule) : cleanRule(h.rule)),
				E('td', {}, [ engineTag(h) ]),
				E('td', {}, [ hitTypeTag(h) ]),
				E('td', { class: 'mono' }, h.client || '—'),
				E('td', {}, E('span', { class: 'nsz-link' }, _('查看 ›')))
			]);
		}))
	]);
}

function clockSec(v) {
	var p = String(v || '').split(':');
	if (p.length < 3) return null;
	var s = parseInt(p[0], 10) * 3600 + parseInt(p[1], 10) * 60 + parseInt(p[2], 10);
	return isNaN(s) ? null : s;
}

function traceForKey(h, s) {
	var traces = (s && s.traces) || [];
	var host = (h && h.host) || '';
	var exact = traces.filter(function(t) { return t.host === host && t.time === h.time; })[0];
	if (exact) return exact;
	var target = clockSec(h && h.time);
	if (target == null) return null;
	var best = null, gap = 9999;
	traces.forEach(function(t) {
		if (t.host !== host) return;
		var v = clockSec(t.time);
		if (v == null) return;
		var d = Math.abs(v - target);
		if (d < gap) { gap = d; best = t; }
	});
	return gap <= 90 ? best : null;
}

function traceAtSec(at) {
	var d = new Date(at);
	if (!isFinite(d.getTime())) return null;
	return d.getHours() * 3600 + d.getMinutes() * 60 + d.getSeconds();
}

function openDecision(h, s) {
	s = s || {};
	var tr = traceForKey(h, s);
	var target = clockSec(h && h.time);
	var host = (h && h.host) || '';
	var ev = ((s.engine_evidence_recent) || []).filter(function(x) {
		if (!x || !x.at) return false;
		if (x.engine && h.engine && x.engine !== h.engine) return false;
		var sec = traceAtSec(x.at);
		return sec != null && target != null && Math.abs(sec - target) <= 120;
	}).slice(-8);
	var cross = ((s.cross && s.cross.recent) || []).filter(function(x) { return x.host === host; }).slice(0, 6);
	var pe = ((s.policy_store && s.policy_store.entries) || []).filter(function(x) { return x.host === host; })[0];
	var sections = [];

	sections.push(E('div', { class: 'nsz-trace-card' }, [
		E('h4', {}, _('命中事实')),
		E('div', { class: 'nsz-trace-kv' }, [
			E('div', { class: 'k' }, _('时间')), E('div', { class: 'v' }, (h.time || '—') + ' · ' + (h.client || '—')),
			E('div', { class: 'k' }, _('目标')), E('div', { class: 'v' }, host + (h.url ? ' · ' + h.url : '')),
			E('div', { class: 'k' }, _('引擎 / 类型')), E('div', { class: 'v' }, (h.engine || '—') + ' / ' + (h.kind || '—')),
			E('div', { class: 'k' }, _('命中规则')), E('div', { class: 'v' }, cleanRule(h.rule) || '—'),
			E('div', { class: 'k' }, _('关联键')), E('div', { class: 'v' }, (h.time || '—') + '-' + host)
		])
	]));

	var timing = E('div', { class: 'nsz-trace-card' }, [
		E('h4', {}, _('请求链路耗时')),
		tr ? E('table', { class: 'nsz-trace-table' }, [
			E('thead', {}, E('tr', {}, [
				E('th', {}, _('匹配')), E('th', {}, _('上游')), E('th', {}, _('响应体')),
				E('th', {}, _('改写')), E('th', {}, _('总计')), E('th', {}, _('缓存/协议'))
			])),
			E('tbody', {}, E('tr', {}, [
				E('td', {}, String(tr.match_ms || 0) + 'ms'),
				E('td', {}, String(tr.upstream_ms || 0) + 'ms'),
				E('td', {}, String(tr.body_ms || 0) + 'ms'),
				E('td', {}, String(tr.rewrite_ms || 0) + 'ms'),
				E('td', {}, String(tr.total_ms || 0) + 'ms'),
				E('td', {}, (tr.cache_hit ? _('缓存') : _('回源')) + ' · ' + (tr.proto || '—'))
			]))
		]) : E('div', { class: 'nsz-trace-empty' }, _('该条记录没有对应的 HTTP 计时（DNS/SNI 前置拦截不会进入内容管线）。'))
	]);
	sections.push(timing);

	sections.push(E('div', { class: 'nsz-trace-card' }, [
		E('h4', {}, _('引擎证据（±120 秒）')),
		ev.length ? E('div', {}, ev.map(function(x) {
			return E('div', { class: 'nsz-engine-detail' },
				(x.engine || '—') + ' / ' + (x.action || '—') + ' · ' + (x.stage || '—')
				+ (x.scope ? ' · ' + x.scope : '') + ' · ' + (x.reason || '') + ' · ' + (x.at || '').replace('T', ' ').slice(11, 19));
		})) : E('div', { class: 'nsz-trace-empty' }, _('没有近期引擎证据。'))
	]));

	sections.push(E('div', { class: 'nsz-trace-card' }, [
		E('h4', {}, _('交叉验证信号')),
		cross.length ? E('div', {}, cross.map(function(x) {
			return E('div', { class: 'nsz-engine-detail' },
				(x.time || '') + ' · ' + (x.engine || '') + '/' + (x.verdict || '') + (x.detail ? ' · ' + x.detail : ''));
		})) : E('div', { class: 'nsz-trace-empty' }, _('没有该 host 的交叉信号。'))
	]));

	if (pe) {
		sections.push(E('div', { class: 'nsz-trace-card' }, [
			E('h4', {}, _('策略候选状态')),
			E('div', { class: 'nsz-trace-kv' }, [
				E('div', { class: 'k' }, _('状态')), E('div', { class: 'v' }, (pe.state || '—') + (pe.ready ? ' · ' + _('可复核') : '')),
				E('div', { class: 'k' }, _('命中 / 放行')), E('div', { class: 'v' }, fmt(pe.hits || 0) + ' / ' + fmt(pe.allows || 0)),
				E('div', { class: 'k' }, _('评分')), E('div', { class: 'v' }, String(pe.score || 0) + ' · ' + Number(pe.probability || 0).toFixed(2)),
				E('div', { class: 'k' }, _('规则')), E('div', { class: 'v' }, pe.rule || ('||' + host + '^'))
			])
		]));
	}

	ui.showModal(_('决策链 · ') + host, [
		E('div', { class: 'nsz-trace-stack' }, sections),
		E('div', { style: 'margin-top:14px;display:flex;justify-content:flex-end' }, [
			E('button', { class: 'btn cbi-button', click: function(ev) { ev.preventDefault(); ui.hideModal(); } }, _('关闭'))
		])
	]);
}

function stateTag(label, kind) {
	return E('span', { class: 'nsz-state ' + kind }, [
		E('span', { class: 'dot' }), label
	]);
}

function engineTag(h) {
	if (h && h.kind === 'policy' && /^\s*sni:/.test(String(h.rule || '')))
		return E('span', { class: 'nsz-tag sni' }, 'SNI');
	if (h && h.kind === 'hls')
		return E('span', { class: 'nsz-tag hls' }, 'HLS');
	var e = (h && h.engine) ? String(h.engine).toLowerCase() : '';
	if (e === 'dfi')
		return E('span', { class: 'nsz-tag dfi' }, 'DFI');
	if (e === 'dns')
		return E('span', { class: 'nsz-tag dns' }, 'DNS');
	if (e === 'rust-html')
		return E('span', { class: 'nsz-tag engine' }, 'Rust HTML');
	// 语义引擎的真实来源必须写清楚：kind 只有 html/semantic 两级太粗，
	// 用户看到「—」会以为不知道谁干的活。三档分别是 JSON 语义、首屏块级净化、影子观察。
	if (e === 'rust-semantic')
		return E('span', { class: 'nsz-tag engine' }, _('Rust 语义'));
	if (e === 'rust-semhtml')
		return E('span', { class: 'nsz-tag engine' }, _('Rust 净化'));
	if (e === 'rust-semhtml-shadow')
		return E('span', { class: 'nsz-tag engine' }, _('Rust 净化·影'));
	if (e === 'rust-dom')
		return E('span', { class: 'nsz-tag engine' }, 'Rust DOM');
	if (e === 'rust')
		return E('span', { class: 'nsz-tag engine' }, 'Rust');
	if (e === 'go-quick')
		return E('span', { class: 'nsz-tag engine' }, _('Go 快阻断'));
	if (e === 'go')
		return E('span', { class: 'nsz-tag' }, 'Go');
	if (e === 'sni')
		return E('span', { class: 'nsz-tag sni' }, 'SNI');
	if (e === 'guard')
		return E('span', { class: 'nsz-tag sni' }, _('守卫'));
	if (e === 'policy')
		return E('span', { class: 'nsz-tag policy' }, _('策略'));
	if (e === 'yara')
		return E('span', { class: 'nsz-tag yara' }, 'YARA');
	if (e === 'anti')
		return E('span', { class: 'nsz-tag policy' }, _('反拦截'));
	if (e === 'preflight')
		return E('span', { class: 'nsz-tag policy' }, _('媒体预检'));
	if (e === 'rules')
		return E('span', { class: 'nsz-tag rule' }, _('规则'));
	return E('span', { class: 'nsz-tag' }, '—');
}

function miniBtn(label, target, value, title) {
	return E('button', {
		class: 'nsz-mini-btn',
		title: title || '',
		click: function(ev) {
			ev.preventDefault();
			ev.stopPropagation();
			var btn = ev.currentTarget;
			btn.disabled = true;
			btn.textContent = _('切换中…');
			callSetMode(target, value).then(function() {
				btn.textContent = _('已切换，等待重启');
				window.setTimeout(function() { window.location.reload(); }, 1800);
			}).catch(function(err) {
				btn.disabled = false;
				btn.textContent = label;
				window.alert(_('切换失败：') + (err && err.message ? err.message : err));
			});
		}
	}, label);
}

function fmtMB(kb) {
	if (!kb)
		return '—';
	return (kb / 1024).toFixed(0).replace(/\B(?=(\d{3})+(?!\d))/g, ',') + ' MB';
}

function engineRows(s) {
	var rs = s.rust_shadow || {};
	var re = s.rust_engine || null;
	var mode = s.engine_mode || 'go';
	var primary = mode === 'rust';
	var goEdge = s.edge === 'go';
	var rustReady = !!(primary && re && re.ready);
	var maxDiff = (rs.match_diffs || 0) + (rs.css_diffs || 0) + (rs.rewrite_diffs || 0);
	var fb = (s.rust_match_fallback || 0) + (s.rust_css_fallback || 0) + (s.rust_semantic_fallback || 0);
	var ok = (s.rust_match_ok || 0) + (s.rust_css_ok || 0) + (s.rust_semantic_ok || 0);
	var goState = stateTag(_('运行中'), 'on');
	var goDetail = (s.rule_source === 'dir' ? _('rules.d 直读 · 与 Rust 同源') : _('rules.bin 快照'))
		+ _(' · 匹配缓存 ') + fmt(s.cache_size || 0) + _(' 条');
	var prefix = s.cache_hits || s.cache_misses ?
		_(' · 缓存命中 ') + pct(s.cache_hits || 0, (s.cache_hits || 0) + (s.cache_misses || 0)) : '';

	var netState, netLabel, netDetail, netNote;
	if (primary && goEdge) {
		netLabel = _('Go 调度 · Rust 规则');
		if (rustReady) {
			netState = stateTag(_('Rust 规则运行中'), 'on');
			netDetail = (s.rule_source === 'dir' ? _('rules.d 直读 · 与 Rust 同源') : _('rules.bin 快照'))
				+ _(' · Rust 调用 ') + fmt(s.rust_match_ok || 0) + _(' 次 · 回退 ') + fmt(s.rust_match_fallback || 0) + _(' 次');
			netNote = _('Go 边缘接收流量后分发给 Rust 规则引擎；Rust 异常时 Go 内置规则直接兜底。');
		} else {
			netState = stateTag(_('Go 内置兜底'), 'shadow');
			netDetail = (s.rule_source === 'dir' ? _('rules.d 直读') : _('rules.bin 快照'))
				+ _(' · Rust sidecar 不可用，全部由 Go 内置规则决策');
			netNote = _('Rust 规则引擎未就绪，Go 边缘用内置规则继续过滤。');
		}
	} else if (primary) {
		netLabel = _('兼容 Rust 边缘 · Go 兜底');
		if (rustReady) {
			netState = stateTag(_('兼容 Rust 边缘'), 'on');
			netDetail = (s.rule_source === 'dir' ? _('rules.d 直读 · 与 Rust 同源') : _('rules.bin 快照'))
			+ _(' · Go 回退 ') + fmt(s.rust_match_fallback || 0) + _(' 次');
			netNote = _('Rust 负责 URL/域名阻断、重定向、removeparam 等修饰；超时/异常自动回退 Go。');
		} else {
			netState = stateTag(_('Go 回退'), 'shadow');
			netDetail = (s.rule_source === 'dir' ? _('rules.d 直读') : _('rules.bin 快照'))
				+ _(' · sidecar 不可用，全部由 Go 决策');
			netNote = _('Rust sidecar 未就绪，当前走 Go 兜底；恢复后自动切回 Rust。');
		}
	} else {
		netLabel = _('第一引擎 · Go');
		netState = goState;
		netDetail = goDetail + prefix;
		netNote = _('URL/域名阻断、重定向、removeparam 等修饰；线上请求由它决策。');
	}

	var semState, semLabel, semText, semDetail;
	if (!s.semantic_enabled) {
		semState = stateTag(_('未启用'), 'off');
		semLabel = _('第二引擎');
		semText = '—';
		semDetail = _('设置中已关闭内容层过滤');
	} else {
		var smode = s.semantic_mode || 'shadow';
		if (smode === 'enforce') {
			semState = stateTag(_('已生效'), 'on');
			semLabel = goEdge ? (rustReady ? _('Go 调度 · Rust 语义') : _('Go 调度 · Go 语义兜底')) : (primary ? (rustReady ? _('Rust 兼容 · 语义') : _('Go 内置 · 语义')) : _('第二引擎 · 生效'));
		} else if (smode === 'shadow') {
			semState = stateTag(_('影子模式'), 'shadow');
			semLabel = goEdge ? _('Go 调度 · 只观察') : _('第二引擎 · 只观察');
		} else {
			semState = stateTag(_('运行中'), 'on');
			semLabel = (goEdge ? _('Go 调度 · ') : _('第二引擎 · ')) + smode;
		}
		// 顶层语义计数只代表当前进程；跨重启的日账在 window 里（且线上流量走
		// Rust 主边缘，Rust 侧删除只进日账）。两者都是累计口径，取较大值显示，
		// 否则每次重启后概览都会变成 "0 条删除"，看着像引擎没干活。
		var _w = s.window || {};
		var _sem = function(a, b) { a = Number(a) || 0; b = Number(b) || 0; return b > a ? b : a; };
		var semJson = _sem(s.semantic_json, _w.semantic_json);
		var semPresc = _sem(s.semantic_prescreened, _w.semantic_prescreened);
		var semCand = _sem(s.semantic_candidates, _w.semantic_candidates);
		var semDrop = _sem(s.semantic_dropped, _w.semantic_dropped);
		var semStrong = _sem(s.semantic_strong, _w.semantic_strong);
		// window 是近 N 天（stats_days）日账，含改名/重启前的历史，所以这几个数
		// 是"累计"口径，不是本次进程的实时值；只有 对象/最高分 是当前进程的。
		var semScope = (_w.semantic_json || _w.semantic_dropped) ? (_('近 ') + fmt(s.stats_days || 30) + _(' 天累计：')) : '';
		semText = semScope + fmt(semJson) + _(' JSON')
			+ (semPresc ? _('（预筛拦 ') + fmt(semPresc) + _('）') : '')
			+ ((s.semantic_scanned || 0) ? _(' / ') + fmt(s.semantic_scanned) + _(' 对象') : '')
			+ _(' / ') + fmt(semCand) + _(' 候选 / ')
			+ fmt(semDrop) + _(' 条删除')
			// 首屏块级净化：pages 是 Rust 主边缘的真实处理页数（优先），
			// seen 只有 Go 委派路径才会写，用它会一直显示 1，看不出净化的实际参与量。
			+ ((s.semantic_html_pages || s.semantic_html_seen) ? _(' / 首屏 ') + fmt(s.semantic_html_pages || s.semantic_html_seen) + _(' 页 · 删 ') + fmt(s.semantic_html_dropped || 0) + _(' 块 · 隐 ') + fmt(s.semantic_html_hidden || 0) + _(' 块') : '')
			+ (s.semantic_top_score ? _(' / 最高 ') + Number(s.semantic_top_score).toFixed(2) + (s.semantic_threshold != null ? _(' (阈值 ') + s.semantic_threshold + ')' : '') : '')
			+ (s.semantic_shadow ? _(' / 影子 ') + fmt(s.semantic_shadow) : '')
			+ (semStrong ? _(' / 强规则 ') + fmt(semStrong) : '')
			// 块级影子：按与 DOMClean 同口径的广告词根给页面容器块打分，
			// 只统计“若按内容删块会命中多少块”，当前不动页面。
			+ ((s.semantic_block_pages || 0) ? _(' / 块级影子 ') + fmt(s.semantic_block_pages) + _(' 页 · 候选 ') + fmt(s.semantic_block_candidates || 0) + _(' 块 ') + fmt(s.semantic_block_candidate_kb || 0) + _('KB · 最高 ') + Number(s.semantic_block_max || 0).toFixed(2) : '');
		semDetail = _('站点 ') + (s.semantic_all ? _('全站') : fmt(s.semantic_site_count || 0) + _(' 个'))
			+ (s.semantic_exclude_sites ? _(' · 排除 ') + s.semantic_exclude_sites : '')
			+ (s.semantic_exclude_paths ? _(' · 排除路径 ') + (function(p) {
				var arr = String(p).split(',').filter(function(x) { return x.trim() !== ''; });
				return arr.slice(0, 3).join(',') + (arr.length > 3 ? ' +' + (arr.length - 3) : '');
			})(s.semantic_exclude_paths) : '')
			+ _(' · 上限 ') + fmt(s.semantic_max_kb || 512) + _('KB')
			+ (s.semantic_skipped ? _(' · 跳过 ') + fmt(s.semantic_skipped) + _(' 个大响应') : '')
			+ _(' · 自定义命令 ') + fmt(s.semantic_custom || 0) + _(' 条')
			+ _(' · 阈值 ') + (s.semantic_threshold != null ? s.semantic_threshold : '—')
			+ (s.semantic_model ? _(' · 模型 ') + s.semantic_model.split('/').pop() : '')
			+ (goEdge ? _(' · Rust 调用 ') + fmt(s.rust_semantic_ok || 0) + _(' 次') : (primary ? _(' · Rust 回退 ') + fmt(s.rust_semantic_fallback || 0) : ''));
		if (s.semantic_action) semDetail += _(' · 动作 ') + s.semantic_action + (s.semantic_collapse ? _('/回收空容器') : '');
		var ho = s.semantic_holdout || null;
		if (ho) {
			if (ho.ready) semDetail += _(' · 留出集 P/R ') + Math.round((ho.precision || 0) * 100) + '%/' + Math.round((ho.recall || 0) * 100) + '%' + _('（') + fmt(ho.samples) + _(' 样本）');
			else semDetail += _(' · 留出集 ') + (ho.error ? ho.error : (ho.reason || _('样本不足')));
		}
	}

	var rustState, rustLabel, rustText, rustDetail, rustNote;
	if (mode === 'go') {
		rustState = stateTag(_('未启用'), 'off');
		rustLabel = _('Rust sidecar · 未启动');
		rustText = '—';
		rustDetail = _('engine_mode=go，Rust sidecar 未启动；全部由 Go 内置引擎处理');
		rustNote = _('未启用 Rust sidecar。');
	} else if (!re) {
		rustState = stateTag(goEdge ? _('Go 内置兜底') : _('Go 回退'), 'error');
		rustLabel = goEdge ? _('Rust sidecar · 启动失败') : (primary ? _('主引擎 · 启动失败') : _('独立 sidecar · 未启动'));
		rustText = '—';
		rustDetail = goEdge ? _('sidecar 未启动，Go 内置规则/CSS/语义继续服务') : (primary ? _('sidecar 未启动，网络/CSS/JSON 全部回退 Go') : _('shadow 无法启动，线上仍由 Go 决策'));
		rustNote = goEdge ? _('Go 边缘仍在处理流量；查看运行日志定位 Rust 启动失败。') : (primary ? _('Rust 启动失败，当前全部走 Go；查看运行日志定位。') : _('影子比对不可用。'));
	} else if (!re.ready) {
		rustState = stateTag(goEdge ? _('Go 内置兜底') : _('Go 回退'), 'error');
		rustLabel = goEdge ? _('Rust sidecar · 不可用') : (primary ? _('主引擎 · 不可用') : _('独立 sidecar · 异常'));
		rustText = '—';
		rustDetail = _('sidecar 进程不可用，请查看系统日志');
		rustNote = goEdge ? _('Go 边缘用内置规则/CSS/语义继续服务；Rust 恢复后自动重新接入。') : (primary ? _('Rust 不可用，网络/CSS/JSON 全部回退 Go。') : _('影子比对暂停，线上仍由 Go 决策。'));
	} else if (primary) {
		rustState = stateTag(goEdge ? _('已连接') : _('已接管'), 'on');
		rustLabel = goEdge ? _('Rust sidecar · 规则/CSS/语义') : _('主引擎 · Go 回退');
		rustText = fmt(re.rules || 0) + _(' 规则 / ') + fmt(re.css || 0) + _(' CSS');
		rustDetail = _('PID ') + (re.pid || '—') + _(' · 内存 ') + fmtMB(re.rss_kb)
			+ _(' · 超时 ') + (s.rust_primary_timeout_ms || 0) + 'ms'
			+ _(' · 调用 ') + fmt(ok) + _(' 次 · 回退 ') + fmt(fb) + _(' 次')
			+ _(' · 快阻断 ') + fmt(s.rust_match_quick || 0)
				+ _(' · 缓存命中 ') + pct(s.rust_cache_hits || 0, (s.rust_cache_hits || 0) + (s.rust_cache_misses || 0))
				+ _(' · fallback 候选 ') + fmt(s.rust_fallback_candidates || 0)
				+ _(' · 正则 ') + fmt(s.rust_regex_compiled || 0)
				+ _(' · 队列 ') + fmt(s.rust_queue_depth || 0)
				+ _(' · 错误 ') + fmt(s.rust_errors || 0)
			+ (s.rust_circuit_open ? _(' · 熔断中') : '');
		rustNote = goEdge ? _('Go 边缘按请求类型调用 Rust sidecar：规则匹配、CSS 生成、JSON 语义；异常时 Go 内置引擎兜底。') : _('网络规则、元素隐藏、JSON 语义的主决策；异常自动回退 Go。');
	} else {
		rustState = stateTag(_('影子比对'), 'shadow');
		rustLabel = _('独立 sidecar · 影子');
		rustText = fmt(re.rules || 0) + _(' 规则 / ') + fmt(re.css || 0) + _(' CSS');
		rustDetail = _('PID ') + (re.pid || '—') + _(' · 内存 ') + fmtMB(re.rss_kb)
			+ _(' · 超时 ') + (s.engine_timeout_ms || 0) + 'ms'
			+ _(' · 差异 ') + fmt(maxDiff) + _(' · 错误 ') + fmt(rs.errors || 0)
			+ _(' · 丢弃 ') + fmt(rs.dropped || 0);
		rustNote = _('独立 sidecar，复用同一份 rules.d；影子模式只记录差异。');
	}

	var dfi = s.dfi || null;
	var dfCfg = (dfi && dfi.mode) || s.dfi_mode || 'auto';
	var dfMode = (dfi && (dfi.effective_mode || dfi.mode)) || dfCfg;
	var dfAuto = !!(dfi && dfi.auto_mode) || dfCfg === 'auto';
	var dfModeLabel = dfCfg === 'auto' ? _('自动模式')
		: (dfMode === 'block' ? _('拦截模式') : (dfMode === 'shadow' ? _('影子模式') : _('学习模式')));
	var dfiState, dfiLabel, dfiText, dfiDetail, dfiNote;
	var dfiRole = (dfi && dfi.role) || 'ad';
	var roleLabel = dfiRole === 'security' ? _('纯安全引擎（不下发广告阻断）') : _('广告判定引擎');
	if (!s.dfi_enabled) {
		dfiState = stateTag(_('未启用'), 'off');
		dfiLabel = _('DFI 流量分类 · 未启用');
		dfiText = '—';
		dfiDetail = _('P1 学习/拦截引擎未启动');
		dfiNote = _('学习模式只积累样本；拦截模式只下发高置信度域名。');
	} else if (!dfi || !dfi.running) {
		dfiState = stateTag(_('未运行'), 'error');
		dfiLabel = _('DFI 流量分类 · 独立进程');
		dfiText = '—';
		dfiDetail = _('没有找到 dfi status.json，查看 /var/log/netsanitizer-dfi.log');
		dfiNote = _('P1 引擎异常或尚未启动；不影响现有 DNS/URL/CSS 过滤。');
	} else if ((dfi.source_age_sec || 0) > 15) {
		dfiState = stateTag(_('数据停滞'), 'shadow');
		dfiLabel = _('DFI 流量分类 · ') + dfModeLabel;
		dfiText = fmt(dfi.flows_scored || 0) + _(' 条流 / ') + fmt(dfi.suspicious || 0) + _(' 条可疑');
		dfiDetail = _('最近快照 ') + (dfi.source_age_sec || 0) + _(' 秒前 · 检查 P0 是否运行');
		dfiNote = _('P0 没有新快照时 DFI 不会猜测新流；恢复后自动继续。');
	} else if (dfMode === 'block') {
		if (!(dfi.model_ready || s.dfi_block_ready)) {
			dfiState = stateTag(_('学习未满'), 'shadow');
			dfiLabel = _('DFI 流量分类 · 拦截待命');
			dfiText = fmt(dfi.model_samples || 0) + _(' 样本 / ') + fmt(dfi.model_positives || 0) + _(' 正例');
			dfiDetail = _('需要 ') + fmt(dfi.min_samples || 0) + _(' 样本 / ')
				+ fmt(dfi.min_positives || 0) + _(' 正例；当前训练集准确率 ')
				+ (dfi.model_accuracy || 0) + '% · would-block ' + fmt(dfi.would_block || 0)
				+ _(' · holdout ') + holdoutPR(dfi);
			dfiNote = _('模型没达到拦截门槛，先继续学习；gate 计数会显示候选卡在分数、概率、host 还是已知/视频过滤。');
		} else {
			dfiState = stateTag(_('拦截中'), 'on');
			dfiLabel = dfAuto ? _('DFI 流量分类 · 自动拦截') : _('DFI 流量分类 · 模型拦截');
			dfiText = fmt(dfi.flows_scored || 0) + _(' 条流 / ') + fmt(dfi.suspicious || 0) + _(' 条可疑 / ') + fmt(s.dfi_block_hits || 0) + _(' 次 DFI 拦截');
			dfiDetail = _('引擎角色 ') + roleLabel + _(' · 样本 ') + fmt(dfi.model_samples || 0)
				+ _(' · 正例 ') + fmt(dfi.model_positives || 0)
				+ _(' · 训练集准确率 ') + (dfi.model_accuracy || 0) + '%'
				+ (dfi.holdout_evaluation_ready
					? _(' · 在线 holdout P/R ') + (dfi.holdout_precision || 0) + '%/' + (dfi.holdout_recall || 0) + '%'
					: _(' · 在线 holdout 冷启动 ') + fmt(dfi.holdout_positives || 0) + '/' + fmt(dfi.holdout_samples || 0))
				+ _(' · 阈值 ') + (dfi.block_threshold || '—')
				+ (dfi.gbdt_ready ? _(' · GBDT ') + fmt(dfi.gbdt_trees || 0) + _(' 树 / 权重 ') + (dfi.gbdt_weight || 0) : _(' · 线性模型'))
				+ (dfAuto ? _(' · 自动门禁 ') + (dfi.auto_gate_pass ? _('已通过') : _('未通过'))
					+ _(' · 晋级/退回 ') + fmt(dfi.auto_promotions || 0) + '/' + fmt(dfi.auto_demotions || 0) : '')
				+ _(' · would-block ') + fmt(dfi.would_block || 0)
				+ _(' · 待执行域名 ') + fmt(s.dfi_block_entries || 0)
				+ _(' · 高置信阻断 ') + fmt(dfi.high_conf_blocks || 0)
				+ _(' · 跳过已知 ') + fmt(dfi.skipped_known || 0)
				+ _(' · 跳过视频 ') + fmt(dfi.skipped_video || 0)
				+ _(' · 视频广告关联 ') + fmt(dfi.assoc_candidates || 0)
				+ _('（同/跨 IP ') + fmt(dfi.assoc_same_ip || 0) + '/' + fmt(dfi.assoc_cross_ip || 0) + '）'
				+ _(' · 关联拦截 ') + fmt(dfi.assoc_blocks || 0)+ _(' · 媒体证据 ') + fmt(dfi.media_hits || 0) + _('（入闸 ') + fmt(dfi.media_gate || 0) + _(' / 元数据弱证据 ') + fmt(dfi.media_meta_suspect || 0) + _(' / 清单命中 ') + fmt(dfi.media_manifest_hits || 0) + _(' / 仲裁 ') + fmt(dfi.media_manifest_arb || 0) + '）'
				+ _(' · 已关闭超限 ') + fmt(dfi.closed_oversize || 0)
				+ _(' · DFI候选 ') + fmt(dfi.candidate_total || 0)
				+ _('（已验证/确认 ') + fmt(dfi.candidate_verified || 0) + '/' + fmt(dfi.candidate_confirmed || 0) + '）'
				+ _(' · 影子命中 ') + fmt(dfi.candidate_shadow_hits || 0);
			dfiNote = _('只处理 DNS 已映射、但未被 DNS/规则命中的未知流；高置信广告 host、已知广告 host、媒体预检证据和边缘 focus 可下发阻断，普通视频/QUIC 形状仍跳过；按域名执行，不按裸 IP。')
				+ _(' DFI 候选先影子执行并收集页面/URL 证据，达到多信号或影子命中≥3 后才写入 candidate-rules.txt，不自动进 rules.d，避免误封。')
				+ _(' gate：候选 ') + fmt(dfi.gate_flows || 0)
				+ _(' / 分数 ') + fmt(dfi.gate_score || 0)
				+ _(' / 概率 ') + fmt(dfi.gate_model || 0)
				+ _(' / host ') + fmt(dfi.gate_host || 0)
				+ _(' / 高置信命中 ') + fmt(dfi.gate_high_conf || 0)
				+ _(' / 高置信阻断 ') + fmt(dfi.high_conf_blocks || 0)
				+ _(' / 已知跳过 ') + fmt(dfi.gate_known || dfi.skipped_known || 0)
				+ _(' / 视频跳过 ') + fmt(dfi.gate_video || dfi.skipped_video || 0) + '。';
		}
	} else if (dfAuto) {
		dfiState = stateTag(_('影子学习'), 'shadow');
		dfiLabel = _('DFI 流量分类 · 自动待晋级');
		dfiText = fmt(dfi.flows_scored || 0) + _(' 条流 / ') + fmt(dfi.suspicious || 0) + _(' 条可疑')
			+ _(' / would-block ') + fmt(dfi.would_block || 0);
		dfiDetail = _('样本 ') + fmt(dfi.model_samples || 0)
			+ _(' · 正例 ') + fmt(dfi.model_positives || 0)
			+ _(' · holdout P/R/A ') + holdoutPR(dfi)
			+ (dfi.holdout_evaluation_ready ? '/' + (dfi.holdout_accuracy || 0) + '%' : '')
			+ _(' · 及格线 ') + (dfi.auto_min_precision != null ? dfi.auto_min_precision : 85) + '%/'
			+ (dfi.auto_min_recall != null ? dfi.auto_min_recall : 50) + '%/'
			+ (dfi.auto_min_accuracy != null ? dfi.auto_min_accuracy : 85) + '%'
			+ _(' · holdout 样本 ') + fmt(dfi.holdout_samples || 0) + '/' + fmt(dfi.auto_min_holdout || 100);
		dfiNote = _('未过线：') + (dfi.auto_gate_reason || _('等待 holdout 评估'))
			+ _('。达标后自动切到拦截；已在拦截时连续 2 分钟不达标会退回影子。当前不会下发 block。');
	} else if (dfMode === 'shadow' && !dfAuto) {
		dfiState = stateTag(_('影子记录'), 'shadow');
		dfiLabel = _('DFI 流量分类 · 影子模式');
		dfiText = fmt(dfi.flows_scored || 0) + _(' 条流 / ') + fmt(dfi.suspicious || 0) + _(' 条可疑')
			+ _(' / would-block ') + fmt(dfi.would_block || 0);
		dfiDetail = _('样本 ') + fmt(dfi.model_samples || 0)
			+ _(' · 正例 ') + fmt(dfi.model_positives || 0)
			+ _(' · 训练集准确率 ') + (dfi.model_accuracy || 0) + '%'
			+ _(' · holdout P/R/F1 ') + holdoutPR(dfi)
			+ (dfi.holdout_evaluation_ready ? '/' + (dfi.holdout_f1 || 0) + '%' : '')
			+ _(' · PR-AUC ') + (dfi.holdout_pr_auc || 0) + '%'
			+ _(' · 已记录 ') + fmt(dfi.shadow_emitted || 0) + _(' 个 would-block');
		dfiNote = _('影子模式不写 block.json。gate 计数：候选 ') + fmt(dfi.gate_flows || 0)
			+ _(' / 分数过线 ') + fmt(dfi.gate_score || 0)
			+ _(' / 概率过线 ') + fmt(dfi.gate_model || 0)
			+ _(' / host 可用 ') + fmt(dfi.gate_host || 0)
			+ _(' / 高置信候选 ') + fmt(dfi.gate_high_conf || 0)
			+ _('；holdout 指标来自不参与训练的独立切分。');
	} else {
		dfiState = stateTag(_('学习中'), 'shadow');
		dfiLabel = _('DFI 流量分类 · 学习模式');
		dfiText = fmt(dfi.flows_scored || 0) + _(' 条流 / ') + fmt(dfi.suspicious || 0) + _(' 条可疑')
			+ _(' / ') + fmt(dfi.assoc_candidates || 0) + _(' 个视频广告关联候选');
		dfiDetail = _('样本 ') + fmt(dfi.model_samples || 0)
			+ _(' · 正例 ') + fmt(dfi.model_positives || 0)
			+ _(' · 负例 ') + fmt(dfi.model_negatives || 0)
			+ _(' · 训练集准确率 ') + (dfi.model_accuracy || 0) + '%'
			+ _(' · holdout P/R ') + holdoutPR(dfi)
			+ _(' · 已学习 ') + fmt(dfi.learned || 0)
			+ _(' · 关联窗口 ') + (dfi.assoc_window_sec || 60) + _(' 秒');
		dfiNote = _('学习模式用现有引擎拦截过的域名做弱标签，同时给 P0 流打模型分；holdout 指标从 20% 不参与训练的 host 切分中计算。视频广告关联按体量差/突发下载/播放间隙和前后位置做窗口内流间打分。');
	}
	if (dfi && dfi.url_model_scored) {
		dfiDetail += _(' · URL 模型 ') + fmt(dfi.url_model_scored) + _(' 次评分 / 过线 ') + fmt(dfi.url_model_above_threshold || 0)
			+ _(' / 无广告词 ') + fmt(dfi.url_model_no_ad_signal || 0)
			+ _(' / 不安全 ') + fmt(dfi.url_model_unsafe || 0)
			+ _(' / P95 ') + (dfi.url_model_p95 || 0) + _(' / P99 ') + (dfi.url_model_p99 || 0);
		if (dfi.url_model_shadow && dfi.url_model_shadow.length) {
			var sh = dfi.url_model_shadow[0];
			dfiNote += _(' URL 模型最高分影子样本：') + sh.host + sh.path
				+ _('（') + sh.probability + _('，') + sh.decision
				+ (sh.reason ? ' / ' + sh.reason : '') + _('）。');
		}
	}
	if (s.dfi_block_stalled)
		dfiDetail += _(' · ⚠ 零下发自检：block 模式下 would_block 持续增长但 blocks_emitted 一直为 0 已 '
			+ fmt(s.dfi_stall_sec || 0) + ' 秒，请核对 /usr/bin/netsanitizer-dfi 版本与 block.json 路径');
	if (dfi && dfi.model_gate_unreachable)
		dfiDetail += _(' · ⚠ 门禁不可达：当前 holdout 在精度≥85% 区间没有召回点，阈值保持 ')
			+ (dfi.threshold_current || dfi.block_threshold || '—')
			+ _('，不会自动降阈值；需补充正例或规则证据');

	if (dfi && dfi.running) {
		var hPos = dfi.holdout_positives || 0;
		var hAll = dfi.holdout_samples || 0;
		var hFloor = dfi.holdout_positive_floor || 0;
		var evalTxt = _(' · 在线验证集 正/总 ') + fmt(hPos) + '/' + fmt(hAll)
			+ (dfi.holdout_positive_floor_active ? _('（冷启动，需 ') + fmt(hFloor) + _(' 正例）') : '')
			+ _(' · 最高正例 ') + Math.round(Number(dfi.holdout_max_positive_prob || 0) * 100) + '%'
			+ _(' · best-F1 ') + (dfi.holdout_best_f1 || 0) + '%@' + (dfi.holdout_best_f1_threshold || 0)
			+ _(' · Brier/ECE ') + (dfi.holdout_brier || 0) + '/' + (dfi.holdout_ece || 0);
		if (dfi.holdout_gate_threshold != null)
			evalTxt += _(' · 门禁点 ') + dfi.holdout_gate_threshold
				+ _('（P/R ') + (dfi.holdout_gate_precision || 0) + '%/' + (dfi.holdout_gate_recall || 0) + '%）'
				+ (dfi.model_gate_unreachable ? _(' 不可达') : '');
		if (dfi.offline_holdout_ready)
			evalTxt += _(' · 离线 P/R ') + (dfi.offline_holdout_precision || 0) + '%/' + (dfi.offline_holdout_recall || 0) + '%'
				+ _('（PR-AUC ') + (dfi.offline_holdout_pr_auc || 0) + '%）';
		if (dfi.flow_model_ready)
			evalTxt += _(' · flow模型 ') + fmt(dfi.flow_model_samples || 0) + _(' 样本')
				+ (dfi.flow_holdout_ready
					? _(' P/R ') + (dfi.flow_holdout_precision || 0) + '%/' + (dfi.flow_holdout_recall || 0) + '%'
					: _(' 未评估'));
		if (dfi.context_path)
			evalTxt += _(' · 请求上下文 ') + fmt(dfi.context_records || 0) + _(' 条/') + fmt(dfi.context_hosts || 0)
				+ _(' 域 · 命中 ') + fmt(dfi.context_hits || 0);
		dfiDetail += evalTxt;
	}

	if (dfi && (dfi.holdout_fn || 0) > 0) {
		var fnBands = (dfi.holdout_fn_bands || []).filter(function(b) { return (b.count || 0) > 0; })
			.map(function(b) { return b.label + ' ' + fmt(b.count || 0); }).join(' / ');
		var topMissed = (dfi.holdout_missed || [])[0];
		dfiDetail += _(' · 召回缺口 ') + fmt(dfi.holdout_fn || 0) + _(' 条')
			+ _('（近阈值 ') + fmt(dfi.holdout_near_miss || 0) + _('）')
			+ (fnBands ? _(' · 分布 ') + fnBands : '')
			+ (topMissed ? _(' · 最高漏检 ') + topMissed.host + ' ' + Math.round(Number(topMissed.probability || 0) * 100) + '%' : '');
	}

	var dnsOn = s.dns_mode === 'force';
	// Rust 边缘自带 DNS 引擎（edge_dns），dns_index_* 是 Go dnsstrip 的懒构建索引口径。
	// 在 Rust 边缘读这些字段会永远显示“待构建”，所以按实际接管方分支。
	var dnsRustEdge = (s.edge === 'rust');
	var dnsBuilt = !!s.dns_index_built;
	var dnsState, dnsLabel, dnsText, dnsDetail, dnsNote;
	if (dnsRustEdge && dnsOn) {
		var rq = Number(s.dns_queries || 0);
		var rh = Number(s.dns_cache_hits || 0);
		var rm = Number(s.dns_cache_misses || 0);
		dnsState = stateTag(_('已生效'), 'on');
		dnsLabel = _('DNS 前置 · Rust 引擎');
		dnsText = fmt(s.dns_block || 0) + _(' 次阻断 · ') + fmt(s.dns_only_domains || 0) + _(' 域仅 DNS 表');
		dnsDetail = _('查询 ') + fmt(rq)
			+ _(' · 缓存 ') + pct(rh, rh + rm) + _('（') + fmt(s.dns_cache_entries || 0) + _(' 条）')
			+ _(' · ECH 剥离 ') + fmt(s.dns_stripped || 0)
			+ _(' · MAC 剥离 ') + fmt(s.edns_mac_stripped || 0)
			+ (Number(s.dns_alt_svc || 0) > 0 ? _(' · alt-svc 剥离 ') + fmt(s.dns_alt_svc) : '');
		dnsNote = _('Rust 边缘内置 DNS：SNI 精确阻断 → 直通名单 → 规则表 → 仅 DNS 表，命中返回 NXDOMAIN；上游查询剥离 EDNS 客户端 MAC 后写回应答。');
	} else if (!dnsOn) {
		dnsState = stateTag(_('未启用'), 'off');
		dnsLabel = _('DNS 前置 · 未接管');
		dnsText = '—';
		dnsDetail = _('dns_mode=') + (s.dns_mode || 'observe') + _(' · DNS 查询不经过 NetSanitizer');
		dnsNote = _('dns_mode 不是 force，dnsmasq 未把查询转给 NetSanitizer；启用后才做 NXDOMAIN 前置阻断。');
	} else if (!s.dns_prefilter) {
		dnsState = stateTag(_('缓存加速'), 'on');
		dnsLabel = _('DNS 解析 · 仅缓存/解析');
		dnsText = fmt(s.dns_cache_entries || 0) + _(' 条缓存 · ') + fmt(s.dns_queries || 0) + _(' 次查询');
		dnsDetail = _('监听 ') + (s.dns_listen || '—')
			+ _(' · 命中率 ') + pct(s.dns_cache_hits || 0, (s.dns_cache_hits || 0) + (s.dns_cache_misses || 0))
			+ _(' · ECH 剥离 ') + fmt(s.dns_ech_stripped || 0);
		dnsNote = _('DNS 只负责缓存、上游解析和 ECH 剥离；域名拦截交给 Rust/Go/MITM，DFI 只补未被规则命中的未知流。');
	} else if (!dnsBuilt) {
		dnsState = stateTag(_('待构建'), 'shadow');
		dnsLabel = _('DNS 前置 · 懒构建');
		dnsText = fmt(s.dns_index_block || 0) + _(' 条阻断域名');
		dnsDetail = _('反向标签树尚未构建，首次 DNS 查询时按最终规则表建树');
		dnsNote = _('规则热重载后索引会失效；首次查询承担一次构建开销，之后只读并发查询。');
	} else {
		dnsState = stateTag(_('已生效'), 'on');
		dnsLabel = _('DNS 前置 · 反向标签树');
		dnsText = fmt(s.dns_index_block || 0) + _(' 阻断 / ') + fmt(s.dns_index_allow || 0) + _(' 放行');
		dnsDetail = _('节点 ') + fmt(s.dns_index_nodes || 0)
			+ _(' · 查询 ') + fmt(s.dns_queries || 0)
			+ _(' · 缓存 ') + pct(s.dns_cache_hits || 0, (s.dns_cache_hits || 0) + (s.dns_cache_misses || 0))
			+ _(' · ECH 剥离 ') + fmt(s.dns_ech_stripped || 0)
			+ (s.dns_prefilter_aggressive ? _(' · 激进模式') : '');
		dnsNote = _('DNS 只做缓存、解析和静态域名快筛（NXDOMAIN），命中后不再建立连接；不做内容分析，未知流量交给 Rust/Go 与 DFI。');
	}

	var go = s.go_engine || {};
	var goReady = !!go.ready;
	var goMode = s.engine_mode || 'go';
	var goState = goReady ? stateTag(_('委派通道在线'), 'on') : stateTag(_('未连接'), 'off');
	var goLabel = goReady
		? (goEdge ? _('Go 边缘 · 引擎调度') : _('Rust 主边缘 · 高级内容动作交给 Go'))
		: (goEdge ? _('Go 边缘 · 动作服务未连接') : _('Rust 主边缘 · Go 动作服务未连接'));
	var goText, goDetail, goNote;
	if (goReady) {
		goText = goEdge
			? _('调度 ') + fmt(s.total_urls || 0) + _(' 个 URL · Rust 规则 ') + fmt(s.rust_match_ok || 0) + _(' 次 · CSS ') + fmt(s.rust_css_ok || 0) + _(' 页 · 语义 ') + fmt(s.rust_semantic_ok || 0) + _(' 次 · 动作委派 ') + fmt(go.requests || 0) + _(' 次')
			: fmt(go.requests || 0) + _(' 次委派 / ') + fmt(go.rewrites || 0) + _(' 次内容改写');
		goDetail = _('PID ') + (go.pid || '—')
			+ _(' · 规则 ') + fmt(go.rules || 0)
			+ _(' · 连接 ') + (go.socket || '—')
			+ _(' · 最近动作 ') + (go.last_action || '—');
		// 客户端中断以前只能看到一个总数，分不清是 TLS 握手失败、请求没发完
		// 还是上游先断；分类后能直接判断该查证书、查客户端还是查上游。
		if ((s.client_aborts || 0) > 0) {
			var abWhy = kvList(s.client_abort_classes, 'abort', 4);
			goDetail += _(' · 客户端中断 ') + fmt(s.client_aborts || 0)
				+ (abWhy.length ? _('（') + abWhy.join(' · ') + _('）') : '');
		}
		goNote = goEdge
			? _('Go 固定边缘接收 TLS/HTTP/H3，按请求类型分发 DNS 快筛、Rust 规则/CSS/语义、DFI 与高级内容动作；Rust 异常时 Go 内置引擎兜底。')
			: _('预期分工，不是回退到 Go：流量由 Rust 边缘接管（TLS/HTTP/H3、阻断、重定向、removeparam/cookie、CSP、HLS），Rust 判定后把 $replace/$urltransform/$jsonprune、HTMLFilter/DOMClean、WebRTC、裸脚本、选择助手和第三方 Cookie 委派给 Go 执行；委派次数随页面加载增长属正常。');
	} else if (goMode !== 'rust') {
		goLabel = goEdge ? _('Go 边缘 · 内置调度') : (goMode === 'shadow' ? _('Go 主 · Rust 影子比对') : _('Go 主 · 动作内建'));
		goState = stateTag(_('主引擎运行'), 'on');
		goText = '—';
		goDetail = _('engine_mode=') + goMode + _('，高级内容动作由 Go 主引擎内建处理。');
		goNote = _('动作 socket 仅在 engine_mode=rust 时启用。');
	} else {
		goText = '—';
		goDetail = goEdge
			? _('Go 边缘正在处理 TLS/HTTP，但动作 socket 尚未注册。')
			: _('动作 socket 不可用，Rust 会保留基础动作，Go 高级动作暂不生效。');
		goNote = goEdge
			? _('查看 Go 日志中的 go action socket 启动记录，或确认实例 0 是否带 -go-action-socket 启动。')
			: _('需要 Go 回退进程以 engine_mode=rust 启动，并在 /tmp/netsanitizer-goact.sock 提供服务。');
	}

	var cssState = s.css_rules ? stateTag(_('运行中'), 'on') : stateTag(_('未加载'), 'off');
	if (primary && s.css_rules)
		cssState = rustReady ? stateTag(_('Rust 生成'), 'on') : stateTag(_('Go 兜底'), 'shadow');
	var cssLabel = goEdge ? _('Go 调度 · Rust CSS') : (primary ? _('兼容 Rust 边缘 · Go 兜底') : _('第一引擎 · Go'));
	var cssDetail = _('已注入 ') + fmt(s.css_pages || 0) + _(' 页 · 累计 ')
		+ fmt(s.css_injected || 0) + _(' 条选择器');
	// 净化有两条执行路径：Rust 直连注入 / 整条连接委派给 Go 后由 netsanitizerd 注入。
	// 上面两个数是合计；这里把 Go 那部分单独标出来，避免看合计时以为全是 Rust 干的。
	var cssGoPages = (s.counters && s.counters.css_pages_go) || 0;
	var cssGoInjected = (s.counters && s.counters.css_injected_go) || 0;
	if (cssGoPages)
		cssDetail += _(' · 其中委派 Go ') + fmt(cssGoPages) + _(' 页 / ') + fmt(cssGoInjected) + _(' 条');
	if (primary)
		cssDetail += goEdge
			? _(' · Rust 生成 ') + fmt(s.rust_css_ok || 0) + _(' 页 · 回退 ') + fmt(s.rust_css_fallback || 0) + _(' 页')
			: _(' · Rust OK ') + fmt(s.rust_css_ok || 0) + _(' · 回退 ') + fmt(s.rust_css_fallback || 0);

	var hlsOn = s.hls_filter !== false;
	var hlsSkipLive = s.hls_skip_live !== false;
	var hlsState, hlsLabel, hlsText, hlsDetail;	if (!hlsOn) {
		hlsState = stateTag(_('未启用'), 'off');
		hlsLabel = _('HLS 清单引擎 · 未启用');
		hlsText = '—';
		hlsDetail = _('hls_filter=0，m3u8 / DASH 清单都不做删改');
	} else {
		hlsState = stateTag((s.hls_manifests || 0) ? _('运行中') : _('就绪待命中'), 'on');
		hlsLabel = (goEdge ? _('Go 边缘') : _('Rust 边缘')) + _(' · 清单解析');
		hlsText = fmt(s.hls_manifests || 0) + _(' 份清单 / ')
			+ fmt(s.hls_segments_removed || 0) + _(' 个分片删除 / ')
			+ fmt(s.hls_dash_nodes_removed || 0) + _(' 个 DASH 节点删除')
			+ (s.hls_live_skipped ? _(' / 直播跳过 ') + fmt(s.hls_live_skipped) : '')
			+ (s.hls_dash_skipped ? _(' / DASH 跳过 ') + fmt(s.hls_dash_skipped) : '');
		hlsDetail = _('m3u8 按 $hls 规则删分片及 #EXTINF；MPD 由 Rust 解析后剔除广告 Period / AdaptationSet；直播清单 ')
			+ (hlsSkipLive ? _('原样透传') : _('也会删除（不推荐）'));
	}

	var media = s.media || {};
	var mediaState, mediaLabel, mediaText, mediaDetail, mediaNote;
	if (media.enabled === false) {
		mediaState = stateTag(_('未启用'), 'off');
		mediaLabel = _('媒体旁路 · 未启用');
		mediaText = '—';
		mediaDetail = _('media_tap_enabled=0，候选只由 MITM 写入，不启动采样');
	} else if (!media.running) {
		mediaState = stateTag(_('未运行'), 'error');
		mediaLabel = _('媒体旁路 · 进程异常');
		mediaText = '—';
		mediaDetail = _('找不到 netsanitizer-media-tap 进程，查看 /var/log/netsanitizer-media-tap.log');
	} else if ((media.failed || 0) > 0 && (media.ok || 0) === 0) {
		mediaState = stateTag(_('全部失败'), 'error');
		mediaLabel = _('媒体旁路 · 解码失败');
		mediaText = fmt(media.failed || 0) + _(' 次失败');
		mediaDetail = (media.last_error || _('没有写入错误详情')) + _(' · 检查 ffmpeg/chroot/驱动');
	} else if ((media.jobs || 0) === 0) {
		mediaState = stateTag(_('就绪待命中'), 'on');
		mediaLabel = _('媒体旁路 · 硬解就绪');
		mediaText = _('0 任务 · 指纹库 ') + fmt(media.fingerprints || 0) + _(' 条');
		mediaDetail = _('media-tap ') + (media.version || '—') + _(' · chroot ') + (media.chroot || media.uci_chroot || '—');
	} else {
		mediaState = stateTag((media.failed || 0) > 0 ? _('运行中（有失败）') : _('运行中'), (media.failed || 0) > 0 ? 'shadow' : 'on');
		mediaLabel = (media.hardware ? _('媒体旁路 · VAAPI 硬解') : _('媒体旁路 · 软件解码'));
		mediaText = fmt(media.jobs || 0) + _(' 任务 / ') + fmt(media.ok || 0) + _(' 成功 / ')
			+ fmt(media.failed || 0) + _(' 失败 / 硬件 ') + fmt(media.hw_ok || 0)
			+ _(' / CPU ') + fmt(media.cpu_ok || 0);
		mediaDetail = _('最近 ') + (media.last_verdict || '—') + _(' · 分数 ') + fmt(media.last_score || 0)
			+ _(' · host ') + (media.last_host || '—')
			+ _(' · 指纹库 ') + fmt(media.fingerprints || 0) + _(' 条')
			+ _(' · chroot ') + (media.chroot || media.uci_chroot || '—')
			+ _(' · 解码 ') + (media.hardware ? 'VAAPI' : 'CPU') + _('（CPU 回退 ') + fmt(media.cpu_fallback || 0) + _('）')
			+ (media.hw_skipped ? _(' · 硬解跳过 ') + fmt(media.hw_skipped) : '')
			+ (media.metadata ? _(' · 元数据预检 ') + fmt(media.metadata) : '')
			+ (media.unsupported ? _(' · 不支持编码 ') + fmt(media.unsupported) : '')
			+ (media.flv_structure ? _(' · FLV 结构 ') + fmt(media.flv_structure) : '')
			+ (media.audio_ok ? _(' · 音频样本 ') + fmt(media.audio_ok) : '')
			+ _(' · 指纹学习 ') + fmt(media.learned || 0)
			+ (media.deduped ? _(' · 去重 ') + fmt(media.deduped) : '');
	}
	mediaNote = _('只对已解密的视频/清单候选做低帧率采样，结论写入 verdicts.jsonl 供 DFI 旁路参考；不改 Score、不触发拦截。ffmpeg 8 + /opt/alpine323 已支持 HEVC-in-FLV，H.264 仍走 VAAPI。');
	mediaNote += _(' 容器预检只读视频响应的前若干 KB 容器头，非视频请求计入“未进预检”，属正常；若“未进预检”里出现分片偏移/状态码异常，说明视频流没走完整下载。');

	// 容器头预检是广告“到终端前就判死”的第一道闸，跳过原因直接说明预检有没有
	// 真的看到视频流：全被 type 挡掉说明准入 host 没覆盖，head/range 多说明流不连续。
	if (s.media_preflight !== false) {
		var pfWhy = kvList(s.media_preflight_skip_reasons, 'skip', 4);
		mediaDetail += _(' · 容器预检 ') + fmt(s.media_preflight_runs || 0) + _(' 次')
			+ ((s.media_preflight_runs || 0)
				? _('（广告命中 ') + fmt(s.media_preflight_ad || 0)
					+ _(' / 可疑 ') + fmt(s.media_preflight_suspect || 0) + _('）')
				: '')
			+ _(' · 未进预检 ') + fmt(s.media_preflight_skipped || 0)
			+ (pfWhy.length ? _('（') + pfWhy.join(' · ') + _('）') : '');
	}

	var pg = s.page_guard || {};
	var pgOn = !!pg.anti_enabled || !!pg.behavior_enabled;
	var pgState = pgOn ? stateTag(pg.anti_mode === 'enforce' ? _('已生效') : _('影子观察'), pg.anti_mode === 'enforce' ? 'on' : 'shadow') : stateTag(_('未启用'), 'off');
	var pgText = fmt(pg.anti_hits || 0) + _(' 反拦截 / ') + fmt(pg.anti_loaders || 0) + _(' loader / ')
		+ fmt(pg.surrogates || 0) + _(' surrogate')
		+ (pg.behavior_enabled ? ' · ' + fmt(pg.behavior_samples || 0) + _(' 行为样本 / ') + fmt(pg.dom_bursts || 0) + _(' DOM 突变') : '')
		+ (pg.blank_iframes ? ' · ' + fmt(pg.blank_iframes) + _(' about:blank') : '')
		+ (pg.page_breaks ? ' · ' + fmt(pg.page_breaks) + _(' 页面破损') : '');
	var pgDetail = _('页面事件 ') + fmt(pg.events || 0)
		+ _(' · 点击后 ') + fmt(pg.click_ads || 0)
		+ _(' · 停留后 ') + fmt(pg.dwell_ads || 0)
		+ _(' · 交叉补漏 ') + fmt((s.cross && s.cross.anti_fill) || 0);
	// Rust 主边缘时，潜在模型的页数/候选/模型版本以 rust_engine 为准：
	// Go 热备不在响应链路上，它的 latent_pages/candidates 恒为 0。
	var reLat = (s.edge === 'rust' && s.rust_engine) ? s.rust_engine : {};
	var latentOn = reLat.latent_enabled != null ? reLat.latent_enabled !== false : s.latent_enabled !== false;
	var latentMode = reLat.latent_mode || s.latent_mode || 'shadow';
	var latentState = latentOn
		? stateTag(latentMode === 'enforce' ? _('已生效') : (latentMode === 'focus' ? _('灰度关注') : _('影子记录')), latentMode === 'enforce' ? 'on' : 'shadow')
		: stateTag(_('未启用'), 'off');
	var lPages = reLat.latent_pages != null ? reLat.latent_pages : (s.latent_pages || 0);
	var lCand = reLat.latent_candidates != null ? reLat.latent_candidates : (s.latent_candidates || 0);
	var lDiffs = reLat.latent_diffs != null ? reLat.latent_diffs : (s.latent_diffs || 0);
	var latentText = latentOn
		? fmt(lPages) + _(' 页 / ') + fmt(lCand) + _(' 候选 / ') + fmt(lDiffs) + _(' 差异')
			+ (lPages ? _(' · 候选率 ') + (lCand * 100 / lPages).toFixed(0) + '%' : '')
		: '—';
	var lModel = reLat.latent_model || s.latent_model || '';
	var lThreshold = reLat.latent_threshold != null ? reLat.latent_threshold : s.latent_threshold;
	var latentDetail = latentOn
		? _('模型 ') + (lModel ? lModel.split('/').pop() : 'heuristic')
			+ _(' · 阈值 ') + (lThreshold != null ? lThreshold : '—')
			+ (reLat.latent_dim ? _(' · 维度 ') + fmt(reLat.latent_dim) : '')
			+ _(' · 毕业门 ') + (s.latent_gate_state === 'graduated'
				? _('已毕业（参与交叉证据）')
				: (s.latent_gate_state === 'hold' ? _('保持影子：') + (s.latent_gate_reason || '') : _('影子观察')))
			+ (s.latent_gate_reason && s.latent_gate_state !== 'hold' ? ' · ' + s.latent_gate_reason : '')
			+ _(' · 不单独拦截')
		: _('设置中已关闭潜在特征影子模型');

	return [
		E('tr', {}, [
			E('td', {}, [
				E('div', { class: 'nsz-engine-name' }, [
					E('strong', {}, _('DNS 解析/快筛引擎')),
					E('span', {}, dnsLabel)
				])
			]),
			E('td', {}, [ dnsState ]),
			E('td', {}, [
				E('div', { class: 'nsz-engine-metrics' }, dnsText),
				E('div', { class: 'nsz-engine-detail' }, dnsDetail)
			]),
			E('td', { class: 'nsz-engine-detail' }, dnsNote)
		]),
		E('tr', {}, [
			E('td', {}, [
				E('div', { class: 'nsz-engine-name' }, [
					E('strong', {}, _('网络规则引擎')),
					E('span', {}, netLabel)
				])
			]),
			E('td', {}, [
				netState,
				E('div', { class: 'nsz-engine-actions' }, [
					miniBtn(primary ? _('切到 Go 内置') : _('切到 Rust sidecar'), 'engine_mode', primary ? 'go' : 'rust',
						_('切换后整个过滤服务会重启'))
				])
			]),
			E('td', {}, [
				E('div', { class: 'nsz-engine-metrics' }, fmt(s.rules || 0) + _(' 个唯一域名 · ') + fmt(s.net_rules || 0) + _(' 条网络规则')
					+ ((s.rules_rejected || 0) > 0 ? (_(' · 拒收 ') + fmt(s.rules_rejected || 0) + _(' 行（语法/安全闸，与 Rust 侧解析失败数口径不同）')) : '')),
				E('div', { class: 'nsz-engine-detail' }, netDetail)
			]),
			E('td', { class: 'nsz-engine-detail' }, netNote)
			]),
			E('tr', {}, [
				E('td', {}, [
					E('div', { class: 'nsz-engine-name' }, [
						E('strong', {}, _('动作委派引擎（Go）')),
						E('span', {}, goLabel)
					])
				]),
				E('td', {}, [ goState ]),
				E('td', {}, [
					E('div', { class: 'nsz-engine-metrics' }, goText),
					E('div', { class: 'nsz-engine-detail' }, goDetail)
				]),
				E('td', { class: 'nsz-engine-detail' }, goNote)
			]),
			E('tr', {}, [
				E('td', {}, [
					E('div', { class: 'nsz-engine-name' }, [
						E('strong', {}, _('HLS / DASH 清单引擎')),
						E('span', {}, hlsLabel)
					])
				]),
				E('td', {}, [ hlsState ]),
				E('td', {}, [
					E('div', { class: 'nsz-engine-metrics' }, hlsText),
					E('div', { class: 'nsz-engine-detail' }, hlsDetail)
				]),
				E('td', { class: 'nsz-engine-detail' }, _('m3u8 只删命中 $hls 的广告分片及其 #EXTINF，有 ENDLIST / VOD 标记才按点播处理；MPD 由 Rust 按广告 Period / AdaptationSet 裁剪节点，字幕轨按 Role/MIME 保留；直播清单原样透传，避免播放卡住或重试。'))
			]),
			E('tr', {}, [
				E('td', {}, [
					E('div', { class: 'nsz-engine-name' }, [
						E('strong', {}, _('媒体旁路引擎')),
						E('span', {}, mediaLabel)
					])
				]),
				E('td', {}, [ mediaState ]),
				E('td', {}, [
					E('div', { class: 'nsz-engine-metrics' }, mediaText),
					E('div', { class: 'nsz-engine-detail' }, mediaDetail)
				]),
				E('td', { class: 'nsz-engine-detail' }, mediaNote)
			]),
			E('tr', {}, [
				E('td', {}, [
					E('div', { class: 'nsz-engine-name' }, [
						E('strong', {}, _('元素隐藏引擎')),
						E('span', {}, cssLabel)
					])
				]),
				E('td', {}, [ cssState ]),
				E('td', {}, [
					E('div', { class: 'nsz-engine-metrics' }, fmt(s.css_rules || 0) + _(' 条 CSS 规则')),
					E('div', { class: 'nsz-engine-detail' }, cssDetail)
				]),
				E('td', { class: 'nsz-engine-detail' }, goEdge ? _('Go 边缘把 HTML 页面分发给 Rust 按 host 生成 CSS；异常时 Go 内置生成同一份规则。') : (primary ? _('Rust 按 host 生成 CSS 并注入；异常时由 Go 生成同一份规则。') : _('网页端元素隐藏，按 host 生成 CSS，限制通用选择器体积。')))
			]),
		E('tr', {}, [
			E('td', {}, [
				E('div', { class: 'nsz-engine-name' }, [
					E('strong', {}, _('语义过滤引擎')),
					E('span', {}, semLabel)
				])
			]),
			E('td', {}, [ semState ]),
			E('td', {}, [
				E('div', { class: 'nsz-engine-metrics' }, semText),
				E('div', { class: 'nsz-engine-detail' }, semDetail),
				E('div', { class: 'nsz-fb', style: 'margin-top:6px;display:flex;gap:6px;align-items:center' }, [
					E('input', {
						class: 'nsz-fb-input cbi-input-text', type: 'text',
						placeholder: _('域名或 URL，例如 v1-ad.qznovelvod.com'),
						style: 'min-width:220px'
					}),
					E('button', {
						class: 'btn cbi-button cbi-button-negative',
						click: function(ev) { submitSemanticFeedback(ev, 'fp'); }
					}, _('误杀')),
					E('button', {
						class: 'btn cbi-button cbi-button-apply',
						click: function(ev) { submitSemanticFeedback(ev, 'miss'); }
					}, _('漏杀'))
				])
			]),
			E('td', { class: 'nsz-engine-detail' }, goEdge ? _('Go 边缘把 JSON 响应与首屏内联数据（__NEXT_DATA__/__INITIAL_STATE__ 等）分发给 Rust 做内容层评分删除，本地模型参与打分；Rust 不可用时 Go 内置语义兜底。') : (primary ? _('Rust 先做 JSON 与首屏内联数据的内容层评分删除，本地模型参与打分；Rust 不可用时 Go 第二引擎兜底。') : _('响应 JSON 与 HTML 内联 JSON 的内容层删除，按站点白名单、评分阈值与留出集指标工作。')))
		]),
		E('tr', {}, [
			E('td', {}, [
				E('div', { class: 'nsz-engine-name' }, [
					E('strong', {}, _('页面端反拦截 / 行为引擎')),
					E('span', {}, pgOn ? (pg.anti_enabled ? _('反拦截 ') : '') + (pg.behavior_enabled ? _('行为观察') : '') : _('未启用'))
				])
			]),
			E('td', {}, [ pgState ]),
			E('td', {}, [
				E('div', { class: 'nsz-engine-metrics' }, pgText),
				E('div', { class: 'nsz-engine-detail' }, pgDetail)
			]),
			E('td', { class: 'nsz-engine-detail' }, _('统一页面代理只上报检测结果，不删除 DOM；反拦截默认 shadow，surrogate 只在 enforce 且命中明确 loader 时生效。'))
		]),
		E('tr', {}, [
			E('td', {}, [
				E('div', { class: 'nsz-engine-name' }, [
					E('strong', {}, _('潜在特征影子模型')),
					E('span', {}, latentOn ? _('AdVersa 类 · 只观察') : _('未启用'))
				])
			]),
			E('td', {}, [ latentState ]),
			E('td', {}, [
				E('div', { class: 'nsz-engine-metrics' }, latentText),
				E('div', { class: 'nsz-engine-detail' }, latentDetail)
			]),
			E('td', { class: 'nsz-engine-detail' }, _('URL 字符 n-gram、脚本结构 token 与 HTML 结构桶的哈希线性模型；当前不参与 URL/DFI 决策，只把高分歧页面交给语义/DFI 复核。'))
		]),
		E('tr', {}, [
			E('td', {}, [
				E('div', { class: 'nsz-engine-name' }, [
					E('strong', {}, _('DFI 流量分类引擎')),
					E('span', {}, dfiLabel)
				])
			]),
			E('td', {}, [
				dfiState,
				E('div', { class: 'nsz-engine-actions' }, [
					miniBtn(dfCfg === 'auto' ? _('切到影子') : _('切到自动'), 'dfi_mode',
						dfCfg === 'auto' ? 'shadow' : 'auto',
						dfCfg === 'auto' ? _('手动退回影子，停止自动晋级') : _('影子学习，holdout 达标后自动拦截'))
				])
			]),
			E('td', {}, [
				E('div', { class: 'nsz-engine-metrics' }, dfiText),
				E('div', { class: 'nsz-engine-detail' }, dfiDetail)
			]),
			E('td', { class: 'nsz-engine-detail' }, dfiNote)
		]),
		E('tr', {}, [
			E('td', {}, [
				E('div', { class: 'nsz-engine-name' }, [
					E('strong', {}, _('Rust 引擎（sidecar）')),
					E('span', {}, rustLabel)
				])
			]),
			E('td', {}, [ rustState ]),
			E('td', {}, [
				E('div', { class: 'nsz-engine-metrics' }, rustText),
				E('div', { class: 'nsz-engine-detail' }, rustDetail)
			]),
			E('td', { class: 'nsz-engine-detail' }, rustNote)
		])
	];
}

function htmlRow(s) {
	var htmlOn = s.html_clean_enabled !== false;
	var htmlShadow = !!s.html_clean_shadow || !!s.html_rust_shadow;
	var htmlRunning = s.html_clean_running;
	// 现在的 HTML 净化由 Rust 引擎（netsanitizer-engine）内联执行，不再有独立的 netsanitizer-html
	// 进程；只看 html_clean_running 会把“正常工作”显示成“未启动”。
	var htmlInline = !htmlRunning && (s.html_rust_attempt || 0) > 0 && (s.html_rust_ok || 0) > 0;
	// 独立 netsanitizer-html 侧车已下线：DOM 净化由规则引擎的 HTMLFilter/DOMClean 完成，
	// 这时既不是“未启动”也不是“未启用”。
	var htmlBuiltin = !htmlRunning && !htmlInline && !!s.html_sidecar_absent;
	// 侧车下线后，真正干活的是规则引擎（HTMLFilter/DOMClean）：指标必须读
	// html_rules_*，否则永远显示“尝试 0 页”，看着像净化没生效。
	var hrPages = htmlBuiltin ? (s.html_rules_pages || 0) : (s.html_rust_attempt || 0);
	var hrRemoved = htmlBuiltin ? (s.html_rules_removed || 0) : (s.html_rust_removed || 0);
	var hrSeen = htmlBuiltin ? (s.html_rules_seen || 0) : (s.html_rust_attempt || 0);
	var htmlState = !htmlOn ? _('未启用')
		: (s.html_rust_circuit_open ? _('熔断降级')
		: (htmlBuiltin ? _('内置运行')
		: (!htmlRunning && !htmlInline ? _('未启动')
		: (htmlShadow ? _('影子') : (htmlInline ? _('内联运行') : _('运行中'))))));
	var htmlPid = (s.html_clean_pid || 0) > 0 ? (' · PID ' + s.html_clean_pid) : '';
	// 跳过原因是“删除 0”的主要来源：hydration 站不能改 DOM、非 UTF-8 页面不能
	// parse。没有这行时，“扫描 N 页 · 删除 0 节点”看起来像引擎失效。
	var htmlSkip = '';
	if (s.html_rules_skip_hydration || s.html_rules_skip_encoding || s.html_rules_skip_empty || s.html_rules_skip_overwide) {
		htmlSkip = _(' · 跳过保护站 ') + fmt(s.html_rules_skip_hydration || 0)
			+ _(' 页 / 非 UTF-8 ') + fmt(s.html_rules_skip_encoding || 0)
			+ _(' 页 / 空体 ') + fmt(s.html_rules_skip_empty || 0) + _(' 页')
			+ ((s.html_rules_skip_overwide || 0) > 0 ? (_(' / 超宽 ') + fmt(s.html_rules_skip_overwide || 0) + _(' 页')) : '');
	}
	// 过宽闸回滚：单页删除超阈值时按来源回滚（只丢最宽的那一个），
	// 这里把回滚次数和最近站点带出来，便于判断“删除 0”是没命中还是被回滚。
	if ((s.html_rules_overwide_rollback || 0) > 0) {
		var owTop = '';
		try {
			var oh = s.html_rules_overwide_top || {};
			var keys = Object.keys(oh);
			if (keys.length) {
				owTop = _(' · 最近 ') + keys.slice(0, 3).map(function (k) {
					return k + '(' + oh[k] + ')';
				}).join(', ');
			}
		} catch (e) { owTop = ''; }
		htmlSkip += _(' · 过宽回滚 ') + fmt(s.html_rules_overwide_rollback || 0) + _(' 次') + owTop;
	}
	// 删除优先、删不掉转 CSS 隐藏：内容过重的广告容器（删了会带走正文）
	// 由侧车回传选择器、由代理注入 display:none，这两列让“隐藏”也算进净化成绩。
	var hrHide = s.html_rust_hide || 0;
	var hrHideCSS = s.html_rust_hide_css || 0;
	var htmlHideText = hrHide > 0
		? (_(' · 转 CSS 隐藏 ') + fmt(hrHide) + _(' 容器') + (hrHideCSS > 0 ? (_('（') + fmt(hrHideCSS) + _(' 页）')) : ''))
		: '';
	// hrSeen 现在只统计“真的解析过正文”的页面（空体/保护站/非 UTF-8 已提前返回）。
	// 删除 0 且确实扫过页面时，补一句原因，避免被读成引擎失效。
	// 删除 0 且确实扫过页面时补一句原因，避免被读成引擎失效。这里要区分两种
	// “0 删除”：①进了净化但页面真没有服务端广告节点；②整页被跳过（SSR 水合
	// 保护 / 非 UTF-8 / 空体）。B站、知乎这类水合站永远走第②种，写成“无广告
	// 节点”会让人以为引擎坏了，所以优先报跳过。
	var htmlSkipTotal = (s.html_rules_skip_hydration || 0) + (s.html_rules_skip_encoding || 0)
		+ (s.html_rules_skip_empty || 0) + (s.html_rules_skip_overwide || 0);
	var htmlNote = (hrSeen > 0 && hrRemoved === 0 && hrHide === 0)
		? (htmlSkipTotal > 0 ? _(' · 未改 DOM：页面按保护规则跳过') : _(' · 页面无服务端广告节点'))
		: '';
	// 净化引擎的删除数是「本次运行」的实时计数，服务重启即归零；
	// 语义引擎那行的删除是近 N 天累计。两行口径不同，这里显式说明，
	// 免得被读成"删除都记到语义引擎、净化引擎没动"。
	if (hrRemoved === 0) htmlNote += _('（净化删除数随服务重启归零）');
	// 参与度口径：候选页 = 真正进入净化分支的 HTML 页；通用模式 = 该站没有
	// 选择器规则、由侧车按广告词根 + 结构证据识别。没有这两列时，
	// “扫描少 / 删除 0”分不清是没进分支还是规则没命中。
	var htmlCand = s.html_clean_candidates || 0;
	var htmlGeneric = s.html_rust_generic || 0;
	var htmlCover = htmlCand > 0
		? (_(' · 进入净化 ') + fmt(htmlCand) + _(' 页 · 通用模式 ') + fmt(htmlGeneric) + _(' 页'))
		: '';
	return E('tr', {}, [
		E('td', {}, [
			E('div', { class: 'nsz-engine-name' }, [
				E('strong', {}, _('Rust HTML 净化引擎')),
				E('span', {}, htmlState)
			])
		]),
		E('td', {}, [
			E('span', { class: 'nsz-pill' + (hrSeen ? ' on' : '') }, [
				E('span', { class: 'dot' }),
				htmlOn ? (s.html_rust_circuit_open ? _('熔断') : (htmlBuiltin ? _('内置') : (!htmlRunning && !htmlInline ? _('未启动') : (htmlShadow ? _('影子') : _('强制'))))) : _('关闭')
			])
		]),
		E('td', {}, [
			E('div', { class: 'nsz-engine-metrics' }, _('本次运行：已扫描 ') + fmt(hrSeen) + _(' 页 · 删除 ') + fmt(hrRemoved) + _(' 节点') + htmlHideText + htmlNote),
			E('div', { class: 'nsz-engine-detail' }, (htmlBuiltin ? _('独立 sidecar 未部署 · 由规则引擎完成 DOM 净化') : (htmlInline ? _('由 Rust 引擎内联执行 · 无独立进程') : (htmlRunning ? _('进程运行中') + htmlPid : _('进程未运行')))) + _(' · 已扫描 HTML ') + fmt(hrSeen) + _(' 页 · 成功 ') + fmt(htmlBuiltin ? hrPages : (s.html_rust_ok || 0)) + _(' 页 · 回退 ') + fmt(s.html_rust_fallback || 0) + _(' 次 · 熔断跳过 ') + fmt(s.html_rust_skipped || 0) + htmlCover + htmlSkip)
		]),
		E('td', { class: 'nsz-engine-detail' }, _('Go 边缘缓冲 HTML 后交给 Rust 引擎（sidecar 或内联）单遍删除节点/脚本/iframe；无站点选择器时按广告词根 + 结构证据走通用模式，复杂选择器继续注入 CSS，$$ 规则由 Go 全量 DOM 兜底。'))
	]);
}

function securityRows(s) {
	var ips = s.ips || {};
	var yara = s.yara || {};

	var ipsState, ipsLabel, ipsText, ipsDetail;
	if (ips.enabled === false) {
		ipsState = stateTag(_('未启用'), 'off');
		ipsLabel = _('IPS 入侵防御 · 未启用');
		ipsText = '—';
		ipsDetail = _('设置中已关闭 IPS 引擎');
	} else if (!ips.running) {
		ipsState = stateTag(_('未运行'), 'error');
		ipsLabel = _('IPS 入侵防御 · 进程异常');
		ipsText = '—';
		ipsDetail = _('找不到 netsanitizer-ips 进程，查看 /var/log/netsanitizer-ips.log');
	} else {
		ipsState = stateTag(ips.mode === 'enforce' ? _('拦截生效') : _('影子观察'),
			ips.mode === 'enforce' ? 'on' : 'shadow');
		ipsLabel = (ips.mode === 'enforce' ? _('IPS · 封禁') : _('IPS · 只记录')) +
			(ips.mode === 'enforce' && ips.nft_ready === false ? _(' · nft 未就绪') : _(''));
		ipsText = fmt(ips.lists || 0) + _(' 条原始 / ') + fmt(ips.nft_elements || 0) + _(' 条生效') +
			_(' · 封禁 ') + fmt(ips.bans || 0) +
			_(' · 影子 ') + fmt(ips.shadow_bans || 0) +
			_(' · 触发 ') + fmt(ips.triggers || 0);
		var top = (ips.top && ips.top[0]) || null;
		ipsDetail = _('模式 ') + (ips.mode || 'shadow') +
			_(' · 新连接 ') + fmt(ips.events || 0) +
			_(' · 命中已封禁 ') + fmt(ips.blocked_hits || 0) +
			_(' · conntrack ') + (ips.conntrack !== false ? _('开启') : _('关闭')) +
			_(' · 影子名单 ') + fmt(ips.shadow_lists || 0) +
			_(' · 连接/SYN/端口 ') + fmt(ips.conn_rate || 0) + '/' + fmt(ips.syn_rate || 0) + '/' + fmt(ips.port_scan || 0) +
			_(' · feed/影子feed ') + fmt(ips.feed_match || 0) + '/' + fmt(ips.shadow_feed_match || 0) +
			_(' · 基线/白名单 ') + fmt(ips.baseline_triggers || 0) + '/' + fmt(ips.allow_hit || 0) +
			_(' · 升级封禁 ') + fmt(ips.escalated || 0) +
			(top ? _(' · 重点 ') + top.ip + _('(') + (top.reason || '') + ')' : '');
	}
	var ipsNote = _('公开/影子 IP 黑名单 + 连接频率、SYN 速率、端口扫描、客户端基线与白名单分层；重复 offender 自动升级；shadow 只记录，enforce 写 nft。');

	var yaraState, yaraLabel, yaraText, yaraDetail;
	if (yara.enabled === false) {
		yaraState = stateTag(_('未启用'), 'off');
		yaraLabel = _('YARA-X 内容扫描 · 未启用');
		yaraText = '—';
		yaraDetail = _('设置中已关闭 YARA-X 引擎');
	} else if (!yara.running) {
		yaraState = stateTag(_('未运行'), 'error');
		yaraLabel = _('YARA-X 内容扫描 · 进程异常');
		yaraText = '—';
		yaraDetail = _('找不到 netsanitizer-yara 进程，查看 /var/log/netsanitizer-yara.log');
	} else {
		yaraState = stateTag(yara.mode === 'enforce' ? _('拦截生效') : _('影子观察'),
			yara.mode === 'enforce' ? 'on' : 'shadow');
		yaraLabel = (yara.mode === 'enforce' ? _('YARA-X · 拦截') : _('YARA-X · 只记录')) +
			((yara.compile_errors || 0) > 0 ? _(' · 编译错误') : '');
		yaraText = fmt(yara.scans || 0) + _(' 次扫描 / ') + fmt(yara.hits || 0) + _(' 命中 / ')
			+ fmt(yara.blocked || 0) + _(' 阻断');
		var rh = yara.rule_hits || {};
		var topRule = Object.keys(rh).sort(function(a, b) { return (rh[b] || 0) - (rh[a] || 0); })[0];
		yaraDetail = _('规则 ') + fmt(yara.rules || 0) + _(' 条 · 文件 ') + fmt(yara.rule_files || 0) + _(' 个')
			+ _(' · 上限 ') + fmt(yara.max_kb || 0) + _('KB') + _(' · 超时 ') + fmt(yara.timeout_ms || 0) + 'ms'
			+ _(' · 热重载 ') + fmt(yara.reloads || 0)
			+ (yara.reload_errors ? _(' · 重载失败 ') + fmt(yara.reload_errors) : '')
			+ _(' · 范围拒绝 ') + fmt(yara.scope_denied || 0)
			+ _(' · 归档 ') + fmt(yara.archive_scans || 0) + _(' 次 / ') + fmt(yara.archive_entries || 0) + _(' 条目')
			+ _(' · 跳过 ') + fmt(yara.skipped || 0)
			+ _(' · 错误 ') + fmt(yara.errors || 0)
			+ (topRule ? _(' · 规则命中 ') + topRule + '(' + fmt(rh[topRule] || 0) + ')' : '');
	}
	var yaraNote = _('对可解密响应体做规则扫描；JSON 可按 scope 定向，JS 轻量反混淆，Office/APK 解包关键条目再扫。alert 只作为证据，block/ban_ip 才改变阻断。');

	return [
		E('tr', {}, [
			E('td', {}, [
				E('div', { class: 'nsz-engine-name' }, [
					E('strong', {}, _('IPS 入侵防御引擎')),
					E('span', {}, ipsLabel)
				])
			]),
			E('td', {}, [ ipsState ]),
			E('td', {}, [
				E('div', { class: 'nsz-engine-metrics' }, ipsText),
				E('div', { class: 'nsz-engine-detail' }, ipsDetail)
			]),
			E('td', { class: 'nsz-engine-detail' }, ipsNote)
		]),
		E('tr', {}, [
			E('td', {}, [
				E('div', { class: 'nsz-engine-name' }, [
					E('strong', {}, _('YARA-X 内容扫描引擎')),
					E('span', {}, yaraLabel)
				])
			]),
			E('td', {}, [ yaraState ]),
			E('td', {}, [
				E('div', { class: 'nsz-engine-metrics' }, yaraText),
				E('div', { class: 'nsz-engine-detail' }, yaraDetail)
			]),
			E('td', { class: 'nsz-engine-detail' }, yaraNote)
		])
	];
}

function orchestratorRow(s) {
	var hs = (s && s.engine_health) || [];
	var open = 0, skip = 0, fails = 0;
	hs.forEach(function(h) {
		if (h && h.circuit_open) open++;
		if (h) {
			skip += (h.skips || 0);
			if (h.name === 'html') {
				// html 的 fails 是连续失败计数（打开熔断后会被清零），累计量用 fallback 计数
				fails += (s && s.html_rust_fallback) || 0;
			} else {
				fails += (h.fails || 0) + (h.timeouts || 0);
			}
		}
	});
	var state = open ? stateTag(_('熔断降级'), 'error') : stateTag(_('正常'), 'on');
	var budget = fmt((s && s.body_budget_ms) || 0);
	var text = _('预算 ') + budget + 'ms · ' + fmt(hs.length) + _(' 个引擎登记');
	var evBy = (s && s.engine_evidence_by_engine) || {};
	var evParts = [];
	// 证据来源不限于这五个引擎：按实际有计数的来源排序展示，避免
	// “证据 7”后面空着看不出是谁的。
	var evKeys = Object.keys(evBy).filter(function(k) { return evBy[k] > 0; })
		.sort(function(a, b) { return evBy[b] - evBy[a]; }).slice(0, 4);
	evKeys.forEach(function(k) { evParts.push(k + ' ' + fmt(evBy[k])); });
	var p95 = 0, samples = 0;
	hs.forEach(function(h) {
		if (!h) return;
		samples += (h.samples || 0);
		if ((h.p95_latency_ms || 0) > p95) p95 = h.p95_latency_ms;
	});
	text += ' · ' + _('样本 ') + fmt(samples);
	var detail = _('熔断 ') + fmt(open) + _(' · 跳过 ') + fmt(skip) + _(' · 失败/超时 ') + fmt(fails) + _(' · 证据 ') + fmt((s && s.engine_evidence) || 0);
	if (evParts.length) detail += ' (' + evParts.join(' / ') + ')';
	if (p95) detail += _(' · p95 ') + fmt(p95) + 'ms (' + fmt(samples) + _(' 样本') + ')';
	return E('tr', {}, [
		E('td', {}, [
			E('div', { class: 'nsz-engine-name' }, [
				E('strong', {}, _('引擎调度器')),
				E('span', {}, _('统一预算 · 非阻塞抢占 · 熔断'))
			])
		]),
		E('td', {}, [ state ]),
		E('td', {}, [
			E('div', { class: 'nsz-engine-metrics' }, text),
			E('div', { class: 'nsz-engine-detail' }, detail)
		]),
		E('td', { class: 'nsz-engine-detail' }, _('响应体共享一个总预算；YARA 忙时进入单飞后台补扫队列，不阻塞响应；Rust/YARA 连续失败进入熔断；DFI/IPS 异步不占请求预算。'))
	]);
}

function policyRow(s) {
	var p = (s && s.policy_store) || {};
	var total = p.total || 0, confirmed = p.confirmed || 0, ready = p.ready || 0;
	var state = ready ? stateTag(_('待复核'), 'shadow') : (total ? stateTag(_('观察中'), 'on') : stateTag(_('无候选'), 'off'));
	var text = _('候选 ') + fmt(total) + _(' · 已确认 ') + fmt(confirmed) + _(' · 可复核 ') + fmt(ready);
	if (p.multi_source) text += _(' · 多来源 ') + fmt(p.multi_source);
	var detail = _('已晋级 ') + fmt(p.promoted || 0) + _(' · 已拒绝 ') + fmt(p.rejected || 0) + _(' · 仅存候选，不自动写 rules.d');
	return E('tr', {}, [
		E('td', {}, [
			E('div', { class: 'nsz-engine-name' }, [
				E('strong', {}, _('策略候选')),
				E('span', {}, _('DFI / YARA / IPS 多来源归集 · 人工复核'))
			])
		]),
		E('td', {}, [ state ]),
		E('td', {}, [ E('div', { class: 'nsz-engine-metrics' }, text), E('div', { class: 'nsz-engine-detail' }, detail) ]),
		E('td', { class: 'nsz-engine-detail' }, _('候选只做记录；确认后需用 netsanitizer-policy promote 导出，避免自动误封。'))
	]);
}

function engineTree(s, expanded) {
	var rows = engineRows(s);
	var groups = [
		{
			key: 'main',
			title: _('主引擎'),
			desc: _('Rust 主引擎与 Go 动作委派'),
			rows: [ rows[10], rows[2], orchestratorRow(s), policyRow(s) ]
		},
		{
			key: 'filter',
			title: _('广告过滤引擎'),
			desc: _('DNS / 规则 / 内容 / 流量分类'),
			rows: [ rows[0], rows[1], rows[3], rows[4], rows[5], rows[6], htmlRow(s), rows[7], rows[8], rows[9] ]
		},
		{
			key: 'security',
			title: _('安全引擎'),
			desc: _('IPS 黑名单与 YARA-X 内容扫描'),
			rows: securityRows(s)
		}
	];

	return E('div', { class: 'nsz-tree' }, groups.map(function(g) {
		if (!g.rows || !g.rows.length)
			return '';
		var attrs = {
			class: 'nsz-tree-group nsz-group-' + g.key,
			toggle: function(ev) { expanded[g.key] = ev.target.open; }
		};
		if (expanded[g.key])
			attrs.open = 'open';
		return E('details', attrs, [
			E('summary', {}, [
				E('span', { class: 'nsz-tree-caret' }, '▶'),
				E('span', { class: 'nsz-tree-title' }, g.title),
				E('span', { class: 'nsz-tree-count' }, fmt(g.rows.length) + _(' 个引擎')),
				E('span', { class: 'nsz-tree-desc' }, g.desc)
			]),
			E('div', { class: 'nsz-tree-body' },
				E('table', { class: 'nsz-table nsz-engine-table' }, [
					E('thead', {}, [
						E('tr', {}, [
							E('th', {}, _('引擎')),
							E('th', {}, _('状态')),
							E('th', {}, _('关键指标')),
							E('th', {}, _('说明'))
						])
					]),
					E('tbody', {}, g.rows)
				])
			)
		]);
	}));
}

function crossBody(s) {
	var c = s.cross || {};
	var ips = s.ips || {};
	var yara = s.yara || {};
	if (!c.enabled)
		return E('div', { class: 'nsz-card-hint' }, _('交叉验证账本未启用；在基本设置中打开“多引擎交叉验证”后重启服务。'));

	var pairs = Object.keys(c.pairs || {}).sort(function(a, b) {
		return (c.pairs[b] || 0) - (c.pairs[a] || 0);
	}).slice(0, 6).map(function(k) {
		return E('span', { class: 'label' }, k + ' ×' + fmt(c.pairs[k] || 0));
	});
	var recent = (c.recent || []).slice(0, 6).map(function(x) {
		return E('div', { class: 'nsz-engine-detail' },
			(x.time || '') + ' ' + (x.host || '—') + ' · ' + (x.engine || '') + '/' + (x.verdict || '')
			+ (x.rule ? ' · ' + x.rule : '') + (x.detail ? ' · ' + x.detail : ''));
	});

	return E('div', {}, [
		E('div', { class: 'nsz-grid' }, [
			linkKpi(_('DNS 前置'), fmt(c.dns_blocks || 0), _('DNS 直接 NXDOMAIN'), 'accent-blue'),
			linkKpi(_('同请求多引擎'), fmt(c.multi_engine || 0), _('≥2 个引擎参与，不代表结论一致'), 'accent-green'),
			linkKpi(_('DFI 补漏'), fmt(c.dfi_fill || 0), _('规则放行、DFI 拦下 · 层计数 ') + fmt(c.dfi_blocks || 0), 'accent-red'),
			linkKpi(_('HLS 确认'), fmt(c.hls_confirms || 0) + ' / ' + fmt(c.hls_predicts || 0), _('删除 / 预判 · 延后 ') + fmt(c.hls_deferred || 0), 'accent-blue'),
			linkKpi(_('单引擎结论'), fmt(c.single_engine || 0), _('只有一层命中，值得补规则'), 'accent-blue'),
			linkKpi(_('语义删除'), fmt(c.semantic_drops || 0), _('JSON 内容层确认'), 'accent-green'),
			linkKpi(_('页面端补漏'), fmt(c.anti_hits || 0) + ' / ' + fmt(c.anti_fill || 0), _('反拦截命中 / URL 放行后补出'), 'accent-blue'),
			linkKpi(_('行为→DFI'), fmt(c.behavior_defer || 0), _('交互后才加载 · 交 DFI 复核'), 'accent-red'),
			linkKpi(_('潜在特征差异'), fmt(c.latent_diffs || 0), _('AdVersa 类影子模型与规则不一致'), 'accent-green'),
			linkKpi(_('页面破损'), fmt(c.page_breaks || 0), _('反拦截 enforce 后回滚信号'), 'accent-red'),
			linkKpi(_('规则→DFI focus'), fmt(c.focus_events || 0), _('媒体请求进复核队列 · host ') + fmt(c.focus_hosts || 0), 'accent-blue'),
			linkKpi(_('IPS 封禁'), fmt(ips.bans || 0), _('临时封禁 · 触发 ') + fmt(ips.triggers || 0), 'accent-red'),
			linkKpi(_('YARA 内容扫描'), fmt(yara.scans || 0) + ' / ' + fmt(yara.hits || 0), _('扫描 / 命中 · 阻断 ') + fmt(yara.blocked || 0), 'accent-red'),
			linkKpi(_('关联 host'), fmt(c.agree_hosts || 0) + ' / ' + fmt(c.single_hosts || 0), _('多引擎 / 单引擎 host'), 'accent-green')
		]),
		E('div', { class: 'nsz-cross-meta' }, [
			E('div', { class: 'nsz-engine-detail' }, [
				E('strong', {}, _('账本累计：')),
				_('请求 ') + fmt(c.requests || 0) + _(' · 信号 ') + fmt(c.signals || 0)
				+ _(' · 规则阻断 ') + fmt(c.rule_blocks || 0)
				+ _(' · DFI 阻断 ') + fmt(c.dfi_blocks || 0)
				+ _(' · YARA 命中/阻断 ') + fmt(c.yara_hits || 0) + '/' + fmt(c.yara_blocks || 0)
			]),
			E('div', { class: 'nsz-engine-detail' }, [
				E('strong', {}, _('引擎对：')), pairs.length ? E('span', {}, pairs) : _('暂无')
			]),
			E('div', { class: 'nsz-engine-detail' }, [
				E('strong', {}, _('最近交叉信号：')), recent.length ? E('div', {}, recent) : _('暂无')
			])
		])
	]);
}

function linkKpi(label, value, sub, accent) {
	return E('div', { class: 'nsz-kpi' + (accent ? ' ' + accent : '') }, [
		E('div', { class: 'nsz-kpi-label' }, label),
		E('div', { class: 'nsz-kpi-value' }, value),
		E('div', { class: 'nsz-kpi-sub' }, sub)
	]);
}

function sloMs(v) {
	var n = Number(v);
	if (!isFinite(n))
		return '—';
	if (n >= 1000)
		return (n / 1000).toFixed(1) + 's';
	if (n >= 10)
		return n.toFixed(0) + 'ms';
	if (n >= 1)
		return n.toFixed(1) + 'ms';
	if (n > 0)
		return n.toFixed(3).replace(/0+$/, '').replace(/\.$/, '') + 'ms';
	return '0ms';
}

// 语义误杀/漏杀回流：写到 netsanitizerd 的反馈接口，只改样本标签与候选库，
// 不改 rules.d，也不会立刻放行/阻断站点。
function submitSemanticFeedback(ev, verdict) {
	var box = ev.currentTarget.parentNode;
	var input = box.querySelector('.nsz-fb-input');
	var raw = (input && input.value || '').trim();
	if (!raw) {
		window.alert(_('请先填写域名或 URL'));
		return;
	}
	var host = raw, path = '';
	try {
		if (/^https?:\/\//i.test(raw)) {
			var u = new URL(raw);
			host = u.hostname;
			path = u.pathname;
		} else if (raw.indexOf('/') > 0) {
			var parts = raw.split('/');
			host = parts[0];
			path = '/' + parts.slice(1).join('/');
		}
	} catch (e) {}
	ev.currentTarget.disabled = true;
	fetch('http://' + window.location.hostname + ':18080/.well-known/netsanitizer-page/feedback', {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify({ host: host, path: path, verdict: verdict, note: 'luci-overview' })
	}).then(function(r) { return r.json(); }).then(function(d) {
		ev.currentTarget.textContent = (d && d.ok) ? _('已提交') : _('提交失败');
	}).catch(function() {
		ev.currentTarget.textContent = _('提交失败');
	}).then(function() {
		setTimeout(function() { ev.currentTarget.disabled = false; }, 1500);
	});
}

function sloRows(s) {
	s = s || {};
	var re = (s && s.rust_engine) || {};
	var lat = (s && s.latency) || {};
	if (s.engine_health && s.engine_health.length) {
		var healthRows = s.engine_health.map(function(h) { return Object.assign({}, h); });
		var ipsSeen = false;
		healthRows.forEach(function(h) {
			if (h.name === 'rust') {
				if (re.match_ops) {
					h.p95_latency_ms = Number(re.match_p95_ns || 0) / 1000000;
					h.avg_latency_ms = Number(re.match_avg_ns || 0) / 1000000;
					h.samples = re.match_ops;
				}
			} else if (h.name === 'html') {
				// 现在 html 引擎由编排器直接记样本（规则引擎 DOM 净化耗时），
				// 有样本就用它自己的 p95/avg；只有完全没样本时才退回复用
				// Rust 的整页改写窗口，避免把改写耗时冒充成净化耗时。
				if (h.samples > 0) {
					h.avg_text = _('DOM 净化');
					h.state_text = _('规则引擎');
				} else if (lat.rewrite && lat.rewrite.count && (s.html_rust_attempt || 0) > 0) {
					h.p95_latency_ms = lat.rewrite.p95_ms;
					h.avg_latency_ms = lat.rewrite.avg_ms;
					h.samples = s.html_rust_attempt;
					h.avg_text = _('改写窗口');
					h.state_text = _('含 CSS 注入');
				} else {
					h.p95_latency_ms = null;
					h.avg_latency_ms = null;
					h.latency_text = '—';
					h.avg_text = _('请求内');
					h.state_text = _('暂无净化样本');
				}
			} else if (h.name === 'hls') {
				h.latency_text = '—';
				h.avg_text = _('请求内解析');
				h.state_text = Number(h.p95_latency_ms) > 0 ? _('清单解析') : _('无独立采样');
			} else if (h.name === 'semantic') {
				h.avg_text = _('页级');
				h.state_text = Number(h.p95_latency_ms) > 0 ? _('响应体语义') : _('无请求内计时');
				if (!(Number(h.p95_latency_ms) > 0))
					h.latency_text = '—';
			} else if (h.name === 'dfi') {
				var dfi = (s && s.dfi) || {};
				if (!(Number(h.p95_latency_ms) > 0))
					h.latency_text = '—';
				h.avg_text = _('单流评分');
				h.samples = dfi.flows_scored || 0;
				h.state_text = dfi.running === false ? _('未运行') : _('异步侧车');
			} else if (h.name === 'yara') {
				var ya = (s && s.yara) || {};
				if (!(Number(h.p95_latency_ms) > 0)) {
					h.p95_latency_ms = null;
					h.avg_latency_ms = null;
				}
				h.latency_text = h.p95_latency_ms != null ? null
					: (ya.scans ? (Number(ya.last_ms || 0) > 0 ? sloMs(ya.last_ms) : '<0.01ms') : '—');
				h.avg_text = _('最后扫描');
				h.samples = ya.scans || 0;
				h.state_text = ya.timeouts ? (_('超时 ') + fmt(ya.timeouts)) : _('空闲补扫');
			} else if (h.name === 'ips') {
				var ipsNow = (s && s.ips) || {};
				ipsSeen = true;
				h.p95_latency_ms = null;
				h.avg_latency_ms = null;
				h.latency_text = _('内核态');
				h.avg_text = 'nftables';
				h.samples = ipsNow.events || 0;
				h.state_text = ipsNow.bans ? (_('封禁 ') + fmt(ipsNow.bans)) : _('无封禁');
			}
		});
		if (lat.body && lat.body.count)
			healthRows.push({
				name: 'body',
				p95_latency_ms: lat.body.p95_ms,
				avg_latency_ms: lat.body.avg_ms,
				samples: lat.body.count
			});
		if (s.ips && !ipsSeen)
			healthRows.push({
				name: 'ips',
				latency_text: _('内核态'),
				avg_text: 'nftables',
				samples: s.ips.events || 0,
				state_text: s.ips.bans ? (_('封禁 ') + fmt(s.ips.bans)) : _('无封禁')
			});
		return healthRows;
	}
	var rows = [];
	if (re.match_p95_ns != null || re.match_ops) {
		rows.push({
			name: 'rust',
			p95_latency_ms: Number(re.match_p95_ns || 0) / 1000000,
			avg_latency_ms: Number(re.match_avg_ns || 0) / 1000000,
			samples: re.match_ops || 0,
			fails: re.errors || 0,
			circuit_open: !!s.rust_circuit_open
		});
	}
	if (lat.body) {
		rows.push({
			name: 'body',
			p95_latency_ms: lat.body.p95_ms,
			avg_latency_ms: lat.body.avg_ms,
			samples: lat.body.count || 0
		});
	}
	if (lat.rewrite) {
		rows.push({
			name: 'rewrite',
			p95_latency_ms: lat.rewrite.p95_ms,
			avg_latency_ms: lat.rewrite.avg_ms,
			samples: lat.rewrite.count || 0
		});
	}
	rows.push({
		name: 'hls',
		latency_text: '—',
		avg_text: _('请求内解析'),
		samples: s.hls_manifests || 0,
		state_text: _('无独立采样')
	});
	rows.push({
		name: 'semantic',
		latency_text: '—',
		avg_text: _('页级'),
		samples: s.semantic_pages || 0,
		state_text: _('无请求内计时')
	});
	var dfi = (s && s.dfi) || {};
	rows.push({
		name: 'dfi',
		latency_text: _('异步'),
		avg_text: _('侧车'),
		samples: dfi.flows_scored || 0,
		state_text: dfi.running === false ? _('未运行') : _('异步侧车')
	});
	var ya = (s && s.yara) || {};
	var yaraLast = ya.scans ? (Number(ya.last_ms || 0) > 0 ? sloMs(ya.last_ms) : '<1ms') : '—';
	rows.push({
		name: 'yara',
		latency_text: yaraLast,
		avg_text: _('最后扫描'),
		samples: ya.scans || 0,
		state_text: ya.timeouts ? (_('超时 ') + fmt(ya.timeouts)) : _('空闲补扫')
	});
	var ips = (s && s.ips) || {};
	rows.push({
		name: 'ips',
		latency_text: _('内核态'),
		avg_text: _('nftables'),
		samples: ips.events || 0,
		state_text: ips.bans ? (_('封禁 ') + fmt(ips.bans)) : _('无封禁')
	});
	return rows;
}

function sloBody(s) {
	var hs = sloRows(s);
	var budget = (s && s.body_budget_ms) || 600;
	var maxP95 = 0;
	hs.forEach(function(h) {
		var v = Number(h.p95_latency_ms);
		if (h.p95_latency_ms != null && isFinite(v) && v > maxP95)
			maxP95 = v;
	});
	var logMax = Math.log10(1 + maxP95);
	var names = {
		rust: _('Rust 匹配'), html: _('HTML 净化'), body: _('响应体扫描'), rewrite: _('HTML 改写'),
		hls: _('HLS 清单'), semantic: _('语义过滤'), dfi: _('DFI 流量'),
		yara: _('YARA-X'), ips: _('IPS 安全'),
		pageguard: _('页面守卫'), latent: _('潜在特征'), media: _('媒体旁路'),
		c2: _('C2 外联'), dns: _('DNS 安全')
	};
	if (!hs.length)
		return E('div', { class: 'nsz-trace-empty' }, _('还没有引擎健康样本。'));
	return E('div', {}, [
		E('div', { class: 'nsz-slo' }, hs.map(function(h) {
			var has = h.p95_latency_ms != null && isFinite(Number(h.p95_latency_ms)) && Number(h.p95_latency_ms) > 0;
			// 有真实样本但 p95 落在亚毫秒（直方图取整为 0）时，不当作“没数据”，
			// 用小条 + “<0.01ms” 表示引擎在跑，避免图表看起来停住。
			var subMs = !has && h.p95_latency_ms != null && Number(h.p95_latency_ms) === 0 &&
				Number(h.samples || 0) > 0 && h.avg_latency_ms != null && Number(h.avg_latency_ms) > 0;
			var p95 = has ? Number(h.p95_latency_ms) : 0;
			var absRatio = budget ? p95 * 100 / budget : 0;
			var ratio = has && logMax > 0 ? Math.min(100, Math.log10(1 + p95) * 100 / logMax) : (subMs ? 3 : 0);
			var cls = absRatio >= 80 ? ' bad' : (absRatio >= 45 ? ' warm' : '');
			var bad = h.circuit_open || (h.fails || 0) + (h.timeouts || 0) > 0;
			var num = has ? sloMs(p95) : (subMs ? '<0.01ms' : (h.latency_text && h.latency_text !== '0ms' ? h.latency_text : '—'));
			var avg = h.avg_text || (h.avg_latency_ms != null ? _('均值 ') + sloMs(h.avg_latency_ms) : _('均值 —'));
			var state = h.state_text || (h.circuit_open ? _('熔断') : (bad ? _('有错误') : _('正常')));
			return E('div', { class: 'nsz-slo-row' }, [
				E('div', { class: 'nsz-slo-name' }, names[h.name] || h.name || '—'),
				E('div', {
					class: 'nsz-slo-track',
					style: (has || subMs) ? '' : 'background:repeating-linear-gradient(90deg,#e3e8f1 0 5px,transparent 5px 11px);opacity:.9'
				}, (has || subMs) ? E('div', {
					class: 'nsz-slo-fill' + cls,
					style: 'width:' + Math.max(2, ratio).toFixed(1) + '%'
				}) : ''),
				E('div', { class: 'nsz-slo-num' }, num),
				E('div', { class: 'nsz-slo-sub' }, avg),
				E('div', { class: 'nsz-slo-sub' }, state + ' · ' + fmt(h.samples || 0))
			]);
		})),
		E('div', { class: 'nsz-card-hint', style: 'padding:0 18px 14px;text-align:left;max-width:none' },
			_('Rust/语义/HTML/响应体为请求内 p95，YARA/DFI 为异步计时段，取最近 64 次真实调用（含亚毫秒）；IPS 为内核态 nftables 不计时。没有样本时显示“—”和虚线轨道。条长为相对本期最大 p95 的对数刻度。') + aggNote(s))
	]);
}

/* 页头副标题上的实例说明：只有真的在跑多进程（后端给了合并结果）时才追加，
   Go 单引擎或未聚合时保持原样。 */
function instNote(s) {
	var lat = (s && s.latency) || {};
	var merged = Number(lat.merged_instances || 0);
	var inst = Number(s && s.instances || 0) || merged;
	if (merged <= 1 && !lat.partial)
		return '';
	var txt = _(' · 多实例：') + merged + '/' + (inst || merged) + _(' 实例已聚合');
	if (lat.partial)
		txt += _('（部分实例未覆盖）');
	return txt;
}
function aggNote(s) {
	var lat = (s && s.latency) || {};
	var merged = Number(lat.merged_instances || 0);
	var inst = Number(s && s.instances || 0) || merged;
	if (merged <= 1 && !lat.partial)
		return '';
	var txt = _(' 当前延迟为 ') + merged + '/' + (inst || merged) + _(' 个边缘实例合并样本后重算');
	if (lat.partial)
		txt += _('（部分实例掉线或明细过期，已合并的部分仍然有效）');
	return txt;
}

function kpi(id, label, sub, accent, hero) {	return E('div', { class: 'nsz-kpi' + (accent ? ' ' + accent : '') + (hero ? ' nsz-kpi-hero' : '') }, [
		E('div', { class: 'nsz-kpi-label' }, label),
		E('div', { class: 'nsz-kpi-value', id: 'kpi-' + id }, '—'),
		sub ? E('div', { class: 'nsz-kpi-sub', id: 'kpi-sub-' + id }, sub) : ''
	]);
}

function dlItem(id, label) {
	return E('div', {}, [
		E('div', { class: 'k' }, label),
		E('div', { class: 'v', id: 'dl-' + id }, '—')
	]);
}

/* 诊断用的通用块：标题 + 键值列表。
   「错误分类 / 侧车告警 / H3 / 连接复用」这些数后端早就算好了，
   以前只写在状态文档里，排查时只能 ssh 上去 jsonfilter，现在直接画出来。 */
function diagBlock(title, rows, extra) {
	var body = E('div', { class: 'nsz-dl' }, rows.map(function(r) {
		var attrs = { class: 'v' };
		if (r[2])
			attrs.style = r[2];
		return E('div', {}, [
			E('div', { class: 'k' }, r[0]),
			E('div', attrs, r[1])
		]);
	}));
	var nodes = [
		E('div', { class: 'nsz-diag-title' }, title),
		body
	];
	if (extra)
		nodes.push(E('div', { class: 'nsz-diag-extra' }, extra));
	return E('div', {}, nodes);
}

/* 侧车空转告警：后端在 status 里给 sidecar_idle_warn 数组，
   含义是「跑了 N 次但一次都没命中」——看起来在工作，实际没起作用。 */
function sidecarWarnNode(s) {
	var warns = (s && s.sidecar_idle_warn) || [];
	if (!warns.length)
		return E('div', { class: 'nsz-ok' },
			_('未发现空转侧车（YARA / HTML 净化 / DFI 均有命中或未达告警阈值）'));
	return E('div', {}, warns.map(function(w) {
		return E('div', { class: 'nsz-warn' }, '⚠ ' + w);
	}));
}

function errDiagBody(s) {
	s = s || {};
	var rows = [
		[ _('解析失败（非法请求行/头）'), fmt(s.err_parse || 0) ],
		[ _('回源失败（上游/代理/TLS）'), fmt(s.err_forward || 0) ],
		[ _('直通转发失败'), fmt(s.err_passthrough || 0) ],
		[ _('其中正常中断（客户端取消/RST）'), fmt(s.passthrough_abort || 0) ],
		[ _('80 端口非 HTTP（已直通）'), fmt(s.http_nonhttp || 0) ],
		[ _('证书固定预判：命中直通 / 新学习'), fmt(s.cert_reject_skip || 0) + ' / ' + fmt(s.cert_reject_learn || 0) ],
		[ _('错误总计（含未分类历史值）'), fmt(s.errors || 0) ]
	];
	var h3rows = [
		[ _('连接 / 请求'), fmt(s.h3_conns || 0) + ' / ' + fmt(s.h3_requests || 0) ],
		[ _('握了手但没发请求'), fmt(s.h3_no_request || 0) ],
		[ _('直通主机主动中止（回落 TCP）'), fmt(s.h3_pinned_abort || 0) ],
		[ _('上游 H3 不可用（负缓存跳过 / 失败）'), fmt(s.h3_upstream_skip || 0) + ' / ' + fmt(s.h3_upstream_fail || 0) ],
		[ _('回落 h2 成功 / 之后仍失败'), fmt(s.h3_fallbacks || 0) + ' / ' + fmt(s.h3_fallback_failed || 0) ],
		[ _('H3 真故障'), fmt(s.h3_errors || 0) ]
	];
	var poolRows = [
		[ _('上游连接复用命中'), fmt(s.upstream_pool_hit || 0) ],
		[ _('池内连接已失效被丢弃'), fmt(s.upstream_pool_stale || 0) ],
		[ _('代理成功 / TLS 后改直连'), fmt(s.upstream_proxy_ok || 0) + ' / ' + fmt(s.proxy_tls_fallback || 0) ]
	];
	// 明文 HTTP 与隧道：这两类流量不进 MITM，命中规则的能力天然不同，
	// 单独列出来才能解释“为什么某站点没被过滤/为什么 HTTP 拦截数偏低”。
	var plainRows = [
		[ _('明文 HTTP 请求（走完整过滤）'), fmt(s.plain_http || 0) ],
		[ _('80 端口非 HTTP（原样直通）'), fmt(s.http_nonhttp || 0) ],
		[ _('WebSocket 隧道 / 失败'), fmt(s.websocket_tunnels || 0) + ' / ' + fmt(s.websocket_fails || 0) ],
		[ _('明文直接放行（直通命中）'), fmt(s.passthrough || 0) ]
	];
	var blocks = [
		diagBlock(_('错误分类'), rows, null),
		diagBlock(_('侧车空转告警'), [], sidecarWarnNode(s)),
		diagBlock(_('H3 / QUIC 细节'), h3rows, null),
		diagBlock(_('上游连接复用'), poolRows, null),
		diagBlock(_('明文与隧道'), plainRows, null)
	];
	var top = (s.h3_no_request_top || []);
	if (top.length) {
		blocks.push(diagBlock(_('无请求的 H3 SNI TOP'), top.map(function(x) {
			var parts = String(x).split('×');
			return [ parts[0], parts[1] || '' ];
		}), null));
	}
	return E('div', { class: 'nsz-diag' }, blocks);
}

function parseSecurity(raw) {
	var out = { dns: {}, c2: {} };
	if (!raw)
		return out;
	[ 'dns', 'c2' ].forEach(function(k) {
		var v = raw[k];
		if (typeof v === 'string') {
			try { v = JSON.parse(v); } catch (e) { v = {}; }
		}
		out[k] = v || {};
	});
	return out;
}

function parseSecurityActions(raw) {
	var out = {};
	String(raw || '').split('\n').forEach(function(line) {
		if (!line.trim())
			return;
		var p = line.split('\t');
		if (!p[0])
			return;
		out[p[0]] = { state: p[1] || 'open', updated: p[2] || '', note: p[3] || '' };
	});
	return out;
}

function c2EventKey(x) {
	return (x.client || '-') + '|' + (x.server || '-') + '|' + (x.port || 0);
}

function c2ServerInfo(x) {
	x = x || {};
	var label = String(x.server_name || '').trim();
	if (label)
		return label;
	var parts = [];
	[ x.server_isp, x.server_region, x.server_city ].forEach(function(v) {
		v = String(v || '').trim();
		if (v && parts.indexOf(v) < 0)
			parts.push(v);
	});
	return parts.length ? parts.join(' · ') : '—';
}

function c2Meta(x, withSNI) {
	x = x || {};
	var server = c2ServerInfo(x);
	var rows = [
		E('div', { class: 'nsz-c2-meta' }, [
			E('span', { class: 'nsz-c2-meta-k' }, _('服务器')),
			E('span', {
				class: 'nsz-c2-meta-v',
				title: server + (x.server ? ' · ' + x.server : '')
			}, server)
		])
	];
	if (withSNI && x.sni) {
		rows.push(E('div', { class: 'nsz-c2-meta nsz-c2-meta-sni' }, [
			E('span', { class: 'nsz-c2-meta-k' }, _('域名')),
			E('span', { class: 'nsz-c2-meta-v', title: x.sni }, x.sni)
		]));
	}
	return E('div', { class: 'nsz-c2-meta-wrap' }, rows);
}
function c2Action(action, key, note) {
	return callSecurityAction(action, key, note || '').then(function() {
		ui.addNotification(null, E('p', {}, _('已更新 C2 告警处置')), 'info');
	}).catch(function(err) {
		ui.addNotification(null, E('p', {}, _('处置失败：') + (err || 'unknown')), 'error');
		throw err;
	});
}

function openC2Note(e) {
	var note = e.note || '';
	var input = E('textarea', {
		id: 'nsz-c2-note',
		style: 'width:100%;min-height:88px;box-sizing:border-box;border:1px solid #d8dde8;border-radius:8px;padding:8px;font-size:12.5px',
		placeholder: _('记录处置理由，最多 160 字符')
	}, note);
	ui.showModal(_('C2 告警备注 · ') + (e.server || ''), [
		E('div', {}, [
			E('p', {}, _('客户端 ') + (e.client || '—') + _(' · 服务器 ') + (e.server || '—') + (e.port ? ':' + e.port : '')),
			c2Meta(e, true),
			E('p', { class: 'cbi-map-descr' }, _('备注只保存在路由器本地，不修改 C2 侧车判定。')),
			input
		]),
		E('div', { style: 'margin-top:12px;display:flex;justify-content:flex-end;gap:8px' }, [
			E('button', { class: 'btn cbi-button', click: function(ev) { ev.preventDefault(); ui.hideModal(); } }, _('取消')),
			E('button', { class: 'btn cbi-button cbi-button-apply', click: function(ev) {
				ev.preventDefault();
				c2Action('note', e.key, input.value).then(function() { ui.hideModal(); }).catch(function() {});
			} }, _('保存备注'))
		])
	]);
}

function securityBody(sec) {
	sec = sec || {};
	var dns = sec.dns || {};
	var c2 = sec.c2 || {};
	var dnsTop = (dns.top || []).slice(0, 3).map(function(x) {
		return E('div', {}, (x.client || '—') + ' · ' + (x.host || '—') + ' · ' + fmt(x.score || 0) + ' · ' + (x.reason || ''));
	});
	var c2Acts = sec.actions || {};
	var c2Top = (c2.top || []).slice(0, 4).map(function(x) {
		var key = c2EventKey(x);
		var act = c2Acts[key] || {};
		var st = act.state || 'open';
		var label = st === 'ack' ? _('已确认') : (st === 'mute' ? _('已忽略') : _('待处理'));
		var kind = st === 'ack' ? 'on' : (st === 'mute' ? 'off' : 'shadow');
		var ban = (c2.active_bans || []).filter(function(b) { return b.server === x.server; })[0];
		var last = c2.updated_at ? new Date(c2.updated_at).toLocaleTimeString() : '—';
		function actBtn(action, text) {
			return E('button', {
				class: 'nsz-mini-btn',
				click: function(ev) {
					ev.preventDefault();
					c2Action(action, key);
				}
			}, text);
		}
		return E('div', {
			style: 'border:1px solid #e6e9f0;border-radius:8px;padding:8px 9px;background:#fbfcfe'
		}, [
			E('div', { style: 'display:flex;justify-content:space-between;gap:8px;align-items:flex-start' }, [
				E('div', { style: 'min-width:0' }, [
					E('strong', { class: 'mono', style: 'font-size:12.5px' }, x.server || '—'),
					E('span', { style: 'font-size:11.5px;color:#68738a' }, ' · ' + (x.client || '—') + (x.port ? ':' + x.port : '')),
					c2Meta(x, true)
				]),
				E('span', { style: 'font-weight:650;color:' + ((x.score || 0) >= 85 ? '#b42318' : '#8a6d1d') }, fmt(x.score || 0))
			]),
			E('div', { style: 'margin-top:3px;font-size:11.5px;color:#68738a;line-height:1.5' },
				(x.reason || _('无证据')) + _(' · 次数 ') + fmt(x.count || 0) + _(' · 最近 ') + last),
			E('div', { style: 'margin-top:6px;display:flex;gap:6px;align-items:center;flex-wrap:wrap' }, [
				stateTag(label, kind),
				st !== 'ack' ? actBtn('ack', _('确认')) : '',
				st !== 'mute' ? actBtn('mute', _('忽略')) : '',
				st !== 'open' ? actBtn('open', _('恢复')) : '',
				E('button', {
					class: 'nsz-mini-btn',
					click: function(ev) {
						ev.preventDefault();
						openC2Note({ key: key, client: x.client, server: x.server, port: x.port, sni: x.sni, note: act.note || '' });
					}
				}, _('备注')),
				ban ? E('span', { style: 'font-size:11px;color:#8a6d1d' }, _('已临时封禁 · 至 ') + (ban.until ? new Date(ban.until).toLocaleTimeString() : '—')) : ''
			]),
			act.note ? E('div', { style: 'margin-top:5px;font-size:11.5px;color:#8a6d1d' }, _('备注：') + act.note) : ''
		]);
	});
	var c2Rep = (c2.reputation || []).slice(0, 3).map(function(x) {
		return E('div', { style: 'min-width:0' }, [
			E('div', {}, (x.sni || x.server || '—') + ' · ' + fmt(x.score || 0) + ' · ' + _('事件 ') + fmt(x.events || 0)),
			c2Meta(x, false)
		]);
	});
	var c2Bans = (c2.active_bans || []).slice(0, 3).map(function(x) {
		return E('div', { style: 'min-width:0' }, [
			E('div', {}, [
				(x.sni || x.server || '—') + ' · ' + _('至 ') + (x.until ? new Date(x.until).toLocaleTimeString() : '—'),
				E('button', { class: 'nsz-mini-btn', style: 'margin-left:8px', click: function() { callSecurityUnban(x.server).then(function() { ui.addNotification(null, E('p', {}, _('已解封 ') + x.server), 'info'); }).catch(function() {}); } }, _('一键解封'))
			]),
			c2Meta(x, false)
		]);
	});
	return E('div', {}, [
		E('div', {}, [
			E('strong', {}, _('DNS 安全：')), (dns.mode || 'shadow') + _(' · 查询 ') + fmt(dns.queries || 0)
			+ _(' · 告警 ') + fmt(dns.alerts || 0) + _(' · 阻断 ') + fmt(dns.blocks || 0)
			+ _(' · 客户端 ') + fmt(dns.clients || 0)
		]),
		dnsTop.length ? E('div', { style: 'margin-top:4px' }, dnsTop) : E('div', { class: 'nsz-sec-empty' }, _('DNS 安全暂无告警')),
		E('div', { style: 'margin-top:10px' }, [
			E('strong', {}, _('C2 外联：')), _('影子') + _(' · 流 ') + fmt(c2.flows || 0)
			+ _(' · 心跳 ') + fmt(c2.beacons || 0) + _(' · 告警 ') + fmt(c2.alerts || 0)
			+ _(' · 客户端 ') + fmt(c2.clients || 0)
		]),
		c2Top.length ? E('div', { style: 'margin-top:6px' }, [
			E('div', { style: 'display:flex;flex-direction:column;gap:6px' }, c2Top)
		]) : E('div', { class: 'nsz-sec-empty' }, _('C2 外联暂无服务器级告警 · 归属库已启用，出现服务器告警后自动补全名称')),
		E('div', { class: 'nsz-card-hint', style: 'margin:5px 0 0;text-align:left;max-width:none' },
			_('服务器归属由路由器本地 ip2region 归属库补全，不访问外网；确认/忽略/备注只写入本地处置记录，不改变 C2 侧车的阈值封禁；临时封禁仍由侧车按分数与心跳自动执行。')),
			c2Rep.length ? E('div', { style: 'margin-top:6px' }, [ E('strong', {}, _('IP 信誉：')), E('div', { style: 'margin-top:2px' }, c2Rep) ]) : E('div', {}),
			c2Bans.length ? E('div', { style: 'margin-top:6px' }, [ E('strong', {}, _('C2 临时封禁：')), E('div', { style: 'margin-top:2px' }, c2Bans) ]) : E('div', {})
	]);
}

function healthBody(h) {
	h = h || {};
	var checks = h.checks || [];
	var rows = checks.map(function(x) {
		var level = x.level === 'fail' ? 'error' : (x.level === 'warn' ? 'shadow' : 'on');
		var label = x.level === 'fail' ? _('失败') : (x.level === 'warn' ? _('警告') : _('正常'));
		return E('tr', {}, [
			E('td', {}, x.name || '—'),
			E('td', {}, stateTag(label, level)),
			E('td', { class: 'mono' }, x.detail || '')
		]);
	});
	var summary = (h.ok ? _('体检通过') : _('体检异常')) +
		' · ' + fmt(h.checks_pass || 0) + '/' + fmt(h.checks_total || 0) + _(' 项通过');
	if (h.checks_warn)
		summary += ' · ' + _('警告 ') + fmt(h.checks_warn);
	if (h.checks_fail)
		summary += ' · ' + _('失败 ') + fmt(h.checks_fail);
	return E('div', {}, [
		E('div', { class: 'nsz-card-hint', style: 'margin:14px 16px 8px;text-align:left;max-width:none' },
			_('版本 ') + (h.package_version || '—') + _(' · 构建 ') + (h.build_commit || '—')),
		E('div', { style: 'font-size:12.5px;font-weight:550;margin:0 16px 12px' }, summary),
		checks.length ? E('table', { class: 'nsz-table' }, [
			E('thead', {}, E('tr', {}, [
				E('th', {}, _('检查项')),
				E('th', {}, _('状态')),
				E('th', {}, _('详情'))
			])),
			E('tbody', {}, rows)
		]) : E('div', { class: 'nsz-sec-empty' }, _('暂无体检结果'))
	]);
}

function rulesBody(a) {
	a = a || {};
	var src = a.source || {};
	var dup = a.duplicates || {};
	var cf = a.conflicts || {};
	var ex = a.expired || {};
	var lw = a.log_window || {};
	if (!src.rules)
		return E('div', { class: 'nsz-sec-empty' }, _('尚未生成规则质量报告，点击右上角“重新分析”。'));

	function box(label, value, sub, accent) {
		return E('div', { class: 'nsz-kpi' + (accent ? ' ' + accent : ''), style: 'min-height:86px;padding:12px 14px' }, [
			E('div', { class: 'nsz-kpi-label' }, label),
			E('div', { class: 'nsz-kpi-value', style: 'font-size:24px;margin-top:5px' }, value),
			E('div', { class: 'nsz-kpi-sub' }, sub)
		]);
	}

	var conflictRows = (cf.top || []).slice(0, 6).map(function(x) {
		return E('tr', {}, [
			E('td', { class: 'mono' }, x.domain || '—'),
			E('td', {}, fmt(x.block || 0)),
			E('td', {}, fmt(x.allow || 0))
		]);
	});
	var expiredRows = (ex.list || []).map(function(x) {
		return E('tr', {}, [
			E('td', { class: 'mono' }, x.file || '—'),
			E('td', {}, fmt(x.age_days || 0) + _(' 天')),
			E('td', {}, fmt(x.expires_days || 0) + _(' 天')),
			E('td', {}, fmt(x.stale_days || 0) + _(' 天'))
		]);
	});
	var coverage = Number(lw.coverage_pct || 0);
	var unsupportedNames = Object.keys(src.unsupported_modifiers || {}).sort(function(a, b) {
		return (src.unsupported_modifiers[b] || 0) - (src.unsupported_modifiers[a] || 0);
	}).slice(0, 6).join('、');
	var syntaxHint = (src.unsupported || src.pure_modifier || src.app_scoped || src.scriptlet_rules) ? E('div', {
		class: 'nsz-card-hint',
		style: 'text-align:left;max-width:none;margin:0 0 10px;white-space:normal;overflow:visible;text-overflow:clip;line-height:1.65'
	}, _('语法覆盖：未支持/降级 ') + fmt(src.unsupported || 0) + _(' 条 · 纯修饰符 ') +
		fmt(src.pure_modifier || 0) + _(' 条 · $app ') + fmt(src.app_scoped || 0) +
		_(' 条 · scriptlet ') + fmt(src.scriptlet_supported || 0) + '/' + fmt(src.scriptlet_rules || 0) +
		(unsupportedNames ? _(' · 主要项 ') + unsupportedNames : '')) : '';
	return E('div', { style: 'padding:14px 16px 16px' }, [
		E('div', { class: 'nsz-grid nsz-grid-secondary', style: 'padding:0;margin-bottom:14px' }, [
			box(_('源规则'), fmt(src.rules || 0), _('唯一 ') + fmt(src.unique || 0), 'accent-blue'),
			box(_('重复规则'), fmt(dup.groups || 0), _('冗余条目 ') + fmt(dup.entries || 0), 'accent-red'),
			box(_('全局冲突'), fmt(cf.domains || 0), cf.resolved ? (_('已治理 ') + fmt(cf.resolved)) : _('主机级阻断 / 放行并存'), 'accent-red'),
			box(_('过期订阅'), fmt(ex.files || 0), ex.files ? _('需更新规则源') : _('未发现过期头'), ex.files ? 'accent-red' : 'accent-green')
		]),
		E('div', { class: 'nsz-card-hint', style: 'text-align:left;max-width:none;margin:0 0 10px' },
			_('命中观测 ') + fmt(lw.combined_rules || 0) + _(' 条 · 覆盖率 ') +
			(coverage ? coverage.toFixed(2) + '%' : '—') + _('（仅当前日志与每日统计 top-N，不能据此判定规则无效）')),
		E('div', { class: 'nsz-card-hint', style: 'text-align:left;max-width:none;margin:0 0 10px' },
			_('全局冲突仅统计无路径、无 $domain/$app/第三方限定的主机级规则；站点级例外 ') +
			fmt(cf.scoped_domains || 0) + _(' 个已单独归类，不计入冲突。')),
		syntaxHint,
		cf.top && cf.top.length ? E('table', { class: 'nsz-table' }, [
			E('thead', {}, E('tr', {}, [
				E('th', {}, _('冲突域名')),
				E('th', {}, _('阻断规则')),
				E('th', {}, _('放行规则'))
			])),
			E('tbody', {}, conflictRows)
		]) : E('div', { class: 'nsz-sec-empty' }, _('未发现同域名阻断/放行冲突')),
		expiredRows.length ? E('div', { style: 'margin-top:14px' }, [
			E('div', { style: 'font-size:12px;font-weight:600;color:#6b7285;margin:0 0 6px' }, _('过期订阅')),
			E('table', { class: 'nsz-table' }, [
				E('thead', {}, E('tr', {}, [
					E('th', {}, _('文件')),
					E('th', {}, _('文件年龄')),
					E('th', {}, _('声明有效期')),
					E('th', {}, _('超出'))
				])),
				E('tbody', {}, expiredRows)
			])
		]) : ''
	]);
}

document.head.appendChild(E('link', { rel: 'stylesheet', href: '/luci-static/resources/netsanitizer/nav.css?v=20261219b' }));

return view.extend({
	load: function() {
		ensureCSS();
		return Promise.all([
			callStatus().catch(function() { return {}; }),
			callDfiStatus().catch(function() { return {}; }),
			callMediaStatus().catch(function() { return {}; }),
			callIpsStatus().catch(function() { return {}; }),
			callYaraStatus().catch(function() { return {}; }),
			callSecurityStatus().catch(function() { return {}; }),
			callHealth().catch(function() { return {}; }),
			callSecurityActions().catch(function() { return {}; }),
			callRulesAudit().catch(function() { return {}; }),
			callContentHits().catch(function() { return {}; }),
			fetchUiBuild()
		]).then(function(r) {
			var s = r[0] || {};
			s.dfi = (r[1] && Object.keys(r[1]).length) ? r[1] : s.dfi;
			s.media = r[2] || {};
			s.ips = r[3] || {};
			s.yara = r[4] || {};
			s.security = parseSecurity(r[5]);
			s.security.actions = parseSecurityActions((r[7] || {}).raw);
			s.health = r[6] || {};
			s.rulesaudit = r[8] || {};
			s.ui_build_server = r[10] || '';
			return mergeContentHits(s, r[9]);
		});
	},

	render: function(st) {
		ensureCSS();
		var self = this;
		self.hitFilter = self.hitFilter || 'all';
		self.expanded = self.expanded || { main: true, filter: false, security: false };
		var lastStatus = st;

		function selectHitFilter(key) {
			self.hitFilter = key;
			paint(lastStatus);
		}

		var staleBar = E('div', { class: 'nsz-stale', style: 'display:none' });
		fetchUiBuild().then(function(v) {
			if (!v || !UI_BUILD || v === UI_BUILD)
				return;
			staleBar.appendChild(E('b', {}, _('界面资源有更新')));
			staleBar.appendChild(E('span', {}, _('服务端构建 ') + v + _('，当前加载的是 ') + UI_BUILD +
				_('。请按 Ctrl+Shift+R 强制刷新（macOS 为 Cmd+Shift+R），否则看到的是浏览器缓存里的旧界面。')));
			staleBar.style.display = '';
		});

		var root = E('div', { class: 'nsz-page' }, [
			staleBar,
			E('div', { class: 'nsz-head' }, [
				E('div', {}, [
					E('div', { class: 'nsz-title' }, [
						E('img', {
							class: 'nsz-logo',
							alt: 'NetSanitizer',
							src: '/luci-static/resources/netsanitizer/logo.svg?v=20261218c',
							onerror: function(ev) { ev.target.style.display = 'none'; }
						}),
						_('NetSanitizer 概览'),
						E('span', { class: 'nsz-version', id: 'nsz-version' }, _('版本 —')),
						E('span', { class: 'nsz-pill', id: 'nsz-pill' }, [
							E('span', { class: 'dot' }),
							E('span', { id: 'nsz-pill-text' }, _('未运行'))
						])
					]),
					E('div', { class: 'nsz-sub', id: 'nsz-up' }, _('路由器级网络净化'))
				]),
				E('div', { class: 'nsz-scope' }, [
					E('span', {}, _('统计保留')),
					E('select', {
						id: 'nsz-days',
						change: ui.createHandlerFn(self, function(ev) {
							var d = parseInt(ev.target.value, 10) || 30;
							return callStatsDays(d).then(function() {
								return Promise.all([
									callStatus().catch(function() { return {}; }),
									callDfiStatus().catch(function() { return {}; }),
									callContentHits().catch(function() { return {}; })
								]);
							}).then(function(r) {
								var s = r[0] || {};
								if (r[1] && Object.keys(r[1]).length)
									s.dfi = r[1];
								mergeContentHits(s, r[2]);
								paint(s);
							}).catch(function() {});
						})
					}, [
						E('option', { value: '7' }, _('7 天')),
						E('option', { value: '14' }, _('14 天')),
						E('option', { value: '30' }, _('30 天'))
					])
				])
			]),

			E('div', { class: 'nsz-kpi-section' }, [
				E('div', { class: 'nsz-section-head' }, [
					E('div', { class: 'nsz-section-label' }, _('核心指标')),
					E('div', { class: 'nsz-section-hint' }, _('按当前统计窗口'))
				]),
				E('div', { class: 'nsz-grid nsz-grid-hero' }, [
					kpi('blocked', _('已过滤广告'), _('规则命中 + 策略阻断'), 'accent-red', true),
					kpi('rate', _('过滤占比'), _('综合拦截 / DNS 查询 + TLS 握手 + 明文请求'), 'accent-green', true),
					kpi('rules', _('规则库'), _('启用规则总数（去重后）'), 'accent-blue', true),
					kpi('total', _('已解析网址'), _('解密后进入内容管线的请求'), 'accent-blue', true)
				])
			]),

			E('div', { class: 'nsz-kpi-section' }, [
				E('div', { class: 'nsz-section-head' }, [
					E('div', { class: 'nsz-section-label' }, _('流量与安全')),
					E('div', { class: 'nsz-section-hint' }, _('连接、DNS 与安全告警'))
				]),
				E('div', { class: 'nsz-grid nsz-grid-secondary' }, [
					kpi('css', _('元素隐藏/删除'), _('已注入页面 · 命中规则条数'), 'accent-green'),
					kpi('semantic', _('语义过滤'), _('响应体内删除的广告条目'), 'accent-green'),
					kpi('decrypt', _('解密连接'), _('已终止 TLS 并检查')),
					kpi('passthrough', _('直通连接'), _('证书固定 / 金融等直通')),
					kpi('dnsq', _('DNS 查询'), _('接管后的查询总数'), 'accent-blue'),
					kpi('dnscache', _('DNS 缓存命中率'), _('缓存直接返回的查询占比'), 'accent-green'),
					kpi('dnssec', _('DNS 安全告警'), _('DGA / 隧道 / 重绑定 · 影子'), 'accent-red'),
					kpi('c2', _('C2 外联告警'), _('周期心跳 / 扇出 · 影子'), 'accent-red')
				])
			]),

			E('div', { class: 'nsz-card' }, [
				E('div', { class: 'nsz-card-head' }, [
					E('div', { class: 'nsz-card-title' }, _('引擎状态')),
					E('div', { class: 'nsz-card-hint', id: 'engine-hint' }, _('引擎链路 · 每 3 秒刷新'))
				]),
				E('div', { id: 'nsz-engines' }, engineTree(st, self.expanded))
			]),

			tabCard('diag', _('运行诊断'), _('SLO · 组件体检 · 规则质量 · 运行状态'), [
				{
					label: _('引擎 SLO'),
					body: E('div', { id: 'nsz-slo' }, sloBody(st))
				},
				{
					label: _('组件体检'),
					body: E('div', { id: 'nsz-health' }, healthBody(st.health))
				},
				{
					label: _('错误与告警'),
					body: E('div', { id: 'nsz-errs' }, errDiagBody(st))
				},
				{
					label: _('规则质量'),
					body: [
						E('div', { class: 'nsz-tab-toolbar' }, [
							E('button', {
								class: 'nsz-mini-btn',
								id: 'nsz-audit-btn',
								click: function(ev) {
									var btn = ev.currentTarget;
									btn.disabled = true;
									btn.textContent = _('分析中…');
									callRulesAuditRefresh().then(function(r) {
										if (r && r.ok === false)
											throw new Error((r && r.error) || 'audit failed');
										return callRulesAudit();
									}).then(function(a) {
										lastStatus.rulesaudit = a || {};
										paint(lastStatus);
										ui.addNotification(null, E('p', {}, _('规则质量报告已更新')), 'info');
									}).catch(function(err) {
										ui.addNotification(null, E('p', {}, _('规则分析失败：') + (err && err.message || err || 'unknown')), 'error');
									}).then(function() {
										btn.disabled = false;
										btn.textContent = _('重新分析');
									});
								}
							}, _('重新分析'))
						]),
						E('div', { id: 'nsz-rules-audit' }, rulesBody(st.rulesaudit))
					]
				},
				{
					label: _('运行状态'),
					body: [
						E('div', { class: 'nsz-dl' }, [
							dlItem('rewrites', _('内容改写')),
							dlItem('tls', _('TLS 失败')),
							dlItem('errs', _('错误分类（解析/回源/直通）')),
							dlItem('pool', _('上游连接复用 命中/失效')),
							dlItem('godelegate', _('Go 动作调用 / 失败')),
							dlItem('learned', _('学习直通域名')),
							dlItem('dnsq', _('DNS 查询（接管后）')),
							dlItem('dnscache', _('DNS 缓存命中 / 未命中')),
							dlItem('ech', _('ECH 参数剥离')),
							dlItem('h3', _('客户端 H3 / 回源 H3')),
							dlItem('cert', _('证书嗅探 命中 / 失败')),
							dlItem('watchdog', _('看门狗直通 / 上层 MITM')),
							dlItem('ws', _('WebSocket 隧道 / 失败')),
							dlItem('alpn', _('未知 ALPN 直通')),
							dlItem('ca', _('CA 指纹'))
						]),
						E('div', { class: 'nsz-card-head nsz-foot' }, [
							E('button', {
								class: 'btn cbi-button cbi-button-action',
								title: _('清空 learned.tsv：被学成整站直通的域名会重新进入解密过滤'),
								click: ui.createHandlerFn(self, function() {
									return callLearnedStatus().then(function(st) {
										var n = (st && st.count) || 0;
										if (!confirm(_('清空学习直通表（当前 ') + n + _(' 条）？清空后这些站点重新走解密过滤，边缘会重启一次。')))
											return;
										return callLearnedClear().then(function(r) {
											ui.addNotification(null, E('p', _('已清空 ') + ((r && r.cleared) || 0) + _(' 条学习直通，边缘正在重启生效')));
										});
									});
								})
							}, _('清空学习直通')),
							E('a', { class: 'btn cbi-button', href: '/netsanitizer-ca.crt' }, _('下载 CA 证书')),
							E('span', { class: 'spacer' }),
							E('button', {
								class: 'btn cbi-button cbi-button-positive',
								click: ui.createHandlerFn(self, function() { return callInit('netsanitizer', 'start'); })
							}, _('启动')),
							E('button', {
								class: 'btn cbi-button cbi-button-negative',
								click: ui.createHandlerFn(self, function() { return callInit('netsanitizer', 'stop'); })
							}, _('停止')),
							E('button', {
								class: 'btn cbi-button',
								click: ui.createHandlerFn(self, function() { return callInit('netsanitizer', 'restart'); })
							}, _('重启'))
						])
					]
				}
			]),

			E('div', { class: 'nsz-card' }, [
				E('div', { class: 'nsz-card-head' }, [
					E('div', { class: 'nsz-card-title' }, _('安全净化（P0 影子）')),
					E('div', { class: 'nsz-card-hint' }, _('DNS 隧道 / DGA / rebinding · 外联心跳 / 扇出 · IP 信誉 / TTL 封禁 · 每 3 秒刷新'))
				]),
				E('div', { id: 'nsz-security', class: 'nsz-engine-detail' }, securityBody(st.security))
			]),

			tabCard('obs', _('流量与日志'), _('协议/应用流量 · 最近拦截 · 交叉验证 · 排行'), [
				{
					label: _('流量分析'),
					body: E('div', { id: 'nsz-traffic' }, trafficBody(st.traffic))
				},
				{
					label: _('最近拦截'),
					body: [
						E('div', { id: 'nsz-hit-filters', class: 'nsz-hit-filters' },
							hitFilterNodes(st.recent || [], self.hitFilter, selectHitFilter)),
						E('div', { id: 'nsz-recent' })
					]
				},
				{
					label: _('交叉验证'),
					body: E('div', { id: 'nsz-cross' }, crossBody(st))
				},
				{
					label: _('域名排行'),
					body: E('div', { id: 'nsz-hosts', class: 'nsz-bars' })
				},
				{
					label: _('规则排行'),
					body: E('div', { id: 'nsz-rules', class: 'nsz-bars' })
				}
			]),

			E('p', { class: 'nsz-note' },
				_('提示：首次使用请先下载并信任 CA 证书；解密失败较多时，可在“解密策略”把对应域名加入直通列表。'))
		]);

		var paint = function(s) {
			s = s || {};
			lastStatus = s;
			self.sig = self.sig || {};
			var running = !!s.uptime && s.uptime.indexOf('not running') < 0;

			var pill = document.getElementById('nsz-pill');
			if (pill)
				pill.className = 'nsz-pill' + (running ? ' on' : '');
			setText('nsz-pill-text', running ? _('运行中') : _('未运行'));
			var buildVer = s.build_version;
			/* Go 侧车若未注入 ldflags，build_version 会是 dev；此时以
			   /etc/netsanitizer/version 的运行版本为准，避免概览显示“版本 dev”。 */
			if (!buildVer || buildVer === 'dev' || buildVer === 'unknown')
				buildVer = s.version;
			setText('nsz-version', (buildVer ? _('版本 ') + buildVer : _('版本 —')) + ' · UI ' + UI_BUILD);
			setText('nsz-up', _('路由器级网络净化 · 已运行 ') + (s.uptime || '—') + _(' · 统计按日累计，跨重启保留') + instNote(s));

			var win = s.window || {};
			var days = s.stats_days || win.days || 30;
			// Rust 主边缘时流量不再经过 netsanitizerd，Go 的按日统计库 s.window 会停在切换那一刻。
			// 继续读它会让"综合拦截率"用陈旧的分子配新的分母，所以改用 Rust 状态文档的
			// "本次启动累计"，口径文案一起改，避免两个口径混着看。
			var rustEdge = (s.edge === 'rust');
			if (rustEdge)
				win = {};
			var scopeTxt = rustEdge ? _('本次启动') : (_('近 ') + days + _(' 天'));

			var sel = document.getElementById('nsz-days');
			if (sel) {
				// Rust 主边缘下没有跨重启的按日库，天数下拉只对 Go 统计有意义，
				// 留着可点但无效会让人以为数字没更新，这里直接置灰并给出说明。
				if (rustEdge) {
					sel.disabled = true;
					sel.title = _('Rust 主边缘按本次启动统计，历史按日数据由 Go 统计库提供');
				} else {
					sel.disabled = false;
					sel.title = '';
					if (String(days) !== sel.value)
						sel.value = String(days);
				}
			}

			// go_engine 里的 total_urls/block 是 Go 进程自己的累计（window 段还是 30 天），
			// 并进"本次启动"的 HTTP 分子分母会把占比直接顶到 100%（现场就是这个症状）。
			// Go 的计数只做参考信息展示，不参与任何比例计算。
			var ge = s.go_engine || {};
			var goLive = (ge.total_urls != null && ge.ready !== false) ?
				{ total: ge.total_urls || 0, block: ge.block || 0 } : null;
			var goTxt = goLive ? _(' · Go 解密 ') + fmt(goLive.total) : '';
			var total = rustEdge ?
				(s.total_urls || 0) :
				(win.total_urls || s.total_urls || 0);
			setText('kpi-rules', fmt(s.rules || 0));
			setText('kpi-css', fmt(s.css_rules || 0) + (s.css_pages ? ' / ' + fmt(s.css_pages) + _(' 页') : ''));
			// 语义卡片主值 = JSON 内容删除 + 首屏块级净化的物理删除块数。
			// 只统计 JSON 会让主边缘（HTML 走 semhtml、JSON 全 skip）长期显示 0，看不出净化在干活。
			var smDrop = (s.semantic_dropped || 0) + (s.semantic_html_dropped || 0);
			setText('kpi-semantic', fmt(smDrop) + (s.semantic_pages ? ' / ' + fmt(s.semantic_pages) + _(' 次') : '') + ((s.semantic_prescreened || 0) ? _(' · 预筛拦 ') + fmt(s.semantic_prescreened) : ''));
			if (s.semantic_html_pages)
				setText('kpi-sub-semantic', _('JSON 删 ') + fmt(s.semantic_dropped || 0) + _(' · 首屏 ') + fmt(s.semantic_html_pages) + _(' 页 删 ') + fmt(s.semantic_html_dropped || 0) + _(' 块 隐 ') + fmt(s.semantic_html_hidden || 0) + _(' 块'));
			setText('kpi-total', fmt(total));
			// blocked_urls/block 包含 DNS 前置和 SNI 前置阻断，而 total_urls 只统计解密后的 HTTP 请求；
			// 只把 block 当 HTTP 分子会出现 >100%。这里同时展示：
			// 主口径 = 综合拦截 / (HTTP 请求 + SNI 连接 + DNS 查询)；
			// 副口径 = HTTP 请求拦截 / HTTP 请求。
			var dnsBlocked = win.dns_block != null ? win.dns_block : (s.dns_block || 0);
			var sniBlocked = win.sni_block != null ? win.sni_block : (s.sni_block || 0);
			// Rust 边缘顶层三个计数互斥：block=内容层/HTTP 拦截、sni_block=握手前置、dns_block=DNS 前置。
			// Go 的 block 是跨启动累计（window 段 30 天），不并入本次启动的分子。
			var httpBlocks = (s.block != null ? s.block : (s.blocked_urls || 0));
			var blockTotal = rustEdge ? (httpBlocks + sniBlocked + dnsBlocked) :
				(win.block != null ? win.block :
					(win.blocked_urls != null ? win.blocked_urls : httpBlocks));
			var httpBlocked = rustEdge ? httpBlocks : Math.max(0, blockTotal - dnsBlocked - sniBlocked);
			setText('kpi-blocked', fmt(blockTotal));
			setText('kpi-sub-blocked', scopeTxt + _('累计（含 DNS/SNI 前置阻断）') +
				(rustEdge ? _(' · 内容层 ') + fmt(httpBlocks) : (_(' · 本次启动 ') + fmt(httpBlocks) + _(' 条'))));
			if (total > 0 && httpBlocked > total)
				httpBlocked = total;
			// 分母必须用"尝试数"，不能用"被阻断数"充数：
			// 旧口径把 sni_block 同时放进分子和分母，等于给前置拦截这一层直接记 100%，
			// 再加上 Go 的跨启动 block，最终必然显示「过滤占比 100%」。
			// 新口径 = DNS 查询数 + TLS 握手尝试数（含被掐断的 + guard nft 拦下的）+ 明文请求数。
			var sniAttempts = (s.sni_total || 0) + (s.sni_blocked || 0);
			if (sniAttempts < sniBlocked) sniAttempts = sniBlocked;
			var totalAttempts = rustEdge ?
				((s.dns_queries || 0) + sniAttempts + (s.plain_http || 0)) :
				(total + sniBlocked + dnsBlocked);
			if (totalAttempts > 0 && blockTotal > totalAttempts)
				blockTotal = totalAttempts;
			setText('kpi-rate', totalAttempts ? pct(blockTotal, totalAttempts) : '—');
			setText('kpi-sub-rate', scopeTxt + _('综合拦截 DNS ') + fmt(dnsBlocked) + _(' · SNI ') + fmt(sniBlocked) +
				_(' · HTTP ') + fmt(httpBlocked) + _(' · HTTP 拦截 ') + (total ? pct(httpBlocked, total) : '—') + goTxt);
			setText('kpi-sub-total', _('解密后进入内容管线的请求') +
				(sniBlocked ? _(' · SNI 前置 ') + fmt(sniBlocked) + _(' 条') : '') +
				(s.dns_queries ? _(' · DNS 查询 ') + fmt(s.dns_queries) + _(' 次') : ''));
			setText('kpi-decrypt', fmt(s.decrypt || 0));
			setText('kpi-passthrough', fmt(s.passthrough || 0));

			var dh = s.dns_cache_hits || 0;
			var dm = s.dns_cache_misses || 0;
			var drate = s.dns_cache_hit_rate;
			if (drate == null && dh + dm)
				drate = dh * 100 / (dh + dm);
			setText('kpi-dnsq', fmt(s.dns_queries || 0));
			// dns_block 是 DNS 层总阻断，dns_only_block 只是"仅 DNS 表"命中的子集。
			// 两个数放在一起容易被当成重复统计，这里明确标注包含关系。
			var dnsOnly = s.dns_only_block || 0;
			var dnsOnlyDomains = s.dns_only_domains || 0;
			var dnsOnlyTxt = dnsOnly ?
				(_(' · 仅 DNS 表 ') + fmt(dnsOnly) + _(' 条（已含在上方 DNS 阻断内）')) :
				(dnsOnlyDomains ? (_(' · 仅 DNS 表 ') + fmt(dnsOnlyDomains) + _(' 域')) : '');
			setText('kpi-sub-dnsq', _('缓存命中 ') + fmt(dh) + _(' · 未命中 ') + fmt(dm) + dnsOnlyTxt);
			setText('kpi-dnscache', (dh + dm) ? String(Number(drate).toFixed(1)).replace('.0', '') + '%' : '—');
			setText('kpi-sub-dnscache', s.dns_cache_enabled === false ?
				_('缓存已关闭') : _('当前缓存 ') + fmt(s.dns_cache_entries || 0) + _(' 条'));

			var sec = s.security || {};
			var dnsSec = sec.dns || {};
			var c2Sec = sec.c2 || {};
			setText('kpi-dnssec', fmt(dnsSec.alerts || 0));
			setText('kpi-sub-dnssec', (dnsSec.mode || 'shadow') + _(' · 查询 ') + fmt(dnsSec.queries || 0) + _(' · 阻断 ') + fmt(dnsSec.blocks || 0) +
				(s.edns_mac_stripped ? _(' · MAC 剥离 ') + fmt(s.edns_mac_stripped) : ''));
			setText('kpi-c2', fmt(c2Sec.alerts || 0));
			setText('kpi-sub-c2', _('影子 · 心跳 ') + fmt(c2Sec.beacons || 0) + _(' · 流 ') + fmt(c2Sec.flows || 0));
			var sb = document.getElementById('nsz-security');
			var secSig = JSON.stringify(sec);
			if (sb && self.sig.sec !== secSig) {
				sb.replaceChildren(securityBody(sec));
				self.sig.sec = secSig;
			}

			var hb = document.getElementById('nsz-health');
			var healthSig = JSON.stringify(s.health);
			if (hb && self.sig.health !== healthSig) {
				hb.replaceChildren(healthBody(s.health));
				self.sig.health = healthSig;
			}

			var ab = document.getElementById('nsz-rules-audit');
			var auditSig = JSON.stringify(s.rulesaudit);
			if (ab && self.sig.audit !== auditSig) {
				ab.replaceChildren(rulesBody(s.rulesaudit));
				self.sig.audit = auditSig;
			}

			var eb = document.getElementById('nsz-errs');
			var errSig = JSON.stringify([
				s.err_parse, s.err_forward, s.err_passthrough, s.passthrough_abort, s.http_nonhttp,
				s.cert_reject_skip, s.cert_reject_learn, s.errors,
				s.sidecar_idle_warn,
				s.h3_conns, s.h3_requests, s.h3_no_request, s.h3_pinned_abort,
				s.h3_upstream_skip, s.h3_upstream_fail, s.h3_fallbacks,
				s.h3_fallback_failed, s.h3_errors, s.h3_no_request_top,
				s.upstream_pool_hit, s.upstream_pool_stale, s.passthrough,
				s.plain_http, s.websocket_tunnels, s.websocket_fails,
				s.upstream_proxy_ok, s.proxy_tls_fallback
			]);
			if (eb && self.sig.errs !== errSig) {
				eb.replaceChildren(errDiagBody(s));
				self.sig.errs = errSig;
			}

			setText('engine-hint', s.edge === 'go' ? _('Go 固定边缘 · 分发各引擎 · 每 3 秒刷新') : (s.engine_mode === 'rust' ? _('兼容 Rust 边缘 · 每 3 秒刷新') : (s.engine_mode === 'shadow' ? _('Go 主 / Rust 影子比对 · 每 3 秒刷新') : _('Go 单引擎 · 每 3 秒刷新'))));

			var eng = document.getElementById('nsz-engines');
			if (eng)
				eng.replaceChildren(engineTree(s, self.expanded));

			var slo = document.getElementById('nsz-slo');
			var sloSig = JSON.stringify([
				s.engine_health, s.body_budget_ms, s.latency, s.hls_manifests, s.semantic_pages,
				s.rust_circuit_open,
				s.rust_engine && [s.rust_engine.match_p95_ns, s.rust_engine.match_avg_ns, s.rust_engine.match_ops, s.rust_engine.errors],
				s.dfi && [s.dfi.flows_scored, s.dfi.running],
				s.yara && [s.yara.scans, s.yara.last_ms, s.yara.timeouts],
				s.ips && [s.ips.events, s.ips.bans]
			]);
			if (slo && self.sig.slo !== sloSig) {
				slo.replaceChildren(sloBody(s));
				self.sig.slo = sloSig;
			}

			var tr = document.getElementById('nsz-traffic');
			var trafficSig = JSON.stringify(s.traffic || null);
			if (tr && self.sig.traffic !== trafficSig) {
				tr.replaceChildren(trafficBody(s.traffic));
				self.sig.traffic = trafficSig;
			}

			var fb = document.getElementById('nsz-hit-filters');
			if (fb)
				updateHitFilterBar(s.recent || [], self.hitFilter);

			var box = document.getElementById('nsz-recent');
			var recentSig = JSON.stringify([self.hitFilter, s.block, s.recent]);
			if (box && self.sig.recent !== recentSig) {
				box.replaceChildren(recentTable(s.recent, self.hitFilter, s));
				self.sig.recent = recentSig;
			}

			var xb = document.getElementById('nsz-cross');
			var crossSig = JSON.stringify([s.cross, s.ips, s.yara]);
			if (xb && self.sig.cross !== crossSig) {
				xb.replaceChildren(crossBody(s));
				self.sig.cross = crossSig;
			}

			var hosts = (win.top_hosts && win.top_hosts.length) ? win.top_hosts : (s.top_hosts || []);
			var rls = (win.top_rules && win.top_rules.length) ? win.top_rules : (s.top_rules || []);
			var h = document.getElementById('nsz-hosts');
			if (h)
				h.replaceChildren(barList(hosts, false));
			var rr = document.getElementById('nsz-rules');
			if (rr)
				rr.replaceChildren(barList(rls, true));
			setText('hint-hosts', scopeTxt + _(' · TOP 6'));
			setText('hint-rules', scopeTxt + _(' · TOP 6'));

			setText('dl-rewrites', fmt(s.rewrites || 0));
			setText('dl-tls', fmt(s.tls_failures || 0));
			setText('dl-errs', fmt(s.err_parse || 0) + ' / ' + fmt(s.err_forward || 0) + ' / ' + fmt(s.err_passthrough || 0));
			setText('dl-pool', fmt(s.upstream_pool_hit || 0) + ' / ' + fmt(s.upstream_pool_stale || 0));
			setText('dl-godelegate', fmt((s.go_engine && s.go_engine.requests) || 0) + ' / ' + fmt((s.go_engine && s.go_engine.errors) || 0));
			setText('dl-learned', fmt(s.learned || 0));
			setText('dl-dnsq', fmt(s.dns_queries || 0));
			setText('dl-dnscache', fmt(dh) + ' / ' + fmt(dm));
			setText('dl-ech', fmt(s.dns_ech_stripped || 0));
			setText('dl-h3', fmt(s.h3_conns || 0) + ' / ' + fmt(s.h3_requests || 0) + ' · adm ' + fmt(s.h3_admitted || 0) + ' / err ' + fmt(s.h3_errors || 0) +
				' · up-fail ' + fmt(s.h3_upstream_fail || 0) + ' / fb-fail ' + fmt(s.h3_fallback_failed || 0) +
				' · ' + fmt(s.upstream_h3_requests || 0) + ' / ' + fmt(s.upstream_h3_fallbacks || 0) +
				' · skip ' + fmt(s.upstream_h3_skipped || 0) +
				' · pin ' + fmt(s.h3_pinned_abort || 0) + ' · nr ' + fmt(s.h3_no_request || 0));
			setText('dl-cert', fmt(s.cert_sniff_hits || 0) + ' / ' + fmt(s.cert_sniff_fails || 0));
			setText('dl-watchdog', fmt(s.watchdog_events || 0) + ' / ' + fmt(s.upstream_mitm_events || 0) +
				((s.watchdog_active && s.watchdog_active.length) ? ' · ' + s.watchdog_active.length : ''));
			setText('dl-ws', fmt(s.websocket_tunnels || 0) + ' / ' + fmt(s.websocket_fails || 0));
			setText('dl-alpn', fmt(s.alpn_passthrough || 0));
			setText('dl-ca', (s.ca_fingerprint || '—').substring(0, 32) + (s.ca_fingerprint ? '…' : ''));
		};

		// render 返回的节点此时还未挂载，推迟一帧再填充数值
		setTimeout(function() { paint(st); }, 0);

		poll.add(function() {
			if (document.hidden)
				return;
			return Promise.all([
				callStatus().catch(function() { return null; }),
				callDfiStatus().catch(function() { return null; }),
				callMediaStatus().catch(function() { return null; }),
				callIpsStatus().catch(function() { return null; }),
				callYaraStatus().catch(function() { return null; }),
				callSecurityStatus().catch(function() { return null; }),
				callHealth().catch(function() { return null; }),
				callSecurityActions().catch(function() { return null; }),
				callRulesAudit().catch(function() { return null; }),
				callContentHits().catch(function() { return null; })
			]).then(function(r) {
				var s = r[0];
				if (s) {
					if (r[1] && Object.keys(r[1]).length)
						s.dfi = r[1];
					s.media = r[2] || {};
					s.ips = r[3] || {};
					s.yara = r[4] || {};
					s.security = parseSecurity(r[5]);
					s.security.actions = parseSecurityActions((r[7] || {}).raw);
					s.health = r[6] || {};
					s.rulesaudit = r[8] || {};
					mergeContentHits(s, r[9]);
					paint(s);
				}
			}).catch(function() {});
		}, 3);

		return root;
	}
});


