'use strict';
'require view';
'require rpc';
'require ui';
'require uci';

var callCert = rpc.declare({ object: 'netsanitizer', method: 'cert' });
var callBackups = rpc.declare({ object: 'netsanitizer', method: 'backups', expect: { backups: [] } });
var callBackup = rpc.declare({ object: 'netsanitizer', method: 'backup', params: [ 'mode' ] });
var callBackupGet = rpc.declare({ object: 'netsanitizer', method: 'backup_get', params: [ 'name' ] });
var callBackupDel = rpc.declare({ object: 'netsanitizer', method: 'backup_del', params: [ 'name' ] });
var callRestore = rpc.declare({ object: 'netsanitizer', method: 'restore', params: [ 'name', 'filename', 'b64' ] });
var callRotate = rpc.declare({ object: 'netsanitizer', method: 'rotate', params: [ 'confirm' ] });
var callInit = rpc.declare({
	object: 'rc',
	method: 'init',
	params: [ 'name', 'action' ],
	expect: { result: false }
});

var CSS = `
.adkc { --line:#e6e9f0; --text:#1f2430; --muted:#8b93a7; --blue:#3b6ef5; }
.adkc * { box-sizing:border-box; }
.adkc-head { display:flex; align-items:center; justify-content:space-between; gap:12px; margin:0 0 6px; }
.adkc-title { font-size:21px; font-weight:650; color:var(--text); margin:0; }
.adkc-desc { color:var(--muted); font-size:12px; margin:0 0 16px; line-height:1.6; }
.adkc-row { display:flex; flex-wrap:wrap; gap:16px; align-items:stretch; margin-bottom:16px; }
.adkc-card { background:#fff; border:1px solid var(--line); border-radius:12px; overflow:hidden; flex:1 1 520px; min-width:320px; }
.adkc-card.narrow { flex:0 1 300px; min-width:260px; }
.adkc-card-head { display:flex; align-items:center; justify-content:space-between; gap:8px; padding:12px 16px; border-bottom:1px solid var(--line); background:#fafbfe; }
.adkc-card-title { font-size:14px; font-weight:600; color:var(--text); }
.adkc-badge { display:inline-flex; align-items:center; gap:6px; padding:3px 9px; border-radius:999px; font-size:11.5px; font-weight:500; background:#eef1f6; color:#5b6273; }
.adkc-badge.on { background:#e8f7ee; color:#0f8a4d; }
.adkc-badge.off { background:#fdecec; color:#c0392b; }
.adkc-dl { display:grid; grid-template-columns:96px 1fr; gap:10px 12px; padding:14px 16px; }
.adkc-dl .k { font-size:12px; color:var(--muted); }
.adkc-dl .v { font-size:12.5px; color:#333a4a; word-break:break-all; line-height:1.5; }
.adkc-dl .v.mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11.5px; color:#5c6478; }
.adkc-actions { display:flex; flex-direction:column; gap:8px; padding:14px 16px; }
.adkc-actions .btn { width:100%; margin:0 !important; }
.adkc-hint { font-size:11.5px; color:var(--muted); line-height:1.6; padding:0 16px 14px; }
.adkc-table { width:100%; border-collapse:collapse; font-size:12.5px; }
.adkc-table th { text-align:left; font-weight:600; color:#6b7285; background:#f7f9fc; padding:9px 16px; border-bottom:1px solid var(--line); white-space:nowrap; }
.adkc-table td { padding:9px 16px; border-bottom:1px solid #f1f3f7; color:#333a4a; vertical-align:middle; }
.adkc-table tr:last-child td { border-bottom:none; }
.adkc-table td.name { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11.5px; word-break:break-all; }
.adkc-table td.ops { text-align:right; white-space:nowrap; }
.adkc-table td.ops .btn { margin-left:6px; }
.adkc-tag { display:inline-block; padding:1px 7px; border-radius:6px; background:#eef1f6; color:#5b6273; font-size:11px; }
.adkc-tag.key { background:#fff1e6; color:#b45309; }
.adkc-empty { padding:26px 16px; color:var(--muted); font-size:12.5px; text-align:center; }
`;

function ensureCSS() {
	if (document.getElementById('adkc-style'))
		return;
	document.head.appendChild(E('style', { id: 'adkc-style' }, [ CSS ]));
}

function fmtSize(n) {
	n = parseInt(n, 10);
	if (!n || n < 0)
		return '—';
	if (n < 1024)
		return n + ' B';
	if (n < 1024 * 1024)
		return (n / 1024).toFixed(1) + ' KB';
	return (n / 1024 / 1024).toFixed(2) + ' MB';
}

function kindOf(name) {
	if (/\.tar\.gz$/.test(name))
		return [ '完整包', 'key' ];
	if (/\.key$/.test(name))
		return [ '私钥', 'key' ];
	if (/\.crt$/.test(name))
		return [ '证书', '' ];
	return [ '文件', '' ];
}

function downloadB64(name, mime, b64) {
	try {
		var bin = window.atob(b64 || '');
		var buf = new Uint8Array(bin.length);
		for (var i = 0; i < bin.length; i++)
			buf[i] = bin.charCodeAt(i);
		var blob = new Blob([ buf ], { type: mime || 'application/octet-stream' });
		var url = URL.createObjectURL(blob);
		var a = E('a', { href: url, download: name, style: 'display:none' });
		document.body.appendChild(a);
		a.click();
		setTimeout(function() {
			URL.revokeObjectURL(url);
			if (a.parentNode)
				a.parentNode.removeChild(a);
		}, 1500);
	} catch (e) {
		ui.addNotification(null, E('p', {}, _('解码备份数据失败：') + e), 'error');
	}
}

function daysLeft(str) {
	if (!str)
		return null;
	var t = Date.parse(str.replace(/\s+/g, ' '));
	if (isNaN(t))
		return null;
	return Math.round((t - Date.now()) / 86400000);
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
			uci.load('netsanitizer'),
			callBackups().catch(function() { return { backups: [] }; }),
			callCert().catch(function() { return {}; })
		]);
	},

	render: function(data) {
		ensureTheme();
		ensureCSS();

		var bak = data[1] || {};
		var cert = data[2] || {};
		var list = (bak.backups || []).slice().sort(function(a, b) {
			return (b.mtime || '').localeCompare(a.mtime || '');
		});

		var fp = cert.fingerprint || '';
		var grouped = fp ? fp.replace(/(.{4})/g, '$1 ').trim() : '—';
		var left = daysLeft(cert.not_after);
		var expiryText = (cert.not_after || '—') +
			(left !== null ? '（剩余 ' + left + ' 天）' : '');

		var self = this;
		this._bakCard = E('div', { class: 'adkc-card' });
		this.renderBackups(list);
		var fileInput = E('input', {
			type: 'file',
			accept: '.tar.gz,.tgz,application/gzip',
			style: 'display:none',
			change: ui.createHandlerFn(this, 'handleImportFile')
		});

		return E('div', { class: 'cbi-map adkc nsz-ui' }, [
			E('div', { class: 'adkc-head' }, [
				E('h2', { class: 'adkc-title' }, _('证书管理')),
				E('span', { class: 'adkc-badge ' + (cert.exists ? 'on' : 'off') },
					cert.exists ? _('根 CA 已就绪') : _('根 CA 未生成'))
			]),
			E('p', { class: 'adkc-desc' },
				_('NetSanitizer 在路由器本地生成根 CA，按需为被解密站点动态签发叶证书。客户端只需安装这个根 CA，即可正常访问全部 HTTPS 站点。')),

			E('div', { class: 'adkc-row' }, [
				E('div', { class: 'adkc-card' }, [
					E('div', { class: 'adkc-card-head' }, [
						E('div', { class: 'adkc-card-title' }, _('根证书信息')),
						E('span', { class: 'adkc-badge ' + (cert.exists ? 'on' : 'off') },
							cert.exists ? _('已生成') : _('未生成'))
					]),
					E('div', { class: 'adkc-dl' }, [
						E('div', { class: 'k' }, _('主题')),
						E('div', { class: 'v' }, cert.subject || '—'),
						E('div', { class: 'k' }, _('到期时间')),
						E('div', { class: 'v' }, expiryText),
						E('div', { class: 'k' }, _('序列号')),
						E('div', { class: 'v mono' }, cert.serial || '—'),
						E('div', { class: 'k' }, _('SHA-256 指纹')),
						E('div', { class: 'v mono' }, grouped),
						E('div', { class: 'k' }, _('私钥')),
						E('div', { class: 'v' },
							cert.has_key ? _('存在于 /etc/netsanitizer/certs/ca.key（不随证书导出）') : _('未找到'))
					]),
					E('p', { class: 'adkc-hint' },
						_('安装方法：下载 ca.crt 后用系统「受信任的根证书」导入；iOS 需在「通用-关于本机-证书信任设置」中手动开启完全信任。'))
				]),

				E('div', { class: 'adkc-card narrow' }, [
					E('div', { class: 'adkc-card-head' }, [
						E('div', { class: 'adkc-card-title' }, _('操作')),
						E('span', { class: 'adkc-tag' }, _('管理员'))
					]),
					E('div', { class: 'adkc-actions' }, [
						E('a', { class: 'btn cbi-button cbi-button-positive', href: '/netsanitizer-ca.crt' },
							_('下载 CA 证书 (.crt)')),
						E('button', {
							class: 'btn cbi-button cbi-button-action',
							click: ui.createHandlerFn(self, 'handleBackup', 'cert')
						}, _('备份 CA 证书')),
						E('button', {
							class: 'btn cbi-button cbi-button-action',
							click: ui.createHandlerFn(self, 'handleBackup', 'full')
						}, _('完整备份（含私钥）')),
						fileInput,
						E('button', {
							class: 'btn cbi-button cbi-button-action',
							click: function() { fileInput.click(); }
						}, _('导入完整备份')),
						E('button', {
							class: 'btn cbi-button cbi-button-negative',
							click: ui.createHandlerFn(self, 'handleRotate')
						}, _('轮换根证书'))
					]),
					E('p', { class: 'adkc-hint' },
						_('备份会同时保存在路由器 /etc/netsanitizer/backup 下，并在下方列表中可直接下载；完整包包含私钥，请妥善保管。迁移到新设备时上传完整包即可恢复签发能力。'))
				])
			]),

			this._bakCard
		]);
	},

	renderBackups: function(list) {
		if (!this._bakCard)
			return;

		this._bakCard.replaceChildren(
			E('div', { class: 'adkc-card-head' }, [
				E('div', { class: 'adkc-card-title' }, _('备份文件')),
				E('span', { class: 'adkc-tag' }, list.length ? (list.length + ' ' + _('个')) : _('空'))
			]),
			list.length ? E('table', { class: 'adkc-table' }, [
				E('thead', {}, [
					E('tr', {}, [
						E('th', {}, _('文件名')),
						E('th', {}, _('类型')),
						E('th', {}, _('大小')),
						E('th', {}, _('时间')),
						E('th', { style: 'text-align:right' }, _('操作'))
					])
				]),
				E('tbody', {}, list.map(function(f) {
					var k = kindOf(f.name);
					var hasKey = list.some(function(x) {
						return x.name === f.name.replace(/\.crt$/, '.key');
					});
					var canRestore = /\.tar\.gz$/.test(f.name) ||
						(/\.crt$/.test(f.name) && hasKey);
					return E('tr', {}, [
						E('td', { class: 'name' }, f.name),
						E('td', {}, [ E('span', { class: 'adkc-tag ' + k[1] }, k[0]) ]),
						E('td', {}, fmtSize(f.size)),
						E('td', {}, f.mtime || '—'),
						E('td', { class: 'ops' }, [
							canRestore ? E('button', {
								class: 'btn cbi-button cbi-button-positive',
								click: ui.createHandlerFn(this, 'handleRestore', f.name)
							}, _('恢复')) : '',
							E('button', {
								class: 'btn cbi-button cbi-button-action',
								click: ui.createHandlerFn(this, 'handleDownload', f.name)
							}, _('下载')),
							E('button', {
								class: 'btn cbi-button cbi-button-remove',
								click: ui.createHandlerFn(this, 'handleDelete', f.name)
							}, _('删除'))
						])
					]);
				}, this))
			]) : E('div', { class: 'adkc-empty' },
				_('还没有备份。点击「备份 CA 证书」或「完整备份」即可生成；迁移设备时可用「导入完整备份」恢复，轮换根证书时也会自动备份旧证书。'))
		);
	},

	refreshBackups: function() {
		var self = this;
		return callBackups().then(function(res) {
			var list = ((res && res.backups) || []).slice().sort(function(a, b) {
				return (b.mtime || '').localeCompare(a.mtime || '');
			});
			self.renderBackups(list);
		}).catch(function() {});
	},

	handleBackup: function(mode) {
		var self = this;

		if (mode === 'full' && !window.confirm(_('完整备份包含根 CA 私钥，泄露可被用于伪造任意站点证书。确认生成并下载？')))
			return;

		return callBackup(mode).then(function(res) {
			if (!res || res.ok !== true) {
				ui.addNotification(null, E('p', {}, _('备份失败：') + ((res && res.error) || 'unknown')), 'error');
				return;
			}
			downloadB64(res.name, res.mime, res.b64);
			ui.addNotification(null, E('p', {}, _('已生成备份：') + res.name), 'info');
			return self.refreshBackups();
		});
	},

	handleDownload: function(name) {
		return callBackupGet(name).then(function(res) {
			if (!res || res.ok !== true) {
				ui.addNotification(null, E('p', {}, _('下载失败：') + ((res && res.error) || 'unknown')), 'error');
				return;
			}
			downloadB64(res.name, res.mime, res.b64);
		});
	},

	handleDelete: function(name) {
		var self = this;
		if (!window.confirm(_('删除备份文件 ') + name + _('？此操作不可恢复。')))
			return;

		return callBackupDel(name).then(function() {
			return self.refreshBackups();
		});
	},

	restoreDone: function(res) {
		if (!res || res.ok !== true) {
			ui.addNotification(null, E('p', {},
				_('恢复失败：') + ((res && res.error) || 'unknown')), 'error');
			return;
		}
		ui.addNotification(null, E('p', {},
			_('CA 已恢复，服务正在重启。当前根证书指纹：') + (res.fingerprint || '—')), 'info');
		setTimeout(function() { window.location.reload(); }, 2500);
	},

	handleRestore: function(name) {
		var self = this;
		if (!window.confirm(_('恢复会用备份包覆盖当前根 CA，所有已安装旧 CA 的设备都需要重新安装新证书。当前 CA 会先自动备份。确认恢复？')))
			return;

		return callRestore(name, '', '').then(function(res) {
			self.restoreDone(res);
		}).catch(function(e) {
			ui.addNotification(null, E('p', {}, _('恢复失败：') + e), 'error');
		});
	},

	handleImportFile: function(ev) {
		var self = this;
		var input = ev.target;
		var file = input.files && input.files[0];
		input.value = '';
		if (!file)
			return;
		if (!/\.(tar\.gz|tgz)$/i.test(file.name)) {
			ui.addNotification(null, E('p', {}, _('请选择 .tar.gz 完整备份包（必须包含 ca.crt 与 ca.key）。')), 'error');
			return;
		}
		if (file.size > 2 * 1024 * 1024) {
			ui.addNotification(null, E('p', {}, _('备份包超过 2 MB，已拒绝。')), 'error');
			return;
		}
		if (!window.confirm(_('导入会用该备份包覆盖当前根 CA，所有已安装旧 CA 的设备都需要重新安装新证书。当前 CA 会先自动备份。确认导入？')))
			return;

		var reader = new FileReader();
		reader.onerror = function() {
			ui.addNotification(null, E('p', {}, _('读取备份文件失败。')), 'error');
		};
		reader.onload = function() {
			var b64 = String(reader.result || '').replace(/^data:.*?;base64,/, '');
			callRestore('', file.name, b64).then(function(res) {
				self.restoreDone(res);
			}).catch(function(e) {
				ui.addNotification(null, E('p', {}, _('恢复失败：') + e), 'error');
			});
		};
		reader.readAsDataURL(file);
	},

	handleRotate: function() {
		var self = this;
		var confirmText = window.prompt(_('轮换根证书不可撤销：所有已安装旧 CA 的设备都会解密失败，需要重新安装新证书。请输入 ROTATE 确认：'), '');
		if (confirmText !== 'ROTATE')
			return;

		return callRotate('ROTATE').then(function(res) {
			if (!res || res.ok !== true) {
				ui.addNotification(null, E('p', {}, _('轮换失败：') + ((res && res.error) || 'unknown')), 'error');
				return;
			}
			ui.addNotification(null, E('p', {}, _('新 CA 已生成，服务正在重启。旧证书已自动备份，请重新下载并安装新 CA。')), 'info');
			return callInit('netsanitizer', 'restart')
				.catch(function() { return; })
				.then(function() {
					setTimeout(function() { window.location.reload(); }, 2000);
				});
		});
	}
});
