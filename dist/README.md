# dist —— x86_64 安装包（Releases + 仓库同时提供）

当前版本：**1.0.1-r229**

| 格式 | 文件 | 大小 | SHA256 | 签名 |
| --- | --- | --- | --- | --- |
| ipk（opkg） | `netsanitizer_1.0.1-r229_x86_64.ipk` | 46,913,566 B | `6d40c9e60f6293f045d3cb3d3c827065217e7fb9abe550987daa7130c9fbc797` | 无（opkg 默认不校验） |
| apk（apk-tools 3） | `netsanitizer-1.0.1-r229.apk` | 47,128,640 B | `ec553cbec5c1e4874ab9c71edd880234557bf3a8c55e49479a385bfe4ff11929` | 无 |

apk 按需求不签名，安装必须带 `--allow-untrusted`；`netsanitizer.rsa.pub` 只是历史签名包的公钥，当前包不使用。

两个包由同一份打包树生成：apk 由 `apk-tools 3` 的 `apk mkpkg` 从 ipk 的 `data.tar.gz` 解出的同一棵文件树打出。

## 本版变更（1.0.1-r229）

本轮是一次代码审计后的修复，全部围绕 DNS hosts 列表与 DNS 应答路径。

**功能缺陷修复**

- **停用插件后静态 hosts 映射残留（严重）**：`stop_service` 调用的 `dns_hosts_clear` 原先用 `dnsmasq reload` 收尾，而 `reload`（SIGHUP）只重读 hosts/resolv，**不重读 conf-dir、也不卸载已加载的 `address=`**。结果「设置里关掉服务」后，github.com 等域名仍被钉在旧地址。现在只在确实有条目时才 `restart dnsmasq`（约 1~2 秒），没有条目仍走 `reload`。真机验证：停服务后 dnsmasq PID 变化、`codeload.github.com` 从「继承 github.com 的三条地址」回落到公网单条，重启后恢复三条。
- **CNAME 观察 writer 泄漏 goroutine 与文件句柄**：`CNAMEInfo.SetSharedPath` 每次换路径都新起一个 writer，旧 writer 永不退出，`bufio`/文件句柄也永不关闭（Windows 侧表现为临时目录删不掉，Linux 上是 fd 缓慢增长）。现在 writer 收到 `stop` 会 flush 后退出，换路径时同步等待旧 writer 落地；新增 `Close()` 供服务退出时调用。
- **writer 空转**：`case line := <-out` 在 channel 关闭后会恒取零值并无限空写。改为 `line, ok := <-out`，`!ok` 即退出。

**健壮性优化**

- `hostAnswer` 的应答头改为 `QR|AA|RD`（原来只有 `QR|RD`）：hosts 列表就是权威答案，置 AA 后客户端按 TTL 缓存、不再向其它服务器重试。
- `dns_hosts_write` 的临时文件名带 PID（`*.tmp.$$` / `*.new.$$`）：LuCI 保存触发 reload 与用户点重启可能几乎同时发生，固定名会互相覆盖；顺带清理历史遗留的固定名临时文件。
- `dns_hosts_line` 对非法域名统一 `return 0`（跳过该条、继续后面），不再依赖 `config_list_foreach` 用 `eval` 调回调且不看返回值的巧合行为。
- `staticLookup` 明确注释「返回表内 slice、调用方只读、`SetStaticHosts` 整体替换」这一不变量，保住 DNS 热路径不额外分配。

**验证**

- `go vet ./...`（`GOOS=linux GOARCH=amd64`）零告警；`internal/dnsstrip`、`internal/semantic`、`internal/rules` 单测全绿，新增 `cnamewriter_test.go` 两个用例（换路径释放句柄、重复设置幂等）与 `hostAnswer` 的 AA/RA 位断言。
- 真机（OpenWrt x86_64，Go 守护 + Rust 边缘双上游）：重启后 `status=running`、hosts 文件四项条目顺序正确、`api.github.com` 只回钉住那条（最长后缀优先）、`codeload.github.com` 继承父域三条、未列域名 `www.qq.com` 不受影响。

## 安装

### opkg 系（OpenWrt 24.10 及更早版本）

```sh
opkg install netsanitizer_1.0.1-r229_x86_64.ipk
/etc/init.d/netsanitizer start
```

### apk 系（OpenWrt 25.x / apk-tools 3）

```sh
apk add --allow-untrusted --force-non-repository ./netsanitizer-1.0.1-r229.apk
/etc/init.d/netsanitizer start
```

`--force-non-repository` 只用于「安装本地单个 apk 文件、它不在软件源索引里」这一场景；包未签名，必须同时带 `--allow-untrusted`，完整性靠上表 SHA256 校验。

安装前请先备份 `/etc/config/netsanitizer` 与 `/etc/config/netsanitizer_guard`：apk 侧没有 conffile 保护，重装会用包内默认配置覆盖同名文件。已经在用的设备升级时，建议只替换文件（`/usr/bin/netsanitizerd`、`/usr/bin/netsanitizerd-full`、`/etc/init.d/netsanitizer`、前端 JS），不要整包重装，以免覆盖现有设置与数据。

## 校验

```sh
sha256sum netsanitizer_1.0.1-r229_x86_64.ipk   # 同目录附 .sha256
sha256sum netsanitizer-1.0.1-r229.apk
```

未签名包用 `apk verify` 会报 `UNTRUSTED signature`，属预期，不等于包损坏。

## 装完自检

LuCI「服务 → NetSanitizer → 基本设置 → 部署自检」点「立即检查」，会把包内文件清单（`/etc/netsanitizer/package-files.lst`）与磁盘实际文件逐条比对。命令行等价：

```sh
/usr/bin/netsanitizer-deploycheck --refresh
ubus call netsanitizer deploycheck '{"refresh":true}'
```
