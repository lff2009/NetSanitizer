# dist —— x86_64 安装包（Releases + 仓库同时提供）

当前版本：**1.0.1-r231**

| 格式 | 文件 | 大小 | SHA256 | 签名 |
| --- | --- | --- | --- | --- |
| ipk（opkg） | `netsanitizer_1.0.1-r231_x86_64.ipk` | 46,932,779 B | `2d6326a35c596fb04c7e87e23323381ec0f65a089b0e6f29e3d81f184ede53a8` | 无（opkg 默认不校验） |
| apk（apk-tools 3） | `netsanitizer-1.0.1-r231.apk` | 47,152,275 B | `1282d50cde0798f9845afee984d025152862ceb317b4347754b3524766dd8a77` | 无 |

apk 按需求不签名，安装必须带 `--allow-untrusted`；`netsanitizer.rsa.pub` 只是历史签名包的公钥，当前包不使用。

两个包由同一份打包树生成：apk 由 `apk-tools 3` 的 `apk mkpkg` 从 ipk 的 `data.tar.gz` 解出的同一棵文件树打出。

## 本版变更（1.0.1-r231）

本轮解决「回源失败只给一页诊断页、站点再也打不开」这个问题，重点是让 MITM 回源在出口不通时自动改走可用出口，而不是把用户卡在 502 上。

**回源失败就地兜底（不再只剩诊断页）**

- 直连拨号失败（超时 / 拒绝 / 不可达）时，即使 `upstream_fallback=0`，也会用配置的上游代理补一次：这是单向事故兜底，不会把正常直连流量推到代理上。实测 github 的两个可用 IP 直连全部超时，而本地 HTTP 代理秒开，过去正是这一条缺失导致固定 502。
- 首个出口失败改为短超时（6s）而不是 15s，配合兜底把「转很久再报错」变成「几秒内打开」。
- 新增「直连事故窗口」：某域名直连拨号失败后 10 分钟内直接优先代理，不再每个请求都先等一次直连超时；窗口到期自动重新给直连机会。
- 站点看门狗新增 upstream 通道：同一域名在窗口内累计 3 次回源失败即记一次，并把该域名标为「直连不可用」转优先代理。**不**学直通——直通是裸 TCP 直连，出口不通时反而更糟。
- 诊断页文案补充了自动兜底说明，出现该页时等十几秒刷新通常即可打开。

**上游 h2 连接保活**

- uTLS 与标准 Transport 两条上游路径都配了 `ReadIdleTimeout=20s` / `PingTimeout=5s`，空闲连接定期 PING，避免复用到被源站或中间设备静默回收的死连接（status 里的 `upstream_pool_stale`）。

**验证**

- `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...` 零告警；`internal/rulefile`、`internal/policy`、`internal/config` 单测全绿。
- 真机（OpenWrt x86_64，1.0.1-r231 已部署）：经 MITM 回源访问 `github.com`，改动前 200 但耗时 14.4–16.5s、并间歇出现 502 诊断页；改动后 200、耗时 1.8–4.9s，未再出现诊断页。国内站（baidu）0.2–0.45s，无退化。
- 过滤未削弱：DNS 层拦截照旧（`mon.snssdk.com`、`vegslb.com` 等按规则被拦），语义引擎计数正常。
- 部署自检：包内清单与磁盘一致（`ok:true`，缺失 0 / 被替换 0 / 多出 0）。

## 安装

### opkg 系（OpenWrt 24.10 及更早版本）

```sh
opkg install netsanitizer_1.0.1-r231_x86_64.ipk
/etc/init.d/netsanitizer start
```

### apk 系（OpenWrt 25.x / apk-tools 3）

```sh
apk add --allow-untrusted --force-non-repository ./netsanitizer-1.0.1-r231.apk
/etc/init.d/netsanitizer start
```

`--force-non-repository` 只用于「安装本地单个 apk 文件、它不在软件源索引里」这一场景；包未签名，必须同时带 `--allow-untrusted`，完整性靠上表 SHA256 校验。

安装前请先备份 `/etc/config/netsanitizer` 与 `/etc/config/netsanitizer_guard`：apk 侧没有 conffile 保护，重装会用包内默认配置覆盖同名文件。已经在用的设备升级时，建议只替换文件（`/usr/bin/netsanitizerd`、`/usr/bin/netsanitizerd-full`、`/etc/init.d/netsanitizer`、前端 JS），不要整包重装，以免覆盖现有设置与数据。

## 校验

```sh
sha256sum netsanitizer_1.0.1-r231_x86_64.ipk   # 同目录附 .sha256
sha256sum netsanitizer-1.0.1-r231.apk
```

未签名包用 `apk verify` 会报 `UNTRUSTED signature`，属预期，不等于包损坏。

## 装完自检

LuCI「服务 → NetSanitizer → 基本设置 → 部署自检」点「立即检查」，会把包内文件清单（`/etc/netsanitizer/package-files.lst`）与磁盘实际文件逐条比对。命令行等价：

```sh
/usr/bin/netsanitizer-deploycheck --refresh
ubus call netsanitizer deploycheck '{"refresh":true}'
```

