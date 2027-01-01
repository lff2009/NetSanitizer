# dist —— 安装包（当前只提供 x86_64，Releases + 仓库同时提供）

当前版本：**1.0.1-r232**

| 架构 | 格式 | 文件 | 大小 | SHA256 | 签名 |
| --- | --- | --- | --- | --- | --- |
| `x86_64` | ipk（opkg） | `netsanitizer_1.0.1-r232_x86_64.ipk` | 46,940,121 B | `7be725a3f1fcf134a6a462ed7559c93f1eaf492d8adadd5671d1540fcb6b7791` | 无（opkg 默认不校验） |
| `x86_64` | apk（apk-tools 3） | `netsanitizer-1.0.1-r232.apk` | 47,155,223 B | `a1a6ccbfb7b301710f01702bd9e30d00a476fddd3dd7449bc226689f0a04d3f6` | 无 |

> 2027-01-02 重打：这两个包已包含「设置页保存报 `uci/delete` 未找到资源」的修复（去掉 `upstream_proxy_enable` 的初始化预写，边缘脚本缺省改为开启）。旧 SHA 的 r232 包仍会复现该报错，请勿使用。

- **x86_64**：x86 软路由 / 虚拟机（OpenWrt `x86/64`）。
- **aarch64_cortex-a53 暂缓发布**：上一版 r232 的 ARM64 包（ipk / apk）还有问题，已从 `dist/` 与 Releases 撤下，修好后重新发布。ARM64 的源码交叉编译流程不受影响，可按根目录 README「从源码构建」自行出包；换架构前先自查：`. /etc/openwrt_release && echo $DISTRIB_ARCH`。

apk 按需求不签名，安装必须带 `--allow-untrusted`；`netsanitizer.rsa.pub` 只是历史签名包的公钥，当前包不使用。

同架构的两个包由同一份打包树生成：apk 由 `apk-tools 3` 的 `apk mkpkg` 从 ipk 的 `data.tar.gz` 解出的同一棵文件树打出。

## 本版变更（1.0.1-r232）

本轮修的是「设置页显示已启用上游代理，回源实际只走直连」这一类**显示值与运行值不一致**的 bug，以及回源失败判定太迟钝的问题。

**上游代理开关：显示与实际统一**

- `upstream_proxy_enable` 的家底一直是乱的：uci 里没有这一项时，设置页按 `default='1'` 渲染成**勾选**，而后端 `getBool(..., false)` 按**关闭**处理，于是页面写着「已启用」、`status` 里 `route_proxy` 恒为 0，境外站只能硬啃直连超时（github 就是典型：TCP 通、TLS/响应头被卡）。
- 后端缺省改为 `true`，uci 默认文件同步改成 `'1'`；地址为空时 `ProxyURL()` 仍返回空串，不会把流量推到不存在的代理上。设置页在配置缺键时回写 `'1'`，保存后语义明确（取消勾选写 0）。
- 顺手对齐另外 5 处同类不一致：`app_scope_drop`（注释与设置页都是 false，代码却 true）、`page_enforce_score`（页面推荐 6，代码 8）、`dfi_mode`（页面 auto，代码 learn）、`yara_max_kb`（页面 5120，代码 3072）、`dfi_enabled`（页面默认 0，uci 与后端 1）。全部以「页面看到的 = 实际跑的」为准。

**回源失败一次即转优先代理**

- 原来要同域 30s 内累计 3 次失败才把该域标成「直连不可用」，前两个请求照旧白等 30s。现在**第一次**回源失败就把该 host 划进 10 分钟直连事故窗口（仅在有可用代理时），后续请求直接走代理；代理自身坏掉由 `proxyFailThreshold` 熔断兜底，不会锁死在坏路上。
- 看门狗日志按有无代理分开写：有代理 `direct marked down for 10m0s, prefer proxy`，没代理 `no upstream proxy configured (direct only)`，不再误导排障。

**验证**

- `go vet ./...` 零告警；`internal/config`、`internal/policy`、`internal/rulefile` 单测全绿。
- 真机（OpenWrt x86_64，已部署 r232）：`build_version=1.0.1-232`、`build_commit=release-1.0.1-r232`；经 MITM 访问 `github.com` 5/5 成功，耗时 0.93 / 0.37 / 0.32 / 0.32 / 0.32s；`www.baidu.com` 0.25 / 0.03 / 0.03s 无退化；`route_proxy` 由恒 0 变为持续增长（`upstream_proxy_ok` 同步计数）。
- 过滤未削弱：`collector.github.com` 仍被规则拦（TLS 直接被拒，2.7ms 结束）。
- 部署自检：包内清单与磁盘一致（`ok:true`，缺失 0 / 被替换 0 / 多出 0）。
- 设置页复核：勾选框 `checked=true`，uci `upstream_proxy_enable=1`，二者一致。

## 安装

### opkg 系（OpenWrt 24.10 及更早版本）

```sh
# 当前只提供 x86_64 包（ARM64 包待修复后重新发布）
opkg install netsanitizer_1.0.1-r232_x86_64.ipk
/etc/init.d/netsanitizer start
```

### apk 系（OpenWrt 25.x / apk-tools 3）

```sh
apk add --allow-untrusted --force-non-repository ./netsanitizer-1.0.1-r232.apk           # x86 软路由
/etc/init.d/netsanitizer start
```

`--force-non-repository` 只用于「安装本地单个 apk 文件、它不在软件源索引里」这一场景；包未签名，必须同时带 `--allow-untrusted`，完整性靠上表 SHA256 校验。

安装前请先备份 `/etc/config/netsanitizer` 与 `/etc/config/netsanitizer_guard`：apk 侧没有 conffile 保护，重装会用包内默认配置覆盖同名文件。已经在用的设备升级时，建议只替换文件（`/usr/bin/netsanitizerd`、`/usr/bin/netsanitizerd-full`、`/etc/init.d/netsanitizer`、前端 JS），不要整包重装，以免覆盖现有设置与数据。

从 r231 及更早升级时注意：`upstream_proxy_enable` 缺键的设备会在首次重启后按「启用」处理（与你原本在设置页看到的勾选一致）；确实不想用代理的，请在设置页取消勾选，配置会写入 `0`。

## 校验

```sh
sha256sum netsanitizer_1.0.1-r232_x86_64.ipk   # 同目录附 .sha256
sha256sum netsanitizer-1.0.1-r232.apk
```

aarch64 包恢复发布后，可再自查架构（control 的 `Architecture` + data 内每个 ELF 的 `e_machine`）：

```sh
python3 tools/verify-ipk.py dist/netsanitizer_<版本>_aarch64_cortex-a53.ipk
```

未签名包用 `apk verify` 会报 `UNTRUSTED signature`，属预期，不等于包损坏。

## 装完自检

LuCI「服务 → NetSanitizer → 基本设置 → 部署自检」点「立即检查」，会把包内文件清单（`/etc/netsanitizer/package-files.lst`）与磁盘实际文件逐条比对。命令行等价：

```sh
/usr/bin/netsanitizer-deploycheck --refresh
ubus call netsanitizer deploycheck '{"refresh":true}'
```
