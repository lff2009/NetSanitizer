# NetSanitizer

OpenWrt 路由器级网络净化插件：DNS 清洗 + TLS 边缘过滤 + 页面（DOM）净化 + 内容层语义过滤 + DFI 流量识别 + IPS/YARA 安全侧车，配 LuCI 中文管理界面，网页与 App 双端去广告。

- 适用平台：**OpenWrt**（x86_64 / aarch64 / armv7 均可从源码构建；本仓库附带 x86_64 安装包）
- 包结构：Go 主程序 `netsanitizerd` + Rust 边缘 `netsanitizer-edge`（含 HTML/DFI/IPS/YARA 侧车）+ LuCI 插件 `luci-app-netsanitizer`
- 许可证：**MIT**（见 [LICENSE](LICENSE)，第三方组件见 [NOTICE](NOTICE)）

## 能力概览

| 层 | 做的事 |
| --- | --- |
| DNS | HTTPS/SVCB 记录清洗、DoT/DoQ 拦截、域名指纹阻断、仅 DNS 域名单（十几万条）前置命中；指定域名**多上游并发校验 + DoH 终裁**，专治抢答污染 |
| 网络边缘 | nftables/TPROXY 接管，SNI 与域名规则匹配，H3(QUIC) 与 TCP 双栈，规则快照 + 热加载，多进程多实例（SO_REUSEPORT） |
| TLS/HTTP | 按域名策略解密或直通，HTTP/1.1、HTTP/2、HTTP/3 回源，压缩容器解包，上游代理与按 IP 族回退 |
| 页面净化 | 服务端 HTML 语义剪枝：能删就物理删 DOM 节点，删了会带走正文才退化为 CSS 隐藏；SSR 水合页按保护规则跳过 |
| 内容层 | JSON 语义过滤（B 站等接口）、跟踪参数剥离（utm/gclid 等）、DNT/Sec-GPC、Referer 精简、元素隐藏 |
| 流量识别 | DFI 流特征 + 模型打分（shadow / enforce 两档），可疑流进候选清单，不自动封禁 |
| 安全 | IPS 情报封禁（firehol/ipsum 等公共源）、YARA-X 有界内容检测（异步、超时放行）、钓鱼与银狐评分 |
| 控制面 | LuCI：概览、设置、订阅、证书、解密策略、策略候选、诊断、日志、YARA 规则；rpcd 提供 ubus 状态 |

设计原则：**默认放行优先**（`fail_mode=open`），IPS/YARA 默认 shadow，引擎异常时不断网；规则与策略以“能删就删、误删优先规避”为准。

## 架构

```
客户端 ──► nftables TPROXY ──► netsanitizer-edge (TCP 28080 / UDP 28443 H3)
                                  │  规则快照 / 页面净化 / DFI 打分 / 媒体策略
                                  ├─► netsanitizerd (18080)  高级内容动作、pageguard、cross 账本
                                  ├─► netsanitizer-html      页面（DOM）净化侧车
                                  ├─► netsanitizer-dfi       DFI 打分侧车
                                  ├─► netsanitizer-ips       情报封禁（nftables set）
                                  └─► netsanitizer-yara      有界响应体内容检测（异步、超时放行）
DNS 53 ──► netsanitizer-edge --dns (15355) ──► 上游 DNS（清洗 HTTPS/SVCB、指纹阻断）
```

- `arch_mode=dual` 时 Go 为主控、Rust 为流量边缘（`edge_owner=rust`），Rust 异常时 Go 接管（热备）。
- 多实例：Rust 多进程 + SO_REUSEPORT 分片，rpcd 聚合状态（累计计数器相加、P95 按样本合并）。

## 目录

```
netsanitizer/                 OpenWrt 主程序包（Go + 运行时数据 + init.d）
  Makefile
  files/etc/config/netsanitizer     UCI 默认配置
  files/etc/init.d/netsanitizer     procd 启动脚本（nft/TPROXY/多实例/边缘切换）
  files/etc/netsanitizer/           规则、YARA、模型、清单、指纹等默认数据
  files/usr/bin/                    运行时二进制与维护脚本
  src/                              Go 源码（cmd/ + internal/）
luci-app-netsanitizer/        LuCI 前端与 rpcd 后端
  htdocs/luci-static/resources/view/netsanitizer/
  root/usr/libexec/rpcd/netsanitizer
  root/usr/share/luci/menu.d/ · root/usr/share/rpcd/acl.d/
rust/                         Rust 引擎（crate netsanitizer-engine）
  src/                        edge_proxy / edge_dns / network / pageguard / dfi / ips / yara / htmlclean …
third_party/                  Go 依赖源码（离线构建用，go.mod 里 replace 指向这里）
docs/                         架构与构建说明
tools/make-ipk.py             .ipk 组装脚本
tools/make-apk.py             .ipk → 签名 apk 转换脚本（apk-tools 3 mkpkg，同一棵树、同一份元数据）
dist/                         x86_64 安装包（ipk + apk）与校验值
```

## DNS 防污染（并发校验 host 列表）

设置页「DNS」分页提供 `dns_race_hosts`：名单内域名同时向所有上游并发查询，谁的答案可信用谁，而不是“谁先答就信谁”——污染答案往往就是最快的那个。

判定顺序：并发收票 → 地址合法性校验（私有/回环/保留/Teredo/6to4 直接判废）→ 两票一致提前采用 → **DoH 可信通道终裁**（明文票与加密票不一致时以 DoH 为准）→ 全票判废则返回 SERVFAIL，绝不把污染地址交给客户端。

实测（国内网络）：`gist.github.com` 的 A 记录被明文上游一致答成 `203.98.7.65`、AAAA 被多上游一致答成 `2001::1`，DoH 终裁纠正为 `20.247.166.64`；`github.com` 首页经插件代理打开由 17–19s 降到 1.1s（同时修复了 20s 等响应头超时被误判成拨号失败、跳过 h2→h1 降级重试的问题，现超时上限 30s 可配）。

## 静态 hosts 列表（指定域名指向的地址）

设置页「DNS」分页提供 `dns_static_hosts`：一条一项，格式 `域名 地址`，一个域名可写多个地址（空格或逗号分隔，支持 IPv6）。

- **生效位置在 dnsmasq**：客户端查询走的是 dnsmasq，而 dnsmasq 同时挂着 Go(15353) 与 Rust(15355) 两个过滤上游、谁先答用谁。只在上游里实现会“时灵时不灵”，所以插件把列表写成 dnsmasq 的 `address=/域名/地址`（`/etc/netsanitizer/dnsmasq.d/`，不覆盖任何既有配置），由 dnsmasq 直接应答。
- **后缀匹配**：填 `github.com` 同时覆盖 `api.github.com`、`codeload.github.com` 等子域；写得更具体的域名（如 `api.github.com`）优先，同名多地址会一起下发由客户端按顺序尝试。
- **注意子域连带**：`address=/github.com/...` 也会接管 `uploads.github.com` 这类“同一父域、但源站在别处”的子域。实测把 `github.com` 钉到三个可用地址后，GitHub Release 上传（`uploads.github.com`，真实解析 `alambic-origin.githubusercontent.com` → `20.205.243.161`）会被指到网页节点而失败。因此 `uploads.github.com` 已在内置直连名单 `passthrough.list` 中（大文件 POST 经 MITM 时上游响应头要等整个 body 收完才返回，30s 头超时必然触发），上传客户端走直连即可。
- **停用会卸载**：关闭插件（`stop_service`）时 `dns_hosts_clear` 会删掉本插件写的那份 `address=` 文件；当文件里确实有条目时用 `dnsmasq restart` 才真正卸载（`reload` 只重读 hosts/resolv，conf-dir 与已加载的 `address=` 不会变），没有条目时只 `reload`。dnsmasq 重启会有约 1~2 秒解析中断。
- **保存即生效**：保存后重写配置并重启 dnsmasq（约 1~2 秒解析中断）。dnsmasq 的 SIGHUP 不重读 conf-dir，也不会清掉已缓存的旧地址，因此不能用 reload。
- **实测（国内网络，路由侧 curl 各 3 次）**：`github.com` 单地址成功率 `20.205.243.166` 2/3（0.6~0.7s）、`20.247.166.64` 3/3（0.7~2.9s）、`140.82.113.3` 3/3（2.4~5.5s）、`20.201.28.151` 0/3、`4.237.22.38` 0/3。三者同时下发给客户端后，客户端侧 `curl https://github.com` 3/3 成功、0.3~1.0s。

## 安装（安装包）

仓库内 `dist/` 提供 **两种架构 × 两种包格式**，同架构内两种包内容完全一致（apk 由 ipk 的文件树和元数据转换而来，见 `tools/make-apk.py`）：

| 架构（包架构名） | 格式 | 文件 | 大小 | SHA256 |
| --- | --- | --- | --- | --- |
| x86_64（`x86_64`） | ipk | `netsanitizer_1.0.1-r232_x86_64.ipk` | 46,939,406 B | `e6aba046…e4471` |
| x86_64（`x86_64`） | apk | `netsanitizer-1.0.1-r232.apk` | 47,155,258 B | `c8eb7dc6…102b` |
| aarch64（`aarch64_cortex-a53`） | ipk | `netsanitizer_1.0.1-r232_aarch64_cortex-a53.ipk` | 43,987,973 B | `cec6a514…940f` |
| aarch64（`aarch64_cortex-a53`） | apk | `netsanitizer-1.0.1-r232_aarch64.apk` | 44,169,904 B | `182df56c…4ca23` |

- **ipk** 用于 opkg 系（OpenWrt 24.10 及更早）；**apk** 用于 apk 系（OpenWrt 25.x / apk-tools 3）。两种包都未签名。
- **选哪个架构**：`x86_64` 是软路由/虚拟机（OpenWrt `x86/64`）；`aarch64_cortex-a53` 是 ARM64 开发板，如 **NanoPi R2S**（Rockchip RK3328）、NanoPi R4S、R5S 等 OpenWrt `rockchip/armv8` 子目标设备。装错架构的包 opkg/apk 会直接报架构不匹配，不会装坏系统。查自己设备该用哪个：

```sh
. /etc/openwrt_release && echo $DISTRIB_ARCH   # 例如 x86_64 或 aarch64_cortex-a53
```

```sh
# ipk（opkg），按你设备的架构选文件名
opkg install netsanitizer_1.0.1-r232_aarch64_cortex-a53.ipk   # ARM64 开发板
opkg install netsanitizer_1.0.1-r232_x86_64.ipk               # x86 软路由
/etc/init.d/netsanitizer start
```

```sh
# apk（apk-tools 3）：本地单个包不在软件源索引里，装未签名包必须带 --allow-untrusted
apk add --allow-untrusted --force-non-repository ./netsanitizer-1.0.1-r232_aarch64.apk   # ARM64 开发板
apk add --allow-untrusted --force-non-repository ./netsanitizer-1.0.1-r232.apk           # x86 软路由
/etc/init.d/netsanitizer start
```

- **内存提醒**：NanoPi R2S 只有 1 GB DDR4，装完（`/usr/bin` 约 107 MB 静态二进制）后建议把资源档调到「低」并在设置页关掉不必要的引擎，见下文「按设备内存选资源档」。

- apk 包**未签名**，`apk verify` 会报 `UNTRUSTED signature`，安装时必须带 `--allow-untrusted`。完整性请用 `dist/*.sha256` 校验；`dist/netsanitizer.rsa.pub` 只是历史上签名包的公钥，当前包不再使用。
- `--force-non-repository` 只针对“直接安装本地下载的单个 apk、不在软件源索引里”的情况，与签名无关。
- 升级同名 ipk 时 `/etc/config` 与 `/etc/netsanitizer` 下的配置不会被覆盖；apk 侧没有 conffile 保护，重装前请先备份这两个目录。

- 安装后到 LuCI「服务 → NetSanitizer」启用；默认不接管流量，需要显式开启。
- 依赖：`nftables-json`、`ip-full`、`kmod-nft-tproxy`、`ca-bundle`、`openssl-util`、`zoneinfo-core`。
- 校验：`dist/*.sha256`（ipk 与 apk 各一份）。
- 装完可以在设置页「部署自检」核对文件是否装全（见下文「部署自检」）。
- GitHub Releases 页同样挂了这两个包，方便直接下载。

## 从源码构建

Go（主程序）：

```sh
cd netsanitizer/src
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o netsanitizerd ./cmd/netsanitizerd
```

Rust（边缘与侧车，musl 静态）：

```sh
cd rust
cargo build --release --target x86_64-unknown-linux-musl \
  --bin netsanitizer-edge --bin netsanitizer-engine --bin netsanitizer-html \
  --bin netsanitizer-dfi --bin netsanitizer-ips --bin netsanitizer-yara --bin netsanitizer-guard
```

打包成 `.ipk`（无需 OpenWrt SDK，仓库内脚本直接组装）：

```sh
python3 tools/make-ipk.py --arch x86_64 --version 1.0.1-r232
```

**交叉编到 ARM64（aarch64_cortex-a53）**：Go 侧直接整目录交叉编译，Rust 侧用 zig 作 CC 与链接器（仓库里给了两个 Windows/PowerShell 脚本，Linux 上把 `GOARCH`/`CC_*` 换成 seabreeze 的对应值即可）：

```powershell
tools\build-go-arm64.ps1     # GOOS=linux GOARCH=arm64 CGO_ENABLED=0 → build\arm64
tools\build-musl-arm64.ps1   # cargo --target aarch64-unknown-linux-musl（zig cc + ld.lld）→ 合并进 build\arm64
```

拿到 `build\arm64`（19 个 aarch64 静态二进制，覆盖 `/usr/bin` 里同名文件，Go 版 `netsanitizer-dfi`/`-html` 不被 Rust 同名产物替换）后，用 `--bins` 让打包脚本从外部目录取二进制：

```sh
python3 tools/make-ipk.py --arch aarch64_cortex-a53 --version 1.0.1-r232 --bins build/arm64
```

`--bins` 会在组装完文件树后覆盖 `files/usr/bin` 下的同名文件，并把 `netsanitizerd-full.a/.b` 重新写成与主程序同源的副本（避免出现「主程序 arm64、A/B 槽还是 x86」）。打完后可自查：

```sh
python3 tools/verify-ipk.py dist/netsanitizer_1.0.1-r232_aarch64_cortex-a53.ipk
# → control 的 Architecture，以及 data 内每个 ELF 的 e_machine 是否都是 aarch64
```

apk 由 ipk 转换，`tools/make-apk.py` 已把 `aarch64_cortex-a53` / `aarch64_generic` / `arm64` 映射为 apk 侧架构名 `aarch64`（转换需要 Linux 上的 `apk.static`）：

```sh
# 需要 apk-tools-static 里的 apk.static（x86_64 也能打包别的架构）
APK_STATIC=/path/to/sbin/apk.static python3 tools/make-apk.py \
  --ipk dist/netsanitizer_1.0.1-r232_aarch64_cortex-a53.ipk \
  --out dist/netsanitizer-1.0.1-r232_aarch64.apk
```

也可用 OpenWrt SDK 走 `netsanitizer/Makefile`（`make package/netsanitizer/compile V=s`）与 `luci-app-netsanitizer/Makefile`。

细节见 [docs/BUILD.md](docs/BUILD.md)，架构细节见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 默认配置（开源默认值）

| 项 | 默认 | 说明 |
| --- | --- | --- |
| `upstream_proxy` | 空 | 回源代理地址。开源默认不预置任何第三方或私有上游地址，留空即全部直连源站。 |
| `upstream_proxy_enable` | `1` | 上游代理总开关，默认开启。地址为空时等价于关闭（只走直连），不会把流量推到不存在的代理上；r232 起缺键也按开启处理，与设置页显示一致。 |
| `upstream_ip_route` | `0` | 按目标 IP 归属分流（国内直连 / 国外走代理），仅在代理开启且地址非空时生效。 |
| `dns_upstream` | 空 | 自定义上游 DNS，留空由系统 resolv.conf 决定。 |
| `rule_sub_*` | 仅公共源 | 默认只带公共过滤列表（如 AdGuard 官方列表、firehol/ipsum 情报源），不含任何私人服务器。 |
| `ips_enabled` / `yara_enabled` | `1` / `0` | IPS 默认开（shadow 记录），YARA 默认关。 |
| `dns_race_hosts` | 空 | 并发校验的域名名单（每行一个，支持后缀匹配）。留空即关闭，非名单域名走原查询路径、无额外延迟。 |
| `dns_race_validate` | `1` | 丢弃含私有/回环/保留/隧道地址（含 Teredo `2001::/32`、6to4）或被拨号证伪的应答。 |
| `dns_race_window` | `900` | 等票窗口（毫秒），两票一致立即返回。 |
| `dns_race_doh` | `https://dns.alidns.com/dns-query,https://doh.pub/dns-query` | 可信校验通道，终裁用；留空则只按明文票数决定。 |
| `dns_static_hosts` | 空 | 静态 hosts 列表（uci list，一条 `域名 地址`），由 dnsmasq 直接应答；域名后缀匹配，可填多个地址。留空即关闭。 |

## 推荐设置（开箱建议）

分两步走：**先观察、再收紧**。装完默认 `enabled='0'`，不会自动接管流量；下面是经过实测的一套值，按场景取用即可，不必全部开启。

### 第一步：接入后先观察 1 天

目标是把「接管链路是否正常」和「规则会不会误杀」分开看。这一档只接管流量、记录判定，不真的删广告。

| 项 | 推荐值 | 理由 |
| --- | --- | --- |
| `enabled` | `1` | 装完默认不接管，确认 `nft` 规则与 DNS 都生效后再放开 |
| `decrypt_mode` | `smart` | 只解密规则命中的域名 + 显式解密名单，普通站点直通；先确认兼容性再考虑 `all` |
| `semantic_mode` | `shadow` | 只记录评分候选、不删，用来判断语义引擎会不会误伤正文 |
| `dfi_mode` | `shadow` | 同理，先看候选清单再决定是否拦截 |
| `ips_mode` | `shadow` | 情报封禁误报代价高，确认名单命中都是恶意的再切 `enforce` |
| `site_watchdog` | `1` | 站点兼容性看门狗，**不要关**：关掉后个别站点会一直失败到你自己发现 |
| `pinning_learn` | `1` | 让证书固定/二次 TLS 的 App 自动学直通，而不是每次都握手失败 |

```sh
uci set netsanitizer.main.enabled='1'
uci set netsanitizer.main.decrypt_mode='smart'
uci set netsanitizer.main.semantic_mode='shadow'
uci set netsanitizer.main.dfi_mode='shadow'
uci set netsanitizer.main.ips_mode='shadow'
uci set netsanitizer.main.site_watchdog='1'
uci set netsanitizer.main.pinning_learn='1'
uci commit netsanitizer
/etc/init.d/netsanitizer restart
```

### 第二步：日常使用（稳定后收紧）

| 项 | 推荐值 | 理由 |
| --- | --- | --- |
| `decrypt_mode` | `all` | 只有被解密的页面才能做服务端 HTML 语义剪枝与 DOM 物理删除；`smart` 下大部分站点只做 DNS/URL 层拦截 |
| `semantic_mode` | `enforce` | 真正生效要靠它；先按站点降级，别整体退回 shadow |
| `semantic_site_modes` | 个别站点 `=shadow` | 出现误杀时精确到域名观察（如 `bilibili.com=shadow`），比全局关掉安全 |
| `semantic_exclude_paths` | 保留默认 | 默认已排除 `/x/playurl`、`/play/`、`/manifest`、`/heartbeat` 等取流路径，别把它们加进处理范围 |
| `dfi_mode` | `auto` | 先影子学习，holdout 达标才自动切 block；不达标自动退回 shadow |
| `html_clean_css` / `dom_clean` | `1` / `1` | 能物理删的 DOM 直接删，删了会带走正文的才退化成 CSS 隐藏 |
| `scriptlets` | `1` | 规则里的 `##+js(...)` 需要它；影响站点脚本时再按站点关 |
| `raw_scriptlets` | `0` | `#%#` 裸 JS 注入，只在自己审过规则来源时开 |
| `hls_skip_live` | `1` | 直播清单删分片会卡播放，必须保留 |
| `block_3p_cookies` | `0` | 默认关；开启后支付/登录跳转容易断，确认无碍再开 |

```sh
uci set netsanitizer.main.decrypt_mode='all'
uci set netsanitizer.main.semantic_mode='enforce'
uci set netsanitizer.main.dfi_mode='auto'
uci commit netsanitizer
/etc/init.d/netsanitizer restart
```

误杀排查顺序：`semantic_site_modes` 把该站降 shadow → 仍不对就 `semantic_exclude_sites` 整站排除 → 最后才考虑关 `semantic`。这样能保住其他站点的净化效果。

### 上游回源（有可用 HTTP 代理时）

开源版本**不预置任何上游地址**，代理要自己填。有稳定代理时建议这样配：

| 项 | 推荐值 | 理由 |
| --- | --- | --- |
| `upstream_proxy_enable` | `1`（默认即 1） | 总开关，关掉时下面的地址不生效；r232 起缺键也按开启处理，与设置页勾选一致 |
| `upstream_proxy` | `http://127.0.0.1:7890`（示例） | 只支持 `http://` 的 CONNECT；`https`/`socks` 会退回标准 Transport |
| `upstream_ip_route` | `1` | 按解析 IP 分流：国内直连、境外走代理，国内站不白绕一圈 |
| `upstream_fallback` | `1` | 首选出口失败自动换另一条；**r231 起即使设 0 也保留「直连失败→代理补一次」的单向兜底**，但设 1 才同时获得代理熔断 |
| `upstream_h2` / `upstream_utls` | `1` / `1` | 按 Chrome 指纹与 h2 回源，少踩「源站按指纹返回 403」 |
| `upstream_header_timeout` | `30`（默认） | 单位秒，范围 5–120。**不要低于 15**：h2 到 h1 的降级重试也需要在同一个窗口内完成 |
| `quic_mode` | `block` | QUIC 走 UDP，代理普遍不接管；放行会让部分站点的广告从 H3 旁路掉 |

r232 起的行为细节：某个域名**第一次**回源失败（TLS 被卡住或响应头超时，github 这类「TCP 能连、body 下不动」就是典型）就会把该 host 划进 10 分钟的「直连不可用」窗口，后续请求直接走代理，不必先白等一次超时；没配代理时日志明确写 `no upstream proxy configured (direct only)`，不会假装在走代理。

```sh
uci set netsanitizer.main.upstream_proxy_enable='1'
uci set netsanitizer.main.upstream_proxy='http://127.0.0.1:7890'
uci set netsanitizer.main.upstream_ip_route='1'
uci set netsanitizer.main.upstream_fallback='1'
uci set netsanitizer.main.upstream_h2='1'
uci set netsanitizer.main.upstream_utls='1'
uci set netsanitizer.main.quic_mode='block'
uci commit netsanitizer
/etc/init.d/netsanitizer restart
```

两个已验证的坑：

- **大文件上传不要走 MITM**：`uploads.github.com` 这类域名，上游要等整个 body 收完才回响应头，必然撞 `upstream_header_timeout`。它们已在内置 `passthrough.list`，别手动改成解密。
- **直连出口可能整段不通**：某些网络到 GitHub 的可用节点全部超时（实测 `20.27.177.113`、`4.237.22.38` 直连 15s 无响应），此时「上游连接失败」页不是规则拦截，看页面上的“已尝试路径”就能区分；r231 起这类域名会在 10 分钟内自动优先走代理。

### DNS（防污染 + 静态 hosts）

| 项 | 推荐值 | 理由 |
| --- | --- | --- |
| `dns_mode` | `force` | 只有接管 DNS 才能清洗 HTTPS/SVCB 记录里的 ECH 参数、按域名前置阻断 |
| `doh_block` | `1` | 阻止浏览器用自带 DoH 绕开接管；否则过滤会被旁路 |
| `dns_prefilter` | `0` → 观察后 `1` | 只凭域名在 DNS 层直接 NXDOMAIN，激进但可能误杀；先关着看 HTTP 层拦截是否够用 |
| `dns_race_hosts` | `github.com` 等你实际遇到的域名 | 并发多上游 + DoH 终裁，专治“最快的答案就是污染答案”；留空不影响其他域名性能 |
| `dns_static_hosts` | 只填个别解析异常域 | 由 dnsmasq 直接应答；**不要拿它当广告白名单**，它是“钉地址”不是“放行名单” |

```sh
uci set netsanitizer.main.dns_mode='force'
uci set netsanitizer.main.doh_block='1'
# 名单用逗号或换行分隔，支持后缀匹配
uci set netsanitizer.main.dns_race_hosts='github.com,gist.github.com'
uci commit netsanitizer
/etc/init.d/netsanitizer restart
```

### 按设备内存选资源档

| 内存 | 推荐 | 说明 |
| --- | --- | --- |
| ≥ 1 GB（N100 / J4125 等 x86） | `rust_instances=1`、`edge_shards=4`、`go_maxprocs=2`、`yara_enabled=0` | 单进程多分片最省内存（实测 2 进程 345MB → 1 进程 178MB），需要故障隔离再调 2–4 |
| 512 MB | `rust_instances=1`、`edge_shards=2`、`go_maxprocs=1`、`flow_enabled=0`、`media_tap_enabled=0` | 关掉旁路观察类进程，`ephemeral` 目录仍在 `/tmp` |
| 256 MB | 同上，并把 `semantic_max_kb` 降到 `256`、`max_body_kb` 降到 `1024` | 只保留 DNS + URL 层过滤，语义/DFI 建议留 shadow 或关 |

升级方式建议：**只替换文件，不整包重装**。apk 侧没有 conffile 保护，重装会用包内默认值覆盖 `/etc/config/netsanitizer`；换完去「部署自检」核对一遍（清单一致 = 没漏文件）。

## 安全与隐私

- 解密只在本机完成，证书与密钥只落在设备 `/etc/netsanitizer/`，仓库不含任何证书、私钥、CA。
- 默认 `fail_mode=open`，引擎异常时放行而不是断网。
- IPS / YARA 默认 shadow，确认误报后再切 enforce。
- 仓库内所有外部地址都是使用者自己填的，不含作者服务器、内网地址与账号信息。

## 部署自检（安装后核对文件完整性）

设置页「部署自检」标签页可以把磁盘上的实际文件与安装包内的文件清单逐条比对，判断这次升级/手工替换有没有漏文件、装错版本。

- 清单来源优先级：`/etc/netsanitizer/package-files.lst`（打包时自动生成，含路径/大小/md5）→ `/usr/lib/opkg/info/netsanitizer.list`（apk 系无此文件时退化）→ 都没有时只检查“多出文件”。
- 只校验程序与前端（`/usr/bin`、`/usr/libexec`、`/usr/share/rpcd`、`/usr/share/luci`、`/www/luci-static`、`/etc/init.d`、`/etc/hotplug.d`、`/etc/uci-defaults`、`/lib/upgrade/keep.d`），**不校验** `/etc/config` 与 `/etc/netsanitizer` 下的运行数据，所以改配置不会误报。
- 结果分四类：`缺失`（功能会直接失效）、`被替换`（大小或 md5 与包内不一致）、`多出`（不在清单内的手工文件）、`一致`；只读检查，不改动任何文件。
- 命令行等价调用：`/usr/bin/netsanitizer-deploycheck --refresh`，或 `ubus call netsanitizer deploycheck '{"refresh":true}'`；结果缓存 60 秒，`--refresh` 忽略缓存。
- 包内 `netsanitizerd-full` 是软链、现场常被做成独立副本，自检按“内容相同即通过”兼容两种形态。

### 双槽（A/B）的标准形态

升级靠 `netsanitizer-upgrade`：写非活动槽 → 切软链 → 重启 → 30 秒健康检查（看状态文件里有没有 `ruleset_id`）→ 失败自动切回原槽。所以磁盘上应该只有 **两份实体**：

```
netsanitizerd-full.a      实体（活动槽）
netsanitizerd-full.b      实体（空闲槽，下次升级写这里）
netsanitizerd-full   ->   /usr/bin/netsanitizerd-full.a
netsanitizerd        ->   /usr/bin/netsanitizerd-full
adkilld              ->   /usr/bin/netsanitizerd        # 旧名兼容链
```

手工 `cp` 覆盖部署会把 `netsanitizerd` 和 `netsanitizerd-full` 也变成独立副本（多占约 32MB），此时用两条软链换回去即可，`package-files.lst` 不用改：自检的 `wc -c` 与 `md5sum` 都跟随软链，结果仍是「一致」。

二进制备份按「每个基线只保留最近两代」管理（当前 + 上一个），旧备份留在 `/usr/bin` 会持续占 overlay；`*.bak*` 不参与自检的「多出文件」判定。

## 版本

- 当前基线：**1.0.1-r232**（Go 主程序与 Rust 边缘同版本号；x86_64 与 aarch64_cortex-a53 两种架构的安装包见 `dist/` 与 Releases）
- 包名、配置路径、二进制名统一使用 `netsanitizer` 前缀，不再保留旧名。

