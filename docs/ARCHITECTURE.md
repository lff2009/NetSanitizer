# 架构

## 进程与数据流

```
                    ┌────────────────────────────── OpenWrt ──────────────────────────────┐
客户端 ─► nft TPROXY ─►│ netsanitizer-edge (TCP 28080 / UDP 28443 H3, 多实例 SO_REUSEPORT)  │
                    │        │  规则快照、页面净化、DFI 打分、媒体策略、SNI 阻断               │
                    │        ├─► netsanitizerd (18080)  高级内容动作、pageguard、cross 账本 │
                    │        ├─► netsanitizer-html      页面（DOM）净化侧车                 │
                    │        ├─► netsanitizer-dfi       DFI 流打分侧车                      │
                    │        ├─► netsanitizer-ips       情报封禁（写 nftables set）          │
                    │        └─► netsanitizer-yara      有界响应体检测（异步、超时放行）     │
DNS 53 ─► netsanitizer-edge --dns (15355) ─► 上游 DNS（清洗 HTTPS/SVCB、指纹阻断）         │
                    └──────────────────────────────────────────────────────────────────────┘
LuCI (rpcd: /usr/libexec/rpcd/netsanitizer) ─► ubus 状态 / UCI 配置 / 订阅与证书管理
```

- **Go 主程序 `netsanitizerd`**：UCI 配置、nftables 与 TPROXY 接管、证书与解密策略、ABP/uBO 规则解析、DNS 清洗、A/B 升级、rpcd 状态汇总。
- **Rust 边缘 `netsanitizer-edge`**：TCP/H3 流量边缘、规则快照（`rules.bin` mmap）、TLS/HTTP 解析、页面净化、DFI/语义打分、上游代理与按 IP 族回退。
- **双架构模式**：`arch_mode=dual`、`edge_owner=rust` 时流量边缘归 Rust，Go 保留高级动作与热备；Rust 异常时 Go 接管，恢复后自动回切。
- **多实例**：Rust 多进程 + `SO_REUSEPORT` 分片，`shards`/`h3-shards` 控制分片数；rpcd 聚合时累计计数器相加、分位数按原始样本合并，概览显示“已合并 N 实例”。

## 过滤分层

1. **DNS 层**（前置，最省资源）：仅 DNS 域名单（十几万条）+ SNI/域名规则命中直接返回 NXDOMAIN；HTTPS/SVCB 记录清洗，DoT/DoQ 阻断，指纹域名识别。
2. **网络边缘层**：SNI、域名、正则与通配规则；命中即拒或标记；H3 与 TCP 同口径。
3. **TLS/HTTP 层**：按域名策略解密或直通；解包压缩容器（gzip/brotli/zstd）、大文件与无长度声明正文；`$removeparam`、CSP、`$replace`、`$redirect`、Header 动作。
4. **页面层**：服务端 HTML 语义剪枝。规则是 **能删就物理删 DOM 节点，只有删除会带走正文的容器才退化为 CSS 隐藏**；SSR 水合页（删除会破坏播放器/框架状态）按保护规则整页跳过，改由内容层与元素隐藏处理。
5. **内容层**：JSON 语义过滤（接口级投放字段）、语义块级打分（shadow 观察 → 达标才 enforce）、跟踪参数剥离与 DNT/Sec-GPC。
6. **安全层**：IPS 情报封禁（nftables set，默认 shadow）、YARA-X 内容检测（异步、超时放行）、钓鱼/银狐评分（低于阈值拦截、高于阈值放行，拦截时在浏览器回显理由）。

## 状态与观测口径

- ubus：`ubus call netsanitizer status` 返回引擎、计数、实例、延迟分位、规则快照等。
- 计数器命名：`html_rust_attempt/ok/removed/fallback/hide`、`html_rules_seen/pages/removed/skip_hydration/skip_encoding/skip_empty/skip_overwide`、`semantic_html_dropped/hidden`、`css_pages` 等。
- `html_rules_pages` 仅在确实删除节点（n>0）时 +1；`removed=0` 并不等于引擎失效（可能是水合保护页或无服务端广告节点的页面），界面会同时展示跳过原因。
- 过滤比例 = 命中并处置的请求 / 参与判定的请求，分母不是全部流量。

## 目录职责

| 目录 | 职责 |
| --- | --- |
| `netsanitizer/src` | Go 主程序、rpcd 后端、规则解析、MITM、DNS、AB 升级 |
| `netsanitizer/files` | UCI 默认配置、init.d、运行时规则与模型、运行时二进制 |
| `luci-app-netsanitizer` | LuCI 视图（概览/设置/订阅/证书/策略/诊断/日志）、菜单与 ACL、rpcd 脚本 |
| `rust/src` | Rust 边缘与侧车：`edge_proxy`、`edge_dns`、`network`（规则）、`pageguard`、`dfi_core`、`ips_main`、`yara_main`、`htmlclean`、`semantic` |
| `third_party` | Go 依赖源码，供离线构建 |
| `tools` | 打包脚本（`.ipk` 组装） |
