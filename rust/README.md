# NetSanitizer Rust Engine

这是 NetSanitizer 的 Rust 双引擎实现，对应现有 Go 版的两个引擎：

- **第一引擎 `RuleSet`**：URL/域名规则匹配 + 元素隐藏 CSS + scriptlet；
- **第二引擎 `SemanticEngine`**：JSON 内容层语义过滤 + 自定义规则 + 线性评分。

目标是先做到“规则解析、匹配语义、元素隐藏、内容过滤”与现有 Go 引擎对拍一致，再通过 sidecar 接入 `netsanitizerd`，而不是一上来替换 TLS/HTTP2/HTTP3 这些网络层。

## 当前实现范围

### 第一引擎

- `||example.com^`、`|https://...`、裸域名、hosts 格式；
- 路径子串、`*` 通配、`/regex/`、`^` 分隔符；
- `@@` 例外、`$important`、`$badfilter`；
- `$third-party` / `$first-party`、`$domain=`（含 `/regex/` 与 `~` 排除）、`$denyallow`、`$to`；
- `$script` / `$image` / `$xhr` / `$document` 等资源类型，`$~image` 排除；
- `$method=GET|POST`；
- `$redirect`、`$replace`、`$removeparam`、`$cookie`、`$header`、`$csp`、`$permissions`、`$set-cookie`、`$webrtc`、`$inline-script`、`$inline-font`；
- 元素隐藏：`##`、`#@#`、`#?#`、`#$#`；通用/站点规则、`~` 排除、48KB 通用上限；
- scriptlet：`set-constant`、`aopr`、`aopw`、`no-setTimeout-if`、`no-setInterval-if`、`prevent-fetch`；
- B 站/kafan 内置兜底选择器；
- `||*.example.com^` 前导通配已按“基域 + 子域”处理；Go 版也同步修了这个历史 bug。

### 第二引擎

- 站点白名单（含 `*`）与自定义规则站点；
- 内置强规则：`is_ad`、`is_ad_loc`、`goto=ad`、`ad_info`、`ad_type` 等；
- 自定义规则：`site`、`match` 多字段、`a.b` 路径、`*` 非空、`/regex/`、`drop`、`remove`；
- 线性评分：默认权重、`shadow` / `enforce`、站点阈值、等级偏移；
- 输出候选路径、分数、原因，便于影子模式记录。

## 编译

```bash
cargo test
cargo build --release
cargo build --release --target x86_64-unknown-linux-musl
```

静态 musl 产物约 2.5MB：

```text
target/x86_64-unknown-linux-musl/release/netsanitizer-engine
```

### guard 二进制

`netsanitizer-guard` 是独立的 TCP/SNI 采集与执行器，不替换 Go 代理，也不做 MITM：

```bash
cargo build --release --bin netsanitizer-guard --target x86_64-unknown-linux-musl
```

产物约 600KB。用法见 `docs/netsanitizer-guard-shadow.md` 和
`docs/netsanitizer-guard-enforce.md`。

```bash
netsanitizer-guard export --rules /etc/netsanitizer/rules.d \
  --out /tmp/netsanitizer-guard/domains.txt
netsanitizer-guard run --feed /tmp/netsanitizer-guard/domains.txt \
  --iface br-lan \
  --log /tmp/netsanitizer-guard/shadow.jsonl \
  --status /tmp/netsanitizer-guard/status.json
```

`export` 只导出无 `$` 修饰符、无路径、无通配符的纯域名规则；默认 `--mode shadow`
只写 `action=would_block`，不修改 nftables/iptables。

enforce 需要先加载 nft 表，再启动：

```bash
nft -f /tmp/netsanitizer-guard/netsanitizer-guard.nft
netsanitizer-guard run --feed /tmp/netsanitizer-guard/domains.txt \
  --mode enforce --iface br-lan \
  --nft-table netsanitizer_guard --nft-set block_flow --nft-timeout 15
```

enforce 只把命中的**单条五元组**写入 `block_flow`，由内核在 prerouting 阶段
`reject with tcp reset`；命令失败时自动退回 shadow，不会继续写 nft。

procd 常驻、UCI 配置和 LuCI 开关见 `docs/netsanitizer-guard-service.md`。

## 命令行

```bash
# 单条 URL 匹配
netsanitizer-engine match --rules /etc/netsanitizer/rules.d \
  --url 'https://ads.example.com/a.js' --host ads.example.com --dest script

# 批量匹配（stdin 传 JSON 数组）
netsanitizer-engine match-batch --rules /etc/netsanitizer/rules.d < requests.json

# 生成站点 CSS
netsanitizer-engine css --rules /etc/netsanitizer/rules.d --host www.bilibili.com

# 生成 scriptlet
netsanitizer-engine scriptlet --rules /etc/netsanitizer/rules.d --host www.bilibili.com --max 8

# 内容层改写
netsanitizer-engine rewrite --host api.bilibili.com --sites bilibili.com \
  --body response.json --custom semantic.rules.json --mode enforce
```

## sidecar 协议

`netsanitizer-engine serve` 从 stdin 读 JSONL，每行一个请求，stdout 回一行结果。请求带 `id`，响应原样回传：

```json
{"id":1,"cmd":"ping"}
{"id":2,"cmd":"match","host":"ads.example.com","url":"https://ads.example.com/a.js","dest":"script"}
{"id":3,"cmd":"css","host":"www.bilibili.com"}
{"id":4,"cmd":"rewrite","host":"api.bilibili.com","body":"{\"items\":[{\"is_ad\":true}]}"}
{"id":5,"cmd":"reload"}
```

启动：

```bash
netsanitizer-engine serve --rules /etc/netsanitizer/rules.d \
  --sites bilibili.com --custom /etc/netsanitizer/semantic.rules.json \
  --mode shadow
```

## 对拍

`parity.py` 用同一批规则同时跑 Go 引擎和 Rust 引擎，比较 `block/rule/redirect/remove_*/csp/permissions/set-cookie/webrtc`。

当前结果：

- 30 条合成网络规则对拍：0 差异；
- 路由器真实 `rules.d`（485,545 行、11 个文件、约 17MB）抽 8 类请求对拍：0 差异；
- 真实规则 CSS：B 站 1286 条 / 49,346 字节，example.com 1202 条 / 43,999 字节，与 Go 字节级一致；
- 第二引擎强规则 + 自定义规则 + 评分：JSON 语义一致（键顺序不同，比较时先解析 JSON）。

## 与 Go 版的关系

Rust 引擎**不替换** MITM/CA/HTTP2/HTTP3/DNS/统计层，先以 sidecar 方式接到现有 `netsanitizerd`：

1. Go 主进程保留现有网络链路；
2. 通过 `netsanitizer-engine serve` 的 JSONL 协议把 `match` / `css` / `rewrite` 发给 Rust；
3. 先跑 `shadow`，对同一请求记录 Go/Rust 决策差异，不改变线上行为；
4. 差异归零后切 `enforce`，再评估把 TLS/HTTP3 层也迁到 Rust。

## 边缘运行时（netsanitizer-edge）的多实例与状态

生产边缘是 `netsanitizer-edge`（不是上面的 sidecar 形态），两层并发控制：

| 概念 | 参数 | 说明 |
| --- | --- | --- |
| 接收分片 | `--shards` / uci `edge_shards` | 单进程内同端口多个 `SO_REUSEPORT` listener，默认 = Tokio worker 数（上限 4）。共享一份规则集/计数器/证书缓存 |
| H3 分片 | `--h3-shards` / uci `edge_h3_shards` | 单进程内多个 QUIC UDP socket，默认 `min(2, 分片数)`；QUIC 握手是 CPU 热点 |
| 进程实例 | `--instance` / `--instances` / uci `rust_instances` | 多个进程监听同一端口（每进程默认 1 个 listener）。规则集每进程一份，默认 1 |

多进程时的状态：

- 实例 i 写 `/tmp/netsanitizer-<端口>.status.<i>`；实例 0 额外写聚合文件 `/tmp/netsanitizer-<端口>.status`。
- 聚合只加**累计型**字段（`counters`、`h3_*`、`socket_shards`、`cache_*`、`anti_*`、`page_guard.*`、`rust_engine.hits/blocks/errors/latent_pages/latent_candidates`、`top_hosts`/`top_rules` 的计数、`recent`/`traces`、`latent_recent`），DNS 命中率按合并后的 hits/misses 重算；`page_guard.risk`/`recent` 按 host/事件键去重合并，`risk_hosts`/`enforced_hosts` 取各实例最大值（同一站点可能同时出现在两个实例里）；规则数等配置量取实例 0。
- 计数器在 JSON 里有两份：`counters` 子对象，以及 `#[serde(flatten)]` 展开到顶层的同名标量（LuCI 概览读的是顶层）。两份都要相加——只加 `counters` 会出现「骨架里总数 155、页面顶部 141」这种自相矛盾。
- `cache_hit_avg_us` 按各实例的 `cache_hits` 加权平均（必须先于 hits 合并计算）；`cache_size` 相加，因为每个进程是独立的匹配缓存。
- `top_hosts`/`top_rules` 按名字合并计数后重新排序取前 8；`h3_last_sni`/`h3_last_reason` 取第一个非空值（"最近一次"语义，不是计数）。
- 分阶段延迟（`latency.*`）由各实例另写一份明细 `/tmp/netsanitizer-<端口>.status.<i>.lat`（`count`/`sum`/`max` + 最近 256 个样本），实例 0 聚合时把样本汇到一起重算 p50/p95/p99，`avg=max` 之外的字段按 `sum/count` 重算，`rust_engine.match_ops/match_p95_ns/match_avg_ns` 同步跟合并后的 `match` 行。分位数不能相加也不能按实例平均（会吃掉长尾），只能用原始样本重算。
- `latency.merged_instances` 是实际参与合并的实例数，`latency.partial=true` 表示没覆盖到全部配置实例（兄弟掉线 / 明细文件过期），此时列表仍显示已合并的那部分而不是悄悄退回实例 0。
- 只合并 mtime ≤12s 的兄弟文件，进程被杀后的残留计数不会被永久累加。
- `rpcd` 的 `status_file()` 只在聚合文件新鲜（≤15s）时使用它，否则取 mtime 最新的实例文件，避免实例 0 挂掉后页面显示冻结数字。
- DNS（`dns_listen_edge`）与 `dns_map` 只由实例 0 承担，其余实例 `--dns-listen off`。

H3 计数口径：

- `h3_errors`：真故障（协议错误、非 benign 的 accept 失败、回退 h2 也失败）。
- `h3_upstream_fail`：上游 H3 建连/请求失败但已回退 h2（对客户端仍成功）。
- `h3_fallback_failed`：回退 h2 后仍失败（客户端收到 502）。

## 已知边界

- 正则使用 Rust `regex`，与 Go `regexp` 同为 RE2 风格，不支持 lookaround/反向引用；
- `#%#` 裸 JS 只保存，默认是否注入仍由运行时开关控制；
- 还没有二进制规则快照，启动时从 rules.d 重新解析；37k 条合成规则冷启动约 0.16s，路由器真实 485k 行 rules.d 冷启动约 4.7s；
- 尚未接入 `netsanitizerd` 的 UCI/LuCI/诊断中心；下一步是加 `engine_mode=go|shadow|rust` 与 sidecar 管理。

## 非 UTF-8 页面（GBK/Shift-JIS）的改写口径

bbs.kafan.cn 这类站点响应头写 `charset=gbk`，正文是 GBK 字节。历史上整条链路有三处会把它毁掉，全部改成「按字节处理」或「先解成 UTF-8 再按原编码写回」：

| 环节 | 旧做法 | 现在的做法 |
| --- | --- | --- |
| Rust 注入 CSS/脚本 | `String::from_utf8_lossy` → 拼标签 → `into_bytes()`，整页中文变 U+FFFD | `find_bytes_ci` 按字节找 `</head>`/`</body>`；非 UTF-8 页面先把片段降级成纯 ASCII（JS 用 `\uXXXX`、CSS 用 `\XXXX `），再按字节插入 |
| Rust → Go 动作委派 | 正文塞进 JSON 字符串（`from_utf8_lossy`），Go 收到的已是 U+FFFD | 非 UTF-8 正文走 `body_b64`（base64），Go 侧解码后处理，响应也回 `body_b64` |
| Go 侧 DOM 净化/注入 | `x/net/html` 直接解析 GBK，tokenizer 把非法字节换成 U+FFFD | 按 Content-Type 的 charset 用 `x/text` 解成 UTF-8 再处理，返回前编回原 charset；编码失败则整页放弃改写。`HTMLClean`/`HTMLFilter`/`DOMClean` 再加一道 `utf8.ValidString` 兜底 |
| Rust `netsanitizer-html` 侧车 | `lol_html` 直接吃 GBK 字节，同样出 U+FFFD | `clean()` 入口判定非 UTF-8 直接返回原字节（`aborted=non_utf8_page`） |

代价：非 UTF-8 页面的 DOM 物理删除改由 Go 侧做「解成 UTF-8 → 净化 → 编回原 charset」的往返，Rust 的 `netsanitizer-html` 侧车对这类页面直接跳过（不想在侧车里塞字符集表）；CSS 隐藏、脚本注入、网络层拦截不受影响。

**不要用「跳过注入」来换安全**：第一版是「片段含非 ASCII 且页面非 UTF-8 就放弃注入」，结果 bbs.kafan.cn 上助手悬浮按钮和 pageguard 直接不出现（用户看到的就是“净化引擎失效”）。正确做法是把片段降级成 ASCII 转义后照常注入——ASCII 在所有目标编码里字节一致，JS 的 `\uXXXX` 和 CSS 的 `\XXXX ` 语义不变。两侧口径必须一致：`edge_proxy.rs::escape_js_snippet/escape_css_snippet` 与 Go `mitm.go::escapeJSSnippet/escapeCSSSnippet`（`injectCSS`/`injectScript`/`injectGoScript` 三处入口都套）。

验证口径是抓包看四个量——响应体 `EF BF BD` 计数为 0、在 UTF-8 严格解码下失败（说明仍是 GBK）、`id="netsanitizer-inject"` 与 `id="netsanitizer-assistant"` 都存在、抽出的助手脚本能过 `node --check`。

