# netsanitizer-dfi Rust 版（P1 DFI）

这是 `netsanitizer-dfi` 的 Rust 实现，行为对齐 Go 版 `0.5.0`：

- 读取 P0：`$flow-dir/latest.json`、`$flow-dir/closed.jsonl`
- 输出：`status.json`、`latest.json`、`model.json`、`block.json`、`shadow.jsonl`
- 模式：`learn` / `shadow` / `block`
- CLI 参数与默认值同 Go 版，可直接被现有 `netsanitizerd` / LuCI 读取

## 构建

```sh
. /home/user/.cargo/env
cargo build --release --target x86_64-unknown-linux-musl --bin netsanitizer-dfi
```

产物：`target/x86_64-unknown-linux-musl/release/netsanitizer-dfi`

## 运行（与 Go 并行对拍，不抢 /tmp/netsanitizer-dfi）

```sh
mkdir -p /tmp/netsanitizer-dfi-rs
/usr/bin/netsanitizer-dfi-rs \
  -flow-dir /tmp/netsanitizer-flow \
  -out-dir /tmp/netsanitizer-dfi-rs \
  -model /tmp/netsanitizer-dfi-rs/model.json \
  -block /tmp/netsanitizer-dfi-rs/block.json \
  -shadow-log /tmp/netsanitizer-dfi-rs/shadow.jsonl \
  -mode shadow \
  -interval 1s \
  -closed-interval 30s
```

## 上线切换

由 UCI 指定二进制，procd 统一拉起（不要手工另起进程抢 `/tmp/netsanitizer-dfi`）：

```sh
uci set netsanitizer.main.dfi_bin=/usr/bin/netsanitizer-dfi-rs
uci commit netsanitizer
/etc/init.d/netsanitizer restart
```

回滚：

```sh
uci set netsanitizer.main.dfi_bin=/usr/bin/netsanitizer-dfi
uci commit netsanitizer
/etc/init.d/netsanitizer restart
```

## 本机对拍结果

在路由器上用真实 P0 快照（同一份 `latest.json`、DNS map、block events）同时运行 Go 与 Rust：

- 冻结同一份 342 条流快照、`-learn-max 0`：`342/342` 条 `score`、`class`、`reasons`、`features`、`host`、`label`、`model_prob`、`verdict` 完全一致；`total_flows`、`suspicious`、`blocked`、`model_samples` 也一致
- 关联候选 1 条：除时间字段精度（Go 纳秒 / Rust 毫秒）外，`score`、`members`、`volume_ratio`、`burst_ratio`、`gap_ms`、`reasons` 等字段一致
- 47 条 suspicious 流：除 `model_prob` 因在线训练顺序有 0.01–0.16 的小差异外，其余字段一致
- `closed.jsonl` 前 1000 条：`closed_scored=1000`、`closed_suspicious=1` 一致
- `shadow.jsonl`：2 条事件，字段和数值一致（时间格式、`<` 的 JSON 转义不同）
- `status.json`：除 `out_dir` / `model_path` / `block_path` / `version` 外一致

说明：Go 的 `sort.Slice` 和 map 遍历顺序会影响在线训练的浮点累加；Rust 侧使用稳定排序和 BTreeMap，因此模型权重会有极小差异。这是训练顺序差异，不是打分或输出结构差异。若要严格逐位一致，需要把 Go 版的排序/遍历顺序固定下来。

## 时区

Rust 不依赖 zoneinfo：优先解析 `TZ`，再回退 `/etc/TZ` 的 POSIX 写法，支持 `Asia/Shanghai`、`CST-8`、`UTC0`、`EST5` 等形式。`status.json`、`latest.json`、`model.json`、`block.json`、`shadow.jsonl` 的 RFC3339 时间输出固定偏移，例如路由器上为 `+08:00`。Go 原始 shadow 日志中已有的 UTC 时间不会被改写。

## 上线后观察

- `dfi_mode` 保持 `shadow`，不产生实际拦截
- `/usr/bin/netsanitizer-dfi-rs` 为 910,136 B，SHA256 `c41ac2b6...b63c02e2`
- 实测 Rust DFI 常驻内存约 18 MB；切换前 Go DFI 约 1.2 GB
- `status.json` 中 `source_age_sec=0`，`latest.json` 正常更新，`version=0.5.0-rs`
- Go 版可读取 Rust 写出的 `model.json`；已验证回滚方向兼容

## 文件

- `src/dfi_core.rs`：特征、打分、模型、holdout、host 上下文、关联、标签、JSON 输出
- `src/dfi_main.rs`：CLI、快照循环、closed 增量、模型保存、信号处理

## 测试

```sh
cargo test --bin netsanitizer-dfi
```

当前 8 个单元测试通过：QUIC 视频、零流、先验模型、正例训练、host 上下文、关联候选、已拦截候选跳过、时区解析（含 `EST5`、`CST-8`、`UTC0`）。
