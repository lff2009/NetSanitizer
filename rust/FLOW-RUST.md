# netsanitizer-flow Rust 版（P0 抓包与流表）

这是 `netsanitizer-flow` 的 Rust 实现，替换 Go 版 P0 观察进程。CLI、默认参数和输出文件保持兼容，现有 `netsanitizerd`、DFI、LuCI 不需要改读取路径。

## 兼容面

- CLI：`-iface`、`-interval`、`-tcp-idle`、`-udp-idle`、`-max-flows`、`-max-output`、`-out-dir`、`-quic-sniff`、`-verbose`
- 默认值：`br-lan`、`1s`、`3m`、`30s`、`50000`、`2000`、`/tmp/netsanitizer-flow`
- 输出：`latest.json`、`status.json`、`closed.jsonl`（32 MB 轮转 `.1`）、`quic-sni.json`、`quic-sni.jsonl`（64 MB 轮转）
- 字段：流 ID、方向、包数/字节、`pkt_len_bins`、`iat_bins`、`bursts`、`dir_switches`、`max_gap_ms`、TCP flags、前 16 个包样本
- QUIC：真实 QUIC v1/v2 Initial 解密、AES-128-GCM、HKDF、header protection、CRYPTO 重组、TLS ClientHello SNI/ECH

## 实现要点

- AF_PACKET `SOCK_RAW` + `ETH_P_ALL`，绑定接口，`SO_RCVBUF=8 MB`，`PACKET_MR_PROMISC`，非阻塞 2 ms 轮询
- 解析 Ethernet / VLAN / QinQ、IPv4 / IPv6，只保留 TCP/UDP
- 跳过接口自身 IP；要求至少一端属于采集接口 CIDR；排除 LAN-to-LAN 与组播；`bytes` 只累计被接受的包
- UDP/443 保留 payload 供 QUIC SNI 旁路
- 首包 TCP SYN+ACK 交换 client/server；否则 `dst_lan && !src_lan` 交换
- 流表按 IP 字节序 + 端口排序；`Snapshot` 按字节降序取 top-N
- `Expire` 按 TCP/UDP idle 关闭并带样本；超过 `max-flows` 淘汰最老流
- 时间格式：优先 `TZ`，回退 `/etc/TZ`（精简固件常为 `CST-8`），不依赖 zoneinfo；因此手工运行和 procd 运行都能输出 `+08:00`

## 构建

```sh
. /home/user/.cargo/env
cargo test --bin netsanitizer-flow
cargo build --release --target x86_64-unknown-linux-musl --bin netsanitizer-flow
```

产物：`target/x86_64-unknown-linux-musl/release/netsanitizer-flow`

## 运行

手工 sidecar（不覆盖线上目录）：

```sh
mkdir -p /tmp/netsanitizer-flow-rs
TZ=Asia/Shanghai /usr/bin/netsanitizer-flow-rs \
  -iface br-lan -interval 1s \
  -out-dir /tmp/netsanitizer-flow-rs \
  -quic-sniff -verbose
```

## 上线切换

init 脚本已支持 `netsanitizer.main.flow_bin`，无需改脚本：

```sh
uci set netsanitizer.main.flow_bin=/usr/bin/netsanitizer-flow-rs
uci commit netsanitizer
/etc/init.d/netsanitizer restart
```

回滚：

```sh
uci set netsanitizer.main.flow_bin=/usr/bin/netsanitizer-flow
uci commit netsanitizer
/etc/init.d/netsanitizer restart
```

本机已在路由器执行切换：`netsanitizer.main.flow_bin=/usr/bin/netsanitizer-flow-rs`，重启后 `netsanitizer-flow-rs` 以 `-iface br-lan -interval 1s ...` 运行，原 Go `netsanitizer-flow` 已不再启动；`/tmp/netsanitizer-flow/status.json` 时间戳为 `+08:00`。

## 对拍结果

同一时段并行运行 Go 与 Rust，7 秒快照：

- `total_flows` / `shown`：`54 / 54`，流 ID 集合完全一致（`54/54`）
- `status.json`：`packets=1028`、`bytes=1318762`、`parse_errors=8`、`active_flows=54`、`closed_flows=0`、`snapshots=6`，全部一致
- 流字段：包数、字节、上下行、`pkt_len_bins`、`tcp_flags`、`bursts`、`dir_switches` 全一致
- 剩余 34 个字段差异仅为 `iat_bins` 与 `max_gap_ms`：两个独立抓包进程在 1 ms 边界取本地 `Instant` 的时间点不同，属于测量抖动，不是流表逻辑差异
- 12 秒短 idle（`-tcp-idle 2s -udp-idle 2s`）：Go 关闭 121 条、Rust 关闭 118 条，`packets` 5571 vs 5577；同样是两个 raw socket 的到达/过期时序差异

## 文件

- `src/flow_core.rs`：AF_PACKET 抓包、解析、流表、特征、快照、过期、JSON 输出
- `src/flow_main.rs`：CLI、多 iface 线程、ticker、信号处理
- `src/quicsni.rs`：QUIC Initial 解密、CRYPTO 重组、ClientHello SNI/ECH

## 测试

`cargo test --bin netsanitizer-flow` 当前 10 个测试通过：方向/长度 bins、SYN-ACK 交换、expire、top-N 快照、IPv4 UDP、VLAN、组播、时区解析、QUIC varint、ClientHello SNI。
