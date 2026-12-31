# 构建与打包

## 依赖

| 组件 | 版本要求 | 说明 |
| --- | --- | --- |
| Go | 1.22+ | 主程序与 Go 侧车，纯静态（`CGO_ENABLED=0`） |
| Rust | 1.80+ | 边缘与 Rust 侧车；`x86_64-unknown-linux-musl` 交叉编译需 `cargo-zigbuild` 或 zig 工具链 |
| Python | 3.8+ | 仅打包脚本 `tools/make-ipk.py` 使用 |
| OpenWrt SDK | 可选 | 走 `Makefile` 构建时才需要 |

Go 依赖已 vendored 在 `third_party/`，`netsanitizer/src/go.mod` 用 `replace` 指向本地，构建时无需联网：

```sh
cd netsanitizer/src
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-mod=mod go build -trimpath -ldflags "-s -w" -o netsanitizerd ./cmd/netsanitizerd
```

## Rust 侧车

```sh
cd rust
cargo build --release --target x86_64-unknown-linux-musl \
  --bin netsanitizer-edge --bin netsanitizer-edge-supervisor --bin netsanitizer-engine \
  --bin netsanitizer-html --bin netsanitizer-dfi --bin netsanitizer-ips \
  --bin netsanitizer-yara --bin netsanitizer-guard
```

产物是 musl 静态二进制，直接放进 `netsanitizer/files/usr/bin/` 即可被安装包带上。
Windows 主机可用 `rust/build-musl.ps1`（zig 提供 C 工具链）。

## 组装 .ipk

`tools/make-ipk.py` 不需要 OpenWrt SDK：它按包内已有树（Go 程序 + `files/` + `luci-app-netsanitizer/`）拼出 `data.tar.gz`，写入 `control`/`conffiles`/`postinst`/`postrm`，外层按 opkg 要求的 `debian-binary + control.tar.gz + data.tar.gz` 结构打包。

```sh
python3 tools/make-ipk.py --arch x86_64 --version 1.0.1-r218
# 输出 dist/netsanitizer_1.0.1-r218_x86_64.ipk 与同名 .sha256
```

参数：

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--arch` | `x86_64` | 目标架构，写进 `control` 的 `Architecture` |
| `--version` | 读取 `netsanitizer/Makefile` 的 `PKG_VERSION-PKG_RELEASE` | 包版本 |
| `--out` | `dist/` | 输出目录 |

## 走 OpenWrt SDK

```sh
# 把 netsanitizer/ 与 luci-app-netsanitizer/ 放进 SDK 的 package/ 下
make package/netsanitizer/compile V=s
make package/luci-app-netsanitizer/compile V=s
```

`netsanitizer/Makefile` 用 Go 交叉编译主程序与 Go 侧车；x86_64 时会额外安装 `files/usr/bin/` 下的 Rust 侧车二进制。其他架构需要先按目标架构编译 Rust 侧车并替换该目录，或直接使用 `tools/make-ipk.py` 的分发方式。

## 升级行为

- `/etc/config/netsanitizer`、`/etc/config/netsanitizer_guard`、`/etc/netsanitizer/*.list`、`sni_block.txt`、部分 `rules.d` 规则登记为 conffiles，升级时保留用户修改。
- `/lib/upgrade/keep.d/netsanitizer` 让 sysupgrade 保留 `/etc/netsanitizer/`（证书、规则、快照）。
- 前端静态资源带版本戳：改动视图 JS 后同步提升 `ui-build.txt` 与 `menu.d` 里的 `action.version`，避免浏览器缓存旧界面。
