# dist —— x86_64 安装包（存放在 GitHub Releases）

1.0.1-r228 的两种包格式**同时**提供两处，任选其一：

- **仓库本目录**：`dist/netsanitizer_1.0.1-r228_x86_64.ipk`、`dist/netsanitizer-1.0.1-r228.apk`（随 git 一起 clone 即可拿到）
- **Releases 页**：https://github.com/lff2009/NetSanitizer/releases/tag/v1.0.1-r228

早前版本只挂 Releases，是因为包体积大、直传到 GitHub 常被中间链路中断；本版两个包都已确认上传成功，同时也在 git 树里留了一份，避免上传通道再出问题时拿不到包。

| 格式 | 文件 | 大小 | SHA256 | 签名 |
| --- | --- | --- | --- | --- |
| ipk（opkg） | `netsanitizer_1.0.1-r228_x86_64.ipk` | 46,906,775 B | `20a9ff5b8f700cbdb80f2753ceb90f79a519ab73e0cb4be2e7b8cb847b488c37` | 无（opkg 默认不校验） |
| apk（apk-tools） | `netsanitizer-1.0.1-r228.apk` | 47,127,078 B | `c4434ab8292d8204997cb3047566e59428f12184f3eecfdcae408d06e0f7c1d7` | 无 |

本版 apk 按需求不再签名，安装时必须带 `--allow-untrusted`。`netsanitizer.rsa.pub` 只是历史上签名包的公钥，当前包不使用。

两个包由同一份打包树生成，内容一致：apk 由 `apk-tools 3` 的 `apk mkpkg` 从 ipk 的 `data.tar.gz` 解出的同一棵文件树打出，不含任何额外私有文件。

## 本版变更（1.0.1-r228）

- **DNS 设置页新增「静态 hosts 列表」**：可以手工把域名钉到指定服务器地址，一行一条，格式 `域名 地址 [地址…]`，同一域名可给多个地址。适合把经常连不上的站点（如 github.com、api.github.com）指向实测可通的服务器。
- 落地方式是把列表写成 dnsmasq 的 `address=/域名/地址` 条目（`/etc/netsanitizer/dnsmasq.d/netsanitizer-hosts.conf`），**由 dnsmasq 直接应答**。原因是客户端只认 dnsmasq，而 dnsmasq 同时挂着两个过滤上游（Rust 边缘 `127.0.0.1#15355` 与 Go 守护 `127.0.0.1#15353`），只在守护进程内部实现会时灵时不灵；写到 dnsmasq 才能一次覆盖两条链路。
- 条目按**域名长度降序**写入：dnsmasq 的 `address=` 是按出现顺序匹配而不是最长优先，排序后 `api.github.com` 这种具体域名一定先于 `github.com` 命中。
- 内容（md5）未变化时不动 dnsmasq；变化后重启 dnsmasq 生效（`reload` 只重读 hosts/resolv，不重读 conf-dir、也不清旧缓存，实测改了地址仍返回旧 IP）。
- 插件只使用自己的目录 `/etc/netsanitizer/dnsmasq.d`：dnsmasq 已有 `confdir` 就借用（只写自己的文件），没有才设置并用标记文件 `/etc/netsanitizer/dnsmasq.confdir-owned` 记住归属，停用插件时删掉自己的文件并恢复原 `confdir`。**不动其它任何既有配置。**
- 修复 uci 读取：该列表用 `list` 而不是多行 `option`（多行 option 会被逐行解析器截断成只剩第一行）。
- 实测：`github.com` 下发三条地址，`api.github.com` 只下发起自己那条并优先命中，`codeload.github.com` 继承父域条目，未列出的站点解析不受影响；客户端侧 `curl https://github.com` 连续 3/3 成功（0.3–1.0 s，此前单 IP 经常超时）。
- 版本号升至 r228，包内 Go 守护进程 `buildVersion=1.0.1-r228`。

## 安装

### opkg 系（OpenWrt 24.10 及更早版本）

```sh
opkg install netsanitizer_1.0.1-r228_x86_64.ipk
/etc/init.d/netsanitizer start
```

### apk 系（OpenWrt 25.x / apk-tools 3）

```sh
apk add --allow-untrusted --force-non-repository ./netsanitizer-1.0.1-r228.apk
/etc/init.d/netsanitizer start
```

`--force-non-repository` 只用于「直接安装下载到本地、不在软件源索引里的单个 apk 文件」这一场景；包未签名，所以必须同时带 `--allow-untrusted`，完整性靠上表的 SHA256 校验。

安装前请先备份 `/etc/config/netsanitizer` 与 `/etc/config/netsanitizer_guard`：apk 侧没有 conffile 保护机制，重装会用包内默认配置覆盖同名文件。已经在用的设备升级时，建议直接替换文件而不是重装整包，以免覆盖现有设置与数据。

## 校验

```sh
sha256sum netsanitizer_1.0.1-r228_x86_64.ipk   # 应与上表一致（同目录附 .sha256）
sha256sum netsanitizer-1.0.1-r228.apk
```

未签名包用 `apk verify` 会报 `UNTRUSTED signature`，属预期，不等于包损坏。

## 装完自检

装好后到 LuCI「服务 → NetSanitizer → 基本设置 → 部署自检」，点「立即检查」会把包内文件清单（`/etc/netsanitizer/package-files.lst`）和磁盘实际文件逐条比对，缺失/被替换/多出都会列出来。命令行等价：

```sh
/usr/bin/netsanitizer-deploycheck --refresh
ubus call netsanitizer deploycheck '{"refresh":true}'
```
