# dist —— x86_64 安装包（存放在 GitHub Releases）

二进制安装包体积较大（ipk 约 45 MB、apk 约 45 MB），放在 git 树里会让每次 clone/push 都很重，也会让推送频繁被 GitHub 前端 502 打断，所以两种格式都挂在 **Releases** 页：

- 发布页：https://github.com/lff2009/NetSanitizer/releases
- 当前版本：**1.0.1-r223**

| 格式 | 文件 | 大小 | SHA256 | 签名 |
| --- | --- | --- | --- | --- |
| ipk（opkg） | `netsanitizer_1.0.1-r223_x86_64.ipk` | 46,844,070 B | `54392e1debcc26e785f76376342d0e8bcf3e098b40d4e2e5c5e39215d65d1f96` | 无（opkg 默认不校验） |
| apk（apk-tools） | `netsanitizer-1.0.1-r223.apk` | 47,047,612 B | `8a1411952486b0f3d434500891e70658a12055ae7eaa5499b38dbd4ca691f0eb` | 无 |

本版 apk 按需求不再签名，安装时必须带 `--allow-untrusted`。`netsanitizer.rsa.pub` 只是历史上签名包的公钥，当前包不使用。

## 安装

### opkg 系（OpenWrt 24.10 及更早版本）

```sh
opkg install netsanitizer_1.0.1-r223_x86_64.ipk
/etc/init.d/netsanitizer start
```

### apk 系（OpenWrt 25.x / apk-tools 3）

```sh
apk add --allow-untrusted --force-non-repository ./netsanitizer-1.0.1-r223.apk
/etc/init.d/netsanitizer start
```

`--force-non-repository` 只用于「直接安装下载到本地、不在软件源索引里的单个 apk 文件」这一场景；包未签名，所以必须同时带 `--allow-untrusted`，完整性靠上表的 SHA256 校验。

安装前请先备份 `/etc/config/netsanitizer` 与 `/etc/config/netsanitizer_guard`：apk 侧没有 conffile 保护机制，重装会用包内默认配置覆盖同名文件。

## 校验

```sh
sha256sum netsanitizer_1.0.1-r223_x86_64.ipk   # 应与上表一致（同目录附 .sha256）
sha256sum netsanitizer-1.0.1-r223.apk
```

未签名包用 `apk verify` 会报 `UNTRUSTED signature`，属预期，不等于包损坏。

## 装完自检

装好后到 LuCI「服务 → NetSanitizer → 基本设置 → 部署自检」，点「立即检查」会把包内文件清单（`/etc/netsanitizer/package-files.lst`）和磁盘实际文件逐条比对，缺失/被替换/多出都会列出来。命令行等价：

```sh
/usr/bin/netsanitizer-deploycheck --refresh
ubus call netsanitizer deploycheck '{"refresh":true}'
```

两个包内容一致：均由同一份 r223 打包树生成，apk 走 `tools/make-apk.py`（调用 apk-tools 3 的 `apk mkpkg`，未签名），不含任何额外私有文件。
