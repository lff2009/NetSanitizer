# dist —— x86_64 安装包（存放在 GitHub Releases）

二进制安装包体积较大（ipk 约 45 MB、apk 约 45 MB），放在 git 树里会让每次 clone/push 都很重，也会让推送频繁被 GitHub 前端 502 打断，所以两种格式都挂在 **Releases** 页：

- 发布页：https://github.com/lff2009/NetSanitizer/releases
- 当前版本：**1.0.1-r224**

| 格式 | 文件 | 大小 | SHA256 | 签名 |
| --- | --- | --- | --- | --- |
| ipk（opkg） | `netsanitizer_1.0.1-r224_x86_64.ipk` | 46,886,272 B | `179412f8ecf59487573c426fe4c9ed7ae9069eaf0c7012eab59c30709b58d73f` | 无（opkg 默认不校验） |
| apk（apk-tools） | `netsanitizer-1.0.1-r224.apk` | 47,099,925 B | `26cd65b9bac5db96d5d4333b235a07eaa219e275e7b9df2f002b8a2a34f9bd47` | 无 |

本版 apk 按需求不再签名，安装时必须带 `--allow-untrusted`。`netsanitizer.rsa.pub` 只是历史上签名包的公钥，当前包不使用。

## 本版变更（1.0.1-r224）

- DOM 防护不再把播放器透明交互层、结束推荐层当成空壳浮层删除：新增媒体上下文（播放器/弹幕/播放列表等祖先类名）与可交互主体判定，隐形盾、全屏浮层、SVG 浮层、浮动广告四类判据都加了豁免。修复 B 站视频页「播完不自动连播」「右侧播放列表点击无反应」。
- 屏蔽广告位被过滤后留下的加载失败空壳占位（B 站首页推荐楼层），只隐藏最内层容器，不动承载视频卡片的祖先节点。
- 版本号升至 r224，包内 Go 守护进程 `buildVersion=1.0.1-r224`。

## 安装

### opkg 系（OpenWrt 24.10 及更早版本）

```sh
opkg install netsanitizer_1.0.1-r224_x86_64.ipk
/etc/init.d/netsanitizer start
```

### apk 系（OpenWrt 25.x / apk-tools 3）

```sh
apk add --allow-untrusted --force-non-repository ./netsanitizer-1.0.1-r224.apk
/etc/init.d/netsanitizer start
```

`--force-non-repository` 只用于「直接安装下载到本地、不在软件源索引里的单个 apk 文件」这一场景；包未签名，所以必须同时带 `--allow-untrusted`，完整性靠上表的 SHA256 校验。

安装前请先备份 `/etc/config/netsanitizer` 与 `/etc/config/netsanitizer_guard`：apk 侧没有 conffile 保护机制，重装会用包内默认配置覆盖同名文件。

## 校验

```sh
sha256sum netsanitizer_1.0.1-r224_x86_64.ipk   # 应与上表一致（同目录附 .sha256）
sha256sum netsanitizer-1.0.1-r224.apk
```

未签名包用 `apk verify` 会报 `UNTRUSTED signature`，属预期，不等于包损坏。

## 装完自检

装好后到 LuCI「服务 → NetSanitizer → 基本设置 → 部署自检」，点「立即检查」会把包内文件清单（`/etc/netsanitizer/package-files.lst`）和磁盘实际文件逐条比对，缺失/被替换/多出都会列出来。命令行等价：

```sh
/usr/bin/netsanitizer-deploycheck --refresh
ubus call netsanitizer deploycheck '{"refresh":true}'
```

两个包内容一致：均由同一份 r224 打包树生成，apk 由 `apk-tools 3` 的 `apk mkpkg` 从同一棵数据树打成（未签名），不含任何额外私有文件。
