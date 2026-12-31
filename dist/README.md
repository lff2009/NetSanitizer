# dist —— x86_64 安装包（存放在 GitHub Releases）

二进制安装包体积较大（ipk 约 45 MB、apk 约 45 MB），放在 git 树里会让每次 clone/push 都很重，也会让推送频繁被 GitHub 前端 502 打断，所以两种格式都挂在 **Releases** 页：

- 发布页：https://github.com/lff2009/NetSanitizer/releases
- 当前版本：**1.0.1-r225**

| 格式 | 文件 | 大小 | SHA256 | 签名 |
| --- | --- | --- | --- | --- |
| ipk（opkg） | `netsanitizer_1.0.1-r225_x86_64.ipk` | 46,982,922 B | `96786a6d5a5743e067db213031b5b3346752a9f5d4f3fca3b1f8bdc6eb5ec1ca` | 无（opkg 默认不校验） |
| apk（apk-tools） | `netsanitizer-1.0.1-r225.apk` | 47,212,287 B | `4230e3664df3b9d6be48a5417bbb65f54b332a9f10841b67ecb7714fda65ab12` | 无 |

本版 apk 按需求不再签名，安装时必须带 `--allow-untrusted`。`netsanitizer.rsa.pub` 只是历史上签名包的公钥，当前包不使用。

## 本版变更（1.0.1-r225）

- 修复 HTTP/3（QUIC）通道上「整页不净化」：以前只要响应带任意 `Content-Encoding` 就不缓冲改写，而 B 站等 CDN 即便收到 `Accept-Encoding: identity` 也回 `br` 压缩体，结果是 H3 上助手按钮不出现、内置隐藏 CSS 不生效。现在 `gzip/deflate/br` 都先解压再改写，只有 zstd 等没有解码器的编码才原样透传。
- 修复站点专属隐藏规则被丢弃：规则提供进程 `netsanitizer-engine` 升到当前源码，B 站首页推荐楼层的 `.recommended-swipe:has(...)` 等内置规则重新生效；同时边缘新增独立 id（`netsanitizer-site`）注入一份站点专属 CSS，绕开「选择器名里没 ad 字样就被当泛化规则丢掉」的过滤。
- 效果：B 站首页「加载失败」空壳广告位整块收起，后面的视频卡片自动回流上移；插件助手按钮在 B 站首页与视频页正常出现。
- 版本号升至 r225。

---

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
