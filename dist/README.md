# dist —— x86_64 安装包（存放在 GitHub Releases）

二进制安装包体积较大（ipk 约 45 MB、apk 约 45 MB），放在 git 树里会让每次 clone/push 都很重，也会让推送频繁被 GitHub 前端 502 打断，所以两种格式都挂在 **Releases** 页：

- 发布页：https://github.com/lff2009/NetSanitizer/releases
- 当前版本：**1.0.1-r223**

| 格式 | 文件 | 大小 | SHA256 | 签名 |
| --- | --- | --- | --- | --- |
| ipk（opkg） | `netsanitizer_1.0.1-r223_x86_64.ipk` | 46,832,778 B | `e5b2434cd4a73ad19dbc29559922765550bd538ae81b10b81c74b0d3879f5f08` | 无（opkg 默认不校验） |
| apk（apk-tools） | `netsanitizer-1.0.1-r223.apk` | 47,044,461 B | `35089ad65bb16d72411325649ac38849e4e545099c70beee08a169b4a085212d` | RSA-2048 签名（apk-tools v3 格式） |

公钥：`netsanitizer.rsa.pub`（本目录，keyname `netsanitizer`）。

## 安装

### opkg 系（OpenWrt 24.10 及更早版本）

```sh
opkg install netsanitizer_1.0.1-r223_x86_64.ipk
/etc/init.d/netsanitizer start
```

### apk 系（OpenWrt 25.x / apk-tools 3）

先把公钥装进信任目录，之后升级不必再加 `--allow-untrusted`：

```sh
mkdir -p /etc/apk/keys
cp netsanitizer.rsa.pub /etc/apk/keys/netsanitizer.rsa.pub

apk add --force-non-repository ./netsanitizer-1.0.1-r223.apk
/etc/init.d/netsanitizer start
```

`--force-non-repository` 只用于「直接安装下载到本地、不在软件源索引里的单个 apk 文件」这一场景；包本身是签名包，`apk verify` 会校验通过。若手上没有公钥，也可 `apk add --allow-untrusted ./netsanitizer-1.0.1-r223.apk`。

安装前请先备份 `/etc/config/netsanitizer` 与 `/etc/config/netsanitizer_guard`：apk 侧没有 conffile 保护机制，重装会用包内默认配置覆盖同名文件。

## 校验

```sh
sha256sum netsanitizer_1.0.1-r223_x86_64.ipk   # 应与上表一致（ipk 的 .sha256 文件同目录附带）
sha256sum netsanitizer-1.0.1-r223.apk
```

apk 额外可验签（需要 apk-tools 3 的 `apk` 可执行文件）：

```sh
apk verify --keys-dir /etc/apk/keys netsanitizer-1.0.1-r223.apk   # 输出 "netsanitizer-1.0.1-r223.apk: OK"
```

两个包内容一致：均由同一份 r223 打包树生成，apk 走 `tools/make-apk.py`（调用 apk-tools 3 的 `apk mkpkg` 签名），不含任何额外私有文件。
