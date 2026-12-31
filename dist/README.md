# dist —— x86_64 安装包（存放在 GitHub Releases）

二进制安装包体积较大（ipk 约 45 MB、apk 约 45 MB），放在 git 树里会让每次 clone/push 都很重，也会让推送频繁被 GitHub 前端 502 打断，所以两种格式都挂在 **Releases** 页：

- 发布页：https://github.com/lff2009/NetSanitizer/releases
- 当前版本：**1.0.1-r223**

| 格式 | 文件 | 大小 | SHA256 |
| --- | --- | --- | --- |
| ipk（opkg） | `netsanitizer_1.0.1-r223_x86_64.ipk` | 46,832,778 B | `e5b2434cd4a73ad19dbc29559922765550bd538ae81b10b81c74b0d3879f5f08` |
| apk（apk-tools） | `netsanitizer-1.0.1-r223.apk` | 47,048,902 B | `e41524ddfb71a25886c71d5e8df6bc46fa3b7d4b24d2d0eca2f1a584d44ffc4c` |

安装：

```sh
# opkg 系（OpenWrt 24.10 及更早、iStoreOS 等）
opkg install netsanitizer_1.0.1-r223_x86_64.ipk

# apk 系（apk-tools）：包未签名，需 --allow-untrusted
apk add --allow-untrusted ./netsanitizer-1.0.1-r223.apk

/etc/init.d/netsanitizer start
```

两个包内容完全一致：apk 由 `tools/make-apk.py` 直接读取 ipk 的 control 元数据与 data.tar.gz 转换而来，不含任何额外私有文件。
