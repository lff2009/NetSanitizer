# dist —— x86_64 安装包（Releases + 仓库同时提供）

当前版本：**1.0.1-r230**

| 格式 | 文件 | 大小 | SHA256 | 签名 |
| --- | --- | --- | --- | --- |
| ipk（opkg） | `netsanitizer_1.0.1-r230_x86_64.ipk` | 46,924,404 B | `24532bccf47063669825ef69fe3188bb7e314428c044db45b18b0c1d980f0a9f` | 无（opkg 默认不校验） |
| apk（apk-tools 3） | `netsanitizer-1.0.1-r230.apk` | 47,131,605 B | `807e777a62bb9771db7461fc0e434108606e09592f673a8f7f66c2b98695d9d5` | 无 |

apk 按需求不签名，安装必须带 `--allow-untrusted`；`netsanitizer.rsa.pub` 只是历史签名包的公钥，当前包不使用。

两个包由同一份打包树生成：apk 由 `apk-tools 3` 的 `apk mkpkg` 从 ipk 的 `data.tar.gz` 解出的同一棵文件树打出。

## 本版变更（1.0.1-r230）

本轮解决「网页规则助手保存的规则在设置页看不到、不能手改」这个问题。

**页面助手规则并入「自定义规则」页**

- 助手此前把规则写进独立文件 `/etc/netsanitizer/rules.d/99-assistant.txt`，而设置页「自定义规则」编辑器读写的是 `99-custom.txt`，两边不通。现在助手直接写 `99-custom.txt`，保存后立刻能在「服务 → NetSanitizer → 规则 → 自定义规则」里看到并逐条修改。
- 不再整份重写文件：改为「命中即删、未命中追加」，其余行原样保留，用户自己写的注释、分组、空行不会被抹掉；单条规则长度上限 1024 字符，不再做整文件截断。
- 旧文件自动迁移：启动时把 `99-assistant.txt` 里的规则逐条并入 `99-custom.txt`（幂等），成功后旧文件收成一行注释。过渡期还常驻一个 3 秒巡检，兜住「边缘进程尚未升级、仍在写旧文件」的情况。
- 临时文件名带 PID（`*.tmp.<pid>`），助手保存与设置页保存同时发生也不会互相覆盖。

**验证**

- 新增 `internal/rulefile` 包（`NormalizePath` / `IsRuleLine` / `CountRules` / `UpsertLines` / `ReadLines` / `WriteRule`），4 个用例全绿；`GOOS=linux GOARCH=amd64 go vet ./...` 零告警。
- 真机（OpenWrt x86_64）：重启后 `99-assistant.txt` 只剩注释，两条原有规则（iqiyi、bilibili 各一条）出现在 `99-custom.txt`；`ubus call netsanitizer listread '{"target":"custom"}'` 返回 8 条，设置页可见可编辑。
- 端到端：对站点 POST 一条测试规则 → 助手返回 `{"ok":true,"count":9}` → 3 秒内该规则出现在 `99-custom.txt` 与设置页 → POST 删除后回到 8 条。

## 安装

### opkg 系（OpenWrt 24.10 及更早版本）

```sh
opkg install netsanitizer_1.0.1-r230_x86_64.ipk
/etc/init.d/netsanitizer start
```

### apk 系（OpenWrt 25.x / apk-tools 3）

```sh
apk add --allow-untrusted --force-non-repository ./netsanitizer-1.0.1-r230.apk
/etc/init.d/netsanitizer start
```

`--force-non-repository` 只用于「安装本地单个 apk 文件、它不在软件源索引里」这一场景；包未签名，必须同时带 `--allow-untrusted`，完整性靠上表 SHA256 校验。

安装前请先备份 `/etc/config/netsanitizer` 与 `/etc/config/netsanitizer_guard`：apk 侧没有 conffile 保护，重装会用包内默认配置覆盖同名文件。已经在用的设备升级时，建议只替换文件（`/usr/bin/netsanitizerd`、`/usr/bin/netsanitizerd-full`、`/etc/init.d/netsanitizer`、前端 JS），不要整包重装，以免覆盖现有设置与数据。

## 校验

```sh
sha256sum netsanitizer_1.0.1-r230_x86_64.ipk   # 同目录附 .sha256
sha256sum netsanitizer-1.0.1-r230.apk
```

未签名包用 `apk verify` 会报 `UNTRUSTED signature`，属预期，不等于包损坏。

## 装完自检

LuCI「服务 → NetSanitizer → 基本设置 → 部署自检」点「立即检查」，会把包内文件清单（`/etc/netsanitizer/package-files.lst`）与磁盘实际文件逐条比对。命令行等价：

```sh
/usr/bin/netsanitizer-deploycheck --refresh
ubus call netsanitizer deploycheck '{"refresh":true}'
```
