NetSanitizer 自定义 YARA 规则目录

- 只有 .yar / .yara 文件会被加载；.yar.disabled 表示已停用。
- 保存前请确认语法可编译；LuCI 的“YARA-X → 自定义规则”会先校验再写入。
- 规则 meta 支持：
  action = "alert" | "block" | "ban_ip"
  severity = "low" | "medium" | "high" | "critical"
  scope = "any" | "html" | "js" | "php" | "pdf" | "pe" | "elf" | "office" | "apk" | "archive" | "text" | "binary"
- 未写 action 时按 alert 处理；未写 scope 时按 any 处理。
- 修改后侧车约 2 秒内热重载；若编译失败，会保留上一版规则并在状态里记 compile_errors。
