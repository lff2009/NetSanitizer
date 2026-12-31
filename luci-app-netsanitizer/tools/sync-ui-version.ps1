# 同步 LuCI 前端版本号
#
# 为什么需要这个脚本：
#   LuCI 给视图 JS 拼的 URL 是 /luci-static/resources/view/netsanitizer/<view>.js?v=<menu.d 里 action.version>。
#   version 不变，浏览器就把新文件当成同一个资源用旧缓存（Chrome 即使 Ctrl+F5 也可能
#   因扩展/磁盘缓存仍拿到旧内容）。所以每次改前端都必须让 version 变化。
#
# 用法：改完 JS（记得同时 bump 里面的 UI_BUILD 常量）后运行
#   pwsh -File J:\ad\luci-app-netsanitizer\tools\sync-ui-version.ps1
# 它会把 menu.d 里各页 version 对齐到对应 JS 的 UI_BUILD，输出“视图 -> version”。

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$viewDir = Join-Path $root 'htdocs\luci-static\resources\view\netsanitizer'
$menuPath = Join-Path $root 'root\usr\share\luci\menu.d\luci-app-netsanitizer.json'

$menu = Get-Content -LiteralPath $menuPath -Raw
$map = @()

Get-ChildItem -LiteralPath $viewDir -Filter '*.js' | ForEach-Object {
	$text = Get-Content -LiteralPath $_.FullName -Raw
	if ($text -match "var UI_BUILD = '([0-9A-Za-z\-]+)'") {
		$map += [pscustomobject]@{ View = $_.BaseName; Build = $Matches[1] }
	}
}

if (-not $map) {
	Write-Host '没有找到带 UI_BUILD 的视图，未修改 menu.d'
	return
}

foreach ($m in $map) {
	$newVer = '108-' + ($m.Build -replace '-', '')
	$pattern = '("path":\s*"netsanitizer/' + [regex]::Escape($m.View) + '",\s*\r?\n\s*"version":\s*")[^"]*(")'
	if ($menu -match $pattern) {
		$menu = [regex]::Replace($menu, $pattern, ('${1}' + $newVer + '${2}'))
		Write-Host ("{0} -> {1}" -f $m.View, $newVer)
	}
	else {
		Write-Host ("{0}: menu 里没有对应条目，跳过" -f $m.View)
	}
}

Set-Content -LiteralPath $menuPath -Value $menu -NoNewline
Write-Host "已写入 $menuPath"
