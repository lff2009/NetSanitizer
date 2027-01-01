# 交叉编译 NetSanitizer Rust 组件到 aarch64（linux/musl 静态）
# 依赖：zig 0.14.1（C:\zig\zig\zig.exe）+ exe 包装器 C:\zig\zigcc-aarch64.exe
#       C:\zig\zigar.cmd（zig ar）、C:\zig\ld.lld.exe（链接器）
# 说明：Windows 上没有 aarch64-linux-musl-gcc，用 zig cc 伪装成 CC；ring 等带汇编的
#       依赖靠 zig 的 clang 驱动 + 内置 musl 头文件完成编译。
$ErrorActionPreference = 'Continue'

$env:CC_aarch64_unknown_linux_musl  = "C:\zig\zigcc-aarch64.exe"
$env:CXX_aarch64_unknown_linux_musl = "C:\zig\zigcc-aarch64.exe"
$env:AR_aarch64_unknown_linux_musl  = "C:\zig\zigar.cmd"
$env:CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER = "C:\zig\ld.lld.exe"
$env:ZIG_GLOBAL_CACHE_DIR = "C:\zig\cache"

Set-Location "J:\ad\NetSanitizer\rust"
$sw = [System.Diagnostics.Stopwatch]::StartNew()
cargo +stable-x86_64-pc-windows-gnu build --release --target aarch64-unknown-linux-musl --bins 2>&1
$rc = $LASTEXITCODE
"cargo exit=$rc elapsed=$([int]$sw.Elapsed.TotalMinutes)min"

$outDir = "J:\ad\NetSanitizer\rust\target\aarch64-unknown-linux-musl\release"
if (Test-Path $outDir) {
    Get-ChildItem $outDir -File | Where-Object { -not $_.Name.EndsWith('.d') } | Sort-Object Name | ForEach-Object {
        $fs = [System.IO.File]::OpenRead($_.FullName); $b = New-Object byte[] 20; $fs.Read($b, 0, 20) | Out-Null; $fs.Close()
        $m = [BitConverter]::ToUInt16($b, 18)
        "{0,-34} {1,-9} {2,12:N0} B" -f $_.Name, $(switch ($m) { 0xB7 { 'aarch64' } 0x3E { 'x86_64' } default { "m$m" } }), $_.Length
    }
} else {
    "NO OUTPUT DIR: $outDir"
}
