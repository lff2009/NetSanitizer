# 交叉编译 NetSanitizer Rust 引擎（x86_64 OpenWrt / musl 静态）
# 依赖：zig 0.14.1（C:\zig\zig）+ 包装器 C:\zig\zigcc.exe、C:\zig\zigar.cmd、C:\zig\ld.lld.exe
# 说明：Windows 本机无 musl-gcc / MSVC link.exe，故用 zig cc 作 CC、rust-lld 作链接器。
# 包装器源码见 C:\zig\zigcc.c（把 cc-rs 传来的 --target=x86_64-unknown-linux-musl 改写为 zig 的 -target x86_64-linux-musl）

$env:CC_x86_64_unknown_linux_musl   = "C:\zig\zigcc.exe"
$env:CXX_x86_64_unknown_linux_musl  = "C:\zig\zigcc.exe"
$env:AR_x86_64_unknown_linux_musl   = "C:\zig\zigar.cmd"
$env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "C:\zig\ld.lld.exe"
$env:ZIG_GLOBAL_CACHE_DIR = "C:\zig\cache"

Set-Location "J:\ad\rust"
cargo +stable-x86_64-pc-windows-gnu build --release --target x86_64-unknown-linux-musl --bin netsanitizer-engine

Write-Host "产物: J:\ad\rust\target\x86_64-unknown-linux-musl\release\netsanitizer-engine"
