# 交叉编译 NetSanitizer Go 组件到 aarch64（linux/arm64，静态，CGO off）
$ErrorActionPreference = 'Stop'
$src = "J:\ad\NetSanitizer\netsanitizer\src"
$out = "J:\ad\NetSanitizer\build\arm64"
New-Item -ItemType Directory -Force -Path $out | Out-Null

$env:GOOS = 'linux'
$env:GOARCH = 'arm64'
$env:CGO_ENABLED = '0'
$go = "J:\ad\_toolchains\go\bin\go.exe"
$ld = "-s -w -X main.buildVersion=1.0.1-232 -X main.buildCommit=release-1.0.1-r232 -X main.buildTime=2027-01-01T18:40:00Z"

$map = [ordered]@{
    'netsanitizerd'           = './cmd/netsanitizerd'
    'netsanitizer-dfi'        = './cmd/netsanitizer-dfi'
    'netsanitizer-html'       = './cmd/netsanitizer-html'
    'netsanitizer-media-tap'  = './cmd/media-tap'
    'netsanitizer-policy'     = './cmd/netsanitizer-policy'
    'netsanitizer-policy-ai'  = './cmd/netsanitizer-policy-ai'
    'netsanitizer-rules-audit'= './cmd/netsanitizer-rules-audit'
    'netsanitizer-security'   = './cmd/netsanitizer-security'
}

Push-Location $src
try {
    foreach ($k in $map.Keys) {
        $pkg = $map[$k]
        $o = Join-Path $out $k
        & $go build -trimpath -ldflags $ld -o $o $pkg
        if ($LASTEXITCODE -ne 0) { throw "go build failed: $k ($pkg)" }
        $len = (Get-Item $o).Length
        "built {0,-26} {1,12:N0} B  <- {2}" -f $k, $len, $pkg
    }
} finally {
    Pop-Location
}

# 同源副本
Copy-Item (Join-Path $out 'netsanitizer-dfi') (Join-Path $out 'netsanitizer-dfi-sec') -Force
Copy-Item (Join-Path $out 'netsanitizerd') (Join-Path $out 'netsanitizerd-full.a') -Force
Copy-Item (Join-Path $out 'netsanitizerd') (Join-Path $out 'netsanitizerd-full.b') -Force
"copies: dfi-sec / full.a / full.b"

"=== arch 复核 ==="
Get-ChildItem $out -File | Sort-Object Name | ForEach-Object {
    $fs = [System.IO.File]::OpenRead($_.FullName); $b = New-Object byte[] 20; $n = $fs.Read($b, 0, 20); $fs.Close()
    $m = [BitConverter]::ToUInt16($b, 18)
    $ms = switch ($m) { 0x3E {'x86_64'} 0xB7 {'aarch64'} default { "m$m" } }
    "{0,-28} {1,-9} {2,12:N0} B" -f $_.Name, $ms, $_.Length
}
