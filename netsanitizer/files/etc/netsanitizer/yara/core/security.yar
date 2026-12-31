// NetSanitizer 安全规则包 v2
// 目标：高置信、低误报地覆盖常见“下载即可疑/页面即可疑”的场景。
// action=block 仅用于特征非常明确的挖矿载荷；其余先 alert，观察误报后再晋级。
// scope 供引擎按 MIME/扩展名限制阻断范围，避免把技术文章里的示例代码当成样本阻断。
// 不加载公共全量规则库。

rule NetSanitizer_Webshell_PHP
{
    meta:
        author = "NetSanitizer"
        category = "webshell"
        confidence = "high"
        scope = "php"
        description = "PHP 一句话/管理型 WebShell 源码特征"
        severity = "critical"
        action = "alert"
    strings:
        $a1 = "eval($_POST[" ascii
        $a2 = "eval($_GET[" ascii
        $a3 = "eval($_REQUEST[" ascii
        $a4 = "assert($_POST[" ascii
        $a5 = "assert($_REQUEST[" ascii
        $a6 = "shell_exec($_POST[" ascii
        $a7 = "passthru($_REQUEST[" ascii
        $a8 = "system($_GET[" ascii
        $a9 = "base64_decode(" ascii
        $a10 = "gzinflate(" ascii
        $a11 = "@eval(" ascii
    condition:
        any of ($a1, $a2, $a3, $a4, $a5, $a6, $a7, $a8, $a11)
        or (2 of ($a9, $a10, $a11, $a1, $a2, $a3))
}

rule NetSanitizer_Webshell_JSP
{
    meta:
        author = "NetSanitizer"
        category = "webshell"
        confidence = "high"
        scope = "text"
        description = "JSP WebShell 命令执行特征"
        severity = "critical"
        action = "alert"
    strings:
        $a1 = "Runtime.getRuntime().exec(request.getParameter(" ascii
        $a2 = "ProcessBuilder(" ascii
        $a3 = "request.getParameter(" ascii
        $a4 = "defineClass(" ascii
        $a5 = "getRuntime().exec(" ascii
    condition:
        $a1 or ($a2 and $a3) or ($a4 and $a3) or ($a5 and $a3)
}

rule NetSanitizer_Webshell_ASP
{
    meta:
        author = "NetSanitizer"
        category = "webshell"
        confidence = "high"
        scope = "text"
        description = "ASP/ASPX WebShell 命令执行特征"
        severity = "critical"
        action = "alert"
    strings:
        $a1 = "eval request(" ascii nocase
        $a2 = "execute request(" ascii nocase
        $a3 = "server.createobject(\"wscript.shell\")" ascii nocase
        $a4 = "server.createobject(\"scripting.filesystemobject\")" ascii nocase
        $a5 = "request.form(" ascii nocase
    condition:
        any of ($a1, $a2)
        or ($a3 and $a5)
        or ($a4 and $a5)
}

rule NetSanitizer_Script_PS_Encoded
{
    meta:
        author = "NetSanitizer"
        category = "script_dropper"
        confidence = "medium"
        scope = "html,js"
        description = "PowerShell 编码命令/内存执行下载器"
        severity = "high"
        action = "alert"
    strings:
        $ps1 = "powershell" ascii nocase
        $ps2 = "pwsh" ascii nocase
        $enc1 = "-encodedcommand" ascii nocase
        $enc2 = "-enc " ascii nocase
        $b64 = "frombase64string" ascii nocase
        $iex1 = "invoke-expression" ascii nocase
        $iex2 = "iex(" ascii nocase
        $dl1 = "downloadstring" ascii nocase
        $dl2 = "downloadfile" ascii nocase
    condition:
        ($ps1 or $ps2)
        and (1 of ($enc1, $enc2))
        and (1 of ($b64, $iex1, $iex2))
        and (1 of ($dl1, $dl2, $b64))
}

rule NetSanitizer_Script_Certutil_Download
{
    meta:
        author = "NetSanitizer"
        category = "script_dropper"
        confidence = "high"
        scope = "html,js"
        description = "certutil 远程下载并落盘"
        severity = "high"
        action = "alert"
    strings:
        $a1 = "certutil" ascii nocase
        $a2 = "-urlcache" ascii nocase
        $a3 = "http" ascii nocase
    condition:
        all of them
}

rule NetSanitizer_Script_Bitsadmin_Download
{
    meta:
        author = "NetSanitizer"
        category = "script_dropper"
        confidence = "high"
        scope = "html,js"
        description = "bitsadmin 后台传输下载载荷"
        severity = "high"
        action = "alert"
    strings:
        $a1 = "bitsadmin" ascii nocase
        $a2 = "/transfer" ascii nocase
        $a3 = "http" ascii nocase
    condition:
        all of them
}

rule NetSanitizer_Script_Mshta_LOLBin
{
    meta:
        author = "NetSanitizer"
        category = "script_dropper"
        confidence = "high"
        scope = "html,js"
        description = "mshta 直接执行远程脚本"
        severity = "high"
        action = "alert"
    strings:
        $a1 = "mshta" ascii nocase
        $a2 = "http" ascii nocase
        $a3 = "javascript:" ascii nocase
        $a4 = "vbscript:" ascii nocase
    condition:
        $a1 and $a2 and 1 of ($a3, $a4)
}

rule NetSanitizer_PDF_Suspicious_Actions
{
    meta:
        author = "NetSanitizer"
        category = "document"
        confidence = "medium"
        scope = "pdf"
        description = "PDF 同时包含多种自动动作/脚本/嵌入对象标记"
        severity = "medium"
        action = "alert"
    strings:
        $pdf = "%PDF-" ascii
        $j1 = "/JavaScript" ascii
        $j2 = "/JS" ascii
        $o1 = "/OpenAction" ascii
        $o2 = "/AA" ascii
        $l1 = "/Launch" ascii
        $e1 = "/EmbeddedFile" ascii
        $r1 = "/RichMedia" ascii
    condition:
        $pdf at 0 and 3 of ($j1, $j2, $o1, $o2, $l1, $e1, $r1)
}

rule NetSanitizer_PE_UPX_Packed
{
    meta:
        author = "NetSanitizer"
        category = "packed_pe"
        confidence = "medium"
        scope = "pe"
        description = "UPX 加壳的 PE 可执行文件"
        severity = "medium"
        action = "alert"
    strings:
        $mz = "MZ" ascii
        $dos = "This program cannot be run in DOS mode" ascii
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX2" ascii
    condition:
        $mz at 0 and $dos and 2 of ($upx0, $upx1, $upx2)
}

rule NetSanitizer_PE_Process_Injection
{
    meta:
        author = "NetSanitizer"
        category = "injection_pe"
        confidence = "medium"
        scope = "pe"
        description = "PE 导入/字符串同时出现多种进程注入 API"
        severity = "high"
        action = "alert"
    strings:
        $mz = "MZ" ascii
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii
        $a4 = "NtUnmapViewOfSection" ascii
        $a5 = "SetWindowsHookEx" ascii
    condition:
        $mz at 0 and 3 of ($a1, $a2, $a3, $a4, $a5)
}

rule NetSanitizer_ELF_CryptoMiner
{
    meta:
        author = "NetSanitizer"
        category = "crypto_miner"
        confidence = "high"
        scope = "elf"
        description = "ELF 挖矿程序：矿池地址与矿工特征同时出现"
        severity = "critical"
        action = "block"
    strings:
        $elf = { 7F 45 4C 46 }
        $pool = "stratum+tcp://" ascii
        $m1 = "xmrig" ascii nocase
        $m2 = "minerd" ascii nocase
        $m3 = "cryptonight" ascii nocase
        $m4 = "randomx" ascii nocase
    condition:
        $elf at 0 and $pool and 1 of ($m1, $m2, $m3, $m4)
}

rule NetSanitizer_ELF_Dropper
{
    meta:
        author = "NetSanitizer"
        category = "dropper_elf"
        confidence = "medium"
        scope = "elf"
        description = "ELF 同时包含下载、提权、反弹 shell 常见字符串"
        severity = "high"
        action = "alert"
    strings:
        $elf = { 7F 45 4C 46 }
        $s1 = "/bin/sh" ascii
        $s2 = "wget " ascii
        $s3 = "curl " ascii
        $s4 = "chmod +x" ascii
        $s5 = "base64 -d" ascii
        $s6 = "nc -e" ascii
        $s7 = "/dev/tcp/" ascii
    condition:
        $elf at 0 and 3 of ($s1, $s2, $s3, $s4, $s5, $s6, $s7)
}

// v2 扩展：只覆盖明文可判定的高信号场景；v3 增加 Office/APK 解包条目规则。
rule NetSanitizer_Office_Remote_Template
{
    meta:
        author = "NetSanitizer"
        category = "office_remote_template"
        confidence = "high"
        scope = "office"
        description = "Office 关系文件引用外部 dotm/dot 模板"
        severity = "high"
        action = "alert"
    strings:
        $target = "Target=" ascii nocase
        $http = "http://" ascii nocase
        $https = "https://" ascii nocase
        $dotm = ".dotm" ascii nocase
        $dot = ".dot" ascii nocase
        $attached = "relationships/attachedTemplate" ascii nocase
        $external = "TargetMode=\"External\"" ascii nocase
    condition:
        $target and $attached and $external and 1 of ($http, $https) and 1 of ($dotm, $dot)
}

rule NetSanitizer_Office_Macro_AutoExec
{
    meta:
        author = "NetSanitizer"
        category = "office_macro"
        confidence = "medium"
        scope = "office"
        description = "Office VBA 工程包含自动执行入口或 Shell 调用"
        severity = "high"
        action = "alert"
    strings:
        $vba = "VBA" ascii wide nocase
        $this = "ThisDocument" ascii wide nocase
        $auto1 = "AutoOpen" ascii wide nocase
        $auto2 = "Document_Open" ascii wide nocase
        $auto3 = "Workbook_Open" ascii wide nocase
        $shell = "WScript.Shell" ascii wide nocase
        $create = "CreateObject" ascii wide nocase
    condition:
        $vba and $this and 1 of ($auto1, $auto2, $auto3, $shell, $create)
}

rule NetSanitizer_APK_Dangerous_Combo
{
    meta:
        author = "NetSanitizer"
        category = "apk_dangerous"
        confidence = "medium"
        scope = "apk"
        description = "DEX 同时出现短信、动态加载或命令执行能力"
        severity = "high"
        action = "alert"
    strings:
        $dex = "dex\n035" ascii
        $s1 = "sendTextMessage" ascii
        $s2 = "sendMultipartTextMessage" ascii
        $s3 = "SmsManager" ascii
        $s4 = "DexClassLoader" ascii
        $s5 = "Runtime;->exec" ascii
        $s6 = "Ljava/lang/Runtime;" ascii
    condition:
        $dex and 2 of ($s1, $s2, $s3, $s4, $s5, $s6)
}

rule NetSanitizer_APK_Manifest_Dangerous_Permissions
{
    meta:
        author = "NetSanitizer"
        category = "apk_permissions"
        confidence = "medium"
        scope = "apk"
        description = "AndroidManifest 同时申请多项高危权限"
        severity = "medium"
        action = "alert"
    strings:
        $p1 = "android.permission.SEND_SMS" ascii wide
        $p2 = "android.permission.READ_SMS" ascii wide
        $p3 = "android.permission.BIND_DEVICE_ADMIN" ascii wide
        $p4 = "android.permission.SYSTEM_ALERT_WINDOW" ascii wide
        $p5 = "android.permission.REQUEST_INSTALL_PACKAGES" ascii wide
        $p6 = "android.permission.READ_CONTACTS" ascii wide
    condition:
        3 of them
}

rule NetSanitizer_Script_IEX_Download
{
    meta:
        author = "NetSanitizer"
        category = "script_dropper"
        confidence = "high"
        scope = "html,js,text"
        description = "PowerShell 内存执行并下载远程脚本"
        severity = "high"
        action = "alert"
    strings:
        $iex1 = "invoke-expression" ascii nocase
        $iex2 = "iex(" ascii nocase
        $iex3 = "iex (" ascii nocase
        $dl1 = "downloadstring" ascii nocase
        $dl2 = "webclient" ascii nocase
        $dl3 = "net.webclient" ascii nocase
    condition:
        1 of ($iex1, $iex2, $iex3) and 1 of ($dl1, $dl2, $dl3)
}

rule NetSanitizer_HTML_Phish_Login
{
    meta:
        author = "NetSanitizer"
        category = "phishing"
        confidence = "medium"
        scope = "html"
        description = "HTML 登录页把密码表单提交到外部 HTTP 地址"
        severity = "medium"
        action = "alert"
    strings:
        $pw = "type=\"password\"" ascii nocase
        $form = "<form" ascii nocase
        $action = "action=" ascii nocase
        $http = "http://" ascii nocase
        $kw1 = "sign in" ascii nocase
        $kw2 = "log in" ascii nocase
        $kw3 = "verify" ascii nocase
    condition:
        $pw and $form and $action and $http and 1 of ($kw1, $kw2, $kw3)
}

rule NetSanitizer_PE_Stealer_Strings
{
    meta:
        author = "NetSanitizer"
        category = "credential_stealer"
        confidence = "medium"
        scope = "pe"
        description = "PE 同时引用浏览器凭据库/钱包文件"
        severity = "high"
        action = "alert"
    strings:
        $mz = "MZ" ascii
        $s1 = "Login Data" ascii wide nocase
        $s2 = "WebData" ascii wide nocase
        $s3 = "Local State" ascii wide nocase
        $s4 = "wallet.dat" ascii wide nocase
        $s5 = "MetaMask" ascii wide nocase
        $s6 = "Cookies" ascii wide nocase
    condition:
        $mz at 0 and 3 of ($s1, $s2, $s3, $s4, $s5, $s6)
}

rule NetSanitizer_PE_Ransom_Note
{
    meta:
        author = "NetSanitizer"
        category = "ransomware"
        confidence = "medium"
        scope = "pe"
        description = "PE 内嵌勒索说明与解密/赎金关键词"
        severity = "high"
        action = "alert"
    strings:
        $mz = "MZ" ascii
        $r1 = "your files have been encrypted" ascii wide nocase
        $r2 = "all your files are encrypted" ascii wide nocase
        $b1 = "bitcoin" ascii wide nocase
        $b2 = "decrypt" ascii wide nocase
        $b3 = "ransom" ascii wide nocase
    condition:
        $mz at 0 and 1 of ($r1, $r2) and 2 of ($b1, $b2, $b3)
}

rule NetSanitizer_ELF_Botnet
{
    meta:
        author = "NetSanitizer"
        category = "botnet_elf"
        confidence = "medium"
        scope = "elf"
        description = "ELF 含 Mirai/Gafgyt/Kaiten 家族特征字符串"
        severity = "high"
        action = "alert"
    strings:
        $elf = { 7F 45 4C 46 }
        $m1 = "mirai" ascii nocase
        $m2 = "gafgyt" ascii nocase
        $m3 = "kaiten" ascii nocase
        $m4 = "tsunami" ascii nocase
    condition:
        $elf at 0 and 2 of ($m1, $m2, $m3, $m4)
}
