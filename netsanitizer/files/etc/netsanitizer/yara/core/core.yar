// NetSanitizer 内置核心规则：只做高置信、低误报的内容标记。
// 默认 action=alert；需要阻断时在用户规则里显式写 action="block"。
// 不加载公共全量规则库，避免把正常页面/安装包大面积误杀。

rule NetSanitizer_CryptoMiner_JS
{
    meta:
        author = "NetSanitizer"
        description = "网页内嵌挖矿脚本特征"
        category = "crypto_miner"
        confidence = "high"
        scope = "html,js"
        severity = "high"
        action = "block"
    strings:
        $a1 = "CoinHive" ascii nocase
        $a2 = "cryptonight" ascii nocase
        $a3 = "stratum+tcp://" ascii nocase
        $a4 = "miner.start(" ascii nocase
    condition:
        2 of them
}

rule NetSanitizer_EICAR_Test
{
    meta:
        author = "NetSanitizer"
        description = "EICAR 测试标记，仅用于验证 YARA 通路"
        severity = "low"
        action = "alert"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
