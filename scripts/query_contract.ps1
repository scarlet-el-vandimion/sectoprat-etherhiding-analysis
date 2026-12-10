# query_contract.ps1 - read-only EtherHiding resolution
#
# Calls eth_call get() on the BSC contract, ABI-decodes the returned string,
# strips START/FINISH, base64-decodes the payload, and AES-256-CBC decrypts it
# with the pg.i key. No wallet, no key, no transaction.

param(
    [string]$Contract = '0x21d2251e1b1ae607ec739cda3a6088a51abdc222',
    [string]$Selector = '0x6d4ce63c',
    [string]$KeyB64 = 'K2sA6uqOe8iTL/B75PEYPCcmCls/V57JeX/QVJKTuAY=',
    [int]$Port = 80
)

$ErrorActionPreference = 'Stop'

$rpcUrls = @(
    'https://bsc-dataseed1.binance.org/',
    'https://bsc-dataseed2.binance.org/',
    'https://bsc-dataseed3.binance.org/',
    'https://bsc-dataseed4.binance.org/',
    'https://bsc-dataseed1.defibit.io/',
    'https://bsc-dataseed2.defibit.io/',
    'https://bsc-dataseed3.defibit.io/',
    'https://bsc-dataseed4.defibit.io/',
    'https://bsc-dataseed1.ninicoin.io/',
    'https://bsc-dataseed2.ninicoin.io/',
    'https://bsc-dataseed3.ninicoin.io/',
    'https://bsc-dataseed4.ninicoin.io/'
)

$request = [ordered]@{
    jsonrpc = '2.0'
    id      = 44
    method  = 'eth_call'
    params  = @(
        [ordered]@{ to = $Contract; data = $Selector },
        'latest'
    )
} | ConvertTo-Json -Depth 8 -Compress

function Decode-AbiString([byte[]]$bytes) {
    if ($bytes.Length -lt 64) { throw 'ABI result too short' }
    # ABI words are big-endian.
    $offset = 0
    for ($i = 0; $i -lt 32; $i++) { $offset = ($offset * 256) + $bytes[$i] }
    if ($offset + 32 -gt $bytes.Length) { throw 'bad ABI offset' }
    $len = 0
    for ($i = 0; $i -lt 32; $i++) {
        $len = ($len * 256) + $bytes[$offset + $i]
    }
    if ($offset + 32 + $len -gt $bytes.Length) { throw 'bad ABI length' }
    return [Text.Encoding]::UTF8.GetString($bytes, $offset + 32, $len)
}

function Decode-Payload([string]$b64) {
    $blob = [Convert]::FromBase64String($b64)
    $iv = $blob[0..15]
    $ct = $blob[16..($blob.Length - 1)]
    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = [Convert]::FromBase64String($KeyB64)
        $aes.IV = $iv
        $dec = $aes.CreateDecryptor()
        try {
            $pt = $dec.TransformFinalBlock($ct, 0, $ct.Length)
            return [Text.Encoding]::UTF8.GetString($pt)
        } finally {
            $dec.Dispose()
        }
    } finally {
        $aes.Dispose()
    }
}

foreach ($url in $rpcUrls) {
    try {
        $resp = Invoke-RestMethod -Uri $url -Method Post -Body $request `
            -ContentType 'application/json' -TimeoutSec 25
        if (-not $resp.result) { continue }

        $hex = $resp.result
        if ($hex.StartsWith('0x')) { $hex = $hex.Substring(2) }
        if ($hex.Length % 2 -ne 0) { $hex += '0' }

        $bytes = [byte[]]::new([int]($hex.Length / 2))
        for ($i = 0; $i -lt $bytes.Length; $i++) {
            $bytes[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16)
        }

        $text = Decode-AbiString $bytes
        Write-Output ("rpc:     " + $url)
        Write-Output ("onchain: " + $text)

        $m = [regex]::Match($text, 'START(.*?)FINISH')
        if (-not $m.Success) { Write-Output 'error: START/FINISH not found'; exit 1 }

        $hostIp = Decode-Payload $m.Groups[1].Value
        Write-Output ("c2:      " + $hostIp + ":" + $Port)
        exit 0
    }
    catch {
        Write-Verbose ("rpc failed: " + $url + " - " + $_.Exception.Message)
    }
}

Write-Output 'error: all RPC endpoints failed'
exit 1
