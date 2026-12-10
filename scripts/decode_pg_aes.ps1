# decode_pg_aes.ps1 - decrypt the pg.j / pg.k blobs
#
# Key: pg.i (base64, AES-256). Blob layout: IV(16) || AES-256-CBC/PKCS7.
# Read-only: transforms strings, touches no files.

param(
    [string]$KeyB64 = 'K2sA6uqOe8iTL/B75PEYPCcmCls/V57JeX/QVJKTuAY=',
    [string]$ContractBlob = 'SXXLIMiasQAZYkh4JFpgkelBD0SunEs5LCs0izeYcID6tk8raI6NXH9lbc6R57pmoMeVGuigIZ4eurD/Va2+Zg==',
    [string]$DomainBlob = 'N6tssHMW8qyjMZzVApgBpqbD3/9n15XC7Q+0pbAS9gJFO3Ef05DlHN1lbN1cfr04hYuB4ncdTAXUbF26tNxhVg=='
)

$ErrorActionPreference = 'Stop'
$key = [Convert]::FromBase64String($KeyB64)

function Decrypt-Blob([string]$b64) {
    $blob = [Convert]::FromBase64String($b64)
    $iv = $blob[0..15]
    $ct = $blob[16..($blob.Length - 1)]
    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $key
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

Write-Output ("pg.k (contract) = " + (Decrypt-Blob $ContractBlob))
Write-Output ("pg.j (domain)   = " + (Decrypt-Blob $DomainBlob))
