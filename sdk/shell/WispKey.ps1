# Dot-source this file. The function makes one request per explicit call.
function Invoke-WispKeyProbe {
    $sdk = Join-Path $PSScriptRoot '../python/wispkey_sdk.py'
    & python -I -B $sdk @args
}
