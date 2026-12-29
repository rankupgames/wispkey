# Dot-source this file. The function makes one request per explicit call.
function Invoke-WispKeyProbe {
    if ($args.Count -ne 3) {
        throw 'Expected CLI CONFIG PROVIDER'
    }
    $sdk = Join-Path $PSScriptRoot '../python/wispkey_sdk.py'
    & python -I -B $sdk $args[0] $args[1] $args[2]
}
