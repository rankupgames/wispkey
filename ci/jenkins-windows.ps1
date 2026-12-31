[CmdletBinding(PositionalBinding=$false)]
param(
    [Alias("dry-run")][switch]$DryRun,
    [Parameter(ValueFromRemainingArguments=$true)][string[]]$Options
)
$ErrorActionPreference = 'Stop'
trap {
    [Console]::Error.WriteLine("Command failed: $($_.Exception.Message)")
    [Console]::Error.WriteLine("Recovery: & '$PSCommandPath' -DryRun")
    exit 1
}
# Windows PowerShell 5.1 passes the double-dash spelling as a literal argument.
if ($Options.Count) {
    if ($Options.Count -ne 1 -or $Options[0] -cne '--dry-run' -or $PSBoundParameters.ContainsKey('DryRun')) {
        throw 'Unknown or repeated option.'
    }
    $DryRun = $true
}
if ($DryRun) {
    Write-Output 'Dry run: Windows Rust and tray checks'
    return
}
if ($env:OS -ne 'Windows_NT') { throw 'Windows worker required' }
$env:RUSTC_WRAPPER = ''
$env:WISPKEY_PROTECTOR = 'file'
$env:DO_NOT_TRACK = '1'
$env:npm_config_min_release_age = '7'
New-Item -ItemType Directory -Path proof | Out-Null
python -B ci/verify.py --suite native-rust --suite native-tray | Tee-Object -FilePath proof/windows.txt
exit $LASTEXITCODE
