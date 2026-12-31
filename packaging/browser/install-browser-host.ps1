[CmdletBinding(PositionalBinding=$false)]
param(
    [ValidateSet('Chrome', 'Edge', 'Firefox')]
    [string]$Browser,
    [string]$ExtensionId,
    [Alias("dry-run")][switch]$DryRun,
    [string]$HostPath = (Join-Path $PSScriptRoot '..\..\target\release\wispkey-browser-host.exe'),
    [Parameter(ValueFromRemainingArguments=$true)][string[]]$Options
)
$ErrorActionPreference = 'Stop'
trap {
    [Console]::Error.WriteLine("Command failed: $($_.Exception.Message)")
    [Console]::Error.WriteLine("Recovery: & '$PSCommandPath' -Browser Firefox -DryRun")
    exit 1
}
# Windows PowerShell 5.1 passes the double-dash spelling as a literal argument.
if ($Options.Count) {
    if ($Options.Count -ne 1 -or $Options[0] -cne '--dry-run' -or $PSBoundParameters.ContainsKey('DryRun')) {
        throw 'Unknown or repeated option.'
    }
    $DryRun = $true
}
if (-not $Browser) { throw 'Supply -Browser Chrome, Edge or Firefox.' }
if ($env:OS -ne 'Windows_NT') { throw 'Browser handoff currently requires Windows Hello.' }
$nativeName = 'com.wispkey.browser'
$manifestDirectory = Join-Path $env:LOCALAPPDATA 'WispKey\BrowserHost'
$manifestPath = Join-Path $manifestDirectory "$($Browser.ToLowerInvariant()).json"
$manifest = [ordered]@{
    name = $nativeName
    description = 'WispKey local browser approval host'
    path = $HostPath
    type = 'stdio'
}
switch ($Browser) {
    'Firefox' {
        if ($ExtensionId -and $ExtensionId -ne 'browser-handoff@wispkey.local') {
            throw 'Use the Firefox extension ID from the WispKey manifest.'
        }
        $manifest.allowed_extensions = @('browser-handoff@wispkey.local')
        $registryPath = "HKCU:\Software\Mozilla\NativeMessagingHosts\$nativeName"
    }
    'Chrome' {
        if ($ExtensionId -cnotmatch '^[a-p]{32}$') { throw 'Supply the extension ID from chrome://extensions.' }
        $manifest.allowed_origins = @("chrome-extension://$ExtensionId/")
        $registryPath = "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$nativeName"
    }
    'Edge' {
        if ($ExtensionId -cnotmatch '^[a-p]{32}$') { throw 'Supply the extension ID from edge://extensions.' }
        $manifest.allowed_origins = @("chrome-extension://$ExtensionId/")
        $registryPath = "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$nativeName"
    }
}
if ($DryRun) {
    Write-Output "Dry run: register WispKey for $Browser using $manifestPath"
    return
}
$hostBinary = (Get-Item -LiteralPath $HostPath).FullName
if (-not (Test-Path -LiteralPath $hostBinary -PathType Leaf)) { throw 'Build the native host first.' }
$manifest.path = $hostBinary
$null = New-Item -ItemType Directory -Path $manifestDirectory -Force
$json = $manifest | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($manifestPath, $json, [System.Text.UTF8Encoding]::new($false))
$null = New-Item -Path $registryPath -Force
Set-Item -LiteralPath $registryPath -Value $manifestPath
Write-Output "Registered WispKey for $Browser. Install the extension only in your human-controlled profile."
