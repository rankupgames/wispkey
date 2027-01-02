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
# Use the Windows assembly objects shipped in the locked aws-lc-sys crate when NASM is absent.
$env:AWS_LC_SYS_PREBUILT_NASM = '1'
$env:WISPKEY_PROTECTOR = 'file'
$env:DO_NOT_TRACK = '1'
# Preserve UTF-8 compiler diagnostics when PowerShell captures Python output.
$env:PYTHONUTF8 = '1'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$env:npm_config_min_release_age = '7'

# Run only on the disposable Jenkins worker. WindowsApps can shadow Python with a Store shortcut.
if ($env:SOURCE_SHA -cnotmatch '^[a-f0-9]{40}$' -or -not $env:BUILD_NUMBER -or
    (Get-CimInstance Win32_OperatingSystem).Caption -notlike '*Windows Server 2025*') {
    throw 'Jenkins Windows Server 2025 worker required'
}
$tools = Join-Path $env:SystemDrive ('wk-' + [Guid]::NewGuid().ToString('N').Substring(0, 12))
New-Item -ItemType Directory -Path $tools | Out-Null
$env:TEMP = $env:TMP = $env:TMPDIR = $tools
$env:CARGO_TARGET_DIR = Join-Path $tools 'target'
$env:PATH = "$tools\python;$tools\node-v24.21.0-win-x64;$env:USERPROFILE\.cargo\bin;$env:PATH"

function Get-VerifiedTool([string]$Url, [string]$Sha256) {
    $path = Join-Path $tools ([IO.Path]::GetFileName($Url))
    & curl.exe --fail --silent --show-error --max-time 180 --proto '=https' --output $path $Url
    if ($LASTEXITCODE -or (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash -ne $Sha256) {
        throw "Tool download or checksum failed for $path"
    }
    return $path
}

function Install-WorkerTool([string]$Path, [string[]]$Arguments) {
    $process = Start-Process -FilePath $Path -ArgumentList $Arguments -NoNewWindow -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw "Installation failed for $Path with exit code $($process.ExitCode)" }
}

$python = Get-VerifiedTool 'https://www.python.org/ftp/python/3.13.17/python-3.13.17-amd64.exe' `
    '5da012101ba2e17113a9a1cd901e9ce1441086f2b7ecb5de06ec94163899a190'
Install-WorkerTool $python @('/quiet', 'InstallAllUsers=0', "TargetDir=$tools\python", 'Include_launcher=0',
    'Include_test=0', 'Include_pip=0', 'AssociateFiles=0', 'Shortcuts=0')
$node = Get-VerifiedTool 'https://nodejs.org/dist/v24.21.0/node-v24.21.0-win-x64.zip' `
    '158f7685b44de51f6c0df1d153526cbcd3e1bc739a8dfc607721cef75de9e541'
Expand-Archive -LiteralPath $node -DestinationPath $tools

$locator = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path -LiteralPath $locator)) {
    $base = 'https://download.visualstudio.microsoft.com/download/pr/818333a1-5ddd-4c7f-90ab-8c5c9d9fe944/'
    $digest = '83fd908a87523ed6430a7ab69473ff075ee55f04b69d7c6ee0cee1b9a30aa2f0'
    $installer = Get-VerifiedTool ($base + $digest + '/vs_BuildTools.exe') $digest
    $signature = Get-AuthenticodeSignature -LiteralPath $installer
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') {
        throw 'Invalid Microsoft Build Tools publisher'
    }
    $channel = $base + 'ed3b9b0dbf7910ab676d62db93031fe6709954463e9da2d13c1bd62f36328991/VisualStudio.17.Release.chman'
    Install-WorkerTool $installer @('--quiet', '--wait', '--norestart', '--nocache', '--channelUri', $channel,
        '--installChannelUri', $channel, '--add', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
        '--add', 'Microsoft.VisualStudio.Component.Windows11SDK.26100')
}
$compiler = & $locator -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if ($LASTEXITCODE -or -not $compiler) { throw 'Visual C++ build tools required' }

if (-not (Test-Path -LiteralPath "$env:USERPROFILE\.cargo\bin\rustup.exe")) {
    $rustup = Get-VerifiedTool 'https://static.rust-lang.org/rustup/archive/1.29.4/x86_64-pc-windows-msvc/rustup-init.exe' `
        '0dc87b5146cae6cc2f7dd73ba0c44d5937cdbb50b3937d6a5bb3b9a8f303876b'
    Install-WorkerTool $rustup @('-y', '--no-modify-path', '--profile', 'minimal', '--default-toolchain', 'stable')
}
rustup component add clippy rustfmt
if ($LASTEXITCODE) { throw 'Rust tools unavailable' }
if (-not (Test-Path -LiteralPath "$tools\python\python.exe")) { throw 'Python installation missing' }
$age = & npm.cmd config get min-release-age
if ($LASTEXITCODE -or $age -ne '7') { throw 'npm must enforce a seven-day minimum release age' }
$excluded = & npm.cmd config get min-release-age-exclude
if ($LASTEXITCODE -or $excluded) { throw 'Unexpected npm release age exclusion' }

# Use the same target directory as the desktop build so Cargo can reuse compiled dependencies.
$hostTarget = & rustc --print host-tuple
if ($LASTEXITCODE -or -not $hostTarget) { throw 'Rust host target unavailable' }
$env:CARGO_BUILD_TARGET = $hostTarget
$env:CARGO_PROFILE_DEV_DEBUG = '0'
$env:CARGO_PROFILE_TEST_DEBUG = '0'

New-Item -ItemType Directory -Path proof | Out-Null
python -B ci/verify.py --suite native-rust --suite native-tray | Tee-Object -FilePath proof/windows.txt
if ($LASTEXITCODE) { exit $LASTEXITCODE }
python -B ci/release/check_desktop.py | Tee-Object -Append -FilePath proof/windows.txt
if ($LASTEXITCODE) { exit $LASTEXITCODE }
try {
    & ./ci/fixtures/test-owner-ipc-contention.ps1
} finally {
    cargo test --locked --test owner_ipc_diagnostics controlled_pipe_delivery_after_delayed_application_read -- --exact --nocapture
    if ($LASTEXITCODE) { throw 'Controlled pipe delivery failed' }
}
