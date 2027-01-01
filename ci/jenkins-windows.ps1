$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows worker required' }
$env:RUSTC_WRAPPER = ''
$env:WISPKEY_PROTECTOR = 'file'
$env:DO_NOT_TRACK = '1'
$env:npm_config_min_release_age = '7'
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
