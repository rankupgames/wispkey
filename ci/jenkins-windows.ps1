$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows worker required' }
$env:RUSTC_WRAPPER = ''
$env:WISPKEY_PROTECTOR = 'file'
$env:DO_NOT_TRACK = '1'
$env:npm_config_min_release_age = '7'
New-Item -ItemType Directory -Path proof | Out-Null
python -B ci/verify.py --suite native-rust --suite native-tray | Tee-Object -FilePath proof/windows.txt
exit $LASTEXITCODE
