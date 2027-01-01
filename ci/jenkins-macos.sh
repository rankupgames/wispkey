#!/usr/bin/env bash
set -euo pipefail
[[ -n "${WISPKEY_CI_SUPERVISED:-}" ]] ||
    exec "${PYTHON:-python3}" -B "$(dirname "$0")/command_line.py" "$BASH" "$0" "$@"
if [[ $# == 3 && $3 == --dry-run && $2 =~ ^macos(-tray)?$ && $1 =~ ^(check|cleanup)$ ]]; then
    echo "Dry run: $1 $2"
    exit 0
fi
[[ $# == 2 && $2 =~ ^macos(-tray)?$ && $1 =~ ^(check|cleanup)$ ]] || exit 2
[[ ${BUILD_NUMBER:-} =~ ^[1-9][0-9]*$ ]] || exit 2
[[ ${RUNNER_TEMP:-} == /* && -d $RUNNER_TEMP && $RUNNER_TEMP != / ]] || exit 2
work="$RUNNER_TEMP/wispkey-$BUILD_NUMBER"
[[ ! -L $work ]] || exit 1
if [[ $1 == cleanup ]]; then
    rm -rf -- "$work"
    [[ ! -e $work ]]
    exit
fi

[[ $(uname -s) == Darwin && $(uname -m) == arm64 ]] || exit 1
[[ ${SOURCE_SHA:-} =~ ^[0-9a-f]{40}$ && '$Format:%H$' == "$SOURCE_SHA" ]] || exit 1
mkdir -m 700 "$work"
# Helper programs require plain path components. macOS also limits socket paths.
scratch="$(mktemp -d "$(cd /tmp && pwd -P)/wk.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
export TMPDIR="$scratch" CARGO_TARGET_DIR="$work/target" RUSTC_WRAPPER=''
export WISPKEY_VAULT_PATH="$scratch/vault" WISPKEY_PROTECTOR=file DO_NOT_TRACK=1
export PATH="$HOME/.cargo/bin:$PATH" npm_config_min_release_age=7
if [[ $2 == macos-tray ]]; then
    python3 -B ci/verify.py --suite native-tray
    python3 -B ci/release/check_desktop.py
else
    python3 -B ci/verify.py --suite native-rust
fi
