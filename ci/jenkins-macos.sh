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
    # Recent standalone command line tools omit Intel Swift compatibility libraries.
    swift_libs="$(dirname "$(xcrun --find swiftc)")/../lib/swift/macosx"
    has_intel_swift() {
        local lib
        for lib in "$1"/libswiftCompatibility{56,Concurrency,Packs}.a; do
            lipo "$lib" -verify_arch x86_64 || return 1
        done
    }
    if ! has_intel_swift "$swift_libs"; then
        (
            cd "$scratch"
            curl --fail --silent --show-error --max-time 420 --proto '=https' -o swift.pkg \
                https://download.swift.org/swift-6.3.3-release/xcode/swift-6.3.3-RELEASE/swift-6.3.3-RELEASE-osx.pkg
            echo 'ee82e57774d6650f94aa06302435d6f44a055b9411698db8ecb85d9a3bcc91d0  swift.pkg' | shasum -a 256 -c -
            payload=swift-6.3.3-RELEASE-osx-package.pkg/Payload
            xar -xf swift.pkg "$payload"
            mkdir swift
            tar -xf "$payload" -C swift --strip-components 5 './usr/lib/swift/macosx/libswiftCompatibility*.a'
            has_intel_swift swift
            rm -- swift.pkg "$payload"
        )
        export CARGO_TARGET_X86_64_APPLE_DARWIN_RUSTFLAGS="-Lnative=$scratch/swift"
    fi
    python3 -B ci/release/check_desktop.py
else
    python3 -B ci/verify.py --suite native-rust
fi
