#!/usr/bin/env bash
# Run one Linux check from a clean checkout.
set -euo pipefail
[[ -n "${WISPKEY_CI_SUPERVISED:-}" ]] ||
    exec "${PYTHON:-python3}" -B "$(dirname "$0")/command_line.py" "$BASH" "$0" "$@"

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
lane="${1:?usage: check.sh rust|tray|browser|postgres}"
case "$lane" in
    rust|tray|browser|postgres) ;;
    *) echo "unknown check: $lane" >&2; exit 2 ;;
esac

if [[ $# == 2 && $2 == --dry-run ]]; then
    echo "Dry run: $lane check"
    exit 0
fi
[[ $# == 1 ]] || exit 2

scratch="$(mktemp -d "${TMPDIR:-/tmp}/wispkey-check.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
export WISPKEY_VAULT_PATH="$scratch/vault" WISPKEY_PROTECTOR=file DO_NOT_TRACK=1
unset WISPKEY_PASSWORD WISPKEY_BUNDLE_PASSPHRASE WISPKEY_PROJECT WISPKEY_SESSION_PLAINTEXT
export RUSTC_WRAPPER='' CARGO_TERM_COLOR=never CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0

if [[ "$lane" == tray || "$lane" == browser ]]; then
    export npm_config_min_release_age=7
    age="$(npm config get min-release-age)"
    exclusions="$(npm config get min-release-age-exclude)"
    [[ "$age" == 7 && -z "$exclusions" ]] \
        || { echo 'npm must enforce a seven-day minimum release age without exclusions' >&2; exit 1; }
fi

case "$lane" in
rust)
    export CARGO_TARGET_DIR="$scratch/cargo"
    cargo fmt --all -- --check
    # The pinned audit tool needs no release optimization to perform the same audit.
    cargo install cargo-audit --version 0.22.2 --locked --debug --root "$scratch/tools"
    export PATH="$scratch/tools/bin:$PATH"
    python3 -B ci/checks/audit_dependencies.py Cargo.lock
    cargo clippy --locked -- -D warnings -W clippy::suspicious -W clippy::style -W clippy::perf -W clippy::complexity
    cargo test --locked
    cargo build --locked --examples
    python3 -B ci/checks/verify_paired_sync.py
    cargo clippy --locked --all-targets --features experimental-browser-receiver -- -D warnings \
        -W clippy::suspicious -W clippy::style -W clippy::perf -W clippy::complexity
    cargo clippy --locked --all-targets --features vsock,experimental-sync,experimental-browser-receiver -- -D warnings
    cargo test --locked --lib schema
    cargo test --locked --features experimental-browser-receiver
    cargo test --locked --features vsock,experimental-sync,experimental-browser-receiver
    python3 ci/checks/verify_personal_offline.py
    cargo publish --dry-run --locked
    cargo build --locked --release
    version="$(awk '/^\[package\]/{p=1} p&&/^version = /{gsub(/"/,"",$3); print $3; exit}' Cargo.toml)"
    lock_digest="$(sha256sum Cargo.lock)"
    cargo install cargo-cyclonedx --version 0.5.9 --locked --debug --root "$scratch/tools"
    cargo metadata --locked --format-version 1 > "$scratch/graph.json"
    cargo cyclonedx --format json --spec-version 1.5 --all --target all --override-filename wispkey
    [[ "$(sha256sum Cargo.lock)" == "$lock_digest" ]]
    python3 -B ci/release/desktop_release_assets.py inventory --version "$version" < "$scratch/graph.json"
    revision='$Format:%H$'
    if [[ -e .git ]]; then
        revision="$(git rev-parse --verify HEAD)"
    fi
    [[ "$revision" =~ ^[0-9a-f]{40}$ ]] || { echo 'Missing source revision' >&2; exit 1; }
    target="$(rustc -vV | sed -n 's/^host: //p')"
    archive="$(bash ci/release/package-release-asset.sh --target "$target" \
        --binary "$CARGO_TARGET_DIR/release/wispkey" --version "$version" --commit "$revision" \
        --license LICENSE --readme README.md --out-dir "$CARGO_TARGET_DIR/dist")"
    mkdir "$CARGO_TARGET_DIR/extracted"
    tar -xzf "$archive" -C "$CARGO_TARGET_DIR/extracted"
    cmp "$CARGO_TARGET_DIR/release/wispkey" "$CARGO_TARGET_DIR/extracted/wispkey"
    grep -Fx "version: $version" "$CARGO_TARGET_DIR/extracted/VERSION"
    grep -Fx "commit: $revision" "$CARGO_TARGET_DIR/extracted/VERSION"
    test "$("$CARGO_TARGET_DIR/extracted/wispkey" --version)" = "wispkey ${version}-dev"
    ;;
tray)
    pkg-config --exists gtk+-3.0 webkit2gtk-4.1 ayatana-appindicator3-0.1
    test -f /usr/include/xdo.h
    python3 ci/verify.py --suite tray
    ;;
browser)
    export PLAYWRIGHT_BROWSERS_PATH="$scratch/ms-playwright"
    python3 ci/verify.py --suite browser --suite automation
    ;;
postgres)
    export CARGO_BUILD_JOBS=1
    python3 ci/verify.py --suite postgres
    ;;
esac
