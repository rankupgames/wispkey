#!/usr/bin/env bash
# Run one Linux lane. Worker toolchain versions come from private runtime policy.
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
lane="${1:?usage: check.sh rust|tray|browser|postgres}"
lane_root="$PWD/target/jenkins"

need_rust() {
    export PATH="$HOME/.cargo/bin:$PATH" RUSTC_WRAPPER='' CARGO_TERM_COLOR=never
    rustc --version
    cargo --version
    test -f Cargo.lock
}

need_node() {
    node --version
    npm --version
    # The platform helper installs the lockfile with npm's seven-day release-age gate.
    command -v homelab-npm-ci >/dev/null || { echo 'homelab-npm-ci is required' >&2; exit 1; }
    test -z "$(npm config get min-release-age-exclude)" \
        || { echo 'npm min-release-age-exclude must be empty' >&2; exit 1; }
    test -f extensions/browser-extension/package-lock.json
    test -f extensions/wispkey-tray/ui/package-lock.json
}

build_tray_ui() {
    (cd extensions/wispkey-tray/ui && homelab-npm-ci && npm test && npm run build)
}

# InstaBox source archives have no .git; the runner supplies the revision it verified.
source_revision() {
    local provided="${HOMELAB_RECIPE_REVISION:-}" checkout
    if [[ -n "$provided" && ! "$provided" =~ ^[0-9a-f]{40}$ ]]; then
        echo 'HOMELAB_RECIPE_REVISION is invalid' >&2
        return 1
    fi
    if [[ -e .git ]]; then
        checkout="$(git rev-parse --verify HEAD)" || return 1
        if [[ -n "$provided" && "$provided" != "$checkout" ]]; then
            echo 'HOMELAB_RECIPE_REVISION does not match the checkout' >&2
            return 1
        fi
        printf '%s\n' "$checkout"
    elif [[ -n "$provided" ]]; then
        printf '%s\n' "$provided"
    else
        echo 'source revision requires a Git checkout or HOMELAB_RECIPE_REVISION' >&2
        return 1
    fi
}

case "$lane" in
rust)
    need_rust
    python3 --version
    command -v strace >/dev/null || { echo 'strace is required' >&2; exit 1; }
    # Keep compilation off the mounted source drive and inside this lane's budget.
    cargo_target="$(mktemp -d /tmp/wispkey-rust.XXXXXXXX)"
    trap 'rm -rf -- "$cargo_target"' EXIT
    export CARGO_TARGET_DIR="$cargo_target" CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0
    export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
    cargo fmt --check
    # The pinned audit tool needs no release optimization to perform the same audit.
    cargo install cargo-audit --version 0.22.2 --locked --debug --root "$lane_root/tools"
    PATH="$lane_root/tools/bin:$PATH" cargo audit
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
    revision="$(source_revision)"
    target="$(rustc -vV | sed -n 's/^host: //p')"
    archive="$(bash ci/release/package-release-asset.sh --target "$target" \
        --binary "$cargo_target/release/wispkey" --version "$version" --commit "$revision" \
        --license LICENSE --readme README.md --out-dir "$cargo_target/dist")"
    mkdir "$cargo_target/extracted"
    tar -xzf "$archive" -C "$cargo_target/extracted"
    cmp "$cargo_target/release/wispkey" "$cargo_target/extracted/wispkey"
    grep -Fx "version: $version" "$cargo_target/extracted/VERSION"
    grep -Fx "commit: $revision" "$cargo_target/extracted/VERSION"
    test "$("$cargo_target/extracted/wispkey" --version)" = "wispkey ${version}-dev"
    ;;
tray)
    need_rust
    need_node
    export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
    pkg-config --exists gtk+-3.0 webkit2gtk-4.1 ayatana-appindicator3-0.1 \
        || { echo 'GTK, WebKitGTK and AppIndicator development packages are required' >&2; exit 1; }
    test -f /usr/include/xdo.h || { echo 'libxdo development package is required' >&2; exit 1; }
    build_tray_ui
    cargo build --locked -p wispkey-tray
    cargo test --locked -p wispkey-tray
    ;;
postgres)
    # The fixture tracks its created container ID and removes it on exit.
    need_rust
    export CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0
    WISPKEY_CONTAINER_ENGINE=docker WISPKEY_FIXTURE_CONTAINER_NAME=wispkey-postgres-fixture \
        bash ci/fixtures/postgres_operation_fixture.sh
    ;;
browser)
    need_node
    python3 --version
    export PLAYWRIGHT_BROWSERS_PATH="$lane_root/ms-playwright"
    (cd extensions/browser-extension && homelab-npm-ci && npm test && npm run build)
    build_tray_ui
    # --no-install keeps npx on the locked local Playwright package.
    (cd extensions/browser-extension && npx --no-install playwright install chromium firefox && npm run test:browser)
    python3 -m unittest discover -s ci/tests -v
    # Pack the extensions as the lane artifact, unpack them as a consumer, and require identical trees.
    artifact="$lane_root/artifacts"
    rm -rf -- "$artifact"
    mkdir -p "$artifact/downloaded"
    tar --create --file "$artifact/wispkey-browser-extensions.tar" -C extensions/browser-extension/dist .
    tar --extract --file "$artifact/wispkey-browser-extensions.tar" -C "$artifact/downloaded"
    python3 ci/checks/verify_artifact_tree.py extensions/browser-extension/dist/ "$artifact/downloaded"
    ;;
*)
    echo "unknown lane: $lane" >&2
    exit 2
    ;;
esac
