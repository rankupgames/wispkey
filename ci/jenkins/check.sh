#!/usr/bin/env bash
# Run one Linux lane. Worker toolchain versions come from private runtime policy.
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
lane="${1:?usage: check.sh rust|tray|browser|postgres|cross-node}"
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
    test -f browser-extension/package-lock.json
    test -f crates/wispkey-tray/ui/package-lock.json
}

build_tray_ui() {
    (cd crates/wispkey-tray/ui && homelab-npm-ci && npm run build)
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
    python3 scripts/verify_personal_offline.py
    cargo publish --dry-run --locked
    cargo build --locked --release
    version="$(awk '/^\[package\]/{p=1} p&&/^version = /{gsub(/"/,"",$3); print $3; exit}' Cargo.toml)"
    revision="$(source_revision)"
    target="$(rustc -vV | sed -n 's/^host: //p')"
    archive="$(bash scripts/package-release-asset.sh --target "$target" \
        --binary "$cargo_target/release/wispkey" --version "$version" --commit "$revision" \
        --license LICENSE --readme README.md --out-dir "$cargo_target/dist")"
    mkdir "$cargo_target/extracted"
    tar -xzf "$archive" -C "$cargo_target/extracted"
    cmp "$cargo_target/release/wispkey" "$cargo_target/extracted/wispkey"
    grep -Fx "version: $version" "$cargo_target/extracted/VERSION"
    grep -Fx "commit: $revision" "$cargo_target/extracted/VERSION"
    test "$("$cargo_target/extracted/wispkey" --version)" = "wispkey $version"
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
        bash tests/support/postgres_operation_fixture.sh
    ;;
cross-node)
    # The fixture owns and cleans its SSH container and kind cluster.
    need_rust
    for tool in docker ssh ssh-keygen curl sha256sum; do
        command -v "$tool" >/dev/null || { echo "$tool is required" >&2; exit 1; }
    done
    mkdir -p "$lane_root/tools/kind"
    curl --fail --location --silent --show-error --output "$lane_root/tools/kind/kind" \
        https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64
    echo 'aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d  kind' > "$lane_root/tools/kind/kind.sha256"
    (cd "$lane_root/tools/kind" && sha256sum --check --quiet kind.sha256)
    chmod 700 "$lane_root/tools/kind/kind"
    KIND="$lane_root/tools/kind/kind" CARGO_BUILD_JOBS=2 WISPKEY_CROSS_NODE_SUFFIX=jenkins \
        python3 scripts/verify.py --suite cross-node
    ;;
browser)
    need_node
    python3 --version
    export PLAYWRIGHT_BROWSERS_PATH="$lane_root/ms-playwright"
    (cd browser-extension && homelab-npm-ci && npm test && npm run build)
    build_tray_ui
    # --no-install keeps npx on the locked local Playwright package.
    (cd browser-extension && npx --no-install playwright install chromium firefox && npm run test:browser)
    python3 -m unittest discover -s scripts/tests -v
    # Pack the extensions as the lane artifact, unpack them as a consumer, and require identical trees.
    artifact="$lane_root/artifacts"
    rm -rf -- "$artifact"
    mkdir -p "$artifact/downloaded"
    tar --create --file "$artifact/wispkey-browser-extensions.tar" -C browser-extension/dist .
    tar --extract --file "$artifact/wispkey-browser-extensions.tar" -C "$artifact/downloaded"
    python3 scripts/verify_artifact_tree.py browser-extension/dist/ "$artifact/downloaded"
    ;;
*)
    echo "unknown lane: $lane" >&2
    exit 2
    ;;
esac
