#!/usr/bin/env bash
set -euo pipefail
[[ -n "${WISPKEY_CI_SUPERVISED:-}" ]] ||
    exec "${PYTHON:-python3}" -B "$(dirname "$0")/command_line.py" "$BASH" "$0" "$@"
lane="${1:?missing Linux lane}"
case "$lane" in
    linux-rust|linux-tray|linux-postgres|linux-browser|cross-node) ;;
    *) echo "Unknown Linux lane: $lane" >&2; exit 2 ;;
esac
if [[ $# == 2 && $2 == --dry-run ]]; then
    echo "Dry run: $lane checks and proof collection"
    exit 0
fi
[[ $# == 1 && $(uname -s) == Linux ]] || exit 2
export PATH="$HOME/.cargo/bin:$PATH" RUSTC_WRAPPER='' CARGO_BUILD_JOBS=2
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
export DOCKER_CONFIG="$scratch/docker"
mkdir proof
case "$lane" in
    linux-rust|linux-tray|linux-postgres|linux-browser)
        bash ci/check.sh "${lane#linux-}" | tee "proof/$lane.txt"
        if [[ $lane == linux-browser ]]; then
            tar -cf proof/extensions.tar -C extensions/browser-extension/dist .
            mkdir "$scratch/download"
            tar -xf proof/extensions.tar -C "$scratch/download"
            python3 ci/checks/verify_artifact_tree.py extensions/browser-extension/dist "$scratch/download"
        fi
        ;;
    cross-node)
        export KIND="$scratch/kind"
        curl --max-time 120 --fail --location --silent --show-error https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64 --output "$KIND"
        echo 'aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d  kind' | (cd "$scratch" && sha256sum --check)
        chmod 700 "$KIND"
        python3 -B ci/verify.py --suite cross-node | tee proof/cross-node.txt
        ;;
esac
