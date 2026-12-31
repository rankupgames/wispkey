# Source this file by absolute path. No requests are made when loading it.
wispkey_probe() {
    if [[ ( ${BASH_SOURCE[0]} != /* && ${BASH_SOURCE[0]} != [A-Za-z]:/* ) ]]; then
        printf '%s\n' 'expected CLI CONFIG PROVIDER and an absolute adapter path' 'Recovery: wispkey cloud relay request --help' >&2
        return 2
    fi
    command python -I -B "${BASH_SOURCE[0]%/*}/../python/wispkey_sdk.py" "$@"
}
