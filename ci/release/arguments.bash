# Sourced by release asset scripts. Only --dry-run and help take no value.
[[ -n "${WISPKEY_CI_SUPERVISED:-}" ]] ||
  exec "${PYTHON:-python3}" -B "$(dirname "$0")/../command_line.py" "$BASH" "$0" "$@"

dry_run=false
seen_options=" "
check_release_option() {
  [[ "$seen_options" != *" $1 "* ]] || usage
  seen_options+="$1 "
  case "$1" in
    --dry-run) dry_run=true ;;
    -h|--help) usage 0 ;;
    *) [[ $# -ge 2 && "$2" != --* ]] || usage ;;
  esac
}

finish_preview() {
  if $dry_run; then
    echo "Dry run: ${0##*/} inputs checked, no files written"
    exit 0
  fi
}
