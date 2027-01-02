#!/usr/bin/env bash
set -euo pipefail
exec bash ci/jenkins-linux.sh linux-postgres "$@"
