#!/usr/bin/env bash
# shield-map is a CLI + library (no long-running server).
set -euo pipefail
: "${CHECKOUT_ARTIFACTS:?}"
: >"${CHECKOUT_ARTIFACTS}/pids.txt"
exit 0