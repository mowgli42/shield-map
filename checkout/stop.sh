#!/usr/bin/env bash
set -euo pipefail
if [[ -f "${CHECKOUT_ARTIFACTS:?}/pids.txt" ]]; then
  while read -r pid; do
    [[ -n "$pid" ]] || continue
    kill "$pid" 2>/dev/null || true
  done <"${CHECKOUT_ARTIFACTS}/pids.txt"
fi