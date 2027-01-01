#!/usr/bin/env bash
# Probe a live URL for the functional health bar (HTTP OK).
set -euo pipefail
if [[ $# -lt 1 ]]; then
  echo "Usage: scripts/probe-url.sh <url> [expected_code=200]" >&2
  exit 2
fi
url="$1"
expected="${2:-200}"
code="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 20 "$url" || true)"
echo "url=$url code=$code expected=$expected"
if [[ "$code" != "$expected" ]]; then
  exit 1
fi
