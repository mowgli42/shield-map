#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../_shield_lib.sh
source "${ROOT}/_shield_lib.sh"

py="$(_shield_ensure_python "$ROOT")"
_shield_ensure_package "$ROOT" "$py"
export PYTHONPATH="${ROOT}/src${PYTHONPATH:+:$PYTHONPATH}"

# SnarkSentinel contract: tests/test_api.py (analyze, diff, generate_local_only, load_audit_xml).
"${py}" -m pytest "${ROOT}/tests/" -q

OUT="${CHECKOUT_ARTIFACTS:?}/smoke-out"
rm -rf "$OUT"
"${ROOT}/shield-map" --input "${ROOT}/tests/fixtures/ss-linux.txt" -o "$OUT" --platform linux
test -f "${OUT}/audit-report.xml"