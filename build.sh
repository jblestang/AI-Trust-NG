#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
VERUS="${VERUS:-verus}"
"$VERUS" --version
echo "EVD1 production"
"$VERUS" --triggers-mode silent --edition=2021 --compile evidence_main.rs -o evidence
echo "EVD1 configuration de test"
"$VERUS" --triggers-mode silent --edition=2021 --cfg evd_test --compile evidence_main.rs -o evidence-test
# Legacy HMAC prototype retained solely for old format compatibility.
echo "RFL2 historique"
"$VERUS" --triggers-mode silent --edition=2021 --compile main.rs -o flux
