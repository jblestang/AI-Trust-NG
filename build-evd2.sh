#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
VERUS="${VERUS:-verus}"
"$VERUS" --version
echo "EVD2 production"
"$VERUS" --triggers-mode silent --edition=2021 --compile evd2_main.rs -o evd2
echo "EVD2 tests (fault injection enabled)"
"$VERUS" --triggers-mode silent --edition=2021 --cfg evd_test --compile evd2_main.rs -o evd2-test
