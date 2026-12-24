#!/usr/bin/env bash
# Account security release acceptance with independent databases.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export POSTGRES_BIN="${POSTGRES_BIN:-/usr/lib/postgresql/18/bin}"
export BIMS_ISOLATED_SECURITY_ACCEPTANCE=1

echo "=== SUITE 1: EXISTING SECURITY REGRESSION ==="

bash scripts/run-native-acceptance.sh \
    accounts/ \
    profiling/test_authorized_residents.py \
    profiling/test_authorized_resident_writes.py \
    common/test_rate_limit_operations.py \
    --ignore=accounts/test_bootstrap_concurrency.py \
    --ignore=accounts/test_bootstrap_system_admin.py \
    -q -rs --tb=short

echo "=== SUITE 2: BOOTSTRAP FUNCTIONAL SECURITY ==="

bash scripts/run-native-acceptance.sh \
    accounts/test_bootstrap_system_admin.py \
    -q -rs --tb=short

echo "=== SUITE 3: BOOTSTRAP CONCURRENCY ==="

bash scripts/run-native-acceptance.sh \
    accounts/test_bootstrap_concurrency.py \
    -q -rs --tb=short

echo "=== ALL ACCOUNT SECURITY RELEASE SUITES PASSED ==="
