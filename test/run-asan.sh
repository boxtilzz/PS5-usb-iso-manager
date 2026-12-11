#!/usr/bin/env bash
# Legacy entry point.  ASan/UBSan coverage now runs the identical
# suite list as the normal build via the unified host gate:
#   bash test/check-host.sh asan
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec bash "$ROOT/test/check-host.sh" asan
