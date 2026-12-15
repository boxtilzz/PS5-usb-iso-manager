#!/usr/bin/env bash
# run-fixture-root-isolation.sh - two-run cleanup isolation (REG-12)
#
# Proves the gate cleanup contract: when two gate runs share one
# parent directory, run A's cleanup removes ONLY run A's root and
# leaves run B's data (and unrelated siblings) intact; refusals for
# the shared parent, non-fixture dirs, nested paths, "/" and "" all
# remove nothing.  Regular files only.
#
# Failure output says WHY it failed and HOW to fix it.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
# shellcheck source=test/fixture-root.sh
. "$HERE/fixture-root.sh"

PARENT="$(mktemp -d "${TMPDIR:-/tmp}/fixture-root-iso-XXXXXX")"
trap 'rm -rf -- "$PARENT"' EXIT

fail() {
  echo "FAIL: $* -- WHY: cleanup must be constrained to this run's unique fixture root; HOW: use fixture_root_create/fixture_root_remove from test/fixture-root.sh with the exact root+base" >&2
  exit 1
}

SHARED="$PARENT/shared"
mkdir -p "$SHARED/other"
printf 'parent-keep\n' > "$SHARED/keep.txt"
printf 'other-keep\n' > "$SHARED/other/keep.txt"

A="$(fixture_root_create "$SHARED")"
B="$(fixture_root_create "$SHARED")"
printf 'A-sentinel\n' > "$A/keep.txt"
printf 'B-sentinel\n' > "$B/keep.txt"

# Run A finishes and cleans up: only A may disappear.
fixture_root_remove "$A" "$SHARED" || fail "run A cleanup refused its own root $A"
[ ! -e "$A" ] || fail "run A root still exists after its cleanup"
[ "$(cat "$B/keep.txt")" = "B-sentinel" ] || fail "run A cleanup deleted run B fixture data"
[ "$(cat "$SHARED/keep.txt")" = "parent-keep" ] || fail "run A cleanup deleted the shared parent content"
[ "$(cat "$SHARED/other/keep.txt")" = "other-keep" ] || fail "run A cleanup deleted an unrelated sibling dir"

# Refusals remove nothing.
if fixture_root_remove "$SHARED" "$SHARED" 2>/dev/null; then
  fail "cleanup accepted the shared base itself as a fixture root"
fi
if fixture_root_remove "$SHARED/other" "$SHARED" 2>/dev/null; then
  fail "cleanup accepted a non-fixture sibling directory"
fi
if fixture_root_remove "$B/keep.txt" "$SHARED" 2>/dev/null; then
  fail "cleanup accepted a nested path"
fi
if fixture_root_remove "/" "$SHARED" 2>/dev/null; then
  fail "cleanup accepted / as a fixture root"
fi
if fixture_root_remove "" "$SHARED" 2>/dev/null; then
  fail "cleanup accepted an empty root"
fi
[ "$(cat "$B/keep.txt")" = "B-sentinel" ] || fail "a refused cleanup still deleted run B data"
[ "$(cat "$SHARED/other/keep.txt")" = "other-keep" ] || fail "a refused cleanup deleted the sibling dir"

# Run B (sequential second run) cleans up its own root only.
fixture_root_remove "$B" "$SHARED" || fail "run B cleanup refused its own root $B"
[ ! -e "$B" ] || fail "run B root still exists after its cleanup"
[ "$(cat "$SHARED/keep.txt")" = "parent-keep" ] || fail "run B cleanup deleted the shared parent content"
[ "$(cat "$SHARED/other/keep.txt")" = "other-keep" ] || fail "run B cleanup deleted an unrelated sibling dir"

echo "fixture-root isolation: PASS (two-run roots independent, refusals remove nothing)"
