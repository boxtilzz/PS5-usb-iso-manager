#!/usr/bin/env bash
# fixture-root.sh - per-run fixture root create/remove (sourced, not run)
#
# Contract shared by test/check-host.sh and its suites:
#   fixture_root_create BASE
#       mkdir -p BASE, then mktemp -d BASE/g-XXXXXX; prints the path.
#   fixture_root_remove ROOT BASE
#       rm -rf ROOT only when ROOT is a direct child of BASE named
#       g-?????? or etcher-test-?????? (the mktemp shapes this gate
#       creates).  Anything else - the shared base itself, a sibling
#       directory, "/", a nested path, a symlink, an empty string -
#       is REFUSED loudly (return 1, nothing removed).
#
# WHY: the old gate pre-clean deleted matching fixture dirs across
# shared paths (/tmp/opencode/etcher-test-*, ...), so one run could
# delete another concurrent run's live fixtures.  Cleanup is now
# constrained to the current run's unique root.
# HOW: always create through fixture_root_create and remove through
# fixture_root_remove with the exact root+base this run created.
# SPDX-License-Identifier: GPL-3.0-or-later

fixture_root_create() {
  local base="${1:-}"
  local tmpl

  if [ -z "$base" ]; then
    echo "FAIL: fixture_root_create needs a base directory -- HOW: pass the exact parent this run owns" >&2
    return 1
  fi
  while [ "$base" != "/" ] && [ "$base" != "${base%/}" ]; do
    base="${base%/}"
  done
  mkdir -p "$base" || return 1
  tmpl="$(mktemp -d "$base/g-XXXXXX")" || return 1
  printf '%s\n' "$tmpl"
}

fixture_root_remove() {
  local root="${1:-}"
  local base="${2:-}"
  local rest=""

  if [ -z "$root" ] || [ -z "$base" ]; then
    echo "FAIL: refusing to remove fixture root root='${root:-}' base='${base:-}' -- WHY: both must be the exact mktemp root/base this run created; HOW: pass fixture_root_create output and its base" >&2
    return 1
  fi
  while [ "$base" != "/" ] && [ "$base" != "${base%/}" ]; do
    base="${base%/}"
  done
  if [ "$base" = "/" ]; then
    case "$root" in
      /*) rest="${root#/}" ;;
      *) rest="" ;;
    esac
  else
    case "$root" in
      "$base"/*) rest="${root#"$base"/}" ;;
      *) rest="" ;;
    esac
  fi
  case "$rest" in
    ""|*/*)
      echo "FAIL: refusing to remove '$root' -- WHY: cleanup may only remove a direct child of '$base' (this run's unique fixture root), never the base, a sibling, or a nested path; HOW: pass the exact fixture_root_create result" >&2
      return 1
      ;;
  esac
  case "$rest" in
    g-??????|etcher-test-??????) ;;
    *)
      echo "FAIL: refusing to remove '$root' -- WHY: '$rest' is not a gate fixture root (g-XXXXXX/etcher-test-XXXXXX); HOW: only remove roots created by fixture_root_create/mktemp for this run" >&2
      return 1
      ;;
  esac
  if [ -L "$root" ] || [ ! -d "$root" ]; then
    echo "FAIL: refusing to remove '$root' -- WHY: it is a symlink or not an existing directory; HOW: pass the real mktemp directory this run created" >&2
    return 1
  fi
  rm -rf -- "$root"
}
