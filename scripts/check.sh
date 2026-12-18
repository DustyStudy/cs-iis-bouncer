#!/usr/bin/env bash
# Fast, portable checks that define "done" for a change; the Stop hook runs this in cloud sessions.
# The bouncer is a Windows/MSVC IIS module, so the build, unit tests, binary hardening, fuzzing,
# PowerShell script checks and live IIS tests run only in CI on Windows runners (ci.yml, live-test.yml).
# What is left that runs on Ubuntu in seconds: workflow lint and shell lint.
#
# Usage: bash scripts/check.sh [workflows|shell]   (no argument runs every part)
# Needs on PATH: actionlint 1.7.12 and shellcheck (actionlint also runs shellcheck on run: blocks).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

failed=()

# Run a check quietly; print its output only when it fails.
run() {
  local name=$1; shift
  local out
  if ! out=$("$@" 2>&1); then
    echo "== $name failed"
    echo "$out"
    failed+=("$name")
  fi
}

part_workflows() {
  run actionlint actionlint -no-color
}

part_shell() {
  local files
  files=$(git ls-files '*.sh')
  if [[ -z "$files" ]]; then
    echo "== shellcheck: no tracked .sh files found"
    failed+=(shellcheck)
    return
  fi
  # shellcheck disable=SC2086  # one path per line, none with spaces
  run shellcheck shellcheck $files
}

case "${1:-all}" in
  workflows) part_workflows ;;
  shell) part_shell ;;
  all) part_workflows; part_shell ;;
  *) echo "usage: bash scripts/check.sh [workflows|shell]" >&2; exit 2 ;;
esac

if (( ${#failed[@]} )); then
  echo "Failed: ${failed[*]}"
  exit 1
fi
