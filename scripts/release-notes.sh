#!/bin/sh
# Prints the section of a version in changelog.md, without its header. Takes
# the Keep a Changelog header "## [1.7.0] - <date>" and the older
# "## 1.6.1 - <date>". With --bullets, prints each top-level entry on one line,
# without its "- " and bold markers, for the Debian changelog.
# Usage: scripts/release-notes.sh [--bullets] <version> [changelog]
set -eu

bullets=0
if [ "${1:-}" = --bullets ]; then
  bullets=1
  shift
fi
version=${1:?usage: release-notes.sh [--bullets] <version> [changelog]}
changelog=${2:-$(dirname "$0")/../changelog.md}

section() {
  awk -v v="$version" '
    $1 == "##" {
      if (p) exit
      h = $2
      sub(/^\[/, "", h)
      sub(/\]$/, "", h)
      if (h == v) p = 1
      next
    }
    p
  ' "$changelog"
}

if [ "$bullets" -eq 0 ]; then
  section
  exit
fi

section | awk '
  function flush() { if (buf != "") { print buf; buf = "" } }
  /^- / { flush(); buf = substr($0, 3); next }
  buf != "" && /^[ ]+[^ ]/ { sub(/^[ ]+/, ""); buf = buf " " $0 }
  END { flush() }
' | sed -E 's/\*\*//g; s/[[:space:]]+/ /g'
