#!/bin/sh
# Checks that scripts/release-notes.sh, which gh-release.sh and obs-publish.sh
# take their notes from, finds a version under both changelog header forms.
# Usage: packaging/tests/release-notes.sh
set -eu

cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

cat >"$work/changelog.md" <<'EOF'
# Changelog

## [Unreleased]

- Not released.

## [1.7.0] - 2026-12-20

### Added

- **Protocol 6.** First line
  second line.
- One line.

### Fixed

- A fix.

## [1.7.0-rc.1] - 2026-12-11

- The rc.

## 1.6.1 - 2026-12-04

- Old style.

## 1.6.10 - 2027-01-01

- Not 1.6.1.
EOF

notes() {
  scripts/release-notes.sh "$@" "$work/changelog.md"
}

expected='
### Added

- **Protocol 6.** First line
  second line.
- One line.

### Fixed

- A fix.'
[ "$(notes 1.7.0)" = "$expected" ] || fail "1.7.0 under '## [1.7.0] - date': $(notes 1.7.0)"
[ "$(notes 1.6.1)" = "$(printf '\n- Old style.\n')" ] || fail "1.6.1 under '## 1.6.1 - date': $(notes 1.6.1)"
[ "$(notes 1.7.0-rc.1)" = "$(printf '\n- The rc.\n')" ] || fail "1.7.0-rc.1: $(notes 1.7.0-rc.1)"
[ -z "$(notes 1.7)" ] || fail "1.7 matches another version"
[ -z "$(notes 1.8.0)" ] || fail "1.8.0 is not in the changelog"

expected='Protocol 6. First line second line.
One line.
A fix.'
[ "$(notes --bullets 1.7.0)" = "$expected" ] || fail "--bullets 1.7.0: $(notes --bullets 1.7.0)"
[ "$(notes --bullets 1.6.1)" = "Old style." ] || fail "--bullets 1.6.1: $(notes --bullets 1.6.1)"

# shellcheck disable=SC2016 # literal text of the scripts
grep -qF '"$SCRIPT_DIR/release-notes.sh" "${TAG#v}"' scripts/gh-release.sh ||
  fail "gh-release.sh does not take its notes from release-notes.sh"
# shellcheck disable=SC2016
grep -qF '"$repo_root/scripts/release-notes.sh" --bullets "$VERSION"' scripts/obs-publish.sh ||
  fail "obs-publish.sh does not take its notes from release-notes.sh"

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "release notes: all checks passed"
