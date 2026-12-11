#!/bin/sh
# Checks the versions `make` gives the packages of a release and of a release
# candidate, and that a release candidate sorts between the previous release
# and its own where dpkg or rpm is installed.
# Usage: packaging/tests/versions.sh
set -eu

cd "$(dirname "$0")/../.."

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}
expect() {
  [ "$2" = "$3" ] || fail "$1: '$2', expected '$3'"
}

version=$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -n 1)
packages() {
  make -s --no-print-directory package-versions "PRERELEASE=$1" | tr '\n' ' '
}

expect "release" "$(make -s --no-print-directory version PRERELEASE=)" "$version"
expect "release packages" "$(packages '')" "rpm $version deb $version arch $version apk $version "
expect "release candidate" "$(make -s --no-print-directory version PRERELEASE=rc.2)" "$version-rc.2"
expect "release candidate packages" "$(packages rc.2)" \
  "rpm $version~rc.2 deb $version~rc.2 arch ${version}rc2 apk ${version}_rc2 "

if command -v dpkg >/dev/null; then
  dpkg --compare-versions "$version~rc.2-1" lt "$version-1" || fail "dpkg sorts $version~rc.2 above $version"
  dpkg --compare-versions "$version~rc.2-1" gt "1.6.1-1" || fail "dpkg sorts $version~rc.2 below 1.6.1"
fi
if command -v rpm >/dev/null; then
  rpmcmp() {
    rpm --eval "%{lua: print(rpm.vercmp('$1', '$2'))}"
  }
  expect "rpm $version~rc.2 against $version" "$(rpmcmp "$version~rc.2" "$version")" -1
  expect "rpm $version~rc.2 against 1.6.1" "$(rpmcmp "$version~rc.2" 1.6.1)" 1
fi

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "package versions: all checks passed"
