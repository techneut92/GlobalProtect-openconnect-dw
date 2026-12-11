#!/bin/sh
# Checks a built or installed gpservice: `--version` as GP Client 1.6.1 parses
# it, `--protocol`, both D-Bus interfaces on a private bus it is started on by
# D-Bus activation, and `--stop-idle` against it. Touches no other bus.
# Usage: packaging/tests/gpservice.sh <path to gpservice>
set -eu

bin=$(realpath "${1:?usage: gpservice.sh <path to gpservice>}")
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
daemon=
service=
cleanup() {
  [ -z "$service" ] || kill "$service" 2>/dev/null || true
  [ -z "$daemon" ] || kill "$daemon" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

version=$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -n 1)

# parse_version of GP Client 1.6.1 (src-tauri/src/system.rs): the first
# whitespace-separated token that starts with a digit and holds a dot, with
# everything but digits and dots trimmed from both ends.
parse_version() {
  for token in $1; do
    case $token in
    [0-9]*.*) ;;
    *) continue ;;
    esac
    while :; do
      case $token in
      [!0-9.]*) token=${token#?} ;;
      *[!0-9.]) token=${token%?} ;;
      *) break ;;
      esac
    done
    echo "$token"
    return
  done
}

# version_parts of GP Client 1.6.1: leading "v" dropped, split on "." and
# "-", each part its leading digits or 0.
version_parts() {
  rest=$1
  while :; do
    case $rest in
    v*) rest=${rest#v} ;;
    *) break ;;
    esac
  done
  parts=
  for part in $(echo "$rest" | tr '.-' '  '); do
    digits=${part%%[!0-9]*}
    parts="$parts ${digits:-0}"
  done
  echo "${parts# }"
}

expect() {
  [ "$2" = "$3" ] || fail "$1: '$2', expected '$3'"
}

# The port against outputs whose parse is known from the Rust originals.
expect "parse of a 1.7.0 output" "$(parse_version 'gpservice 1.7.0 (650416ef0)')" 1.7.0
expect "parse with an all-digit commit" "$(parse_version 'gpservice 1.7.0 (123456789)')" 1.7.0
expect "parse of a 1.6.1 output" "$(parse_version 'gpservice 1.6.1')" 1.6.1
expect "parts of v1.7.0-rc.1" "$(version_parts v1.7.0-rc.1)" "1 7 0 0 1"

output=$("$bin" --version)
case $output in
"gpservice $version ("*")") ;;
*) fail "--version prints '$output', not 'gpservice $version (<commit>)'" ;;
esac
commit=${output#"gpservice $version ("}
commit=${commit%)}
case $commit in
unknown) echo "note: the binary names no commit" >&2 ;;
*[!0-9a-f]* | "") fail "--version names '$commit' as the commit" ;;
esac
expect "GP Client 1.6.1 reads the version as" "$(parse_version "$output")" "$version"
expect "GP Client 1.6.1 splits it into" "$(version_parts "$(parse_version "$output")")" "$(version_parts "$version")"
expect "--protocol" "$("$bin" --protocol)" "5 6"

name=io.github.techneut92.GPService
path=/io/github/techneut92/GPService
mkdir "$work/services"
printf '[D-BUS Service]\nName=%s\nExec=%s --dbus\n' "$name" "$bin" >"$work/services/$name.service"
cat >"$work/bus.conf" <<EOF
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path=$work/bus</listen>
  <servicedir>$work/services</servicedir>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
EOF
# The bus passes its environment to the service it starts: the session bus
# mode, and a system bus address nothing listens on.
nowhere="unix:path=$work/no-bus"
env -i PATH=/usr/bin:/bin HOME="$work" GP_DBUS_SESSION=1 DBUS_SYSTEM_BUS_ADDRESS="$nowhere" \
  dbus-daemon --config-file="$work/bus.conf" --nofork --print-address=1 >"$work/address" &
daemon=$!
for _ in $(seq 50); do
  [ -s "$work/address" ] && break
  sleep 0.1
done
address=$(head -n 1 "$work/address")
[ -n "$address" ] || {
  echo "dbus-daemon did not start" >&2
  exit 1
}

bus() {
  busctl --address="$address" "$@"
}
owned() {
  bus call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus NameHasOwner s "$name"
}
stop_idle() {
  env -i PATH=/usr/bin:/bin HOME="$work" GP_DBUS_SESSION=1 DBUS_SESSION_BUS_ADDRESS="$address" \
    DBUS_SYSTEM_BUS_ADDRESS="$nowhere" "$bin" --stop-idle
}

expect "ProtocolRange of a service started by D-Bus" \
  "$(bus get-property "$name" "$path" io.github.techneut92.GPService2 ProtocolRange)" "(uu) 5 6"
service=$(bus call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus \
  GetConnectionUnixProcessID s "$name" | cut -d' ' -f2)
expect "Version" "$(bus get-property "$name" "$path" io.github.techneut92.GPService2 Version)" \
  "s \"${output#gpservice }\""
interfaces=$(bus introspect "$name" "$path" | awk '$2 == "interface" { print $1 }' | sort | tr '\n' ' ')
case $interfaces in
*"io.github.techneut92.GPService1 io.github.techneut92.GPService2 "*) ;;
*) fail "introspection lists the interfaces '$interfaces'" ;;
esac

code=0
stop_idle >/dev/null || code=$?
expect "--stop-idle with an idle service exits" "$code" 0
for _ in $(seq 50); do
  kill -0 "$service" 2>/dev/null || break
  sleep 0.1
done
if kill -0 "$service" 2>/dev/null; then
  fail "--stop-idle left the idle service running"
else
  service=
fi
expect "the bus name after --stop-idle" "$(owned)" "b false"

code=0
stop_idle >/dev/null || code=$?
expect "--stop-idle with no service exits" "$code" 0
sleep 0.5
expect "the bus name after --stop-idle with no service" "$(owned)" "b false"

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "gpservice $version: all checks passed"
