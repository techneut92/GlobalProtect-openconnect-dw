#!/bin/bash
# Upgrade over a resident backend, as root in a throwaway Fedora, Debian or
# Arch container with a system bus of its own. Never run it on a real system.
# 1. The old package's gpservice, started by D-Bus activation and idle, is
#    replaced by the new package's install script, and the new one answers.
# 2. A stand-in for a 1.6.0 backend with a connection up is left running and
#    the install still succeeds.
# Usage: packaging/tests/upgrade.sh <old package file or URL> <new package file>
set -euo pipefail

if [ "$(id -u)" -ne 0 ] || { [ ! -f /run/.containerenv ] && [ ! -f /.dockerenv ]; }; then
  echo "run this as root in a throwaway container" >&2
  exit 1
fi
old=${1:?usage: upgrade.sh <old package file or URL> <new package file>}
new=$(realpath "${2:?usage: upgrade.sh <old package file or URL> <new package file>}")
stub=$(dirname "$(realpath "$0")")/stub_backend.py
name=io.github.techneut92.GPService
path=/io/github/techneut92/GPService

package=globalprotect-openconnect-dw
if command -v dnf >/dev/null; then
  dnf -y -q install dbus-daemon systemd python3-dbus python3-gobject-base >/dev/null
  install_package() { dnf -y install "$1"; }
  remove_package() { dnf -y -q remove "$package"; }
elif command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq curl ca-certificates dbus-daemon systemd python3-dbus python3-gi >/dev/null
  install_package() { apt-get install -y "$1"; }
  remove_package() { apt-get remove -y -qq "$package"; }
elif command -v pacman >/dev/null; then
  pacman -Syu --noconfirm --needed curl dbus systemd python-dbus python-gobject >/dev/null
  install_package() { pacman -U --noconfirm "$1"; }
  remove_package() { pacman -R --noconfirm "$package"; }
else
  echo "no dnf, apt-get or pacman" >&2
  exit 1
fi

work=$(mktemp -d)
case $old in
https://*)
  curl -fsSL -o "$work/${old##*/}" "$old"
  old=$work/${old##*/}
  ;;
*) old=$(realpath "$old") ;;
esac

bus() {
  busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus "$@"
}
owner() {
  bus GetConnectionUnixProcessID s "$name" | cut -d' ' -f2
}
wait_owned() {
  for _ in $(seq 50); do
    [ "$(bus NameHasOwner s "$name")" = "b $1" ] && return 0
    sleep 0.1
  done
  return 1
}

install_package "$old"
mkdir -p /run/dbus
dbus-daemon --system --fork

echo "== 1. an idle backend is replaced"
busctl introspect "$name" "$path" >/dev/null
resident=$(owner)
echo "resident backend: pid $resident"
install_package "$new" | tee "$work/install.log"
if kill -0 "$resident" 2>/dev/null; then
  echo "FAIL: the install left the idle backend (pid $resident) running" >&2
  exit 1
fi
range=$(busctl get-property "$name" "$path" io.github.techneut92.GPService2 ProtocolRange)
echo "ProtocolRange of the new backend: $range"
[ "$range" = "(uu) 5 6" ]
/usr/bin/gpservice --stop-idle
wait_owned false

echo "== 2. a backend with a connection up stays"
remove_package
install_package "$old" >/dev/null
python3 "$stub" &
stand_in=$!
wait_owned true
install_package "$new" >"$work/upgrade.log" 2>&1 || {
  cat "$work/upgrade.log"
  echo "FAIL: the install failed while a connection was up" >&2
  exit 1
}
[ "$(owner)" = "$stand_in" ] || {
  echo "FAIL: the install stopped the backend with a connection up" >&2
  exit 1
}
code=0
/usr/bin/gpservice --stop-idle || code=$?
[ "$code" = 3 ] || {
  echo "FAIL: gpservice --stop-idle exits $code with a connection up, not 3" >&2
  exit 1
}
kill "$stand_in"
echo "upgrade over a resident backend: all checks passed"
