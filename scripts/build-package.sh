#!/bin/bash
# Builds one package format from the source tarball in <dir>, in a container
# whose Rust meets the workspace's rust-version, and leaves the packages in
# <dir>/artifacts. Used by the build and release workflows.
# Usage: scripts/build-package.sh <deb|ubuntu-rolling|pkg|rpm|apk|binary> <dir>
# shellcheck disable=SC2016 # the container scripts expand in the container
set -euo pipefail

usage='usage: build-package.sh <deb|ubuntu-rolling|pkg|rpm|apk|binary> <dir>'
package=${1:?$usage}
dir=$(realpath "${2:?$usage}")

run() {
  docker run --pull=always --rm -e LIBXML2_STATIC=1 -v "$dir:/workspace" "$@"
}

# The end of the builds that run as root: the packages, owned as the tarball.
collect='
rm -rf /workspace/artifacts
mkdir /workspace/artifacts
cp "$@" /workspace/artifacts/
chown -R "$(stat -c %u:%g /workspace/*.tar.gz)" /workspace/artifacts
ls -l /workspace/artifacts
'

case $package in
deb | ubuntu-rolling | pkg)
  # rustup in these images installs the toolchain of rust-toolchain.toml.
  run "yuezk/gpdev:$package-builder-tauri2"
  ;;
binary)
  # Ubuntu 22.04 keeps the glibc the binaries need low, but its Rust stops at
  # 1.91: rustup installs the toolchain of rust-toolchain.toml.
  run yuezk/gpdev:binary-builder-tauri2 bash -c '
    set -euxo pipefail
    curl --proto =https --tlsv1.2 -sSf https://sh.rustup.rs |
      sh -s -- -y --profile minimal --default-toolchain none --no-modify-path
    PATH=$HOME/.cargo/bin:$PATH bash ~/build.sh
  '
  ;;
rpm)
  # Fedora 44 has Rust 1.95 or newer for the spec's BuildRequires; the rpm
  # needs glibc 2.42, so it installs on Fedora 43 and newer.
  run registry.fedoraproject.org/fedora:44 bash -c '
    set -euxo pipefail
    dnf -y -q install --setopt=install_weak_deps=False make rpm-build tar gzip "dnf-command(builddep)"
    mkdir /build
    tar -xzf /workspace/*.tar.gz -C /build --no-same-owner
    cd /build/*/
    make init-rpm
    dnf -y -q builddep --setopt=install_weak_deps=False .build/rpm/globalprotect-openconnect.spec
    make rpm
    set -- .build/rpm/*.rpm
    '"$collect"
  ;;
apk)
  # abuild takes the Rust of the Alpine release, 1.95 or newer from 3.24 on.
  run docker.io/library/alpine:3.24 sh -c '
    set -eux
    apk update
    apk add alpine-sdk tar
    adduser -D builder
    addgroup builder abuild
    mkdir /build
    tar -xzf /workspace/*.tar.gz -C /build --no-same-owner
    chown -R builder:builder /build
    su builder -c "abuild-keygen -a -n"
    cp /home/builder/.abuild/*.rsa.pub /etc/apk/keys/
    su builder -c "set -eux; cd /build/*/ && make apk"
    set -- /build/*/.build/apk/*.apk
    '"$collect"
  ;;
*)
  echo "$usage" >&2
  exit 2
  ;;
esac
