#!/bin/sh
# Runs the install and upgrade scripts of every package format with a stand-in
# gpservice that exits 0, 1 or 3, and checks the packaging rules of 1.7.0.
# Usage: packaging/tests/scriptlets.sh
set -eu

cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

version=$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -n 1)
[ -n "$version" ] || {
  echo "no version in Cargo.toml" >&2
  exit 1
}

stub="$work/gpservice"
calls="$work/calls"
cat >"$stub" <<'EOF'
#!/bin/sh
echo "$*" >>"$STUB_CALLS"
exit "$STUB_EXIT"
EOF
chmod +x "$stub"

# A copy of a script that runs the stand-in instead of /usr/bin/gpservice.
stubbed() {
  sed "s#/usr/bin/gpservice#$stub#g" "$1" >"$work/script"
  echo "$work/script"
}

# The body of the rpm's %posttrans section.
rpm_posttrans() {
  awk '/^%posttrans/ { body = 1; next } body && /^%/ { exit } body' \
    packaging/rpm/globalprotect-openconnect.spec.in >"$work/posttrans"
  echo "$work/posttrans"
}

# run <name> <stop-idle expected: yes or no> <command...>: the command must
# exit 0, and call `gpservice --stop-idle` once when expected and never else.
run() {
  name=$1 expected=$2
  shift 2
  : >"$calls"
  if ! STUB_CALLS="$calls" STUB_EXIT="$code" "$@" >/dev/null 2>&1; then
    fail "$name exits non-zero when gpservice --stop-idle exits $code"
  fi
  case $expected in
  yes) [ "$(cat "$calls")" = "--stop-idle" ] || fail "$name does not run gpservice --stop-idle once" ;;
  no) [ ! -s "$calls" ] || fail "$name runs gpservice" ;;
  esac
}

arch_hooks="packaging/pkgbuild/gpservice.install
packaging/aur/globalprotect-openconnect-dw/gp.install
packaging/aur/globalprotect-openconnect-dw-git/gp.install"

for code in 0 1 3; do
  run "rpm %posttrans" yes sh -e "$(stubbed "$(rpm_posttrans)")"
  run "deb postinst configure" yes sh "$(stubbed packaging/deb/postinst)" configure
  run "deb postinst configure (upgrade)" yes sh "$(stubbed packaging/deb/postinst)" configure 1.6.1-1
  run "deb postinst abort-upgrade" no sh "$(stubbed packaging/deb/postinst)" abort-upgrade 1.7.0-1
  for action in remove purge upgrade; do
    run "deb postrm $action" no sh "$(stubbed packaging/deb/postrm)" "$action"
  done
  for hook in $arch_hooks; do
    script=$(stubbed "$hook")
    run "$hook post_install" yes sh -c ". \"$script\"; post_install $version-1"
    run "$hook post_upgrade" yes sh -c ". \"$script\"; post_upgrade $version-1 1.6.1-1"
  done
  run "apk post-install" yes sh "$(stubbed packaging/apk/post-install)"
  run "apk post-upgrade" yes sh "$(stubbed packaging/apk/post-upgrade)"
done

# Nothing runs on erase (F4): the scripts act on install and upgrade only.
for hook in $arch_hooks; do
  for function in pre_remove post_remove; do
    if sh -c ". \"$hook\"; command -v $function" >/dev/null 2>&1; then
      fail "$hook defines $function"
    fi
  done
done
sections=$(grep -E '^%(pre|post|preun|postun|pretrans|posttrans|preuntrans|postuntrans|trigger[a-z]*|filetrigger[a-z]*|transfiletrigger[a-z]*)([[:space:]]|$)' \
  packaging/rpm/globalprotect-openconnect.spec.in | tr '\n' ' ')
[ "$sections" = "%posttrans " ] || fail "the rpm's install scripts are '$sections', not only %posttrans"
# shellcheck disable=SC2016 # literal text of the APKBUILD
grep -qF 'install="$pkgname.post-install $pkgname.post-upgrade"' packaging/apk/APKBUILD.in ||
  fail "APKBUILD.in does not ship post-install and post-upgrade"

# The NetworkManager hooks are gone (4.2).
if [ -e packaging/files/usr/lib/NetworkManager ]; then
  fail "packaging/files still has NetworkManager hooks"
fi
for file in Makefile packaging/binary/Makefile.in packaging/deb/globalprotect-openconnect-dw.install \
  packaging/rpm/globalprotect-openconnect.spec.in; do
  if grep -E 'gpclient\.down|gpclient-nm-hook' "$file" | grep -vq 'rm -f '; then
    fail "$file installs a NetworkManager hook"
  fi
done

# GP Client registers the SSO callback scheme, not gpclient.desktop (4.2).
if grep -q '^MimeType=' packaging/files/usr/share/applications/gpclient.desktop; then
  fail "gpclient.desktop claims a MIME type"
fi

# Every route to the gateway is removed (E3).
# shellcheck disable=SC2016 # literal text of the vpnc-script
grep -qF 'while $IPROUTE $FAMILY route $route_syntax_del "$VPNGATEWAY"' packaging/files/usr/libexec/gpclient/vpnc-script ||
  fail "the vpnc-script removes only one route to the gateway"

# No package file builds or ships the removed webview sign-in.
if grep -rIl -i -E 'webview|webkit|no-default-features' --exclude-dir=tests packaging Makefile; then
  fail "a packaging file still names the webview sign-in"
fi

# The AUR packages (F3).
aur_packages=$(find packaging/aur -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort | tr '\n' ' ')
[ "$aur_packages" = "globalprotect-openconnect-dw globalprotect-openconnect-dw-git " ] ||
  fail "the AUR packages are '$aur_packages'"
for dir in packaging/aur/*/; do
  pkgbuild=${dir}PKGBUILD
  grep -qx "options=('!lto' '!strip')" "$pkgbuild" || fail "$pkgbuild does not build without LTO and stripping"
  if grep -q 'unset CFLAGS' "$pkgbuild"; then
    fail "$pkgbuild unsets CFLAGS"
  fi
  grep -q '^provides=' "$pkgbuild" || fail "$pkgbuild has no provides"
  grep -q "^conflicts=.*'globalprotect-openconnect'" "$pkgbuild" || fail "$pkgbuild does not conflict with upstream"
  cmp -s "${dir}gp.install" packaging/pkgbuild/gpservice.install ||
    fail "${dir}gp.install differs from packaging/pkgbuild/gpservice.install"
  pkgver=$(sed -n 's/^pkgver=//p' "$pkgbuild")
  srcinfo=$(sed -n 's/^\tpkgver = //p' "${dir}.SRCINFO")
  [ "$pkgver" = "$srcinfo" ] || fail "${dir}.SRCINFO has pkgver $srcinfo, the PKGBUILD $pkgver"
done
release=$(sed -n 's/^pkgver=//p' packaging/aur/globalprotect-openconnect-dw/PKGBUILD)
[ "$release" = "$version" ] || fail "globalprotect-openconnect-dw has pkgver $release, Cargo.toml $version"
git=$(sed -n 's/^pkgver=//p' packaging/aur/globalprotect-openconnect-dw-git/PKGBUILD)
case $git in
"$version".r*) ;;
*) fail "globalprotect-openconnect-dw-git has pkgver $git, not $version.r<n>.g<commit>" ;;
esac
grep -q "^conflicts=(\"\${_pkgname}\"" packaging/aur/globalprotect-openconnect-dw-git/PKGBUILD ||
  fail "globalprotect-openconnect-dw-git does not conflict with globalprotect-openconnect-dw"

# Every package ships the licence texts of the backend and of the code built
# into it, and names their SPDX identifiers.
for text in LICENSE crates/gpapi/LICENSE crates/openconnect/deps/openconnect/COPYING.LGPL \
  crates/openconnect/deps/libxml2/Copyright; do
  [ -s "$text" ] || fail "$text is missing"
  grep -qF "install -Dm644 $text \$(DESTDIR)\$(LICENSEDIR)/" Makefile || fail "make install does not install $text"
done
grep -qxF '%license %{_licensedir}/%{name}' packaging/rpm/globalprotect-openconnect.spec.in ||
  fail "the rpm does not mark the licence texts as %license"
grep -q 'install -m644 artifacts/usr/share/licenses/globalprotect-openconnect-dw/\*' packaging/binary/Makefile.in ||
  fail "the binary package does not install the licence texts"
for pkgbuild in packaging/pkgbuild/PKGBUILD.in packaging/aur/*/PKGBUILD packaging/apk/APKBUILD.in; do
  # shellcheck disable=SC2016 # literal text of the build scripts
  grep -qF 'make install DESTDIR="$pkgdir" LICENSEDIR="/usr/share/licenses/$pkgname"' "$pkgbuild" ||
    fail "$pkgbuild does not install the licence texts for its own package name"
done
spdx='GPL-3.0-only MIT LGPL-2.1-only GPL-2.0-or-later'
for id in $spdx; do
  grep -q "^License: .*$id" packaging/rpm/globalprotect-openconnect.spec.in || fail "the rpm License lacks $id"
  grep -q "^license=.*'$id'" packaging/pkgbuild/PKGBUILD.in || fail "PKGBUILD.in lacks $id"
  for dir in packaging/aur/*/; do
    grep -q "^license=.*'$id'" "${dir}PKGBUILD" || fail "${dir}PKGBUILD lacks $id"
    grep -qx "[[:space:]]license = $id" "${dir}.SRCINFO" || fail "${dir}.SRCINFO lacks $id"
  done
  grep -q "^license=\".*$id" packaging/apk/APKBUILD.in || fail "APKBUILD.in lacks $id"
done
grep -q '^license = "GPL-3.0-only"$' Cargo.toml || fail "Cargo.toml's licence is not GPL-3.0-only"
grep -q '^Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/' packaging/deb/copyright ||
  fail "packaging/deb/copyright is not a machine-readable copyright file"
for file in Makefile .github/workflows/publish-ppa.yaml; do
  grep -q 'cp .*packaging/deb/copyright ' "$file" || fail "$file does not ship packaging/deb/copyright"
done
grep -q '^DEB_FILES=(.* copyright)' scripts/obs-publish.sh || fail "obs-publish.sh does not ship packaging/deb/copyright"

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "packaging scripts: all checks passed"
