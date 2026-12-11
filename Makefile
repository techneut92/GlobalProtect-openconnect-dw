.SHELLFLAGS += -e

CARGO ?= cargo
DISABLE_RUST_TOOLCHAIN ?= 0
# The workspace's rust-version, which the RUST_VERSION=1.91 of the gpdev
# builder images must not lower.
RUST_VERSION := $(shell sed -n 's/^rust-version *= *"\(.*\)"/\1/p' Cargo.toml | head -n 1)
IGNORE_RUST_VERSION ?= 0

# A release candidate, tag vX.Y.Z-rc.N, carries rc.N in the PRERELEASE file.
PRERELEASE = $(shell cat PRERELEASE 2>/dev/null)
VERSION = $(shell grep '^version' Cargo.toml | head -1 | sed 's/version *= *"\(.*\)"/\1/')$(if $(PRERELEASE),-$(PRERELEASE))
# The package versions sort a release candidate below its release.
RPM_VERSION = $(subst -,~,$(VERSION))
DEB_VERSION = $(RPM_VERSION)
ARCH_VERSION = $(subst -rc.,rc,$(VERSION))
APK_VERSION = $(subst -rc.,_rc,$(VERSION))
REVISION ?= 1
RPM_SOURCE ?= %{name}.tar.gz

PPA_REVISION ?= 1
# Fork package name — kept distinct from upstream's `globalprotect-openconnect`
# (their PPA/AUR) so the two never collide. This package is the BACKEND only
# (gpservice/gpclient/gpauth); the GUI ships separately as a Flatpak.
PKG_NAME = globalprotect-openconnect-dw
PKG = $(PKG_NAME)-$(VERSION)
# The licence texts of the backend and of the code built into it.
LICENSEDIR ?= /usr/share/licenses/$(PKG_NAME)
SERIES ?= $(shell lsb_release -cs)
PUBLISH ?= 0

export DEBEMAIL = dylanwestra@gmail.com
export DEBFULLNAME = Dylan Westra
export SNAPSHOT = $(shell test -f SNAPSHOT && echo "true" || echo "false")
export OFFLINE_BUILD = $(shell test -f OFFLINE_BUILD && echo "1" || echo "0")
# If OFFLINE is not set, use OFFLINE_BUILD
ifndef OFFLINE
	OFFLINE = $(OFFLINE_BUILD)
endif

# A tarball has no .git, so it carries the commit `gpservice --version` names.
GIT_COMMIT = $(shell cat GIT_COMMIT 2>/dev/null || { test -z "$$(git rev-parse --show-prefix 2>/dev/null)" && git rev-parse --short=9 HEAD; } 2>/dev/null)
ifneq ($(wildcard GIT_COMMIT),)
export GPSERVICE_GIT_COMMIT = $(shell cat GIT_COMMIT)
endif

CARGO_BUILD_ARGS = --release

ifeq ($(OFFLINE), 1)
	CARGO_BUILD_ARGS += --frozen
endif

ifeq ($(IGNORE_RUST_VERSION), 1)
	CARGO_BUILD_ARGS += --ignore-rust-version
endif

default: build

version:
	@echo $(VERSION)

package-versions:
	@echo "rpm $(RPM_VERSION)"
	@echo "deb $(DEB_VERSION)"
	@echo "arch $(ARCH_VERSION)"
	@echo "apk $(APK_VERSION)"

clean-tarball:
	rm -rf .build/tarball
	rm -rf .vendor
	rm -rf vendor.tar.xz
	rm -rf .cargo

# Create a tarball, include the cargo dependencies if OFFLINE is set to 1
tarball: clean-tarball
	mkdir -p .cargo
	mkdir -p .build/tarball

	# If OFFLINE is set to 1, vendor all cargo dependencies
	# Generate a OFFLINE_BUILD file to indicate offline build
	if [ $(OFFLINE) -eq 1 ]; then \
		$(CARGO) vendor .vendor > .cargo/config.toml; \
		tar -cJf vendor.tar.xz .vendor; \
		touch OFFLINE_BUILD; \
	fi

	@echo "Creating tarball..."
	echo "$(GIT_COMMIT)" > .build/tarball/GIT_COMMIT
	tar --exclude .vendor --exclude target --transform 's,^,${PKG}/,' -czf .build/tarball/${PKG}.tar.gz * .cargo -C .build/tarball GIT_COMMIT

build: build-rs

build-rs:
	if [ $(OFFLINE) -eq 1 ]; then \
		tar -xJf vendor.tar.xz; \
	fi

	# Remove the rust-toolchain.toml if DISABLE_RUST_TOOLCHAIN is set to 1
	if [ $(DISABLE_RUST_TOOLCHAIN) -eq 1 ]; then \
		rm -vf rust-toolchain.toml; \
	fi

	$(CARGO) build $(CARGO_BUILD_ARGS) -p gpclient -p gpservice -p gpauth

clean:
	$(CARGO) clean
	rm -rf .build
	rm -rf .vendor

install:
	@echo "Installing $(PKG_NAME) (backend)..."

	install -Dm755 target/release/gpclient $(DESTDIR)/usr/bin/gpclient
	install -Dm755 target/release/gpauth $(DESTDIR)/usr/bin/gpauth
	install -Dm755 target/release/gpservice $(DESTDIR)/usr/bin/gpservice

	# openconnect helper scripts
	install -Dm755 packaging/files/usr/libexec/gpclient/vpnc-script $(DESTDIR)/usr/libexec/gpclient/vpnc-script
	install -Dm755 packaging/files/usr/libexec/gpclient/hipreport.sh $(DESTDIR)/usr/libexec/gpclient/hipreport.sh

	# Earlier releases shipped NetworkManager hooks; remove leftover copies.
	rm -f $(DESTDIR)/usr/lib/NetworkManager/dispatcher.d/pre-down.d/gpclient.down
	rm -f $(DESTDIR)/usr/lib/NetworkManager/dispatcher.d/gpclient-nm-hook

	# D-Bus system service (the host backend a Flatpak/native GUI talks to) + the
	# polkit action that gates it. Earlier releases also shipped a pkexec rule;
	# remove a leftover copy.
	install -Dm644 packaging/files/usr/share/dbus-1/system-services/io.github.techneut92.GPService.service $(DESTDIR)/usr/share/dbus-1/system-services/io.github.techneut92.GPService.service
	install -Dm644 packaging/files/usr/share/dbus-1/system.d/io.github.techneut92.GPService.conf $(DESTDIR)/usr/share/dbus-1/system.d/io.github.techneut92.GPService.conf
	install -Dm644 packaging/files/usr/share/polkit-1/actions/io.github.techneut92.gpservice.policy $(DESTDIR)/usr/share/polkit-1/actions/io.github.techneut92.gpservice.policy
	rm -f $(DESTDIR)/usr/share/polkit-1/rules.d/49-gpservice.rules

	install -Dm644 LICENSE $(DESTDIR)$(LICENSEDIR)/LICENSE
	install -Dm644 crates/gpapi/LICENSE $(DESTDIR)$(LICENSEDIR)/LICENSE-gpapi
	install -Dm644 crates/openconnect/deps/openconnect/COPYING.LGPL $(DESTDIR)$(LICENSEDIR)/LICENSE-openconnect
	install -Dm644 crates/openconnect/deps/libxml2/Copyright $(DESTDIR)$(LICENSEDIR)/LICENSE-libxml2

	# A running gpservice keeps the binary it started from; stop it while no VPN
	# connection is up, so the next connection starts this version. Package
	# builds install into DESTDIR; the packages run it from their install and
	# upgrade scripts.
	if [ -z "$(DESTDIR)" ]; then /usr/bin/gpservice --stop-idle || true; fi

uninstall:
	@echo "Uninstalling $(PKG_NAME)..."

	rm -f $(DESTDIR)/usr/bin/gpclient
	rm -f $(DESTDIR)/usr/bin/gpauth
	rm -f $(DESTDIR)/usr/bin/gpservice

	rm -f $(DESTDIR)/usr/libexec/gpclient/vpnc-script
	rm -f $(DESTDIR)/usr/libexec/gpclient/hipreport.sh

	rm -f $(DESTDIR)/usr/lib/NetworkManager/dispatcher.d/pre-down.d/gpclient.down
	rm -f $(DESTDIR)/usr/lib/NetworkManager/dispatcher.d/gpclient-nm-hook

	rm -f $(DESTDIR)/usr/share/dbus-1/system-services/io.github.techneut92.GPService.service
	rm -f $(DESTDIR)/usr/share/dbus-1/system.d/io.github.techneut92.GPService.conf
	rm -f $(DESTDIR)/usr/share/polkit-1/rules.d/49-gpservice.rules
	rm -f $(DESTDIR)/usr/share/polkit-1/actions/io.github.techneut92.gpservice.policy

	rm -f $(DESTDIR)$(LICENSEDIR)/LICENSE $(DESTDIR)$(LICENSEDIR)/LICENSE-gpapi
	rm -f $(DESTDIR)$(LICENSEDIR)/LICENSE-openconnect $(DESTDIR)$(LICENSEDIR)/LICENSE-libxml2
	rmdir $(DESTDIR)$(LICENSEDIR) 2>/dev/null || true

clean-debian:
	rm -rf .build/deb

# debmake takes the package and version from the directory name, up to its
# last hyphen, so the directory carries the Debian version.
DEB_SRC = .build/deb/$(PKG_NAME)-$(DEB_VERSION)

# Generate the debian package structure, without the changelog
init-debian: clean-debian tarball
	mkdir -p $(DEB_SRC)
	cp .build/tarball/${PKG}.tar.gz $(DEB_SRC).tar.gz

	tar -xzf $(DEB_SRC).tar.gz -C $(DEB_SRC) --strip-components=1
	cd $(DEB_SRC) && debmake

	cp -f packaging/deb/control.in $(DEB_SRC)/debian/control
	cp -f packaging/deb/rules.in $(DEB_SRC)/debian/rules
	cp -f packaging/deb/postrm $(DEB_SRC)/debian/postrm
	cp -f packaging/deb/postinst $(DEB_SRC)/debian/postinst
	cp -f packaging/deb/compat $(DEB_SRC)/debian/compat
	cp -f packaging/deb/copyright $(DEB_SRC)/debian/copyright

	# Backend binary package file list (dh_install reads this glob)
	cp -f packaging/deb/globalprotect-openconnect-dw.install $(DEB_SRC)/debian/globalprotect-openconnect-dw.install

	sed -i "s/@RUST_VERSION@/$(RUST_VERSION)/g" $(DEB_SRC)/debian/control

	sed -i "s/@RUST_VERSION@/$(RUST_VERSION)/g" $(DEB_SRC)/debian/rules

	rm -f $(DEB_SRC)/debian/changelog

deb: init-debian
	cd $(DEB_SRC) && dch --create --distribution unstable --package $(PKG_NAME) --newversion $(DEB_VERSION)-$(REVISION) "Bugfix and improvements."

	# Install build dependencies
	cd $(DEB_SRC) && sudo mk-build-deps --install --remove debian/control || echo "mk-build-deps failed, continuing"

	cd $(DEB_SRC) && debuild --preserve-env -e PATH -us -uc -b -d

check-ppa:
	if [ $(OFFLINE) -eq 0 ]; then \
		echo "Error: ppa build requires offline mode (OFFLINE=1)"; \
	fi

# Usage: make ppa SERIES=focal OFFLINE=1 PUBLISH=1
ppa: check-ppa init-debian
	$(eval SERIES_VER = $(shell distro-info --series $(SERIES) -r | cut -d' ' -f1))
	@echo "Building for $(SERIES) $(SERIES_VER)"

	rm -rf $(DEB_SRC)/debian/changelog
	cd $(DEB_SRC) && dch --create --distribution $(SERIES) --package $(PKG_NAME) --newversion $(DEB_VERSION)-$(REVISION)ppa$(PPA_REVISION)~ubuntu$(SERIES_VER) "Bugfix and improvements."

	cd $(DEB_SRC) && echo "y" | debuild -e PATH -S -sa -k"$(GPG_KEY_ID)" -p"gpg --batch --passphrase $(GPG_KEY_PASS) --pinentry-mode loopback"

	if [ $(PUBLISH) -eq 1 ]; then \
		cd $(DEB_SRC) && dput ppa:techneut92/globalprotect-openconnect-dw ../*.changes; \
	else \
		echo "Skipping ppa publish (PUBLISH=0)"; \
	fi

# rpmbuild's own tree, inside .build so a build never touches ~/rpmbuild.
RPM_TOPDIR = $(CURDIR)/.build/rpmbuild

clean-rpm:
	rm -rf .build/rpm .build/rpmbuild

# Generate RPM sepc file
init-rpm: clean-rpm
	mkdir -p .build/rpm

	cp packaging/rpm/globalprotect-openconnect.spec.in .build/rpm/globalprotect-openconnect.spec
	cp packaging/rpm/globalprotect-openconnect.changes.in .build/rpm/globalprotect-openconnect.changes

	sed -i "s/@RPM_VERSION@/$(RPM_VERSION)/g" .build/rpm/globalprotect-openconnect.spec
	sed -i "s/@VERSION@/$(VERSION)/g" .build/rpm/globalprotect-openconnect.spec
	sed -i "s/@REVISION@/$(REVISION)/g" .build/rpm/globalprotect-openconnect.spec
	sed -i "s/@RUST_VERSION@/$(RUST_VERSION)/g" .build/rpm/globalprotect-openconnect.spec
	sed -i "s|@SOURCE@|$(RPM_SOURCE)|g" .build/rpm/globalprotect-openconnect.spec
	sed -i "s/@DATE@/$(shell LC_ALL=en.US date "+%a %b %d %Y")/g" .build/rpm/globalprotect-openconnect.spec

	sed -i "s/@VERSION@/$(VERSION)/g" .build/rpm/globalprotect-openconnect.changes
	sed -i "s/@DATE@/$(shell LC_ALL=en.US date -u "+%a %b %e %T %Z %Y")/g" .build/rpm/globalprotect-openconnect.changes

rpm: init-rpm tarball
	mkdir -p $(RPM_TOPDIR)/SOURCES
	cp .build/tarball/${PKG}.tar.gz $(RPM_TOPDIR)/SOURCES/${PKG_NAME}.tar.gz
	rpmbuild -ba --define "_topdir $(RPM_TOPDIR)" .build/rpm/globalprotect-openconnect.spec

	# Copy RPM package from build directory
	cp $(RPM_TOPDIR)/RPMS/$(shell uname -m)/$(PKG_NAME)*.rpm .build/rpm

	# Copy the SRPM only for x86_64.
	if [ "$(shell uname -m)" = "x86_64" ]; then \
		cp $(RPM_TOPDIR)/SRPMS/$(PKG_NAME)*.rpm .build/rpm; \
	fi

# Build ONLY the source RPM (no local compile) — COPR/mock builds it in a clean
# chroot per target. Pair with OFFLINE=1 so the vendored crates are baked into
# the source tarball (COPR build roots have no network).
srpm: init-rpm tarball
	mkdir -p $(RPM_TOPDIR)/SOURCES
	cp .build/tarball/${PKG}.tar.gz $(RPM_TOPDIR)/SOURCES/${PKG_NAME}.tar.gz
	rpmbuild -bs --define "_topdir $(RPM_TOPDIR)" .build/rpm/globalprotect-openconnect.spec

	cp $(RPM_TOPDIR)/SRPMS/$(PKG_NAME)*.src.rpm .build/rpm

clean-pkgbuild:
	rm -rf .build/pkgbuild

init-pkgbuild: clean-pkgbuild tarball
	mkdir -p .build/pkgbuild

	cp .build/tarball/${PKG}.tar.gz .build/pkgbuild
	cp packaging/pkgbuild/PKGBUILD.in .build/pkgbuild/PKGBUILD
	cp packaging/pkgbuild/gpservice.install .build/pkgbuild/gpservice.install

	sed -i "s/@PKG_NAME@/$(PKG_NAME)/g" .build/pkgbuild/PKGBUILD
	sed -i "s/@ARCH_VERSION@/$(ARCH_VERSION)/g" .build/pkgbuild/PKGBUILD
	sed -i "s/@VERSION@/$(VERSION)/g" .build/pkgbuild/PKGBUILD
	sed -i "s/@REVISION@/$(REVISION)/g" .build/pkgbuild/PKGBUILD

pkgbuild: init-pkgbuild
	cd .build/pkgbuild && makepkg -s --noconfirm

clean-apk:
	rm -rf .build/apk

init-apk: clean-apk tarball
	mkdir -p .build/apk

	cp .build/tarball/${PKG}.tar.gz .build/apk
	cp packaging/apk/APKBUILD.in .build/apk/APKBUILD
	cp packaging/apk/post-install .build/apk/$(PKG_NAME).post-install
	cp packaging/apk/post-upgrade .build/apk/$(PKG_NAME).post-upgrade

	sed -i "s/@PKG_NAME@/$(PKG_NAME)/g" .build/apk/APKBUILD
	sed -i "s/@APK_VERSION@/$(APK_VERSION)/g" .build/apk/APKBUILD
	sed -i "s/@VERSION@/$(VERSION)/g" .build/apk/APKBUILD
	sed -i "s/@REVISION@/$(REVISION)/g" .build/apk/APKBUILD
	checksum=$$(sha512sum .build/apk/${PKG}.tar.gz | cut -d' ' -f1); \
		sed -i "s/@SHA512@/$$checksum/g" .build/apk/APKBUILD

apk: init-apk
	cd .build/apk && abuild -r -P "$(CURDIR)/.build/apk/packages"

	find .build/apk/packages -type f -name "$(PKG_NAME)-*.apk" -exec cp {} .build/apk \;

clean-binary:
	rm -rf .build/binary

binary: clean-binary tarball
	mkdir -p .build/binary

	cp .build/tarball/${PKG}.tar.gz .build/binary
	tar -xzf .build/binary/${PKG}.tar.gz -C .build/binary

	mkdir -p .build/binary/$(PKG_NAME)_$(VERSION)/artifacts

	make -C .build/binary/${PKG} build
	make -C .build/binary/${PKG} install DESTDIR=$(PWD)/.build/binary/$(PKG_NAME)_$(VERSION)/artifacts

	cp packaging/binary/Makefile.in .build/binary/$(PKG_NAME)_$(VERSION)/Makefile

	# Create a tarball for the binary package
	tar -cJf .build/binary/$(PKG_NAME)_$(VERSION)_$(shell uname -m).bin.tar.xz -C .build/binary $(PKG_NAME)_$(VERSION)

	# Generate sha256sum
	cd .build/binary && sha256sum $(PKG_NAME)_$(VERSION)_$(shell uname -m).bin.tar.xz | cut -d' ' -f1 > $(PKG_NAME)_$(VERSION)_$(shell uname -m).bin.tar.xz.sha256
