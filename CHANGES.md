# Modifications

This is a **modified version** of
[GlobalProtect-openconnect](https://github.com/yuezk/GlobalProtect-openconnect)
by Kevin Yue, licensed under **GPL-3.0**. The original copyright notice and the
GPL-3.0 license are retained (see `LICENSE`); this remains a derivative work
distributed under the same license.

Per GPLv3 §5(a), the changes made to the original work are documented below,
with dates. Modifications are © 2026 Dylan Westra and licensed under GPL-3.0.

## 2026-04-29 — Smart-card / PKCS#11 prelogin mTLS

Added smart-card / PKCS#11 client-certificate authentication for the
portal/gateway **prelogin mTLS** (upstream supports only PEM/PKCS#12 *files*):

- **`--certificate pkcs11:<uri>`** — sign the prelogin mTLS on a PKCS#11 token.
  The prelogin uses reqwest + native-tls (which cannot carry a non-extractable
  key), so for `pkcs11:` URIs a rustls `ClientConfig` is built with a
  `cryptoki`-backed signing key and supplied via `use_preconfigured_tls`.
  New file: `crates/gpapi/src/utils/pkcs11.rs`.
- **`--certificate winsign:<thumbprint>`** — sign via Windows `powershell.exe`
  (CNG) against a certificate in the Windows store, for use from WSL without USB
  passthrough. New file: `crates/gpapi/src/utils/winsign.rs`.
- Wired both signers into the prelogin client builder
  (`crates/gpapi/src/gp_params.rs`); registered the modules
  (`crates/gpapi/src/utils/mod.rs`); added a `pkcs11:` guard in `create_identity`
  (`crates/gpapi/src/utils/request.rs`).
- `apps/gpclient/src/connect.rs`: do not pass `winsign:` certificates to
  `openconnect` (it cannot use the scheme); the tunnel uses the auth cookie.
- Dependencies: added `cryptoki`, `rustls`, `rustls-native-certs`; enabled the
  `rustls-tls` feature on `reqwest` (`Cargo.toml`, `crates/gpapi/Cargo.toml`).

No upstream functionality was removed; the file-based `--certificate` path is
unchanged.

## 2026-05-13 — New Tauri GUI (`apps/gpgui`)

Added a new unprivileged graphical client, `apps/gpgui` — a Tauri (HTML/JS +
Rust) front-end that supersedes the previous GUI approach:

- Authentication (prelogin mTLS incl. PKCS#11 + SAML SSO) runs **unprivileged in
  the GUI**, so the embedded auth webview has the user's display; only the tunnel
  runs as root in `gpservice`.
- The GUI depends on the existing `gpapi` auth pipeline and sends a
  `ConnectRequest` to `gpservice` over an encrypted channel; it never holds root.
- Identity/cert management, a smart-card module picker, and a connection manager.

## 2026-05-28 — D-Bus system-service transport (Flatpak)

Added an alternative transport so a sandboxed GUI can reach the root backend:

- `gpservice --dbus` runs as a polkit-gated **D-Bus system service**
  (Connect / Disconnect / Status + a `VpnStateChanged` signal), feeding the same
  `VpnTask` channels as the loopback WebSocket server.
  New file: `apps/gpservice/src/dbus_service.rs`.
- The GUI selects the D-Bus transport inside a Flatpak (`/.flatpak-info`) or via
  `GP_TRANSPORT=dbus`; a `GP_DBUS_SESSION` mode uses the session bus for
  development.
- Added `gpservice --api-key-on-stdin` for the pkexec-launched loopback path.

## 2026-06-11 — Native packaging rework (backend + GUI)

Reworked the native packaging so it builds entirely from source in this fork:

- **Removed the upstream proprietary-GUI download.** `INCLUDE_GUI=1` builds the
  fork's own `gpgui` from source instead.
- One source now produces a **backend** package (`globalprotect-openconnect-dw`:
  `gpservice`/`gpclient`/`gpauth` + D-Bus service + polkit) and a **GUI**
  subpackage (`-gui`, depends on the backend) for deb / rpm / apk / Arch.
- Added PKCS#11 / smart-card runtime dependencies (`openconnect`, `opensc`,
  `pcsc-lite`, `polkit`, `dbus`) across all recipes.
- The package name carries a `-dw` suffix and `Conflicts:`/`provides` so it never
  collides with the upstream `globalprotect-openconnect`.

## 2026-06-19 — Embedded-webview SSO for the native client

- `gpauth` is now built **with** its `webview-auth` feature so the GUI's embedded
  SSO works on native installs (no external browser required); `gpclient` and
  `gpservice` stay lean. The backend gains `webkit2gtk`/`libsecret` deps because
  `gpauth` links webkit.
- The `gpgui` desktop entry sets `WEBKIT_DISABLE_DMABUF_RENDERER=1` to work
  around a broken webkit DMABUF renderer on some systems.

## 2026-06-24 — Rebrand and 1.0.0 release

- Renamed all application identifiers from `com.yuezk.*` to
  `io.github.techneut92.*` (Flatpak app-id, Tauri ids, the D-Bus name / object
  path / interface, polkit actions) and repointed fork URLs to
  `github.com/techneut92/GlobalProtect-openconnect-dw`. Upstream attribution
  (this file, `LICENSE`) and references to upstream issues are intentionally
  preserved.
- Set the fork version to **1.0.0** and added a tag-driven CI release that builds
  all native packages and publishes a GitHub release.
- The Flatpak manifest targets the GNOME 50 runtime.

## 2026-06-25 — GUI tray redesign, status icons, and startup options

User-facing improvements to the `apps/gpgui` tray client:

- **Redesigned, state-aware tray icon.** Replaced the generic themed `network-*`
  icons with a branded mark rendered to an ARGB pixmap (so it looks identical
  across KDE, COSMIC and GNOME). Two selectable concepts — **Shield** and
  **Signal ring** — each with three colour-coded states (grey = disconnected,
  amber = connecting, green = connected). The **connecting** state is animated by
  swapping frames on a timer (SNI hosts don't play GIFs); `Error` reuses the
  disconnected icon. New assets under `apps/gpgui/icons/tray/`; `tray.rs` decodes
  the PNGs to ARGB via the new `png` dependency.
- **Close-to-tray.** The window's X button hides to the tray and keeps the app
  (tunnel, notifications, tray) running, falling back to a real quit when no tray
  host is present. Left-clicking the tray icon re-opens the window; the
  right-click menu has Open / Disconnect / Quit, and **Quit** tears down the
  tunnel before exiting.
- **Run at system startup** (new; default on). An XDG autostart entry
  (`~/.config/autostart/gpgui.desktop`, launched `--hidden` straight to the tray)
  is reconciled to the preference on every launch and toggled from settings. New
  file: `apps/gpgui/src/autostart.rs`.
- **New "General" settings tab** holding the startup toggle and the tray-icon
  picker; `config.json` gains `tray_icon` and `run_at_startup`.
- **New application icon** — a shield-and-globe brand mark (`icons/icon.svg` plus
  regenerated PNG/ICO).
- **Auto-tiling window managers.** The main window is marked as a dialog
  (`_NET_WM_WINDOW_TYPE_DIALOG`, via a new `gtk` Linux dependency) so X11 tilers
  (Pop Shell on Xorg, i3) float it; `StartupWMClass=gpgui` was added for the
  window↔desktop association. Wayland tilers (COSMIC) cannot be floated by the
  app — there it needs a compositor float rule on app-id `gpgui`.
- **Dropdown popovers** use square corners: webkitgtk doesn't clip
  `overflow:auto` content to a `border-radius`, which made the rounded corners
  render glitchy.

## 2026-06-25 — GUI: connect-from-tray, keyring unlock, window redesign

A second pass over the `apps/gpgui` client:

- **"Connect with ▸" tray submenu** lists the unlocked vault identities; choosing
  one starts a connection via the same path as the window's connect button
  (`tray.rs` gains a `Vault` handle; the connect logic was factored into
  `start_connect`). The tray menu is rebuilt whenever the vault locks/unlocks or
  identities change (`refresh_tray`). When the connecting animation ends, the
  animator forces a few spaced, hash-changing repaints so the SNI host reliably
  drops the spinner frame and shows the final static icon.
- **Keyring unlock (opt-in).** A "Remember unlock" toggle stores the master PIN
  in the desktop secret store via the freedesktop **Secret Service** API
  (GNOME Keyring / KDE KWallet / COSMIC) and auto-unlocks on launch; any
  miss/lock/corruption falls back to the PIN prompt. New file
  `apps/gpgui/src/secrets.rs`; new `keyring` dependency; `config.json` gains
  `remember_unlock`.
- **Forgotten-PIN reset.** The unlock screen offers a guarded reset that deletes
  the encrypted vault (and any stored keyring PIN) and returns to first-run
  setup — saved identities are unrecoverable, so it warns first. New
  `reset_vault` command + `Vault::reset`.
- **Start minimized** option (`config.json` `start_minimized`): open hidden to
  the tray on any launch, not just login autostart.
- **Reverse-DNS app-id.** Enabled Tauri `enableGTKAppId`, so the window's
  Wayland app-id / X11 WM_CLASS is the identifier `io.github.techneut92.gpgui`;
  the GUI desktop entry was renamed to match and all packaging references
  updated. Auto-tiling shells that read a per-app float list (Pop Shell) are now
  registered on startup via `apps/gpgui/src/tiling.rs`; the X11 dialog hint is
  gated to X11 sessions so Wayland keeps the normal window type.
- **Redesigned main window** (460×812): the connect/disconnect control moved to a
  fixed footer action button (Connect → Cancel → Disconnect → Try again) with the
  status line beneath the title; added a **Ko-fi** button (titlebar) and a
  **Support** tab + Ko-fi card in settings, opening the link via a new `open_url`
  command. Errors now surface the real reason (full anyhow context, e.g. "single
  sign-on was cancelled or failed") in red and never leave a stale
  "Authenticating…" line. `.github/FUNDING.yml` adds Ko-fi.

## 2026-06-25 — GUI: About tab, update check, backend install

A `system.rs` module backs an **About** settings tab and two new screens:

- **Update check** against the GitHub Releases API (the GUI and backend ship from
  the same release, so one check covers both): on demand and on startup, with a
  non-blocking in-window banner when a newer version is out. "Update now" runs
  `flatpak update` on Flatpak installs and otherwise opens the release page — the
  native builds have no package repo to upgrade from yet.
- **Backend-missing screen.** If the privileged `gpservice` isn't installed, the
  window shows an install screen with **OS-fitting** guidance (it detects
  Flatpak / rpm-ostree / dnf / apt / pacman / apk / zypper, e.g. the atomic
  Fedora layered-package + reboot flow) and a best-effort **Install** button that
  runs the package-manager command via `pkexec` (through `flatpak-spawn --host`
  when sandboxed), falling back to the printed instructions.
- **GUI↔backend version compatibility.** `gpservice --version` is compared with
  the GUI version; a mismatch is flagged in About and via a banner.
- **About tab** shows the version, OS, install type, backend status, and links
  (the fork repo and the upstream project, GPL-3.0).
- New Tauri commands `system_info` / `check_update` / `run_update` /
  `install_backend`; the `open_url` command is now Flatpak-aware. New `reqwest`
  dependency (already in the tree via `gpapi`).

## 2026-06-25 — Flatpak packaging for the GUI

Made the GUI Flatpak build-ready (`apps/gpgui/packaging/flatpak/`):

- The manifest gains the permissions the new features need: `--share=network`
  (update check), `--talk-name=org.freedesktop.secrets` (keyring),
  `--talk-name=org.freedesktop.Flatpak` (host `flatpak update` / `pkexec` /
  `xdg-open` via `flatpak-spawn --host`), and
  `--filesystem=xdg-config/{autostart,pop-shell}:create` for the host autostart
  entry and Pop Shell float-rule. Real source hashes for the bundled pcsc-lite /
  opensc; `WEBKIT_DISABLE_DMABUF_RENDERER=1` set in the sandbox.
- Code is Flatpak-aware: `autostart.rs` and `tiling.rs` write to the **host**
  `~/.config` (via `system::host_config_dir`), and the autostart entry runs
  `flatpak run …` under Flatpak.
- Added an AppStream `metainfo.xml`, a `flatpak-build.sh` (installs the runtime/
  SDK, vendors the cargo registry to `cargo-sources.json`, runs flatpak-builder),
  and committed the generated `cargo-sources.json`. The backend stays a host
  package — the in-app "backend not installed" screen handles that.

## 2026-06-26 — GUI: backend-install UX, auto-unlock, Flatpak build & polish

Built and verified the Flatpak end-to-end (GNOME 50 SDK) and reworked the
backend-install flow:

- **Backend-install screen** is now a terminal-style card of numbered,
  individually-copyable install steps (per the new design) with the real release
  asset name / arch / version supplied by the backend, a System-type override
  dropdown, "Copy all commands", and a one-click **Install** button that runs the
  real download+install via a single `pkexec` prompt and **waits for the result**
  (honest success/failure — no optimistic "Installing…"). The fork ships via
  GitHub Releases, so dnf/pacman/zypper install straight from the asset URL while
  rpm-ostree/apt/apk download first.
- **Backend presence** is detected over the system **D-Bus** name inside Flatpak
  (the host `gpservice` binary isn't visible in the sandbox).
- **Create-vault** gains an opt-in **"Unlock automatically"** toggle (default off,
  disabled when no keyring) that stores the master PIN in the desktop secret
  store; new `keyring_available` / `set_remember_unlock` commands.
- **About** shows the real **host OS** (`/run/host/os-release` under Flatpak), a
  separate **Flatpak runtime** row, and the baked-in build kind (`GP_BUILD_KIND`).
- **Tray** registers under the unique D-Bus connection name in Flatpak
  (`ksni` `disable_dbus_name`) — owning `StatusNotifierItem-PID-ID` isn't allowed
  in the sandbox.
- **Layout**: vault setup/unlock screens vertically center; Manage-identities and
  Settings are hidden until the vault is open.
- **Flatpak build fixes**: rust-stable extension `//25.08` (GNOME 50's
  freedesktop base), opensc built with `-Wno-error` (GCC 14) and bash-completions
  redirected into `/app`, GUI source path corrected to the repo root.
- All Rust build warnings resolved.
- **Removed the vestigial `gpgui-helper`** — upstream used it to download the
  (formerly closed) `gpgui` binary at runtime; this fork ships `gpgui` as a host
  package, so `GuiLauncher::download_program` and the helper app / launcher /
  `GP_GUI_HELPER_BINARY` constants are dropped. A GUI↔service version mismatch is
  now logged rather than triggering a download.
- **Rebranded the app to "GP Client".** "GlobalProtect" is a Palo Alto Networks
  trademark, so it's no longer used as the product name — only descriptively
  ("connect to GlobalProtect VPN", keywords, the protocol user-agent). Updated
  `productName`, the window title, the `.desktop` `Name`, the AppStream `<name>`,
  and the in-app titlebar / About name.

## 2026-06-27 — Nix flake rebuilt from source; compatibility & packaging polish

- **Nix flake** (`flake.nix`): now builds the entire workspace — including the
  `gpgui` GUI — from the in-tree source. Upstream's flake fetched a release
  source tarball plus a prebuilt (formerly closed) `gpgui` binary; this fork
  ships neither under those names, so `nix build` was broken. Removed the
  obsolete `scripts/update-flake-hashes.sh` and
  `.github/workflows/update-flake-hashes.yaml` (no release-asset hashes left to
  track, and the workflow never fired — `GITHUB_TOKEN` release events don't
  trigger workflows); added `.github/workflows/nix.yaml` to verify `nix build` in
  CI. Build with the git fetcher so the submodules come along:
  `nix build 'git+https://github.com/techneut92/GlobalProtect-openconnect-dw?submodules=1#default'`.
- Dropped the last stale `gpgui-helper` references — a `--replace-fail` line in
  `flake.nix` (which would have failed any Nix build) and a dead path in
  `.dockerignore`.
- **GUI** (`apps/gpgui/src/system.rs`, `apps/gpgui/src/main.rs`): the
  GUI↔backend version-compatibility check now compares only `major.minor` (the
  `z.y` in `vz.y.x`); patch-level differences are compatible and no longer
  warned about.
- **Flatpak**: added `<screenshots>` to the AppStream metainfo for software-store
  listings.
- **Fedora COPR** (`Makefile`, `.github/workflows/copr.yaml`): added a `make srpm`
  target (offline/vendored source RPM) and a CI workflow that submits it to COPR
  on each tag, building the backend and the native `-gui` subpackage for Fedora
  (x86_64 + aarch64). The spec carries no install scriptlets and writes only under
  `/usr`, so it layers cleanly with `rpm-ostree` on atomic Fedora.
- **RPM install test** (`.github/workflows/build.yaml`): a pipeline job installs
  the freshly built RPM in a clean Fedora image (where `dnf` resolves the runtime
  deps) and asserts the rpm-ostree invariants; the GitHub release gates on it.
- **COPR publish gated** (`.github/workflows/build.yaml`): the COPR upload is a
  `copr-publish` job that `needs` the RPM install test, so a package that fails
  the smoke test is never published. The standalone `copr.yaml` is now
  manual-only (`workflow_dispatch`) to avoid a second, ungated publish on tags.
- **COPR Enterprise Linux 10**: the COPR project now also builds for EPEL 10
  (RHEL 10, AlmaLinux 10, Rocky 10, CentOS Stream 10) on x86_64 + aarch64.
- **Distro Rust constraint (documented):** the dependency tree requires
  rustc ≥ 1.88 (`time` 1.88, `zbus` 1.87, `icu` 1.86), and the workspace is
  edition 2024 (≥ 1.85). Source-build packaging therefore only works on distros
  shipping a recent Rust — Fedora, openSUSE Tumbleweed, EL 10. Debian ≤ 13,
  Ubuntu LTS, and EL 9 ship older Rust and can't build from source; those users
  use the Flatpak or the prebuilt `.deb`/`.rpm`. (This is why the openSUSE OBS /
  Debian-Ubuntu PPA roadmap items are constrained.)
- **Docs**: README Ko-fi support badge.
- **Ubuntu 26.04 apt repo (OBS)**: the backend + native `-gui` are built on the
  openSUSE Build Service for Ubuntu 26.04 (Rust 1.93 ≥ the 1.88 floor) and served
  as a signed apt repo. The deb `Build-Depends` gained `rust-1.89-all | rust-all`
  so the build resolves on Ubuntu's `rust-all`. Older Debian/Ubuntu keep the
  prebuilt `.deb` (runs on Debian 12+/Ubuntu 22.04+, glibc ≥ 2.34) + the Flatpak.
- **Deb install test** (`.github/workflows/build.yaml`): installs the freshly
  built `.deb` in a clean Ubuntu image and gates the release, mirroring the rpm
  install test.

## 2026-06-27 — Shared `gp-protocol` wire-protocol crate + version negotiation

Extracted the GUI↔`gpservice` wire contract into its own crate so the two sides
can't drift, and gave it a negotiated version range — groundwork for the planned
independent backend/GUI versioning and repo split (see `docs/split-plan.md`,
Phase 1).

- **New `crates/gp-protocol`** (© 2026 Dylan Westra, GPL-3.0): the single source
  of truth for the messages exchanged over the loopback WebSocket and the D-Bus
  service. All wire types moved here out of `gpapi` — `ClientOs`, `Gateway`,
  `SessionInfo`/`SessionWarning` (+ the time-formatting helpers), `ConnectInfo`/
  `ConnectedInfo`/`VpnState`, the `ConnectArgs`/`ConnectRequest`/`WsRequest`
  cluster, `WsEvent`, `VpnEnv`. `gpapi::service` now re-exports them so call
  sites are unchanged. The crate is light (serde only — no `reqwest`/`openssl`/
  `cryptoki`) so the GUI can depend on it without the backend's stack.
- **Deleted `apps/gpgui/src/proto.rs`** — the GUI's hand-synced, `Value`-payload
  mirror of the protocol. `gpgui` depends on `gp-protocol` directly and is now
  typed end-to-end (`send_connect` takes a `ConnectRequest`; `parse_conn_details`
  reads a typed `ConnectedInfo`). The structural source of GUI↔backend drift is
  gone.
- **Protocol version negotiation** (`gpservice` ↔ `gpgui`): `VpnEnv` advertises
  the backend's `PROTOCOL_MIN..=PROTOCOL_MAX` range; the GUI negotiates the
  highest version both support at connect and refuses only when the ranges don't
  overlap — naming which side is too old. Missing fields default to baseline `1`,
  so a backend that predates the handshake stays compatible. Native/loopback
  transport; the Flatpak/D-Bus path keeps the package-version compatibility check.
- **Wire-format CI guard** (`crates/gp-protocol/tests/wire_format.rs` + a
  `wire-format-guard` job in `.github/workflows/build.yaml`): a snapshot test
  serializes every top-level protocol message to JSON and fails the build if the
  wire format changes without a deliberate snapshot regen — so the protocol can't
  drift unnoticed, and a real change forces a `PROTOCOL_MAX` decision.
- **Quieter service journal**: `gpservice` caps the `zbus` log target at `warn`
  (`apps/gpservice/src/cli.rs`). zbus logs the D-Bus handshake and every method
  dispatch at INFO, which flooded the journal; the service's own logs are
  unchanged.

## 2026-06-27 — Release-pipeline fixes (1.1.0)

- **Flatpak**: bundle `pcsc-lite` from its **git tag + meson** rather than the
  apdu.fr tarball. apdu.fr keeps only the latest two releases, so a pinned
  tarball 404s on the next upstream release (it broke the 1.1.0 flatpak build);
  git tags are stable and pcsc-lite has used meson since 2.x. (Also fixed the
  `COPYING` license-copy path for meson's out-of-tree build.)
- **CI**: `copr-publish` now gates on the **full build set** including the GUI
  flatpak (matching `gh-release`). A release is atomic — the backend can't
  publish to COPR if any build phase failed.

## 2026-06-27 — GUI: update badge, startup update check, drop version-mismatch warning

- **Update-available badge** (`apps/gpgui/ui/`): a download-icon badge
  (`update-badge.png`) shows on the settings gear (`index.html`) and the About
  nav item (`settings.html`) when `check_update` finds a newer release. The check
  runs on startup via `refreshBanners()`.
- **Removed the version-mismatch warning**: the GUI no longer warns when its
  `major.minor` differs from the backend's package version (the old heuristic).
  Real compatibility is enforced by the `gp-protocol` handshake at connect, so a
  version difference is harmless. The About header now shows the backend version
  beside the app version, and the "Update backend" button is gated on an available
  update rather than a mismatch.

## 2026-06-28 — Webkit-free backend: SAML webview moved into the GUI

Phase 2 of the backend/GUI split (`docs/split-plan.md`). The GUI already owned the
auth flow (prelogin + SSO + building the `ConnectRequest`); it just delegated the
SAML webview to a spawned `gpauth` subprocess. That subprocess was the only thing
pulling webkit into the backend, so it's moved in-process.

- **A — GUI runs SSO in-process** (`apps/gpgui`): depends on the `auth` crate
  (`webview-auth` + `browser-auth`) and runs `WebviewAuthenticator` /
  `BrowserAuthenticator` directly with its own Tauri `AppHandle` (threaded
  `setup` → `vpn::run` → `connect` → `build_connect_request`) instead of spawning
  `gpauth`. `SamlAuthData → Credential` via `Credential::try_from`.
- **B — backend is webkit-free**: `gpauth` is now a browser-only SAML helper
  (dropped the `webview-auth` feature, `tauri`/`tauri-build` deps, the embedded
  webview path and `build.rs`). `gpservice`/`gpclient`/`gpauth` have **0
  webkit/tauri deps**; the backend `.deb`/`.rpm` no longer require `libwebkit2gtk`
  (the `-gui` package keeps it). Side benefit: the in-process webview shares one
  cookie store, so SSO is remembered across reconnects within a GUI session.

## 2026-07-07 — GUI: single-instance relaunch fix

Added `tauri-plugin-single-instance` (registered first) to `apps/gpgui`. On
Linux, Tauri/WebKitGTK registers a GTK application under a unique app id, so
relaunching while the app was still running (closed to the tray) forwarded the
activation into the live instance and re-ran Tauri's `setup()` there — panicking
with *"a webview with label `main` already exists"* and taking down the running
app. The plugin's callback now fires in the running instance and simply
shows/unminimizes/focuses the existing `main` window; the second process exits.

## 2026-07-07 — Backend: re-init PKCS#11 before loading a client cert

`gpservice` is long-lived and the tunnel runs in-process (no fork per connect),
but GnuTLS's PKCS#11 token cache is process-global. After a smart-card re-seat, a
`pcscd` cycle, or a suspend/resume, that cache went stale and
`gnutls_pkcs11_obj_import_url()` returned `GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE`
("data not available") even though the cert was physically present — the only
workaround was restarting the service. `crates/openconnect/src/ffi/vpn.c` now
calls `gnutls_pkcs11_reinit()` before loading a `pkcs11:` client cert so a
re-seated token's certs are found automatically. File certs are unaffected.

## 2026-07-07 — GUI: sandbox-safe single-instance; backend: drop tunnel on frontend loss

Two related robustness fixes for the tray-relaunch crash.

- **GUI single-instance without D-Bus** (`apps/gpgui`): `tauri-plugin-single-instance`
  detects the second instance over a D-Bus session name, which doesn't work in the
  Flatpak sandbox — so GTK's GApplication forwarded the relaunch into the primary,
  re-ran setup, and panicked (`a webview with label `main` already exists`). Replaced
  with an abstract-namespace Unix socket claimed at the top of `main()`, before any
  GTK/Tauri init: the second instance signals the primary to reveal its window and
  exits pre-init. Shared across Flatpak instances via the manifest's `--share=network`.
  Dropped the plugin dependency. Also: the main-window "update available" banner now
  opens the About page's unified Update-all flow instead of a frontend-only update.
- **Tunnel teardown on frontend loss** (`apps/gpservice`): both transports forward
  into the same `VpnTask`, so teardown is one shared action (send `Disconnect`) and
  each transport detects its client vanishing — the WebSocket dropping (native; a
  short grace period ignores a reconnecting relaunch, and close-to-tray keeps the
  socket open) and, for the persistent D-Bus service (Flatpak), the `Connect` caller's
  unique bus name losing its owner (`NameOwnerChanged`). No `tun0` is left up without a
  controlling frontend.

## 2026-07-07 — GUI: install the backend at the latest version during "Update all"

The one-click backend installer derived its download URL from `GUI_VERSION`
(`env!("CARGO_PKG_VERSION")`, the running binary's compile-time version) rather
than the target release. During "Update all" the flatpak GUI update only takes
effect after restart, so `GUI_VERSION` stayed at the old version for the whole
run — the backend was (re)installed at the old version, and on rpm-ostree
re-layering the same version is a no-op, leaving the backend behind until a
second Update-all. `install_backend` / `backend_install_script` now take an
explicit target version; the updater passes the latest release (first-run install
still defaults to `GUI_VERSION`, a matched pair). Separately, `check_update` no
longer treats an unreadable installed-backend version as "up to date" — it offers
the update instead of silently skipping it.

## 2026-07-07 — GUI: "Start minimized" governs the autostart launch

The XDG autostart entry always ran the GUI with `--hidden`, and startup treats
`--hidden || start_minimized` as "start hidden" — so the login launch was
unconditionally minimized to the tray, and the "Start minimized" toggle only
affected manual launches. `autostart::set` now takes the `minimized` preference
and appends `--hidden` to the entry only when it is set (both callers — the
startup sync and `save_settings` — pass it), so the toggle governs the login
launch too.

## 2026-07-08 — Backend: D-Bus service exits with the GUI; GUI: no webview zoom

- **`gpservice` D-Bus lifecycle** (`apps/gpservice`): both transports feed the same
  `VpnTask`, but the exit-on-client-loss policy lived only in the WS wrapper
  (`exit_on_idle`). The D-Bus wrapper (added for the tun0 teardown) mirrored only
  the *disconnect* half, so a Flatpak `gpservice` stayed alive after the GUI died
  and kept its opensc/PKCS#11 module loaded — after the first TLS client-auth the
  cached smart-card handle went stale and every reconnect failed with "The
  requested data were not available" until a service restart (`gnutls_pkcs11_reinit`
  alone didn't clear it). `watch_controller` now disconnects **and** signals a full
  shutdown (threaded `shutdown_tx` through `dbus_service::run`); D-Bus re-activates a
  fresh process on the next `Connect`, so each GUI session re-initialises PKCS#11.
  The explicit `Disconnect()` method stays non-fatal.
- **GUI zoom disabled** (`apps/gpgui`): the fixed-size, non-resizable windows now
  swallow Ctrl+wheel / pinch / Ctrl+±/0 (`ui/no-zoom.js`, loaded by all three
  pages) so accidental zoom can't distort the layout.

## 2026-07-11 — GUI: reliably focus the window when revealed from the tray

- **Window activation** (`apps/gpgui`): revealing the main window from the tray
  icon, the tray menu's "Open GP Client", or a second launch called `show()` +
  `unminimize()` + `set_focus()`, but on Wayland compositors (COSMIC, and Mutter
  under some settings) focus-stealing prevention silently drops a `set_focus()`
  that arrives without a valid activation token — the window appeared behind
  other windows and unfocused. The reveal path is now a single `reveal_window`
  helper (`tray.rs`, used by both the tray and `main.rs`'s single-instance
  `serve` callback) that briefly toggles `set_always_on_top(true/false)` around
  the focus request, forcing the compositor to raise **and** activate it.

## 2026-07-12 — GUI: reveal the window on the GTK main thread (crash fix)

- **Intermittent SIGSEGV on window reveal** (`apps/gpgui`): `tray::reveal_window`
  runs Tauri window calls (`show`/`unminimize`/`set_always_on_top`/`set_focus`),
  which on Linux are GTK calls executed on the *calling* thread — and both
  callers are worker threads (the ksni tray service thread and the
  single-instance listener thread). GTK is single-threaded; a core dump showed
  the crash in `gtk_window_realize` → `g_source_set_name_full` under
  `start_thread`, typically on the window's **first** show after starting hidden
  in the tray. The helper now marshals its body onto the main thread via
  `AppHandle::run_on_main_thread`, making it safe from any caller.

## 2026-07-12 — Ported upstream 2.6.x improvements

Selectively ported from upstream (`yuezk/GlobalProtect-openconnect` 2.6.0–2.6.4);
adapted to this fork's layout rather than merged:

- **`host-id` prelogin/login param** (`crates/gpapi/src/gp_params.rs`, upstream
  f98e033): `GpParams` now carries a stable per-machine UUID (same derivation as
  the HIP report) sent as `host-id`. PAN-OS binds the portal's
  authentication-override cookie to this value; without it the portal returns an
  empty cookie and gateway SAML fails with `saml-auth-status=-1`. Our
  `prelogin.rs` already listed `host-id` in its required-params filter but the
  value was never set.
- **Portal-cookie cache** (`crates/gpapi/src/cookie_store.rs` new,
  `apps/gpclient/src/connect.rs`, upstream 7a571f9): `gpclient connect` saves the
  portal auth cookie (0600, atomic write, versioned, server-bound) and on the
  next run logs in straight to the last gateway, skipping prelogin + SAML. New
  flags `--cookie-file` and `--no-cookie-cache`; the cache is cleared when the
  gateway rejects it.
- **External-browser auth robustness** (upstream ecc9c9f, a7a5d9b):
  `Browser::Auto` ("`--browser`" with no value) prefers Chrome/Firefox and falls
  back to the system default (`crates/auth/src/browser/browser_auth.rs`); the
  GUI's browser SSO uses "auto" too. New
  `crates/gpapi/src/process/desktop_session_env.rs` recovers the user's session
  env (DISPLAY, DBUS_SESSION_BUS_ADDRESS, XDG_*) in `into_non_root`, so browser
  auth launched from a root context reaches the graphical session. The auth
  callback server answers HEAD probes without consuming the single-use URL
  (`crates/auth/src/browser/auth_server.rs`).
- **Microsoft Defender HIP entry** (`apps/gpclient/src/hip.rs`,
  `templates/hip_report.xml`, upstream 67de920): if `mdatp health` reports
  Defender on Linux, the HIP report's anti-malware section includes it (version,
  definitions, real-time protection).

Evaluated and **not** ported (bug absent or diverged by design): OTP-on-MFA-retry
duplicate-`passwd` fix (our `HashMap` param builder can't duplicate keys), direct
gateway browser-auth mode gating (our browser mode is response-driven), the
2.6.x packaging/profile restructure, and NixOS/macOS/CI changes. The vendored
openconnect pin was reviewed against upstream master (23 commits): no
GlobalProtect, GnuTLS/PKCS#11, or security changes — pin unchanged.
## 2026-07-12 — SSO webview: build and raise the auth window on the GTK main thread

- **Intermittent SIGSEGV during SSO** (`crates/auth/src/webview/webview_auth.rs`,
  `crates/gpapi/src/utils/window.rs`): this fork runs SAML SSO **in-process** in
  the GUI (upstream's separate `gpauth` binary builds its auth window on its own
  main thread), so `WebviewAuthenticator::authenticate` executes on a Tauri
  async worker. Two raw-GTK-on-the-calling-thread sites resulted: the
  `WebviewWindow` builder (GTK window creation), and `WindowExt::raise`'s
  Wayland branch (`gtk_win.hide()`/`show_all()`), fired by the auth window's
  10-second raise timer when sign-in needs interaction. GTK is single-threaded;
  a captured core showed the worker mid-realize-cascade while the main loop
  crashed in a recursive widget traversal (GitHub #24's original signature —
  the crash was daily because a valid SSO cookie finishes silently in under
  10 s and never arms the raise path). Both sites are now marshalled onto the
  GTK main thread via `run_on_main_thread` (a tokio oneshot hands the built
  window back to the async flow) — the same treatment the tray reveal got in
  1.2.11. Fixes #24.
## 2026-07-12 — CI: automated OBS (Ubuntu apt repo) release bump

- New `scripts/obs-publish.sh` + tag-gated `obs-publish` CI job
  (`.github/workflows/build.yaml`): after the GitHub release is published, CI
  checks out the `home:Techneut92:gp-client/globalprotect-openconnect-dw` OBS
  package, points `_service` at the new `.offline.tar.gz` release asset, sets
  the `.dsc` Version, prepends a `debian.changelog` entry generated from
  `changelog.md`, and `osc commit`s — the Ubuntu build then runs on the OBS
  servers as before. Authenticates via the `OBS_USERNAME`/`OBS_PASSWORD`
  repository secrets.
## 2026-07-12 — Suspend/resume: immediate reconnect + honest "Reconnecting" state

After a suspend the tunnel's peer state is dead, but openconnect only noticed
via DPD (minutes) and then retried silently for up to `reconnect_timeout`
(300 s) — all while the client still reported **Connected** and traffic hung.

- **`gpservice` sleep monitor** (`apps/gpservice/src/sleep_monitor.rs`): watches
  logind's `PrepareForSleep` on the system bus (zbus, both transports). On
  resume, if Connected, it forces an immediate teardown-and-reconnect.
- **openconnect FFI** (`crates/openconnect`): new `vpn_pause()` writes
  `OC_CMD_PAUSE` to the command pipe — the mainloop returns 0 and the existing
  `vpn_connect` loop re-enters it, reconnecting with the same cookie (no
  re-auth; the CLI's SIGUSR2 mechanism). Registered
  `openconnect_set_reconnected_handler` and exposed it as a repeatable
  `Vpn::set_on_reconnected` callback (also fires for DPD-triggered internal
  reconnects). Fixed the crate's unit tests for the tunnel fields added to
  `VpnSessionInfoRaw` earlier.
- **Protocol** (`crates/gp-protocol`): new `VpnState::Reconnecting(ConnectedInfo)`
  variant — a **breaking protocol addition**, so the next release is **1.3.0**
  (GUI and backend must move together). `PROTOCOL_MIN`/`PROTOCOL_MAX` bumped to
  **2** (MIN too: there is no speak-down machinery, so claiming v1 support would
  hand old GUIs an unparseable state — the hard break surfaces the designed
  "update GUI/backend" prompt instead). Wire snapshot regenerated with the new
  `Reconnecting` sample.
- **State plumbing** (`apps/gpservice/src/vpn_task.rs`): the last
  `ConnectedInfo` is kept; `reconnect()` emits `Reconnecting(info)` and pauses;
  the reconnected callback re-emits `Connected(info)`. A failed reconnect falls
  through the existing mainloop-exit path to `Disconnected`.
- **GUI** (`apps/gpgui`): new `Status::Reconnecting` — amber animated tray icon,
  "Reconnecting…" labels, webview keeps the connected-details view and the
  elapsed clock, Disconnect stays available; state `kind` 4 in the webview
  payload.

## 2026-07-12 — gp-protocol extracted to its own project

- Removed `crates/gp-protocol` from this tree. The GUI↔backend wire protocol
  now lives at <https://github.com/techneut92/gp-protocol> — an independent
  work © 2026 Dylan Westra, licensed MIT OR Apache-2.0, re-authored from the
  wire shape (field names/value vocabularies are protocol facts; the
  serialized form is pinned by its `wire_format` snapshot test, carried over
  and passing unchanged). This GPL work consumes it as a tag-pinned
  dependency (`gpapi`, `gpservice`, `gpgui` Cargo.toml → workspace
  dependency), which is license-compatible (MIT/Apache-2.0 → GPL-3.0).
- CI: the `wire-format-guard` job moved to the gp-protocol repository; the
  Flatpak `cargo-sources.json` was regenerated to carry the git source.

## 2026-07-12 — Server-side authentication handoff (wire-protocol v3)

Moved GlobalProtect authentication into `gpservice` so an unprivileged,
GPL-free GUI (the forthcoming GP Client) can connect without linking `gpapi` or
`auth`. Uses `gp-protocol` 1.1.0 (protocol v3, additive — `MIN` stays 2):

- **`crates/gpapi/src/service/request.rs`** re-exports the new
  `ProbeRequest`/`ProbeReply`/`AuthCredential`/`ConnectAuthRequest` handoff types.
- **`apps/gpservice/src/auth_flow.rs`** (new): runs prelogin (including the
  PKCS#11 smart-card mTLS), builds the gateway credential from the GUI-supplied
  result (password / SAML cookie / cert), performs the gateway login, and hands
  a `ConnectRequest` to the existing tunnel path. Mirrors the client-side flow
  the fork's `apps/gpgui` used, moved into the service.
- **D-Bus transport** (`apps/gpservice/src/dbus_service.rs`): new `probe`
  (read-only, not polkit-gated) and `connect_auth` (polkit-gated, like
  `connect`) methods. The probe runs its HTTP work on the tokio runtime — zbus
  dispatches interface methods on its own executor, where `reqwest` would panic.
- **`apps/gpservice/src/vpn_task.rs`**: `WsRequest::ConnectAuth` reuses the
  connect path (state broadcasting unchanged); `Probe` is answered by the
  transport layer.

The existing GUI's connect path (a client-built `ConnectRequest`) is untouched
and unaffected. The D-Bus path (the sandboxed-GUI transport) is complete; the
loopback WS transport (whose `Probe` routing was still a follow-up here) was
removed entirely on 2026-07-14 rather than finished — see below.

## 2026-07-14 — D-Bus-only transport, resume recovery, GUI sunset

- **Removed the loopback WebSocket transport** from `gpservice` and `gpgui`: the
  WS server, connection, routes and handlers, the shared api-key (and stdin key),
  and the pkexec GUI-launch path are deleted. Both now reach the backend only over
  the polkit-gated D-Bus system service (native and Flatpak). `gpservice` always
  runs D-Bus (`--dbus` is accepted for the activation file, and implied).
- **Reliable, fast reconnect after resume from sleep** (`apps/gpservice/src/{vpn_task,gateway_pin}.rs`):
  on resume, re-pin the gateway's host route to the physical NIC (`gateway_pin`)
  and trigger an in-place reconnect (`vpn.pause()`), keeping tun0 up. A NIC flap on
  resume drops openconnect's gateway host route, so its reconnect/logout sockets
  fall back to the dead `tun0` default and hang for the full TCP timeout (~2 min);
  re-pinning restores the physical path so they reconnect in ~1 s. tun0 stays up
  throughout, so nothing can leak — everything but the pinned gateway remains bound
  to the dead tunnel (fail-closed). The gateway route is captured at connect time
  (resolved once while the network is healthy). A tunnel that exits unexpectedly is
  still re-established (bounded retries) instead of dropping to Disconnected.
  Also fixes the VPN state getting stuck on "Reconnecting" after a pause-driven
  resume reconnect: openconnect re-establishes via its fresh-connect path (not the
  internal `ssl_reconnect()`), so neither the reconnected handler nor `setup_tun`
  fires; the C wrapper (`crates/openconnect/src/ffi/vpn.c`) now emits the
  reconnected notification itself when the mainloop returns from a pause, so the
  state flips back to Connected.
- **Smart card:** keep the PKCS#11 (cryptoki) context initialized process-wide so
  repeat connects tolerate an already-initialized module.
- **GUI security/reliability hardening** (`apps/gpgui`): validate update versions
  before the root install script; SO_PEERCRED same-user check on the
  single-instance socket; atomic 0600 vault/config writes; stronger Argon2id vault
  key with transparent migration of existing vaults; drop the hardcoded dev path.
- **Sunset toward GP Client:** `gpgui` shows a "moved to a new app" notice and
  backs up identities once the successor `gp-client` has a public release.

## 2026-07-18 — Dependency refresh + rustls build slimming (GPS-10/11)

- Slimmed the rustls dependency to `default-features = false` with
  `ring/std/tls12/logging` (our PKCS#11 signing already uses the ring provider),
  dropping the default **aws-lc-rs / aws-lc-sys / cmake** backend from the build
  graph entirely.
- Refreshed dependencies on our own cadence (rustls 0.23.40 -> 0.23.42, dbus
  0.9.11 -> 0.9.12, anyhow, chrono, clap, ...) rather than cherry-picking the
  upstream lockfile bump. Inspired by upstream 3817227 (see the GPS-5 review).

## 2026-07-18 — Close the disconnect-vs-reconnect race (GPS-7)

- The openconnect command pipe (`g_cmd_pipe_fd`) is a process global that is
  momentarily stale while the connection thread rebuilds a dropped tunnel, so a
  user disconnect landing in that window wrote its `OC_CMD_CANCEL` to a dead fd
  and was lost — the tunnel then resurrected. New `openconnect::request_cancel()`
  lets the connected callback re-check `user_disconnect` the instant a session
  goes live and cancel it on the (now-live) pipe, complementing the
  top-of-loop check. Together they close the window.

## 2026-07-18 — Bounded disconnect (no more SIGABRT on stop)

- `VpnTaskContext::disconnect` now bounds its wait for openconnect's teardown
  (`DISCONNECT_TIMEOUT`, 5s). A logout POST against a dead gateway session can
  hang the mainloop indefinitely; since the service-shutdown path awaits
  disconnect, systemd would SIGABRT the stop job. On timeout the VPN state is
  forced to Disconnected and the detached connection thread is reaped at process
  exit (GPS-3).

## 2026-07-18 — Retired the WS-era launch plumbing; renamed the SSO-callback handler

- Removed the dead remnants of the pre-D-Bus (WebSocket) transport: the
  `ServiceLauncher` (pkexec-launched gpservice — now D-Bus-activated), the
  `http_endpoint`/`ws_endpoint` helpers and the `/active-gui` probe, the
  `CommandExt::new_pkexec` trait method, and the `GP_SERVICE_BINARY` constant +
  its build.rs env. `gpclient launch-gui` now does only what it is actually
  reached for — delivering the browser SSO `globalprotectcallback:` data to the
  waiting `gpclient connect`.
- Renamed the scheme-handler desktop entry `gpgui.desktop` → `gpclient.desktop`
  (marked `NoDisplay`, generic icon) and removed the now-unused
  `io.github.techneut92.gpgui.policy` pkexec action (the live D-Bus path uses
  `gpservice.policy`). This clears the last gpgui-named artifacts.

## 2026-07-18 — Removed the in-repo gpgui GUI

- Deleted `apps/gpgui` (the bundled Tauri GUI) and stripped it from every
  packaging format: the `-gui` subpackage, the `INCLUDE_GUI` build plumbing, the
  gpgui binary/desktop/icon installs, and the webkit2gtk build/runtime
  dependencies that existed only for its embedded webview. The graphical client
  now lives in its own repository (gp-client, distributed as a Flatpak); this
  repo is the backend (`gpservice` + `gpclient` CLI + `gpauth`) only, and is now
  webkit-free.

## 2026-07-18 — Portal-mode auth handoff (wire-protocol v5)

- **Portal flow in the GUI auth handoff** (`apps/gpservice/src/auth_flow.rs`):
  `ProbeRequest`/`ConnectAuthRequest` gained `as_gateway` (gp-protocol 1.3,
  serde-default true). When false, `build_connect_request` runs the portal path
  — `retrieve_config` for the gateway list, region-preferred gateway selection,
  then `gateway_login` with the portal cookie — instead of treating the server
  as a gateway. This reuses the gpapi portal code that already backs the
  `gpclient` CLI; the direct-gateway path is unchanged. Interactive MFA/token
  challenges during portal auth remain unimplemented (an explicit error).

## 2026-07-18 — Guaranteed DNS restore + scoped-DNS opt-in (wire-protocol v4)

- **DNS restore on every session end** (`apps/gpservice/src/vpn_task.rs`): the
  connection thread's epilogue — and the start of a user disconnect — now run a
  best-effort `resolvectl revert <tundev>` (+ cache flush). Previously only the
  vpnc-script's clean `reason=disconnect` path reverted resolved, so an abnormal
  session death (portal-side logout, hung teardown) left the dead corporate
  resolvers as the system-wide default DNS route until reboot.
- **Scoped-DNS opt-in** (gp-protocol 1.2 / wire v4, `ConnectArgs::dns_domains`):
  gpservice validates the client's domain list and hands it to the vpnc-script as
  `GP_DNS_DOMAINS` (set in the C wrapper `crates/openconnect/src/ffi/vpn.c`,
  inherited by the script child). The script
  (`packaging/files/usr/libexec/gpclient/vpnc-script`,
  `modify_resolved_manager`) then scopes resolved to those domains
  (`resolvectl domain` + `default-route false`) instead of the `~.`
  default-DNS-route fallback, merging any server-provided split-DNS domains.
  Behavior without the opt-in is unchanged.

## 2026-07-18 — Self-healing PKCS#11 reader re-scan (GPS-15)

- **`crates/gpapi/src/utils/pkcs11.rs`:** the process-global cryptoki context
  (`pkcs11_context`, cached in a `OnceLock` so `C_Finalize` never tears the
  module out from under the openconnect/GnuTLS tunnel) now retries its own init
  once. `build_pkcs11_context` reports whether *this* call ran `C_Initialize`
  (vs. finding it already initialised); the new `init_pkcs11_context` wrapper, if
  it owns that init and the module enumerates no token
  (`get_slots_with_token()` empty), drops the context (`C_Finalize`) and rebuilds
  it so the module re-scans readers. This runs inside `get_or_init`, before the
  context is cached and before any tunnel exists, so the re-scan is safe. Fixes a
  permanent "no PKCS#11 token matching …" that stuck for the gpservice lifetime
  when the reader was contended at first init.

## 2026-07-19 — Portal-mode MFA / token challenges (GPS-16 follow-up)

In portal mode the RSA/OTP challenge is normally issued by the *portal* (the
gateway then reuses the portal cookie without re-challenging), but the
interactive-MFA loop added for GPS-16 only wrapped the gateway login — a
challenged portal `getconfig` just errored out. Wired the portal path into the
same challenge machinery; no protocol change (the GUI sees the same
`MfaChallenge` state / `submit_mfa` call regardless of which step challenged):

- **`crates/gpapi/src/portal/config.rs`:** `retrieve_config` now returns
  `PortalConfigResult` — `Config(PortalConfig)` or `Mfa(message, inputStr)`,
  mirroring `GatewayLogin`. A challenged getconfig is detected before XML
  parsing (the portal answers with the same `respStatus = "Challenge"` JS blob
  as the gateway login endpoint) via the now-shared
  `gateway::parse_mfa`.
- **`apps/gpservice/src/auth_flow.rs`:** new `retrieve_config_mfa` loop —
  prompt the GUI through the existing `MfaPrompter`, resubmit with
  `inputStr` + the entered code, repeat until the config comes back (or the
  user cancels); `connect_via_portal` uses it.
- **`apps/gpclient/src/connect.rs`:** the CLI's portal flow gained the same
  loop with an inline prompt (`retrieve_portal_config`), matching its existing
  gateway-MFA handling.

## 2026-07-19 — Portal gateway picker (GatewaySelect / select_gateway)

In portal mode the region-preferred gateway was chosen silently. The connect
pipeline can now hand the choice to the user, mirroring the interactive-MFA
plumbing (gp-protocol 1.5.1 adds `VpnState::GatewaySelect`; the protocol
constants are unchanged — nothing pre-release speaks the old shape):

- **`apps/gpservice/src/auth_flow.rs`:** new `GatewaySlot`/`GatewayPrompter`
  (the `MfaSlot`/`MfaPrompter` pattern). `connect_via_portal`, when the portal
  returns more than one gateway, emits `GatewaySelect` — the same `ConnectInfo`
  shape as `Connecting`, with `gateway` = the region-preferred pick and
  `gateways` = the full sorted list — and parks until the client answers (or
  cancels, which aborts the connect). Single-gateway portals are unchanged.
- **`apps/gpservice/src/dbus_service.rs`:** new `select_gateway(address)`
  method resolving the parked prompt; polkit-gated like `submit_mfa`.
- **`apps/gpservice/src/vpn_task.rs` / `cli.rs`:** the gateway slot is threaded
  beside the MFA slot; `Disconnect` cancels a pending picker too.

## 2026-07-19 — Packaging fixups for the single-package backend

Follow-ups to the gpgui removal and the constants refactor so the deb and Nix
builds succeed for the 1.5.0 backend:

- **deb** (`packaging/deb/rules.in`): with the `-gui` subpackage gone this is a
  single-binary source, so `dh_auto_install` switched its default destdir from
  `debian/tmp/` to `debian/globalprotect-openconnect-dw/` — leaving
  `dh_install`'s file list staring at an empty `debian/tmp` and aborting with
  "missing files, aborting". Added an `override_dh_auto_install` that keeps
  staging in `debian/tmp`, where the `.install` list distributes from.
- **nix** (`flake.nix`): removed the `--replace-fail /usr/bin/gpservice`
  substitution — `crates/common/src/constants.rs` no longer defines a gpservice
  binary path (only `GP_CLIENT_BINARY` / `GP_AUTH_BINARY`), so `--replace-fail`
  aborted `nix build`.

## 2026-07-20 — Portal mode: reliable smart-card re-login + always-on gateway picker

Two portal-mode connect fixes (gateway mode was unaffected):

- **`crates/gpapi/src/utils/pkcs11.rs`:** `create_pkcs11_client_config` opens a
  fresh session and issues `C_Login` per outbound request, and the `Pkcs11`
  context is a process-wide static — so per the PKCS#11 spec the login state is
  shared across every session of the application. Portal mode authenticates
  twice (prelogin, then the portal-config fetch); the second `C_Login` returned
  `CKR_USER_ALREADY_LOGGED_IN` and the connect failed (a retry, which found the
  token logged out again, usually succeeded — so it looked like flakiness). That
  return code is now treated as success: the freshly opened session already
  inherits the token's authenticated state. The login error is also no longer
  mislabelled as a wrong PIN.
- **`apps/gpservice/src/vpn_task.rs`:** `connect()` guarded on
  `VpnState::Disconnected`, so the ConnectAuth handoff — which parks on
  `VpnState::GatewaySelect` for the picker — had its tunnel-start request dropped
  after the user picked a gateway (the pick appeared to do nothing). The guard
  now also accepts `GatewaySelect` as a valid mid-auth precursor; any other
  non-Disconnected state (an already-active or connecting tunnel) is still
  ignored.

## 2026-08-05 — Security: smart-card PIN never reaches the logs (GPS-22)

A `pkcs11:` URI can carry the token PIN as a `pin-value=` query parameter.
Several log sites echoed the URI verbatim — the bundled openconnect prints
"Using client certificate '<uri>'" at INFO on every connect
(`openssl.c:692/847`, `gnutls.c:1682`), and `vpn.c` logged "Setting client
certificate: <uri>" — so a PIN supplied that way landed in the journal in
plaintext, readable by anyone with journal access and multiplied by every
reconnect. The PIN is now scrubbed at every boundary:

- **`crates/openconnect/src/ffi/mod.rs`:** every C-side message (libopenconnect
  progress output and `vpn.c`'s own logging) funnels through `vpn_log`; it now
  replaces the secret after `pin-value=` with `[**********]` before dispatching
  to the logger. This also covers `gpclient`, whose plain `env_logger` has no
  redaction layer.
- **`crates/gpapi/src/utils/redact.rs`:** the `Redaction` engine that gpservice
  pipes every log record through gained a `pin-value=` pattern, and a new
  `redact_pkcs11_pin()` helper redacts strings that leave the process outside
  the logger (error messages surfaced to the GUI over D-Bus).
- **`crates/gpapi/src/utils/pkcs11.rs`:** error messages no longer echo the raw
  URI, and the "a PIN is required" hint now steers to `--cert-pin` / the GUI
  PIN field instead of suggesting `pin-value=` in the URI.
- Unit tests assert the exact upstream log-message shapes never leak a PIN.

**If a PIN has ever been supplied via `pin-value=` on an affected build:**
treat it as exposed — rotate the PIN and purge the journal window that contains
it (e.g. `journalctl --vacuum-time=…`), since a persistent journal keeps the
plaintext copies across reboots.

## 2026-08-05 — Port: no double-formatting of VPN progress messages

- **`crates/openconnect/src/ffi/vpn.c`:** `print_progress` formatted
  libopenconnect's message, then passed the result to `LOG()`, which ran it
  through `vsnprintf` a *second* time — any `%` in the message itself
  (`pkcs11:` URIs carry `id=%03`; server-supplied text also lands in progress
  messages, making stray conversions attacker-reachable) was misparsed as a
  conversion specifier. The formatted message now goes straight to `vpn_log`.
  Ported from upstream yuezk/GlobalProtect-openconnect commit `6f860d3`
  (v2.6.5), reviewed under GPS-5.

## 2026-08-05 — Report why a smart-card session ended (GPS-2, wire-protocol v5)

When the smart card is pulled while the tunnel is up, the session cannot be
kept alive — the portal logs it out at the next hourly HIP recheck, whose
client-certificate lookup fails. Previously the backend just retried the
reconnect until the budget was exhausted and then returned to
`VpnState::Disconnected` with no explanation, so the GUI could only guess.

- **`gp-protocol` (owned crate, 1.6.0):** `VpnState::Disconnected` now carries a
  `DisconnectReason` (`User` for a clean/user-initiated stop, `SmartCardUnavailable`
  for a removed token). This changes the wire shape of an unconditionally-emitted
  state, so `PROTOCOL_MAX` bumps 4→5 and `PROTOCOL_MIN` rises 2→5 — a deliberate
  hard break managed by the `--protocol` handshake and the GUI's "Update GP
  Client" screen (same rationale as the v2 `Reconnecting` addition).
- **`crates/gpapi/src/utils/pkcs11.rs`:** new `token_present()` — checks whether
  the token addressed by a `pkcs11:` URI is still in a reader (best-effort; never
  logs the URI, which may carry a PIN).
- **`apps/gpservice/src/vpn_task.rs`:** on an abnormal tunnel exit, if the
  connection used a smart-card certificate and its token is gone, the reconnect
  loop stops immediately (instead of burning all `MAX_RECONNECT_ATTEMPTS`
  re-failing the cert lookup) and the terminal `Disconnected` carries
  `SmartCardUnavailable`. User-initiated and other exits stay `User`.

The GUI half (rendering the reason, dropping its after-the-fact token scan)
ships in GP Client 1.6.0. The proactive pcscd watch — warning before the HIP
recheck loses the session — remains open on GPS-2 for the same cycle.

## 2026-12-03 - Security: checked inputs at the service boundary

gpservice runs as root, so it now checks every caller-supplied program, file and
PKCS#11 URI before using it, and the tunnel verifies the gateway certificate.
The wire protocol is unchanged.

- **`apps/gpservice/src/guard.rs` (new):** one module used by every D-Bus entry
  point. Caller paths are resolved and opened with the caller's own rights, in
  a short-lived helper process forked from the service: it keeps no descriptor
  of the service (stdio on `/dev/null`), takes the caller's uid, primary group
  and groups through raw syscalls, checks that every id and group took, stops
  being dumpable and passes the opened descriptor back over a socket
  (`SCM_RIGHTS`). The service itself never takes the caller's credentials. A
  helper that gives no answer within 10 seconds is killed and the check fails.
  Needs Linux 5.9 (`close_range`; `openat2` needs 5.6). Custom vpnc-scripts and
  CSD wrappers must resolve into `TRUSTED_PROGRAM_DIRS` (resolved with
  `O_PATH`, read back from `/proc/self/fd`), with the file and every directory
  above it owned by root and not writable by group or others; openconnect gets
  the canonical path. Certificate and key files are opened once with `openat2`
  (`O_NOFOLLOW`, `RESOLVE_NO_MAGICLINKS`) and, still in the helper, accepted
  only as regular files of at most 1 MiB and copied into a memfd sealed
  against any change, which is handed on as `/proc/self/fd/<n>`. So root
  never stats or reads a caller file, and the helper's 10-second limit covers
  the read. A `pkcs11:` URI may carry only the
  RFC 7512 token and object attributes before `?` (`PKCS11_PATH_ATTRIBUTES`)
  and only `pin-value` after it; anything else is refused, and the rejection
  names the attribute only when RFC 7512 defines it. The CSD uid is the
  caller's uid. A control character in a request text (server, gateway
  address, auth cookie, user agent, OS and client version, local hostname, key
  password, the sign-in credential, programs and credentials) is refused with
  a rejection that names the field.
  A rejection tells the caller only its own input (any PIN masked, control
  characters escaped) and the rule; the cause goes to the service log, on one
  line with control characters escaped (`Rejection::logged`), as it can name
  where a caller's path leads. After
  vetting, the request carries only the vetted values. Program paths are
  trimmed first. The helper's group list comes from `getgrouplist` with a
  buffer that grows to the reported count (no 1024-group limit), keeping ids
  without a group entry. Tests that switch to another user are `#[ignore]`d
  and run as root with `cargo test -- --ignored`, with a `CARGO_TARGET_DIR` of
  their own so the shared `target/` is never written as root.
- **`apps/gpservice/src/dbus_service.rs`:** every method, `Probe` and `Status`
  included, goes through one gate (polkit, then the caller's uid from the
  bus); requests are vetted on the blocking pool before they are queued.
  `VpnStateChanged` is unicast instead of broadcast: `Listeners` keeps the
  unique names the gate admitted with their uid (dropped when they leave the
  bus), `Connect` and `ConnectAuth` make their caller's uid the owner, and only
  the owner's names receive the signal. The service serves one uid at a time
  (`Listeners::used_by_other`): while the VPN task is busy for another uid's
  connection, or another uid has a `Probe` running (`Listeners::probing`,
  counted by a `Probing` guard), a `Connect`, `ConnectAuth` or `Probe` is
  refused, a connect before it takes the owner, the controller or a
  `Starting` guard, all under the `Listeners` lock. A token login is shared by
  the whole process, so two uids never use PKCS#11 at once. While the task is
  busy, `Disconnect`, `SubmitMfa`, `SelectGateway` and `ResendMfa` are refused
  to any uid but the owner and root (`Listeners::controls`), and `Status`
  shows the state only to the owner and root (`Listeners::sees`), anyone else
  getting `disconnected`. `SelectGateway` refuses a control character like
  the other request texts. A probe runs on a thread of its own, with a
  current-thread runtime, for at most 30 seconds (`auth_flow::PROBE_TIMEOUT`):
  the thread then drops the prelogin, which closes its connection and token
  session, and the call stops waiting even when a PKCS#11 call blocks the
  thread (a hung pcscd). Such a thread finishes on its own and keeps its
  `ProbeSlot` and the caller's `Probing` guard, which goes with the thread,
  not the call, until then, so other uids stay refused while it may hold a
  token login. `auth_flow::probe` takes that guard as a `Probing`, not any
  value, so the D-Bus method cannot keep it and hand over something else. At most `MAX_PROBES` (4) probe threads run at once; a probe
  beyond that fails at once. The service
  releases its bus name and
  exits after 60 seconds with no admitted call in flight or served, no
  controller, a `Disconnected` state and no connection thread or connect in
  progress. Only admitted calls count as activity (`Activity`), and once the
  service closes for exit it refuses calls the gate admits later, so nothing
  starts in an instance that is going away. A gate check polkit has not
  decided yet (an admin password prompt) holds the idle exit off for up to
  `PROMPT_WAIT` (5 minutes) beyond the 60 seconds, counted from the last
  admitted call. New root-only method `StopIfIdle`
  (for `--stop-idle`, not used by clients) closes the service when nothing
  uses it, without the 60-second wait.
- **`apps/gpservice/src/vpn_task.rs`, `auth_flow.rs`, `cli.rs`:** the prelogin,
  gateway login, tunnel and reconnects read only the vetted values. A gateway
  certificate refused before the tunnel came up ends the connect without
  retries. The connection thread owns its request and `Vetted` for its whole
  life (rebuilds start from them, `last_request` is gone), and the `Vpn` in
  `vpn_handle` is stored with a `Vetted` clone, so the descriptors openconnect
  names by `/proc/self/fd/<n>` stay open while any openconnect instance can
  open them. `connect()` refuses while a connection thread runs (tracked by
  its `JoinHandle`, under a lock held for the whole connect) instead of
  trusting `VpnState`; the refused connect sends the current state again so
  the client stops waiting. `fail_connect()` leaves a live tunnel's state
  alone, but not one going down after a disconnect. A `Starting` guard travels
  with every queued `Connect` and `ConnectAuth` until its tunnel thread runs or
  it fails, so `busy()` also covers the queue and the sign-in. A `Disconnect`
  cancels the `ConnectAuth` sign-ins queued before it (`VpnTask::recv` hands
  each request a `CancellationToken` in queue order, so the GUI's disconnect
  before a new connect never cancels that connect): the sign-in, its parked
  MFA or gateway prompt and its `Starting` guard are dropped, and it never
  reaches `connect`. The `Disconnect` arm no longer resolves the prompt slots
  itself.
- **`apps/gpservice/src/upgrade.rs` (new):** `gpservice --stop-idle` calls
  `StopIfIdle` on the running service. A service from before that method
  (`UnknownMethod`) is judged by its `Status` and gets `SIGTERM` only when it
  reports `disconnected`, in the wire v5 form (`{"disconnected": <reason>}`)
  or the v4 and earlier one (`"disconnected"`); a state it cannot read is
  reported as unknown, not as a connection. Otherwise it prints what to do.
  It never fails, and does nothing without a system bus (image builds).
- **`crates/openconnect`:** `validate_peer_cert` rejects a server certificate
  that failed verification unless the connection ignores TLS errors (new
  `VpnBuilder::ignore_tls_errors`, set from the auth request and from
  `gpclient --ignore-tls-errors`); `Vpn::connect` reports such a refusal as
  `ConnectEnd::PeerCertRejected`, and `gpclient` exits with an error for it.
  The CSD wrapper gets the primary group of its uid (refused for a uid without
  a passwd entry, and for a non-root uid with group root). New patch
  `0007-Run-the-CSD-wrapper-with-the-CSD-user-s-group.patch` adds
  `openconnect_set_csd_gid()` and drops all supplementary groups; before the
  wrapper changes to another user it points stdin and stderr at `/dev/null`
  and closes every other inherited descriptor, so it keeps only its stdout.
  New patch `0008-Give-the-HIP-script-only-the-cookie-fields-it-uses.patch`:
  the HIP wrapper's `--cookie` holds only `portal`, `user`, `domain`,
  `computer`, `preferred-ip` and `preferred-ipv6`, never `authcookie` or
  `persistent-cookie`; `run_hip_script` is no longer static, so a test runs
  it with a wrapper that records its arguments.
  The tunnel verifies against GnuTLS's system trust alone, so distrust records
  in a p11-kit trust store still apply; a test checks that `vpn.c` calls
  neither `openconnect_set_cafile` nor `openconnect_set_system_trust`. A CA
  that only OpenSSL trusts (a hashed link in its certificate directory) passes
  the prelogin but not the tunnel; the refusal's log line says how to install
  it. `vpn_connect` frees its `vpninfo` on every exit, a failed connect
  included, so the client key's PKCS#11 session, and the token login with it,
  never outlives the attempt, and forgets the command pipe first (-1, also
  before the first connect). `VpnBuilder::build` returns an error
  naming the setting, instead of panicking, when a value holds a NUL. The log
  redaction of `pin-value=` ends only at `&` or whitespace.
- **`crates/gpapi`:** a PKCS#11 login the token already has
  (`CKR_USER_ALREADY_LOGGED_IN`) is no longer success as such: `Logins`
  records each login this process makes, per token, as a SHA-256 digest of a
  per-process random key, the user and the PIN, and a login the token already
  has counts only for the same user and PIN. Logins are made one at a time.
  `create_pkcs11_client_config` takes the user, from the new
  `GpParamsBuilder::pkcs11_user` (not serialised; the process's euid when
  unset), which gpservice sets to the caller's uid. The client-certificate
  format is detected from the content
  (descriptor paths have no extension); new `pkcs11_attribute_names()`, which
  tells path and query attributes apart and splits them as p11-kit does (the
  path on `;`, the query on `&`); percent-decoding works on bytes. PIN
  redaction (`redact_pkcs11_pin` and the logger pattern) ends only at `&` or
  whitespace. The `reqwest` client built from `GpParams` has a 30-second
  connect timeout, TLS handshake included, and a 2-minute total timeout per
  request, so a server that accepts and never answers cannot hold a sign-in
  or a probe.
- **`packaging/files/usr/libexec/gpclient/hipreport.sh`:** the log moved to
  `/run/user/<uid>/gpclient-hipreport.log`; without it the report still runs.
- **Packaging:** the `49-gpservice.rules` pkexec rule and the
  `gpclient-nm-hook` NetworkManager resume hook (nothing writes its pid file
  since the WebSocket removal) are no longer shipped, and `make install`
  removes leftover copies. These packages run `/usr/bin/gpservice --stop-idle`
  on upgrade: deb `postinst` (`configure`), Arch `gpservice.install` and AUR
  `gp.install` `post_upgrade`, apk `post-upgrade`, and `make install` of the
  source and binary tarballs when `DESTDIR` is empty. The rpm keeps no install
  scriptlets, which the rpm-ostree check in CI requires. The system.d policy
  comment now says what is gated. `scripts/obs-publish.sh` copies the deb
  install list, `postinst` and `postrm` into the OBS package
  (`debian.<name>`, `osc addremove`) on every release, and stops when another
  OBS packaging file still names a file the package no longer ships.

## 2026-12-11 - Backend 1.7.0: protocol 6, upstream fixes and packaging

gpservice now serves protocol 6 for GP Client 2.0 next to protocol 5 for GP
Client 1.6.1, and the backend takes in the upstream fixes named below. The
changes users see are listed in `changelog.md`.

- **Workspace:** depends on gp-protocol `=1.7.0` (the protocol 6 types at its
  root, the 1.6.0 types frozen in `gp_protocol::v5`), pinned by git rev until
  it is on crates.io. `rust-version` is 1.95, the toolchain 1.100; every
  dependency is on its newest release, chrono and humantime replaced by jiff.
  The 1.95 is measured: `cargo check --workspace --all-targets --locked` and
  `cargo test --workspace --locked --no-run` pass with Rust 1.95.0, and 1.94.1
  refuses sysinfo 0.40.5 (gpclient) and specta 2.0.0-rc.29 (gpapi), which
  declare 1.95. The workspace licence is `GPL-3.0-only` and the workspace no
  longer depends on Tauri. `scripts/cargo-serial` (new) runs cargo under a
  per-user lock.
- **`crates/gpapi`:** `src/service/` (the re-exported wire types) and
  `utils/lock_file.rs` are removed. gpapi owns `Gateway`, `PriorityRule`,
  `ClientOs`, `SessionInfo`, `SessionWarning` and `format_duration_secs`,
  copied from gp-protocol 1.6.0, and no longer depends on gp-protocol.
  `error/server_tls.rs` (new, a port of upstream's, extended to the TLS
  alerts 40, 42, 43, 45, 46, 48 and 116) types server TLS failures.
  `utils/pkcs11.rs` keeps one module context for the process, maps cryptoki
  errors to PIN incorrect, locked or rejected, token removed and token
  error, never retries a refused PIN, and loads the module again after a
  failed load. `portal/prelogin.rs`: the browser modes of the official client
  (`default-browser`), CAS, only the REDIRECT and POST SAML bindings, the
  SAML status, and the gateway prelogin. `gateway/login.rs`, `gp_params.rs`
  and `credential.rs`: the gateway login context (`host`, `gw`,
  `gateway-name`, `internal`, `selection-type`, `connect-method`,
  `client-ip`), `server` with the gateway's IPv4 address, `SAMLPASS`, the
  `empty` cookie value, the forwarded portal password, `token`, `serialno`,
  `preferred-ip` and `preferred-ipv6`, `extend-lifetime`, a saved sign-in
  credential from `portal-prelogonuserauthcookie`, the peer certificate of the
  login, and `gateway/authentication.rs` (new) for the check that a session
  is a tunnel. `utils/request.rs` builds a client identity from certificate
  and key bytes. `utils/redact.rs` is the one redactor of secrets for logs
  and error details. `cookie_store.rs` binds the cookie cache to the host ID
  and the user.
- **`crates/common/src/constants.rs`:** `GP_CLIENT_VERSION` (6.3.0-33) is
  replaced by `GP_CLIENT_VERSION_LINUX` (6.3.3-619), `GP_CLIENT_VERSION_WINDOWS`
  (6.3.3-650) and `GP_CLIENT_VERSION_MACOS` (6.3.3-915), as upstream; the
  user agent, the tunnel's configuration request and the HIP report use the
  one of the emulated OS.
- **`crates/openconnect`:** the openconnect submodule follows the
  `globalprotect` branch of yuezk/openconnect at `d5094312` (ESP with AES-GCM
  and its MTU, network load balancing, bounded logout waits). Patches 0001
  to 0006 are dropped; 0007 and 0008 are rebased, and 0009 (UDP
  from the HTTPS connection's address), 0010 (whether UDP carries the
  tunnel), 0014 (why the main loop ends) and 0015 (a cancel or pause reaches
  a stalled TLS handshake) are new. `build.rs` always builds with GnuTLS and
  openconnect's own JSON parser. `vpn.c` with `src/tunnel.rs`,
  `src/command.rs`, `src/ffi/tunnel.rs` and `src/ffi/gateway.rs` (new) give
  the tunnel API: the gateway's IP family through
  `openconnect_override_getaddrinfo`, the `pin-sha256:` peer certificate pin,
  statistics, the tunnel configuration as set up (16 KiB cap), the transport
  in use, the last error line and the main loop's result. The libxml2
  submodule moves from v2.9.9 to v2.15.4.
- **`apps/gpservice`:** `dbus_service.rs` is replaced by `dbus/` (`v5.rs`
  serves `io.github.techneut92.GPService1`, `v6.rs`
  `io.github.techneut92.GPService2` on the same object, `authz.rs` the one
  authorisation check), on one attempt state machine with a prompt slot
  (`attempt.rs`). New: `auth_flow.rs` signs in for protocol 6 (gateway modes
  and failover, the gateway's own sign-in, saved sign-ins, session
  extension, which `SessionRuntime` refuses for a direct gateway connection
  and a saved sign-in, as neither reads the portal's `allow-extend-session`,
  and which repeats the gateway login with `extend-lifetime=true` without
  the `agentmessage.esp` notice `gpapi::gateway::extend_session` sends for
  `gpclient`), `backoff.rs` rebuilds a dropped tunnel for up to 10 minutes,
  `failure.rs` types the failures, `client_identity.rs` takes certificates as
  data in a sealed memfd, `compat_v5.rs` projects the state to protocol 5,
  `gateway_sessions.rs` logs out every gateway session openconnect did not
  take over, `session_runtime.rs` keeps the session for its extension.
  `build.rs` (new) puts the commit in `--version`: `git rev-parse` of the
  checkout, else `GPSERVICE_GIT_COMMIT`, which `make tarball` provides
  through a `GIT_COMMIT` file, else `unknown`. `cli.rs` adds `--protocol`;
  `--stop-idle` exits 0, 3 when the running backend is in use, or 1.
  **Library target:** `src/lib.rs` (new) holds the service and `main.rs` only
  calls `gpservice::run`; `compat_v5`, `AttemptFlags`, `Credential` and
  `Vetted` are public for the integration tests in `tests/`, which run on a
  dbus-daemon of their own.
- **`apps/gpclient`:** `connect.rs` keeps the portal cookie only with
  `--cookie-cache[=PATH]` (default `$HOME/.config/gpclient/cookie.json`) or
  `--cookie-file PATH`; `--no-cookie-cache` is hidden and has no effect
  beyond turning the cache off. It also gives the tunnel the gateway
  certificate pin and the host ID of the sign-in, and logs out a gateway
  session that is not a tunnel. `--hidpi`, `--clean` and `--default-browser`
  are removed, and with them the `webview-auth` feature of `gpclient` and
  `gpapi`, which nothing builds any more. The `webview-auth` feature of
  `crates/auth` (`src/webview/`) and the `tauri` feature of `crates/gpapi`
  (`utils/window.rs`), which only that feature used, are removed too, so
  Tauri, WebKitGTK and GTK leave `Cargo.lock`. `disconnect.rs` no longer
  signals the backend. `hip/detectors.rs` (new) adds ClamAV, UFW,
  SentinelOne and Bitdefender to the HIP report; `gpclient hip --host-id` is
  new.
- **Packaging:** the NetworkManager pre-down hook `gpclient.down` is no longer
  shipped and `make install` removes a leftover copy. The rpm runs
  `/usr/bin/gpservice --stop-idle || :` in `%posttrans`, its only scriptlet,
  which the CI rpm-ostree check now allows; the Arch and AUR `post_install`
  and the apk `post-install` run it too. The AUR PKGBUILDs are
  `packaging/aur/globalprotect-openconnect-dw` (release tag) and
  `globalprotect-openconnect-dw-git` (`main`), with `provides`, `conflicts`,
  `options=('!lto' '!strip')` and `gp.install` linked to
  `packaging/pkgbuild/gpservice.install`; `PKGBUILD.in` no longer unsets
  `CFLAGS`. `gpclient.desktop` drops its `MimeType`. The vpnc-script's
  `del_vpngateway_route` deletes routes to the gateway until none is left
  (upstream `888dc93`). `make rpm` and `make srpm` use `.build/rpmbuild` as
  rpmbuild's `_topdir`, and the spec requires `rust >= 1.95`. The Nix flake
  drops its NetworkManager hook and WebKitGTK inputs. `packaging/tests/`
  (new) checks the install scripts of every format with a stand-in
  gpservice, and an installed or built gpservice on a private bus.
  **Licences:** `make install` puts `LICENSE` and the licences of gpapi,
  OpenConnect (`COPYING.LGPL`) and libxml2 (`Copyright`) in `LICENSEDIR`,
  `/usr/share/licenses/globalprotect-openconnect-dw` unless the PKGBUILDs and
  the APKBUILD name their own package; the spec marks that directory
  `%license` and the binary package installs it. `packaging/deb/copyright`
  (new) is the deb's machine-readable copyright file, used by `make deb`,
  the PPA workflow and `scripts/obs-publish.sh`. The spec, `PKGBUILD.in`,
  both AUR PKGBUILDs and the APKBUILD name `GPL-3.0-only`, `MIT`,
  `LGPL-2.1-only` and `GPL-2.0-or-later` (the vpnc-script).
  `.devcontainer/Dockerfile` no longer installs the Tauri packages
  (WebKitGTK, libxdo, appindicator, librsvg).
- **CI:** `build.yaml` also runs on pushes to `feat/**` and has a `test` job
  (fmt, clippy, the workspace tests with a private dbus-daemon, the packaging
  tests); every publishing job stays limited to tags or manual runs. The
  install tests run `packaging/tests/gpservice.sh` against the installed
  package, and releases get `SHA256SUMS`. The AUR workflow is
  `publish-aur.yaml` for both packages and stays switched off. Every
  workflow sets `permissions: {}` and gives each job only what it needs:
  `contents: read` for a checkout, `contents: write` only for `gh-release`
  in `build.yaml`; every checkout sets `persist-credentials: false`.
  `nix.yaml` also runs on pushes to `feat/**` and on changes to
  `Cargo.toml` or `Cargo.lock`. `scripts/release-notes.sh` (new) takes a
  version's section of `changelog.md` under `## [X.Y.Z] - <date>` or
  `## X.Y.Z - <date>` for `gh-release.sh` and `obs-publish.sh`, checked by
  `packaging/tests/release-notes.sh`.
- **Release candidates and package builders:** the tarball job writes the
  `rc.N` of a `vX.Y.Z-rc.N` tag to `PRERELEASE` and fails a tag that does not
  match `Cargo.toml`. The Makefile appends it to `VERSION` and maps it to
  `RPM_VERSION`/`DEB_VERSION` (`1.7.0~rc.1`), `ARCH_VERSION` (`1.7.0rc1`) and
  `APK_VERSION` (`1.7.0_rc1`), printed by `make package-versions` and checked
  by `packaging/tests/versions.sh` (new); the spec, `PKGBUILD.in` and
  `APKBUILD.in` unpack the tarball by `VERSION`, and the deb is built in a
  directory named with the Debian version. `RUST_VERSION` is the workspace's
  `rust-version`. `scripts/build-package.sh` (new) builds every format for
  `build.yaml` and `release.yaml`: the rpm on Fedora 44 after `dnf builddep`,
  the apk on Alpine 3.24, the binary in the Ubuntu 22.04 image with rustup,
  the rest in the gpdev images. The APKBUILD build-depends on
  `linux-headers`. `gh-release.sh` makes a release candidate a prerelease that
  is never latest, with the `[Unreleased]` notes, keeps the tag when it makes
  a release again and creates it with `--verify-tag`. COPR, OBS, the PPA, the
  AUR and Docker publish final tags only.

## 2026-12-21 - The tunnel keeps going while the gateway is slow (#82)

Two new patches to openconnect, in `crates/openconnect/deps/patches`:

- **0016:** `cancellable_connect()` in `ssl.c` gives an address 10 seconds, and
  `gpst_request()` in `gpst.c` (new) gives the configuration request, the HIP
  check and the HIP report 30 seconds each, with their connection. The answer
  to the TLS tunnel's request gets the same limit. When the gateway is out of
  reach during a HIP check, or as the tunnel falls back from ESP to TLS, the
  main loop reconnects instead of ending the session.
- **0017:** while ESP carries the tunnel, `gpst.c` does the HIP check in a
  thread, on a copy of the session with its own TLS connection
  (`copy_session()`, `start_background()`). A rekey does the same first and
  then takes that connection over (`openconnect_take_https()` in `gnutls.c`).
  The copy accepts a certificate that fails verification only when it has the
  key the session accepted before. `gpst_stop_background()` ends the thread
  before the main loop pauses, ends or leaves ESP. A failed HIP check that the
  gateway did not refuse is tried again after a minute. A tunnel through a
  proxy still does both in the main loop.
- **0018:** `receive_esp_packet()` in `esp.c` (new) checks the sequence number
  of an ESP packet after the packet is authenticated, as upstream openconnect
  does. `gnutls-esp.c` and `openssl-esp.c` did it before that. After a rekey,
  `gpst_parse_config_xml()` lets no more packets in under the old keys, whose
  ciphers are gone by then.
- **0019:** `background_action()` in `gpst.c` also serves a tunnel over TLS.
- **0020:** `gpst_esp_lossy()` in `gpst.c` (new) compares the ESP packets sent
  and received, probes the gateway when few come in, and leaves ESP when 6
  probes go unanswered before 5 are answered. Silence stays with dead peer
  detection. `esp_setup()` starts the count of the first probes again, so that
  ESP gets repeats after every rekey. `gpst_esp_replaced()` keeps the
  tunnel on TLS when that happens within 10 minutes of a rekey, or when ESP
  falls silent within that time for the second time. `gpst_esp_failed()` logs
  what came in and what was dropped.

`src/test_gateway.rs` has a gateway with a tunnel over ESP or TLS for the tests
of this, and `vpn_run_mainloop()` in `vpn.c`, which only tests call, allows
ESP.

## 2026-12-22 to 2026-12-23 - The native tunnel engine (#86)

On Linux the backend has a second engine for the GlobalProtect tunnel, `native`.
`docs/native-tunnel.md` describes it:

- **`crates/gpst-core` (new):** the protocol as a state machine without I/O: the
  requests and their answers, the gateway's XML, the tunnel over TLS, ESP on
  RustCrypto with a check of its health, network load balancing (NLB), the HIP
  check, the rekey by a policy, the reconnects, the environment of the
  vpnc-script and the verdict on a certificate. The HIP check and the
  preparation of a rekey run beside the tunnel, on a connection of their own.
  The script also gets the WINS servers, of which openconnect passes only
  `0.0.0.0`. No real gateway has confirmed the part about NLB.
- **`crates/gpst` (new):** the driver around it, with the public `Tunnel`: TLS
  through OpenSSL or, for a smart card, rustls, the UDP socket of ESP, the tun
  device or a program in its place, the vpnc-script and the HIP wrapper.
- **`crates/tunnel-types` (new):** the types that an engine gives and gpservice
  and gpclient take. Those that were in `crates/openconnect` moved here, and
  that crate re-exports them.
- **`crates/gpapi/src/utils/pkcs11.rs`** and the new files under `pkcs11/`: one
  signer for the sign-in and the engine. New are ECDSA with P-256, P-384 and
  P-521, Ed25519, RSA with SHA-384 and SHA-512, tokens without PSS, without the
  mechanisms that hash or without a login, keys that always authenticate, the
  issuing CAs, the key by the ID or the modulus of the certificate, the token by
  all that the URI says of it and by its certificate, and a session that is
  opened again. A PIN that the card refused is given to it no more in the same
  attempt, by gpservice or by gpclient.
- **`crates/gpapi/src/utils/request.rs`:** `openssl_identity`, the certificate,
  key and chain of a PEM or PKCS#12 file. The sign-in takes keys in the older
  PEM forms and certificates in any order.
- **Workspace:** the release profile builds gpst-core and its ciphers for speed,
  and the rest for size as before.

## 2026-12-22 to 2026-12-23 - Test equipment for the tunnel (#86)

None of it is in a shipped program:

- **`crates/gp-testgw` (new):** a GlobalProtect gateway for tests, as a model
  without I/O and on loopback sockets, with faults on a timeline, a gateway
  behind a load balancer and a proxy in front of it. It holds the matrix of
  scenarios.
- **`crates/gpst-core/tests`, `crates/gpst/tests`, `fuzz/` (new):** the core
  against that model in virtual time, the golden vectors, the driver on
  loopback, and fuzz targets that also run in `cargo test`.
- **`crates/tunnel-compare` (new):** the scenarios in real time, and the
  comparison of `native` with openconnect, for as long as openconnect is here.
  The golden vectors and the baselines were recorded from it.
- **`crates/openconnect`:** `src/test_gateway.rs` is removed, and the tests that
  used it run against gp-testgw. A feature `testing` gives tests its main loop,
  its normal form of a route and a HIP interval. The build script hands the
  patched sources and the build directory to dependents (`cargo:src`,
  `cargo:build`).
- **`crates/gpapi`:** the feature `test-support` has test certificates, a smart
  card in memory and a proxy for the tests of other crates, and keeps the proxy
  of the machine out of them.
- **Workspace:** `default-members` lists gpclient, gpservice and gpauth, so a
  build without `-p` has only what ships.
  `apps/gpservice/tests/shipped_features.rs` (new) checks that no test feature
  is in it, and `packaging/tests/needed.sh` (new) compares the libraries that
  the programs link to with committed lists.
- **`apps/gpclient/tests/container.rs` (new):** both engines on a tunnel
  interface, in a network namespace of its own that the `test` job of
  `build.yaml` makes.
- **`scripts/tunnel-watch.py` (new)** watches a tunnel through the journal and
  the packet counters, with the secrets masked.

## 2026-12-23 - The choice of the tunnel engine (#86)

On Linux gpservice and `gpclient connect` run the tunnel on `native`, unless the
app, `--engine` or `/etc/gpservice/tunnel.conf` chooses openconnect. There
openconnect is deprecated and will be removed soon. gpclient on other systems
has no other engine and says nothing of it:

- **`crates/tunnel-types`:** `settings_file.rs` reads `tunnel.conf`, which
  counts only when it and its directories are root's alone (`trusted_file.rs`).
  It chooses the engine and the rekey policy of an attempt, and says what to
  change to leave openconnect.
- **`apps/gpservice`:** `native.rs` (new) runs a `Tunnel` of gpst. `vpn_task.rs`
  chooses the engine once per attempt, logs it and keeps it through the
  reconnects. The states name the engine that runs, the one to change to, and
  why `native` cannot serve a gateway. `dbus/v6.rs` has the property `Features`,
  with `tunnelEngine`.
- **`apps/gpclient`:** `--engine`, in `connect/native.rs` (new), and the tunnel
  of either engine, in `tunnel.rs` (new). A tunnel that never came up is an
  error with the reason, on either engine, and its session is logged out, also
  after a refused certificate. A gateway that `native` cannot serve is one of
  these.
- **`crates/openconnect`:** `vpnc_script` and `csd_wrapper`, the lookup and the
  check of both programs, for either engine.
- **`crates/gpapi/src/clap/mod.rs`:** the suggestion of `--ignore-tls-errors` or
  `--fix-openssl` does not repeat the command line, which can hold a password or
  a PIN.
- **Workspace:** depends on gp-protocol `=1.8.0`, by git rev through
  `[patch.crates-io]` until it is on crates.io. The wire protocol stays 6.
  `scripts/release-sources.sh` (new) refuses a release tag with a crate from
  git.

## 2026-12-23 - Connections through a proxy (#86)

An HTTP or SOCKS5 proxy of the app, of `tunnel.conf` or of
`gpclient connect --proxy` carries the sign-in, the session extension, the
logout and the tunnel. Only `native` can use one, so an attempt that would run
on openconnect is refused, and nothing goes past the proxy:

- **`crates/tunnel-types`:** `proxy.rs`, the one parser of a proxy's URL, and
  `proxy_credentials.rs`, the reader of the files with a login.
  `settings_file.rs` chooses the proxy of an attempt. No error and no `Debug`
  shows a login.
- **`crates/gpst-core`, `crates/gpst`:** the handshakes of HTTP CONNECT and
  SOCKS5 on every connection. ESP is off with a proxy.
- **`crates/gpapi`:** every client of `gp_params.rs` goes through the proxy,
  which looks the names up, so there is no lookup of the gateway and no internal
  host detection here. `error/proxy.rs` (new) names what a proxy refused.
  reqwest has its `socks` feature, with which a SOCKS proxy in the environment
  works for the sign-in too.
- **`apps/gpservice`:** the proxy of a request or of the file, in `proxy.rs`
  (new), also for the reachability probe before a reconnect. No route is pinned
  for a proxy on this machine. `Features` has `proxy`.
- **`apps/gpclient`, `apps/gpauth`:** `--proxy` and `--proxy-credentials`.

## 2026-12-24 - The openconnect engine is gone (#115)

gpservice and `gpclient connect` run every tunnel on `native`. Whatever still
asks for openconnect gets it too, with a warning:

- **`crates/openconnect` is removed,** with its patches and the submodules of
  openconnect and libxml2, and the dependencies that only it had. The packages
  no longer carry the licence texts of these two, and `make install` removes the
  ones of an earlier release.
- **`crates/tunnel-types`:** the choice of an engine and the advice to leave
  openconnect are gone. `engine`, `gateways` and `native` in `tunnel.conf` give a
  warning with their line and do nothing else. `cannot_serve` is the one text for
  a gateway that the engine cannot serve.
- **`crates/gpst`:** `programs.rs` (new) finds the vpnc-script and the HIP
  wrapper, no longer in the directories of the distribution's openconnect.
- **`apps/gpservice`:** the binding to openconnect is gone. A request for it gives
  a warning, the state then has `native` as the advised engine, and the reason of
  a gateway that cannot be served says that openconnect is gone, for GP Client
  2.1.0. The client OS of a tunnel is a type instead of a word of openconnect's
  `--os`. The service takes its name on D-Bus only once it listens for calls:
  zbus starts that in the background, and loses a call that comes in before.
- **`apps/gpclient`:** `--engine` is gone. `connect` and `disconnect` are built for
  Linux only, so macOS has neither any more.
- **`crates/tunnel-compare`:** holds the engine to recorded runs of the one that
  1.8.0 had beside it, instead of running both.
- **`crates/gpapi`:** `ClientOs::to_openconnect_os` is gone.
- **Packaging:** the packages depend on iproute instead of openconnect, and no
  longer on p11-kit and the C libraries of openconnect. The builds, the images,
  the workflows and `flake.nix` lose what only openconnect and libxml2 needed.

## 2026-12-23 to 2026-12-24: The first parts on Windows

- **`crates/tunnel-types`:** builds on Windows. `windows/trusted_file.rs` (new):
  there is no settings file for the machine.
- **`crates/gpapi`:** every connection of the sign-in is TLS of rustls on Windows,
  with the certificates that Windows trusts, and takes no proxy of the Windows
  settings. A client certificate in a file works with RSA, P-256, P-384 and
  Ed25519 keys there, not with P-521. OpenSSL, which reads the files, is built
  from source for Windows. A PKCS#11 module is only taken from the full path in
  `GP_PKCS11_MODULE`. Two differences with Linux: a server certificate has to
  have its name as a subjectAltName and may not be that of a CA, and the tunnel
  gets no certificate to compare with behind a SOCKS5 proxy either.
  `utils/cng.rs` (new) signs with a key on a smart card through CNG of Windows,
  with the failures and the rule for the PIN that `utils/pkcs11` has. They share
  the choice of the scheme, the encoding of a signature and the trial of PSS.
  Each certificate has its calls made by a process of its own (see below). A card
  that went with its reader is a removed one. The PIN goes to the card with the
  first signature, and not when the key is opened. Until a signature came of it the
  card does not get it again, whatever Windows says went wrong.
  `examples/card_trial` (new) is a trial for the owner of a card. It also shows
  whether another process can sign without the PIN. It is never part of a package.
- **`crates/gp-testgw`:** its sockets go through `socket2` in place of `libc`, and
  it runs on Windows too, as do the tests of `crates/gpst-core`. `timed.rs` (new):
  there it looks before it reads, since Windows can lose what comes just as the
  time of a read ends. The read still takes an error off the socket.
  `examples/serve.rs` (new) runs the gateway on its own, on every system, with
  all addresses and routes in 198.18.0.0/15. The records can keep only the last
  packets, for a run of hours. A session can end at a given time.
- **`crates/gpst`:** builds on Windows: the clock, the UDP socket of ESP, which
  sends fragments only once the path is found to be smaller, and what TCP tells
  of a path. In place of the vpnc-script, code of the process sets up the
  network there: whoever makes the tunnel gives it a `Setup`, such as the
  `Machine` of `gpst-windows`. The HIP report comes from code of the process
  too: `HipWrapper` is a function there, with the arguments and the limits of the
  program elsewhere. The tun device is an
  adapter of `gpst-windows`, and has to have a name. The date in the log line
  about a client certificate comes from the crate itself, on every system.
  The tests in `tests` run on Windows too, but for those with a program that
  writes the HIP report or takes the place of the device, or an interrupt of a
  group of processes.
  `tests/leaks.rs` counts handles and threads there.
  A test in `tests/l3` closes the device before its packet can be answered, on
  every system.
- **`crates/gpst-windows`** (new) is for the network of Windows. `plan.rs` reads
  from the environment of the vpnc-script what to set for a tunnel: the address,
  the MTU, the routes, the DNS servers and the domains. A route or an IPv6 address
  that cannot be used is left out, and the rest stays. `route.rs` chooses the way
  to the gateway outside the tunnel, and tells whether that route is there. A
  route that another program made does not count as an address of this machine.
  `dns.rs` gives the values of the DNS settings and of the rules for names. Each
  DNS server gets a route into the tunnel, and no names without a way there. One of
  a family that the tunnel does not have is left out, and so is an address as a
  domain.
  `machine.rs` sets the address, the MTU and the routes with IP Helper (`net.rs`),
  then the DNS settings (`net/dns.rs`), and takes them back. The rules for names
  lie in volatile keys of the registry with fixed names, so that a restart, the
  next start or an uninstaller removes them, also when the journal does not open.
  There are none where a policy makes
  Windows ignore them. The tests that change the DNS wait for the owner of a
  machine. `folder.rs` is a folder by its open handle, and opens, lists and renames
  what is in it without a path. `journal.rs` names the routes outside the tunnel in
  a file of such a folder before they are made, so that the next start can take
  back what a process that died left. These routes have a metric of their own, 4750, and one in the file
  that does not have it stays: somebody else made it. After a change of network an
  old one goes only when the one in its place is there. When IPv6 fails on the
  adapter, its exclusions are not made either. A test can only change 198.18.0.0/15, on an adapter with a fixed name.
  `wintun.rs` makes a tun adapter with the signed `wintun.dll` of version 0.14.1,
  which lies beside the program and not in the repository, and
  `examples/adapter.rs` tries it alone. It also counts the packets that Wintun
  leaves waiting, and says whether address and route outlive a new session.
  That version of Wintun can miss the last of some packets, so its driver is woken
  a moment later, with a packet that the system drops.
  The file that is loaded is the one whose hash was checked, also when a link in
  its path changes. The top of `wintun.rs` says what that DLL does to adapters
  and drivers of other programs that use Wintun.
  An adapter that is disabled or removed ends the tunnel, and its session stays
  open: the DLL would close a handle that the driver has closed.
  After a kill of the process Windows keeps the interface but not its device, so
  the next adapter is made when the device is gone.
  `crates/gpst/examples/console.rs` (new) runs a whole tunnel on that adapter,
  against `serve` on the same machine and against nothing else.
  `apps/gpservice/tests/shipped_features.rs` looks for test features in the
  builds for Linux and for Windows, on either system.
- **`apps/gpservice`:** `caller.rs` (new) is the user behind a call: a uid on
  Linux, and on Windows a SID, with the rights of root for an elevated
  administrator. `api.rs` (new) has the calls of protocol 6 and the rules on
  who may do what, which were in `dbus/`. There remain D-Bus itself, polkit,
  protocol 5 and the exit of a service that nobody uses.
  The programs and files that a request names are in `guard/files.rs` and the
  probe of protocol 5 in `auth_flow/probe_v5.rs` (both new), apart from what every
  system has. The service builds on Windows without these, without D-Bus and with
  protocol 6 only (`gpservice --protocol` prints `6 6`), but nothing can call it
  there yet. It refuses a request that names a vpnc-script there
  (`windows/files.rs`, new). One that asks for openconnect gets the native engine
  and the warning, as on Linux. `windows/identity.rs` (new) tells which user is at
  the other end of a named pipe, and refuses one that hides it.
- **`apps/gpclient`:** builds on Windows with one command, `hip`
  (`src/windows`), which prints the report of the machine. The template of the
  report for other systems, whose Windows part is made up, is not in a build for
  Windows, and a test looks for it in the program.
- **`crates/hip-report`** (new) holds the report, its template and the readers of
  the products, moved from `apps/gpclient` without a change in what they say:
  `testdata` has the reports of before the move, and a test compares.
  `gpclient hip` calls the crate and prints. `document.rs` writes the report of
  a Windows machine from facts of which each is known or left out, and
  `windows.rs` reads them: the Security Center, Defender, the firewall, BitLocker,
  the domain and the adapters. Each source has a thread and 20 s, and a line in
  the log when it does not answer; a single value that is missing has none. A
  volume without a letter has the name that Windows gives it. Missing updates
  are looked for ahead (`windows/updates.rs`). A search counts for two days, or
  until the last look of Windows itself is a week old. A report without one does
  not speak of them, and the log says so. The host ID is that of the session;
  `gpclient hip` fills in that of a sign-in on this machine. New dependencies on
  Windows are `wmi` and `windows`, both MIT or Apache-2.0.
- The crates that need Unix (`uzers`, `zbus`, `zbus_polkit`) are dependencies on
  Unix only.
- `packaging/windows/cargo.toml` (new) links the C runtime of Windows statically,
  for a build that names it with `--config`.

## 2026-12-24: Each call stays with its own connection attempt

- **`apps/gpservice`:** no attempt starts for a connection that went away while
  its request was checked, or before that, while polkit decided. `api.rs` knows
  the connections that have a call running (`Connection`), until they are gone.
  A disconnect, and a controller that goes away, end the attempt they were
  allowed to end, by its number, and never one that started since. The state is
  read under the same lock as the right to see it, and the counters by the
  number of the attempt (`attempt.rs`).
- **`apps/gpservice`, on Windows:** the log line about a refused certificate of a
  gateway names the certificates of Windows (`vpn_task.rs`).

## 2026-12-24: The service on Windows answers on a named pipe

- **`crates/gpapi`, on Windows:** `shutdown_signal` ends its wait at Ctrl+Break
  too, and when the window of the console is closed.
- **`apps/gpservice`:** `api.rs` can refuse every new attempt at the end of the
  service (`close`), and the code says which parts Windows does not use yet. On
  Linux nothing changes.
- **`apps/gpservice`, on Windows:** `gpservice --console --pipe NAME` runs the
  service in a console (`cli.rs`). `windows/pipe.rs` serves the calls of `api.rs`
  on that pipe, with the frames of `gp_protocol::pipe`. Windows tells who is at
  the other end once the `Hello` was read (`windows/identity.rs`). The access
  list lets no user add a pipe of the same name, and what one user or one pipe
  may have open is limited. A pipe that the service ends is gone at once, also
  when its client does not read. A client that is behind gets the end of an
  attempt before the state of the next one, and one that said nothing yet does not
  hold up the end of the service. The console refuses the name of the pipe of the
  installed service, which does not exist yet. `zeroize` is a direct dependency
  now.

## 2026-12-24: The service on Windows gives each tunnel its network

- **`crates/gpst-core`:** the time that the driver needs to create the device no
  longer counts for the dead peer detection (`core/tun.rs`, `core/data.rs`). On
  Windows it can be longer than the 20 s after which a silent gateway is gone.
- **`crates/gpst-core`, on Windows:** the lines about the device and about what
  sets up the network name no tun device and no vpnc-script, which Windows does
  not have (`core/tun.rs`).
- **`apps/gpservice`:** a tunnel can say why none can start on this machine now.
  An attempt asks before the sign-in and again after it, and then ends as a tunnel
  that failed (`Tunnel::refusal` in `attempt.rs`). On Linux there is never such a
  reason.
- **`crates/gpst-windows`:** `wintun::check` looks at the DLL without loading it.
  `Machine::repair` tries again to take back what a tunnel left when none is up.
- **`apps/gpservice`, on Windows:** `windows/network.rs` (new) is the network of
  the tunnels, a `Machine` of `gpst-windows` with the name of its adapter. Who
  starts the service chooses it before there is a pipe. A console gets one for
  tests, on the adapter "GP Client Test" in 198.18.0.0/15, unless
  `--real-network` says otherwise, and `--state` names the folder of its journal
  (`cli.rs`). `windows/folder.rs` (new) makes the folders of the service in
  `%ProgramData%\GP Client`, and refuses one that is a link or that somebody else
  owns. When others can change one, as after "Continue" in Explorer, it puts its own
  access list back on that and on what is in it. It goes by the open folders and
  not by their paths, which a program that had one open can still turn into a link.
  A folder that somebody else made in one of them is closed too, and what is in
  that stays as it is. The service, `install`, `uninstall` and the process for a
  smart card also tell Windows to lead them through no link that a user made, where
  Windows can do that (`ProcessRedirectionTrustPolicy`). Before the engine reconnects
  after a wake-up, the service gives the gateway its way outside the tunnel again,
  and without a tunnel it takes back what one left (`vpn_task.rs`). It waits for a
  network only as long as the gateway has no way, and not for an exclusion that has
  none. The route that Linux keeps for that is not there on Windows
  (`gateway_pin.rs`).
  `windows/other_vpn.rs` (new) finds the adapter of another VPN that is up, by its
  type and by the names of two drivers, and then the service does not connect. A
  test with a real adapter runs only when it is asked for (`tests/console.rs`).
- **`apps/gpservice`, on Windows:** the engine gets the HIP report of
  `crates/hip-report` from this process, and no program runs for it (`native.rs`).

## 2026-12-24: gpservice is a service of Windows

- **`apps/gpservice`, on Windows:** the log has a number for a user, and no SID
  (`caller.rs`, `windows/pipe.rs`). `crates/gpst/src/identity.rs` leaves out the
  name in the client certificate there.
- **`apps/gpservice`, on Windows:** `windows/service.rs` (new) is the service that
  Windows starts, and the commands `install` and `uninstall`, with the crate
  `windows-service`. Before it says that it runs, it has taken back what an earlier
  one left and has its pipe. It stops at the order of Windows, also before a
  shutdown, and a wake-up reconnects the tunnel. With `--test` all of it has other
  names, and the network for tests (`cli.rs`, `windows/network.rs`,
  `windows/folder.rs`).
- **`apps/gpservice`, on Windows:** `windows/log_file.rs` (new) keeps the log of
  the service. A panic goes to the log, without the secrets in it, in place of the
  error stream (`cli.rs`). It opens and renames each file in the open folder, and
  writes in none that is a link or has a second name. The console
  reads two words, to do what a wake-up does and to panic. A message of more than
  one line has a mark before each line after the first, and a long one is cut.
- **`crates/gpapi`, `crates/gpst` and `apps/gpservice`, on Windows:** a client
  certificate can be one on a smart card, as Windows lists it
  (`utils/cng/card.rs`, new). The request names its key and brings the
  certificates and the PIN. `guard.rs` checks them, and `gp_params.rs` and
  `spec.rs` sign with the card. Which key is on it says its whole public key
  (`utils/cng/public.rs`, new): one whose public part Windows does not give, or that
  is not the one in the certificate, is not used. Windows is asked for it without
  `NCRYPT_SILENT_FLAG`, which its provider for smart cards refuses there. On other
  systems such a certificate is refused.
- **`crates/gpapi` and `apps/gpservice`, on Windows:** Windows keeps the PIN of a
  card for a process and has no call to forget it. So the calls to a card are made by
  `gpservice smart-card`, a hidden command, one process for each connection or look
  at a server (`utils/cng/remote.rs`, `process.rs`, `serve.rs` and `wire.rs`, all
  new). It starts at the first call, gets the PIN over a pipe, and ends with the last
  use of the certificate or with the service. When it ends or fails while it has a
  PIN that no signature came of, that counts as a refused PIN: the PIN is not given
  again for that connection, and a tunnel that was up ends.
- **`crates/gpapi` and `apps/gpservice`, on Windows:** a tunnel ends for a card that
  is gone, or in whose place another one is, only when Windows says so twice, and not
  in the first 25 s after a wake-up, in which the reader comes back (`utils/cng.rs`,
  `vpn_task.rs`, and `windows/service.rs`, which hears of the sleep). An error of a
  card names the call that failed (`utils/cng/code.rs`). The PIN policy of the card is
  read without `NCRYPT_SILENT_FLAG` too, and when Windows does not give it the log
  says why.
- **`crates/gpapi`, on Windows:** `utils/reverse_dns.rs` (new) looks up the name of
  an address for the internal host detection (`portal/config.rs`), with DNS and the
  hosts file only. Other systems use the crate `dns-lookup` as before.
- **`apps/gpservice`, on Windows:** the installed service looks for missing
  updates at its start and once a day, for the HIP report (`windows/service.rs`).
- **`apps/gpservice`, on Windows:** `gpservice uninstall` goes on when the service
  is marked for deletion already, and leaves a folder that another user made in
  the place of its own. Before the files are touched, it and `install` wait for the
  process of the service also when that starts or stops already
  (`windows/service.rs`, `windows/folder.rs`).

## 2026-12-24: An unlocked token does not tell its PIN

- **`crates/gpapi`:** a login that a PKCS#11 token already has counts the other PINs
  of each user (`utils/pkcs11.rs`, and `utils/guesses.rs`, new). After three of them
  it serves that user no more, also not with the right PIN, until the token has its
  next login.

## 2026-12-24: The tests run on Windows too

- **CI:** `build.yaml` has a job `test-windows` with clippy and the tests of the
  crates that are built for Windows, at the same events as `test`. OpenSSL is built
  there with NASM. A release waits for this job as well. Both jobs fetch the crates
  of all systems first, which the test `shipped_features` reads.

## 2026-12-25: A release candidate says that it is one

- **`crates/common`:** `build.rs` puts the version of the programs together from that
  of the workspace and the `rc.N` in the environment variable `GP_PRERELEASE`. It is
  empty or not set in every other build, and any other form ends the build.
  `gpservice`, `gpclient` and `gpauth` take their version from there.
- **Packages:** the Makefile sets `GP_PRERELEASE` from `PRERELEASE`, and `make tarball`
  packs that file as it packs the commit. A checkout of the tag has no such file, so
  a build there is told: `make build PRERELEASE=rc.N`, or the variable without `make`,
  as on Windows. The Nix flake does not set it. `packaging/tests/versions.sh` checks
  what a build from a tarball gets, and the jobs that install the rpm and the deb
  compare what the programs say with the version of the package.

## 2026-12-25: Every package at its newest version (#122)

- **`Cargo.lock`:** all crates are as new as their dependents allow. `rust-version`
  stays 1.95: sysinfo and specta need that much, and `cargo check --workspace
  --all-targets --locked` passes with it. `windows` stays 0.62, the newest that wmi
  works with.
- **OpenSSL on Windows** goes from 3.6 to 4.1 with `openssl-src`. It no longer takes
  the name of a server from the subject of a certificate that has no alternative
  names. rustls, which the sign-in uses there, never did.
- **The toolchain** is Rust 1.101, and `rust-toolchain.toml` is the one place that
  says so: the dev container and the Alpine image install what it asks for. The PPA
  workflow takes `rust-version` from the source of the tag.
- **Packages:** Alpine 3.25 builds the apk and the container image, `flake.lock` has
  a rust-overlay that knows Rust 1.101, and the arm64 jobs run on Ubuntu 26.04.

## 2026-12-26: Connections end with the tunnel, and gateways far away (#124, #126)

- **`crates/gpst`, on Linux:** `stale.rs` (new) closes the connections that programs
  still have from an address of a tunnel that is gone, with `SOCK_DESTROY` of
  `sock_diag`. It leaves an address alone that an interface still has, and takes at
  most 500 ms. `uplink.rs` (new) finds the interface to the gateway, on which the
  logout stays while the disconnect script takes the routes away. Both ask the kernel
  through `netlink.rs` (new).
- **`crates/gpst-core`:** `reset.rs` (new) answers a TCP packet from before the tunnel
  with a reset, since its address is not the one that the gateway gave. At the end of
  a session the device goes first and the logout goes on beside it (`core/end.rs`).
  The 5 s that ESP gets count from the first probes and no longer from the
  configuration (`core/esp.rs`). Dead peer detection asks again after a fifth of its
  interval, where it was half (`timers.rs`).
- **`apps/gpservice` and `apps/gpclient`, on Linux:** they close the connections of a
  tunnel once no other one follows (`vpn_task.rs`, `tunnel.rs`). A service that ends
  gives its name on D-Bus back first (`dbus/mod.rs`, `cli.rs`).
- **`apps/gpservice`:** after a failure it tries two addresses of the gateway at once,
  for 4 s, where it was 2 s for each (`vpn_task.rs`).
- **`crates/gp-testgw`:** a host behind the gateway takes TCP connections (`tcp.rs`,
  new). `apps/gpclient/tests/container.rs` and its `uplinks.rs` (new) run in CI, each
  test in a network namespace of its own.

### Third-party components

This program is GPL-3.0-only. The Flatpak additionally bundles, built from
upstream source by the manifest (both GPL-compatible):

- **pcsc-lite** — BSD-3-Clause — <https://pcsclite.apdu.fr/>
- **OpenSC** — LGPL-2.1-or-later — <https://github.com/OpenSC/OpenSC>

Rust dependencies are MIT/Apache-2.0 (e.g. `reqwest`, `keyring`, `ksni`, `zbus`,
`png`, `gtk`), all compatible with GPL-3.0.
