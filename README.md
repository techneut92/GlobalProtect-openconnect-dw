# GlobalProtect Service

[![Release](https://img.shields.io/github/v/release/techneut92/GlobalProtect-Service?label=release&color=brightgreen)](https://github.com/techneut92/GlobalProtect-Service/releases/latest)
[![Copr build status](https://copr.fedorainfracloud.org/coprs/techneut92/globalprotect-openconnect-dw/package/globalprotect-openconnect-dw/status_image/last_build.png)](https://copr.fedorainfracloud.org/coprs/techneut92/globalprotect-openconnect-dw/package/globalprotect-openconnect-dw/)
[![License: GPL-3.0-only](https://img.shields.io/badge/License-GPL--3.0--only-blue.svg)](./LICENSE)
[![Downloads](https://img.shields.io/github/downloads/techneut92/GlobalProtect-Service/total?label=downloads&color=blue)](https://github.com/techneut92/GlobalProtect-Service/releases)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-support-FF5E5B?logo=ko-fi&logoColor=white)](https://ko-fi.com/techneut92)

A GlobalProtect-compatible VPN service for Linux and Windows 11 with
**smart-card (YubiKey PIV) certificate authentication**, alongside SAML single
sign-on and username/password. This repository is the **privileged backend
service** (`gpservice`), and for Linux also the **command-line client**
(`gpclient`) and the `gpauth` SAML helper.

The VPN tunnel runs on this project's own engine,
[`native`](#tunnel-engine). Up to version 1.8.0
[OpenConnect](https://www.infradead.org/openconnect/) was included as well;
1.9.0 removed it.

**Fully open source under the GPL-3.0.**

> **This repository has no GUI.** The desktop app, **GP Client**, is a separate
> project at
> [github.com/techneut92/gp-client](https://github.com/techneut92/gp-client),
> and this is the backend it drives.
>
> **Want the GUI? Install GP Client first and start it.** On Linux it sees that
> this backend is missing and installs it with a single prompt. On Windows its
> installer brings the backend. Use this repository directly only for the
> **command-line** client, or to install the backend on Linux yourself.

<p align="center">
  <img width="406" src="docs/screenshots/gp-client-frontend.png" alt="GP Client, the desktop app that drives this backend">
</p>

> **GlobalProtect** is a trademark of Palo Alto Networks. This is an independent,
> compatible client and is not affiliated with or endorsed by Palo Alto Networks.

## Contents

- [Quickstart](#quickstart)
- [Features](#features)
- [Install](#install)
- [Usage](#usage)
- [Building from source](#building-from-source)
- [Distribution roadmap](#distribution-roadmap)
- [License](#license)

## Quickstart

On **Windows 11**, install
[GP Client](https://github.com/techneut92/gp-client#windows-11): its installer
brings this backend. On **Fedora**, install the backend service and CLI:

```bash
sudo dnf copr enable techneut92/globalprotect-openconnect-dw
sudo dnf install globalprotect-openconnect-dw
```

Re-running `dnf install` updates you to the latest release. See
[Install](#install) for other distros and the manual packages, and
[Usage](#usage) to connect.

## Features

- **Smart-card auth:** the client certificate of a YubiKey PIV, or on Linux of any
  PKCS#11 token, for portal *and* gateway login. On Windows it is a certificate
  that Windows lists.
- **SAML SSO** and username/password. On the command line the system browser does
  the sign-in (`gpauth`).
- **Scriptable CLI** on Linux: `gpclient` connect and disconnect.
- Multi-portal and direct-gateway connections.
- **One backend for both GP Client versions:** protocol 6 for GP Client 2.0
  and protocol 5 for GP Client 1.6.1, served side by side (see
  [Backend service](#backend-service-gpservice)).

> The desktop app **GP Client** adds an encrypted identity vault, a sign-in
> window, a system tray and start at login on top of this backend.

## Install

On Linux the backend is a **host package** (`.rpm`/`.deb`/`.pkg.tar.zst`/`.apk`)
with `gpservice`, `gpclient` and `gpauth`, since it needs root and the TUN device.
It comes from **[GitHub Releases](https://github.com/techneut92/GlobalProtect-Service/releases)**
and the repositories below.

### Windows 11

The installer of [GP Client](https://github.com/techneut92/gp-client#windows-11)
brings `gpservice` and makes it a service of Windows. This repository has no
download of its own for Windows.

---

### Fedora

Install (and auto-update) from COPR:

```bash
sudo dnf copr enable techneut92/globalprotect-openconnect-dw
sudo dnf install globalprotect-openconnect-dw
```

**Atomic** (Silverblue / Kinoite / Bazzite / Bluefin — no `dnf copr`): add the repo
file, layer it, and reboot:

```bash
fed=$(rpm -E %fedora)
sudo curl -fsSL -o /etc/yum.repos.d/_copr_techneut92-gpoc-dw.repo \
  "https://copr.fedorainfracloud.org/coprs/techneut92/globalprotect-openconnect-dw/repo/fedora-$fed/techneut92-globalprotect-openconnect-dw-fedora-$fed.repo"
rpm-ostree install globalprotect-openconnect-dw
systemctl reboot
```

Or grab the `.rpm` from the
[release](https://github.com/techneut92/GlobalProtect-Service/releases),
built on Fedora 44 (it needs glibc 2.42 or newer):

```bash
sudo dnf install ./globalprotect-openconnect-dw-*.rpm
```

---

### RHEL / AlmaLinux / Rocky / CentOS Stream 10

The same COPR repo builds for Enterprise Linux 10 via EPEL:

```bash
sudo dnf install epel-release
sudo dnf copr enable techneut92/globalprotect-openconnect-dw
sudo dnf install globalprotect-openconnect-dw
```

The `.rpm` on the release page needs glibc 2.42 (Fedora 43 or newer), more
than Enterprise Linux 10 has. On EL 10, take the COPR build; COPR can build
1.7.0 for EL 10 only when its Rust is 1.95 or newer.

> EL **9** is not built: its Rust (1.84) is older than the 1.95 the backend
> needs.

---

### Debian / Ubuntu

**Ubuntu 26.04** — install (and auto-update) from the apt repo:

```bash
. /etc/os-release   # uses VERSION_ID, e.g. 26.04
sudo mkdir -p /etc/apt/keyrings
curl -fsSL "https://download.opensuse.org/repositories/home:Techneut92:gp-client/xUbuntu_$VERSION_ID/Release.key" \
  | gpg --dearmor | sudo tee /etc/apt/keyrings/gp-client.gpg >/dev/null
echo "deb [signed-by=/etc/apt/keyrings/gp-client.gpg] https://download.opensuse.org/repositories/home:Techneut92:gp-client/xUbuntu_$VERSION_ID/ /" \
  | sudo tee /etc/apt/sources.list.d/gp-client.list
sudo apt update && sudo apt install globalprotect-openconnect-dw
```

**Any other Debian/Ubuntu** — download the `.deb` from the
[release](https://github.com/techneut92/GlobalProtect-Service/releases) and
install it directly. The prebuilt package runs on **Debian 12+ and Ubuntu 22.04+**
(glibc ≥ 2.34):

```bash
sudo apt install ./globalprotect-openconnect-dw_*.deb
```

> Only Ubuntu 26.04 has an apt repo (its Rust is new enough to build from
> source); on older Debian/Ubuntu use the manual `.deb`.

---

### Arch

```bash
sudo pacman -U ./globalprotect-openconnect-dw-*.pkg.tar.zst
```

Or build an AUR package from its PKGBUILD in this repository:
`packaging/aur/globalprotect-openconnect-dw` builds the release tag and
`packaging/aur/globalprotect-openconnect-dw-git` the newest commit on `main`
(`makepkg -si` in that directory). They are not on the AUR yet.

---

### Alpine

Alpine 3.24 or newer:

```bash
sudo apk add --allow-untrusted ./globalprotect-openconnect-dw-*.apk
```

---

A generic `…bin.tar.xz` is attached to every release for a manual,
distro-agnostic install.

## Usage

The desktop app (**GP Client**) is documented in
[its own repository](https://github.com/techneut92/gp-client). Below is the
command-line client.

### Command line (`gpclient`)

The tunnel runs as root, so `connect`/`disconnect` need `sudo`. Both are there on
Linux only.

```
Usage: gpclient [OPTIONS] <COMMAND>

Commands:
  connect     Connect to a portal (or gateway) server
  disconnect  Disconnect from the server
  launch-gui  Handle the browser-SSO `globalprotectcallback:` URL (scheme handler)
  hip         Generate a HIP report
  help        Print this message or the help of the given subcommand(s)

Global options:
      --ignore-tls-errors   Ignore TLS certificate errors
      --fix-openssl         Extended OpenSSL compatibility mode
  -v, --verbose...          -v debug, -vv trace
  -q, --quiet...            -q warnings, -qq errors
```

#### `gpclient connect <SERVER> [OPTIONS]`

By default `<SERVER>` is treated as a **portal** (prelogin → gateway list →
gateway login); pass `--as-gateway` to connect straight to a gateway.

| Option | Purpose |
| --- | --- |
| `-g, --gateway <NAME>` | Pick a gateway (otherwise prompts in portal mode) |
| `--as-gateway` | Treat `<SERVER>` as a gateway, not a portal |
| `-u, --user <USER>` | Username (prompts if omitted) |
| `--passwd-on-stdin` | Read the password from stdin |
| `-c, --certificate <CERT>` | Client cert: a PEM/PKCS#12 file **or a `pkcs11:` URI** (smart card) |
| `-k, --sslkey <KEY>` · `-p, --key-password <PW>` | Separate key file / passphrase |
| `--browser [BROWSER]` | External-browser SSO — auto / `default` / `remote` (headless) / path |
| `--cookie-on-stdin` | Read the portal cookie from stdin, such as `gpauth`'s output |
| `--cookie-cache[=PATH]` · `--cookie-file <PATH>` | Keep the portal cookie between connects (off by default, see below) |
| `--hip [SCRIPT]` · `--hip-user <USER>` | Host Integrity Protection reporting |
| `-s, --script <FILE>` · `-i, --interface <IFNAME>` · `-S, --script-tun` | Tunnel routing / device |
| `-m, --mtu <N>` · `--disable-ipv6` · `--reconnect-timeout <SECS>` | Tunnel tuning |
| `--proxy <URL>` · `--proxy-credentials <PATH>` | Sign in and tunnel through an HTTP or SOCKS5 [proxy](#proxy) |
| `--os <Linux\|Windows\|Mac>` · `--os-version` · `--client-version` · `--user-agent` | Reported client identity; the client version defaults to the official client of the OS: 6.3.3-619 (Linux), 6.3.3-650 (Windows), 6.3.3-915 (Mac) |

`gpclient disconnect [--wait <SECS>]` tears the tunnel down.

**Cookie cache.** `gpclient connect` keeps the portal cookie only when asked
to: `--cookie-cache` keeps it in `$HOME/.config/gpclient/cookie.json`,
`--cookie-cache=PATH` or `--cookie-file PATH` in another file. The cache
records the computer's host ID and the user, and is used only with the same
host ID and, with `--user`, the same user. It is written only after a gateway
accepted the cookie and offered a tunnel, and never holds a password. Its
directory must belong to you or to root and be writable only by its owner.
`--no-cookie-cache` is still accepted; without the options above the cache is
off anyway.

Version 1.7.0 removed `--hidpi`, `--clean` and `--default-browser`: they
belonged to a sign-in window `gpauth` no longer has. Use `--browser default`
for the system browser. Version 1.9.0 removed `--engine`: there is one engine
left, so leave the option out.

#### Examples

```bash
# Smart card (YubiKey PIV) against a gateway:
sudo gpclient connect gp.acme.example --as-gateway \
  --certificate 'pkcs11:manufacturer=piv_II;id=%03;type=cert'

# Portal mode, pick a gateway non-interactively:
sudo gpclient connect gp.acme.example --gateway "Gateway-EU"

# Username / password (password from stdin, never argv):
echo "$PW" | sudo gpclient connect gp.acme.example --user you --passwd-on-stdin

# External-browser SSO (SAML):
sudo -E gpclient connect gp.acme.example --browser
# …or pipe the cookie from gpauth:
gpauth gp.acme.example --browser 2>/dev/null | sudo gpclient connect gp.acme.example --cookie-on-stdin

sudo gpclient disconnect
```

Use `--browser remote` on headless hosts to get a URL you complete elsewhere.

With `--browser`, the browser hands the sign-in back through a
`globalprotectcallback:` link, which reaches `gpclient connect` only when
`gpclient launch-gui` handles that scheme. GP Client registers the scheme for
itself, so use `--browser remote` and paste the link into the terminal, or,
with the Nix package, which installs `gpclient.desktop`, make `gpclient` the
handler:

```bash
xdg-mime default gpclient.desktop x-scheme-handler/globalprotectcallback
```

### Backend service (`gpservice`)

`gpservice` is the privileged service that GP Client connects through. On Linux it
is a D-Bus service of root: D-Bus starts it on the first call, and it exits after
a minute without a VPN connection, a connected client or an authorised call.
[Windows](#the-service-on-windows) has its own way.

- **Protocols.** It serves protocol 6, for GP Client 2.0, on
  `io.github.techneut92.GPService2` and protocol 5, for GP Client 1.6.1, on
  `io.github.techneut92.GPService1`, both on `/io/github/techneut92/GPService`
  of the bus name `io.github.techneut92.GPService`. Both share one
  connection, so either GP Client version works with this backend.
- `gpservice --version` prints `gpservice <version> (<commit>)`;
  `gpservice --protocol` prints the protocol range, `5 6`, without starting
  the service.
- **Upgrades.** Every package runs `gpservice --stop-idle` after an install or
  upgrade. It stops a running backend that has no VPN connection up, so the
  next connection starts the installed version, and exits with 0 when no
  backend is left running, 3 when the running one has a connection and was
  left alone, and 1 on another error. A backend with a connection keeps
  running; once the connection ends it exits within a minute. On rpm-ostree,
  the reboot into the new deployment starts the new version.

### The service on Windows

On Windows `gpservice` starts with the computer and GP Client reaches it over a
named pipe. The installer of GP Client does all that is here by itself.

- `gpservice install` makes the service or updates it, and `gpservice uninstall`
  removes it with its adapter, routes and folder. Both need an administrator.
  `gpservice.exe` and version 0.14.1 of `wintun.dll` have to be in one folder
  under `C:\Program Files`.
- **The log** is in `%ProgramData%\GP Client\logs`. Open it with a program that
  runs as administrator.
- There is no `tunnel.conf`: the rekey policy and the proxy come from the
  identity in the app.

### Tunnel engine

The tunnel runs on this project's own engine, `native`. Network load balancing
(NLB) and a proxy have not been tried on a real gateway yet, only against one
built for tests.

**Version 1.9.0 removed the openconnect engine.** There is nothing to choose any
more, and whatever still asks for openconnect connects on `native`:

- In `/etc/gpservice/tunnel.conf` the lines `engine`, `gateways` and `native` do
  nothing any more, `native = off` included. The journal has a warning with the
  number of each such line. Remove them.
- If openconnect is chosen in the connection settings of an identity in GP Client
  2.1.0, change that to `native`. The journal has a warning until you do. GP Client
  2.2.0 has no such choice any more, and there is nothing to do.
- `gpclient connect --engine` is an error. Leave the option out.

If `native` cannot serve your gateway, the connection ends, and the app and the
journal say why; `gpclient connect` ends with an error that says why. Please
[report it](https://github.com/techneut92/GlobalProtect-Service/issues), without
the name of your gateway. Until that is solved, the packages of
[1.8.0](https://github.com/techneut92/GlobalProtect-Service/releases/tag/v1.8.0)
still have openconnect. GP Client 2.2.0 cannot choose it any more, so 1.8.0 then
needs the line `engine = openconnect` in `/etc/gpservice/tunnel.conf`.

On Linux `/etc/gpservice/tunnel.conf` has settings for every connection of this
machine. No package ships the file.

```
# Optional: when the tunnel gets new keys.
rekey = on-loss
# Optional: a proxy, http://host:port or socks5://host:port.
# proxy = http://proxy.example.com:3128
```

| Key | Values |
| --- | --- |
| `rekey` | When the tunnel's keys are renewed: `on-loss` (default, only after ESP was lost), `gateway` (a minute before the gateway's interval is over), `lifetime` (shortly before the session ends), `off`, or a number of seconds from 60 to 86400 |
| `proxy` | The [proxy](#proxy) of every connection that names none itself: `http://host:port` or `socks5://host:port` |

- **Which setting wins:** what the identity chooses in the app, then the file,
  then the default. The app shows the choice for `rekey` when the installed
  backend has it. For `gpclient connect`, `--proxy` goes before the file; it has
  no option for `rekey`.
- **With `rekey = on-loss`** the keys last as long as ESP works. When ESP is lost,
  the tunnel goes on over HTTPS, and after two minutes new keys usually bring ESP
  back. If ESP is blocked for good, that try costs a gap of up to 5 seconds, and
  the tunnel stays on HTTPS. A gateway that drops the keys at its interval costs
  a gap of up to half a minute and those two minutes each time. If yours ends the
  session at that interval, set `rekey = gateway`.
- `gpservice` reads the file at the start of every connection, and so does
  `gpclient connect`.
- **The file must be safe:** a regular file of at most 4 KiB, owned by root and
  not writable by group or others, in directories for which the same holds, and
  no symbolic link. Any other file is ignored as a whole, `proxy` included, and
  the connection uses what the identity or `--proxy` chose, or else the default.
- A line with an unknown key or a bad value is ignored; the others count. A
  `proxy` line that cannot be used, or a line that may be meant as one, is
  different: a connection that names no proxy itself is refused until the line is
  right or gone.
- The journal has a warning for everything that is ignored, and names the `rekey`
  of each connection and where it comes from:
  `journalctl _COMM=gpservice | grep tunnel`. `gpclient connect` prints the
  same lines.

### Proxy

A connection can go through an HTTP proxy (`CONNECT`) or a SOCKS5 proxy, which
then carries the sign-in and the tunnel. Set it in the app if it has the
setting, with `gpclient connect --proxy`, or on Linux for the whole machine with
`proxy` in `/etc/gpservice/tunnel.conf`. The first two go before the file.

A user name and password never go into the URL. For the proxy of `tunnel.conf`
they go into `/etc/gpservice/proxy-credentials`, a file of root with mode 600:

```
username = alice
password = correct horse # battery
```

The password is all that follows the `=`, without the spaces around it, so it
needs no quotes, and a `#` belongs to it.

For `--proxy`, name such a file with `--proxy-credentials`; it must belong to you
or to root, with mode 600.

- The sign-in and the tunnel never go past the proxy. A connection whose proxy
  cannot be used or reached fails.
- The proxy may ask for a user name and password (Basic for HTTP), and for
  nothing else such as NTLM or Kerberos. ESP is off, so the tunnel runs over TLS.
- If the proxy runs on this machine and the VPN takes all traffic, give the server
  that the proxy itself connects to a route of its own outside the tunnel.
- A browser that you sign in with follows its own proxy settings.
- Without a proxy set here, `gpclient` still takes `HTTPS_PROXY` from the
  environment for its sign-in, but not for the tunnel.

## Building from source

### On Linux

Prerequisites: [Rust 1.95+](https://www.rust-lang.org/tools/install), a C
compiler, `make`, `pkg-config` and the development package of OpenSSL.

```bash
git clone https://github.com/techneut92/GlobalProtect-Service.git
cd GlobalProtect-Service
make build           # or: cargo build --release -p gpclient -p gpservice -p gpauth
sudo make install
```

Build options: `OFFLINE=1` (vendored deps), and `PRERELEASE=rc.N` in a checkout of
a release candidate, so that the programs say which one they are. A DevContainer
(`.devcontainer/`) is provided for a reproducible toolchain.

`make rpm`, `make deb`, `make pkgbuild` and `make apk` build a package into
`.build/`. A release candidate takes `PRERELEASE=rc.N` (`make rpm
PRERELEASE=rc.1`), or a `PRERELEASE` file holding `rc.N`, which CI writes
for a `vX.Y.Z-rc.N` tag. Its tarball and `make version` say `1.7.0-rc.1`,
and its packages take a version that sorts below the release: rpm and deb
`1.7.0~rc.1`, Arch `1.7.0rc1` (pacman sorts a tilde above the release) and
apk `1.7.0_rc1`. `make package-versions` prints them.

### On Windows

With Rust for `x86_64-pc-windows-msvc`, the C++ build tools of Visual Studio, and
Strawberry Perl and NASM for the OpenSSL that is built along:

```powershell
cargo --config packaging/windows/cargo.toml build --release --locked -p gpservice
```

## Distribution roadmap

Release artifacts are produced automatically by CI on each `vX.Y.Z` tag
(`.github/workflows/build.yaml`) and attached to the GitHub release with a
`SHA256SUMS` file. A `vX.Y.Z-rc.N` tag publishes a GitHub prerelease only,
with the notes under `[Unreleased]` in `changelog.md`; the other channels
take final releases. The channels:

- **GitHub Releases:** `.rpm`, `.deb`, `.pkg.tar.zst`, `.apk` and
  `.bin.tar.xz`. Live.
- **Fedora COPR:** the backend `.rpm`, built and published from the release
  pipeline once the RPM install test passes:
  `dnf copr enable techneut92/globalprotect-openconnect-dw`. It also covers
  RHEL, AlmaLinux, Rocky and CentOS where their Rust is new enough (see the
  note above). Live.
- **Arch AUR:** `globalprotect-openconnect-dw` and
  `globalprotect-openconnect-dw-git`; the PKGBUILDs are in `packaging/aur`,
  publishing is not set up yet.
- **Debian/Ubuntu PPA and openSUSE OBS:** constrained, as building needs
  Rust 1.95 or newer, so these source-build services work only on distros
  that ship a recent Rust (Fedora, openSUSE Tumbleweed, the newest EL and
  Ubuntu). Debian 13 and older and Ubuntu LTS ship an older Rust; their users
  take the prebuilt `.deb` from GitHub Releases. The prebuilt `.rpm` needs
  glibc 2.42, so Enterprise Linux has no 1.7.0 package yet.
- **NixOS flake:** `flake.nix` builds `gpservice`, `gpclient` and `gpauth` from
  source, for Linux, and is checked in CI (`.github/workflows/nix.yaml`):
  `nix build github:techneut92/GlobalProtect-Service`.
- **Docker image:** CLI only (`gpclient`, `gpauth`); the CI job exists,
  publishing is switched off.

## Support

If this project saves you some time, you can support its development:

- **Ko-fi** — [ko-fi.com/techneut92](https://ko-fi.com/techneut92) (one-off tips, no account needed)
- **Revolut** — [revolut.me/techneut92](https://revolut.me/techneut92)
- **Ethereum (ETH)** — `0x15d9B8383A7cbe9f99F72aC29106C53bbcf4ea40` (Ethereum network; ETH / ERC-20 only)

[![ko-fi](https://img.shields.io/badge/Support%20me%20on-Ko--fi-FF5E5B?logo=ko-fi&logoColor=white)](https://ko-fi.com/techneut92)
[![Revolut](https://img.shields.io/badge/Revolut-tip-0666EB?logo=revolut&logoColor=white)](https://revolut.me/techneut92)

## License

**GPL-3.0-only.** © 2026 Dylan Westra (techneut92), © Kevin Yue and the
GlobalProtect-openconnect contributors. See [LICENSE](./LICENSE) and
[CHANGES.md](./CHANGES.md) (GPLv3 §5a change notices).

| Component | License |
|-----------|---------|
| [gpservice](./apps/gpservice) | [GPL-3.0](./apps/gpservice/LICENSE) |
| [gpclient](./apps/gpclient) | [GPL-3.0](./apps/gpclient/LICENSE) |
| [gpauth](./apps/gpauth) | [GPL-3.0](./apps/gpauth/LICENSE) |
| [gpapi](./crates/gpapi) | [MIT](./crates/gpapi/LICENSE) |
| [common](./crates/common) · [auth](./crates/auth) · [tunnel-types](./crates/tunnel-types) · [gp-testgw](./crates/gp-testgw) | GPL-3.0 ([common](./crates/common/LICENSE), [auth](./crates/auth/LICENSE), [tunnel-types](./crates/tunnel-types/LICENSE), [gp-testgw](./crates/gp-testgw/LICENSE)) |
| [gpst](./crates/gpst) | [GPL-3.0](./crates/gpst/LICENSE) |
| [gpst-core](./crates/gpst-core) | [GPL-3.0](./crates/gpst-core/LICENSE) |
| [gpst-windows](./crates/gpst-windows) | [GPL-3.0](./crates/gpst-windows/LICENSE) |
| [hip-report](./crates/hip-report) | [GPL-3.0](./crates/hip-report/LICENSE) |
| [vpnc-script](./packaging/files/usr/libexec/gpclient/vpnc-script), from openconnect's vpnc-scripts | GPL-2.0-or-later |

The rpm, deb, Arch, AUR, apk and binary packages carry the licence texts of
the backend and gpapi: in `/usr/share/licenses/<package>`, and for the deb in
`/usr/share/doc/globalprotect-openconnect-dw/copyright`.
