# Changelog

## [1.9.0] - 2026-12-26

### Added

- **gpservice runs on Windows 11 (x64),** as a service of Windows, with the same
  tunnel engine as on Linux. The installer of
  [GP Client](https://github.com/techneut92/gp-client#windows-11) brings it, from
  GP Client 2.2.0 on. There is no download of its own for Windows here.
  - The service starts with the computer, and again after a crash. It logs out
    before the computer shuts down, and connects again after a sleep. The VPN
    stays up when you lock the screen, and ends when you sign out.
  - Only users who are signed in on the computer can use it.
  - `gpclient connect` and `/etc/gpservice/tunnel.conf` are for Linux only. When
    the tunnel gets new keys, and the proxy, come from the identity in GP Client.
    A proxy in the settings of Windows is not used.
  - A certificate file works with an RSA, P-256, P-384 or Ed25519 key there, not
    with a P-521 key. Of the keys that Windows keeps itself, only those on a smart
    card work.
  - On a real gateway it has run with a smart card, over ESP. A sleep, and a card
    that is taken out and comes back, have not been tried with a real card yet. A
    proxy and network load balancing (NLB) have been tried only against a gateway
    built for tests.
- **The network of a tunnel on Windows.** The tunnel has an adapter of its own,
  "GP Client". Its address, its MTU and its routes come from the gateway. They are
  taken back at the end, or at the next start after a crash. The routes of other
  programs stay. What cannot be used of these is left out, with a line in the log.
  The tunnel ends when somebody disables or removes the adapter.
- **DNS on Windows.** Every name goes to the DNS servers of the tunnel, or only
  those in the domains that you chose and in the ones of the gateway. A server that
  the tunnel does not reach gets no names. All of it is taken back at the end, or
  at the next start after a crash.
  - If the service does not start again after a crash and names do not work, choose
    Restart. After Shut down Windows can come back with the same settings.
  - The rules of an organization and of other programs stay as they are. **When a
    policy has rules for names, Windows ignores those of a VPN client,** and the
    log says what does not work then.
- **Another VPN on Windows.** The service does not connect while another VPN is up.
  It says so before it signs in, and names the adapter. Windows does not tell which
  adapters are those of a VPN, so it can miss one. A connection of the VPN client
  of Windows itself is not recognised.
- **Other programs that use Wintun can lose their adapter, or stop.** The adapter
  of the tunnel is made with the signed `wintun.dll` of
  [wintun.net](https://www.wintun.net), version 0.14.1. That removes the adapters
  that old versions of it made and those that are disabled, and replaces an older
  driver. GP Client asks you first when this can happen to the adapter of another
  VPN. This version also leaves a packet waiting now and then, which comes a
  moment later.
- **Signing in with a smart card on Windows,** with a certificate that Windows
  lists and your PIN. The service signs through the driver of the card, from the
  first look at the server to the logout.
  - **The PIN is for one connection.** Windows forgets it when you disconnect, and
    the next connection needs it again. When you changed the PIN of your card, the
    new one works there.
  - A connection never gives the card a PIN again that it refused. It does not
    repeat one that no signature came of either, since Windows does not always say
    that a PIN is wrong. Then the connection ends, and you have to give the PIN once
    more.
  - A tunnel ends when the card is out and the connection to the gateway has to be
    made again. After a sleep the card gets 25 seconds to come back first.
  - Windows goes on listing the certificates of cards that were in before. When the
    key of the one that you chose is not on the card that is in, the error says so.
- **A HIP report that says what is true of the Windows computer,** for a gateway
  that asks for one: the antivirus products and firewalls that Windows knows and
  whether they are on, BitLocker, the missing updates, and the name, the domain and
  the network adapters of the computer, with their addresses.
  - What the service cannot find out is left out. The log names each part of
    Windows that gave no answer, but not a single value that is missing.
  - The service looks for missing updates at its start and once a day, in what
    Windows knows already. When Windows itself has not looked for a week, the report
    leaves them out.
- **The check for the internal network asks only DNS and the hosts file on
  Windows.** The computers nearby are not asked, since any of them could answer.
- **The log on Windows** is in `%ProgramData%\GP Client\logs`: five files of at
  most 4 MB that only administrators can read.
  - Open them with a program that runs as administrator, not with "Continue" in
    Explorer: that lets you, and every program of yours, change the folder. The
    next start, update or removal of the service takes that back, with a warning in
    the log.
  - Users are numbers in it, and the name in a client certificate is left out. What
    a server said cannot look like a message of the service: each line after the
    first begins with a mark, and a long message is cut.
- **What the service has to take back on Windows** is in
  `%ProgramData%\GP Client\state`, a folder that only administrators can change.
  When others could, the service takes back only what is surely its own, and warns
  about the rest. When this folder, that of the log or the one above both belongs to
  another user, or when there is a link in it, the service does not start. Then there
  is no log: Windows has only the error 2 of the service, and `gpservice install`
  says why.
- **`gpservice install` and `gpservice uninstall`** do on Windows what the installer
  of GP Client does by itself. Both need an administrator, and end with 0 only when
  all of it worked. `gpservice.exe` and `wintun.dll` have to be in one folder under
  `C:\Program Files`. This repository does not have that DLL, and no other version
  than 0.14.1 is loaded.
  - `install` makes the service, or updates the one that is there, and starts it.
  - `uninstall` removes it with its adapter, routes, DNS settings and folder. When
    something is still there, run it again.
  - What stays is the driver of Wintun, since other programs can use it, and a
    folder that another user made in the place of that of the service. While another
    program looks at the service, such as the window Services, Windows keeps it,
    stopped, until that lets go of it.
- **For developers:** `cargo run -p gp-testgw --example serve` is a test gateway
  that runs on its own, on this machine only. On Windows
  `cargo run -p gpst --example console` runs a whole tunnel to it, and
  `gpservice --console --pipe NAME` runs the service in a console. Both set nothing
  outside 198.18.0.0/15, unless the last one gets `--real-network`. With
  `cargo build -p gpapi --example card_trial` the owner of a smart card can see
  whether a service can sign with it. No package has these examples. `gpclient`
  builds on Windows with the command `hip` alone.

### Changed

- **The message about a gateway that `native` cannot serve** asks you to report
  it, without the name of the gateway. It named openconnect as the way out.
- **The service never refuses a connection with a proxy for its engine any more,**
  also when the app or `/etc/gpservice/tunnel.conf` still asks for openconnect. It
  runs on `native`, through the proxy. GP Client 2.1.0 itself still refuses an
  identity that has both a proxy and openconnect: choose `native` there.
- **The help of `gpclient connect`** says itself what `--local-hostname` and
  `--force-dpd` do, where it pointed to the options of openconnect, and is
  clearer on `--mtu` and `--no-dtls`. It also says that `--no-xmlpost` has no
  effect: leave that one out.
- **Building from source needs less:** Rust, a C compiler, `make`, `pkg-config` and
  the development package of OpenSSL. There are no submodules any more, so leave
  out `git submodule update`. In an existing checkout `git pull` leaves their
  files behind: remove them with `rm -rf crates/openconnect`. The Nix flake is
  for Linux only now, and `nix build github:techneut92/GlobalProtect-Service`
  works. The README also says how to build `gpservice` on Windows.
- **A release candidate says that it is one:** `gpservice`, `gpclient` and `gpauth`
  of a tag `vX.Y.Z-rc.N` print `X.Y.Z-rc.N`, and the app gets that version too, so
  GP Client from 2.0.0 on sees that the release after it is newer. They said
  `X.Y.Z` before. Your own build from a checkout of such a tag has to be told: use
  `make build PRERELEASE=rc.N`, or set `GP_PRERELEASE=rc.N` without `make`. A build
  with Nix says `X.Y.Z`.
- **The service keeps the rules on who may use the VPN apart from D-Bus,** so
  that Linux and Windows follow the same ones. On Linux nothing changes.
- **Every library is at the newest version that works with the others, and Rust
  1.101 builds the packages** that do not take the Rust of a distribution. Building
  from source still needs Rust 1.95 or newer. On Linux the programs use the OpenSSL
  of the system, as before. On Windows `gpservice` brings its own, version 4.1.
- **The apk is built on Alpine 3.25** and still installs on Alpine 3.24. The
  container image is on Alpine 3.25 too.

### Removed

- **The openconnect tunnel engine.** Every connection runs on `native`. If you never
  chose openconnect, there is nothing to do. If you did, the connection runs on
  `native` as well.
  - **For an identity in GP Client 2.1.0** the journal has a warning about it:
    choose `native` in the connection settings of the identity. GP Client 2.2.0 has
    no such choice any more, and there is nothing to do. The next two entries are
    about the other places.
  - **If `native` cannot serve your gateway,** stay on 1.8.0 for now, which still has
    openconnect, and
    [report it](https://github.com/techneut92/GlobalProtect-Service/issues), without
    the name of the gateway. GP Client 2.2.0 cannot choose openconnect any more, so
    1.8.0 then needs the line `engine = openconnect` in `/etc/gpservice/tunnel.conf`.
- **`engine`, `gateways` and `native` in `/etc/gpservice/tunnel.conf`.** They do
  nothing any more, `native = off` included. The journal has a warning with the
  number of each such line: remove these lines. `rekey` and `proxy` work as
  before.
- **`gpclient connect --engine`,** which only 1.8.0 had. It is an error now, also
  with `native`: leave the option out, in scripts and systemd units too.
- **`gpclient connect` and `gpclient disconnect` on macOS.** They ran on
  openconnect, and `native` does not run there, so no other command takes their
  place. If you built `gpclient` for a Mac, stay on 1.8.0 there.
- **The dependency on the openconnect package.** The packages ask for `iproute`
  (`iproute2` outside Fedora) in its place, for the `ip` command, and your package
  manager installs it. Remove openconnect if nothing else of yours needs it. The
  package of the Ubuntu 26.04 apt repository still depends on openconnect: leave
  it installed there.
- **The dependency on p11-kit,** which came with openconnect or was one of its own.
  If your smart card works only through a module that p11-kit is set up with, keep
  p11-kit installed: it is still the last one to be tried.
- **On Arch, `xdg-utils` came with openconnect** and is an optional dependency now:
  install it if `gpclient` has to open your default browser for the sign-in.

### Fixed

- **On Linux a program no longer hangs when the VPN goes on or off.** One that
  still had a connection open waited for about ten seconds before its network
  worked again, though every new connection worked at once. Now such a
  connection ends at once, and the program can connect again. (#124)
  - When the VPN goes on, this holds for the connections from before it that
    would now go through the VPN. Those that stay outside the VPN go on. Those of
    a container that has a network of its own, and goes out under the address of
    the computer, can still wait.
  - When the VPN goes off, it holds for the connections that went through it, as
    on Windows. It does so for every end of a tunnel, by you, by the gateway or
    by an error, in the service and in `gpclient connect`. While the service
    reconnects the connections stay, and they go on if the VPN comes back with
    the same address. Those of other networks and other VPNs are left alone.
- **A VPN to a gateway far away, with a ping of a second or more.** A disconnect
  now gives the network back at once. It used to wait until the gateway had
  answered the logout: three to four seconds in which nothing worked, and five
  when the gateway did not answer. The logout now goes on beside it, and until it
  is done GP Client says that it disconnects, or after a failure that it connects
  again. ESP, the fast way over UDP, now comes up as well when the check of the
  computer (HIP) takes long. It used to give up before the gateway could answer,
  and then the tunnel stayed on HTTPS until the next reconnect. On a line that
  loses packets a tunnel no longer counts as dead by mistake, near or far. And
  after a failure the service finds a gateway again that needs two seconds to
  answer. This has run in tests only, not with a real gateway far away. (#126)
- **A call to the service while it starts always gets an answer.** gpservice took
  its name on D-Bus just before it listened for calls. A call that came in
  between was lost, and the program that made it waited in vain. This was rare,
  and needs a busy computer.
- **The service could connect for an app that was already gone,** when the app
  was killed while the service still checked its request. Nobody was left to
  answer a question or to disconnect. Such a request now starts nothing.
- **On a machine with several users a disconnect could end the connection of
  another one,** when that one connected at the same moment. The state and the
  counters of that new connection could also be shown to the user who had the
  VPN before.

### Security

- **A program cannot guess the PIN of a smart card that is in use any more.** While
  a connection had the card unlocked, another program of the same user could ask
  the service about one PIN after another until it had the right one, and the card
  did not count them. After three wrong PINs the service now takes none, not even
  the right one, until that connection or sign-in has ended. The connection itself
  goes on.

## [1.8.0] - 2026-12-24

### Added

- **A tunnel engine of its own, `native`,** beside openconnect. `engine` in
  `/etc/gpservice/tunnel.conf` chooses between them. The README describes the
  file under "Tunnel engine". On a real gateway it has carried sessions of up to
  12 hours, with a smart card. Network load balancing (NLB) and a proxy have
  been tried only against a gateway built for tests.
- **`gpclient connect --engine`** chooses the engine for the command line's
  tunnel, on Linux. Without the option `gpclient connect` follows
  `/etc/gpservice/tunnel.conf`, as the service does, or else uses the default.
  If `native` cannot serve a gateway, the command fails and says why.
- **`native` keeps the tunnel's keys as long as ESP works,** and fetches new ones
  only once ESP was lost and the tunnel has run over HTTPS for two minutes. The
  openconnect engine always renews them at the gateway's interval, and at one
  gateway ESP then stopped about six hours after the login. `rekey` in
  `/etc/gpservice/tunnel.conf` has other policies: a gateway that ends the
  session at its interval needs `rekey = gateway`.
- **An identity can choose the engine and when `native` renews the keys,** in a
  GP Client that has these settings. They go before the file, but not before
  its `native = off`. The app can show which engine a connection runs on, and
  why `native` cannot serve a gateway, also one that automatic mode skipped.
- **More smart cards can sign in to the portal and gateway:** those with an
  ECDSA key (P-256, P-384 or P-521) or an Ed25519 key, with a key that asks for
  the PIN at every signature (PIV slot 9c), without RSA-PSS (over TLS 1.2), and
  tokens that need no PIN, also when one is given.
- **The certificates of the issuing CAs are sent along** with that of a smart
  card, from the card and from the system, for a gateway that knows only the
  root.
- **Client certificate files with a key in the older PEM forms**
  (`BEGIN RSA PRIVATE KEY` and `BEGIN EC PRIVATE KEY`) work, encrypted or not,
  and the certificates in the file can be in any order.
- **`gpauth --proxy http://host:port`,** or `socks5://host:port`, asks the portal
  for the sign-in page through a proxy. A user name and password for it go into
  a file that `--proxy-credentials` names. The browser follows its own proxy
  settings.
- **The VPN can go through an HTTP or SOCKS5 proxy,** the sign-in as well as the
  tunnel, on Linux with the `native` engine. Set it in a GP Client that has the
  setting, with `gpclient connect --proxy http://host:port` or
  `socks5://host:port`, or for the whole machine with `proxy` in
  `/etc/gpservice/tunnel.conf`. If the proxy asks for a user name and password,
  they go into the app, into the file that `--proxy-credentials` names, or into
  `/etc/gpservice/proxy-credentials`. With the openconnect engine such a
  connection is refused, with what to change. The README has a section about it.

### Changed

- **The `native` tunnel engine is the default on Linux,** for the service and
  for `gpclient connect`. To go back to openconnect, choose it in the app, or use
  `gpclient connect --engine openconnect`. If the app makes no choice, set
  `engine = openconnect` in `/etc/gpservice/tunnel.conf`, and add the gateway to
  the `gateways` line if the file has one. There is no automatic switch.
- **The private key of a smart card is found by its certificate** when the URI
  gives a label that only the certificate has. With several keys on the card
  the one of the certificate is used, not the first.
- **The repository is now `techneut92/GlobalProtect-Service`.** The packages'
  homepage, the download links and the build instructions use the new name.
  GitHub redirects the old one, and the package is still called
  `globalprotect-openconnect-dw`. The README and the package descriptions
  are updated to match.

### Deprecated

- **The openconnect tunnel engine will be removed soon** on Linux. A connection
  that still runs on it logs a warning that says how to change to `native`, and
  a newer GP Client can show that advice too. If `native` does not work with a
  gateway, please
  [report it](https://github.com/techneut92/GlobalProtect-Service/issues).

### Fixed

- **With several smart cards in the readers, the PIN could go to the wrong
  one,** which locks after a few tries. The `manufacturer`, `model` and `serial`
  in a `pkcs11:` URI now choose the card, as `token` did, and of several that
  fit it is the one that shows the certificate.
- **A smart card that was taken out and put back** between the requests of a HIP
  report no longer makes the rest of the report fail.
- **The sign-in failed in a shell whose `ALL_PROXY` or `HTTPS_PROXY` names a
  SOCKS proxy.** It now goes through that proxy. The tunnel itself does not, as
  with an HTTP proxy in these variables: `gpclient connect --proxy` is for both.
- **`gpclient connect --ignore-tls-errors` could not extend a session** at a
  gateway whose certificate is not trusted. The second request of the extension
  did not know the option.
- **`gpclient connect` ended without an error when the tunnel never came up,**
  so a script or a systemd unit took it for a connection, and the session stayed
  open on the gateway. It now fails with the reason, and logs out. With
  `--cookie-cache` it first signs in anew, as it does when the gateway refuses
  the saved cookie, but not when the fault is on this machine, such as a script
  that cannot start. A tunnel that was up and ends, or that you stop with
  Ctrl-C, is no error, as before.
- **A lock file that `gpclient connect` could not remove** made it end with an
  error, and with `--cookie-cache` sign in again after Ctrl-C. Now it only logs
  a warning, and it leaves the lock file of another `gpclient` alone.
- **A vpnc-script of your own gets the WINS servers** of the gateway, in
  `INTERNAL_IP4_NBNS`, on the `native` engine. With openconnect it gets only
  entries of `0.0.0.0`.
- **An error about a damaged key file could quote a line of the key.** It no
  longer does.
- **After a refused server certificate `gpclient` and `gpauth` printed their
  whole command line,** with the value of `--key-password` and the PIN in a
  `pkcs11:` URI, and also when they suggested `--fix-openssl`. They now print
  only the option to add.

## [1.7.1] - 2026-12-22

### Fixed

- **The tunnel stood still for seconds every hour.** Some gateways take
  around 7 seconds over the first answer on a new connection. The HIP check
  and the renewal of the tunnel's keys waited for that while no traffic went
  through, and with a short dead peer detection interval the tunnel then often
  fell back from ESP to TLS. Both now wait beside the tunnel, over ESP and over
  TLS, and the renewal goes over the connection that is already answering.
- **Nothing came through the tunnel for up to two minutes** when a gateway
  stopped carrying ESP some hours after the login. A stray packet now and then
  was enough to take ESP for a working tunnel. The service now probes the
  gateway when few packets come in, and moves to TLS when most probes go
  unanswered. On a real gateway the tunnel was back after about 15 seconds.
  ESP then came up and failed again after every renewal of the keys, some 40
  seconds each time: the tunnel now stays on TLS until the next login. The log
  tells what came in when ESP failed.
- **One stray ESP packet could cut off the tunnel.** The sequence number of a
  packet counted before the packet was known to come from the gateway, so one
  with a high number made all later ones too old.
- **A reconnect could hang for over two minutes** when the gateway did not
  take the connection. An address now gets 10 seconds, and a request to the
  gateway 30, after which the tunnel tries again.
- **A gateway that was out of reach for a moment could end the session**,
  during a HIP check or as the tunnel fell back from ESP to TLS. The tunnel
  now stays up and checks again after a minute, or reconnects.

## [1.7.0] - 2026-12-11

### Added

- **Tunnel details.** The tunnel now reports its interface, the addresses on
  it, gateway address, MTU, DNS servers, search and split-DNS domains and
  routes, as the vpnc-script applied them when the tunnel came up. A reconnect
  keeps them, because the vpnc-script applies nothing new then. Routes are
  listed in CIDR notation as the vpnc-script gets them: IPv4 networks with
  their host bits cleared, each route once, and none that openconnect
  discards. What a gateway sends beyond 16 KiB, or 256 entries in one list, is
  left out, routes first, and marked as cut. It also reports whether packets
  take ESP or TLS, and tells each time that changes, such as when ESP comes
  back after a reconnect or the tunnel falls back to TLS. Traffic counters are
  sampled on request.
- **ESP with AES-GCM, and load-balanced gateways.** ESP now also comes up with
  a gateway whose IPsec crypto profile allows only AES-GCM, which before kept
  the tunnel on TLS. Its MTU accounts for the GCM padding, so large packets are
  not dropped. Gateways behind GlobalProtect network load balancing (NLB) are
  supported.
- **Why a connection ended.** The tunnel keeps the last error of each
  attempt, without PINs, also when its own setup failed. The errors of the
  logout that follows a lost connection no longer replace the one that ended
  it. A refused gateway certificate is reported with its key hash and the
  reason: untrusted, expired, not yet valid, issued for another host, or
  otherwise invalid.
- **Host ID in the gateway configuration request.** When the host ID the
  sign-in used is passed to the tunnel, the tunnel sends it as `host-id` when
  it asks the gateway for its configuration, so a gateway whose HIP or
  quarantine policy matches on the host ID sees the same one as at the
  sign-in. The HIP script then also gets it, as `--host-id`. Without a host ID
  neither is sent.
- **IPv4 or IPv6 first.** A connection can try the gateway's IPv4 or its IPv6
  addresses first; the other family stays as the fallback.
- **Gateway certificate pin.** A tunnel certificate that fails verification is
  accepted when its public key has the `pin-sha256:` hash of the certificate
  the sign-in verified. Only a whole SHA-256 hash is taken as a pin.
- `scripts/cargo-serial` runs cargo under a per-user lock, so only one build
  runs on the machine at a time.
- **Browser modes and CAS in the prelogin.** The prelogin can ask for the
  embedded or the default browser as the official client does, and a CAS
  sign-in, whose token the browser returns, is accepted. `gpclient` and
  `gpauth` ask for the default browser they open; the backend still sends the
  1.6.1 prelogin.
- **The tunnel trusts the gateway certificate of the sign-in.** `gpclient
  connect` gives the tunnel the `pin-sha256:` hash of the certificate its
  gateway login was made over, and the host ID that login sent.
- **More security products in the Linux HIP report.** Besides Microsoft
  Defender, the report now lists ClamAV, UFW, SentinelOne and Bitdefender
  when they are installed. They are read without sudo, from root-owned tools
  in the system directories, and a tool that does not answer within 5 seconds
  is left out. The report names the computer's realm or DNS domain instead of
  `.internal`. `gpclient hip --host-id` repeats the host ID the sign-in sent.
- `gpapi` builds a client identity from certificate and key bytes, and gives
  the backend the prelogin's browser policy and SAML binding, the gateway
  session with its connection type and certificate, the gateway login context
  and a gateway logout.
- **Protocol 6 for GP Client 2.0.** The backend now also serves
  `io.github.techneut92.GPService2`, on the same object as `GPService1`. Both
  share one connection attempt and one authorisation check, so GP Client 1.6.1
  keeps working unchanged next to it. Protocol 6 names each prompt, so a late
  or repeated answer is refused instead of answering the next prompt; only the
  client that started a connection answers its prompts; each error has its own
  name under `io.github.techneut92.GPService2.Error`; a disconnect from another
  client is reported as one; and the state, the tunnel's traffic counters and
  the vpnc-scripts a request may name can be read without a password prompt.
  As with protocol 5, the backend serves one user at a time: state changes go
  only to the programs of the user whose connection it is, and other users,
  except root, read no connection and no traffic counters. Reading the state,
  the counters or the vpnc-scripts is not an authorised call, so it does not
  keep the backend running.
  The protocol comes from the gp-protocol crate, version 1.7.0 on crates.io.
- **The backend signs in for protocol 6.** A protocol 6 `ConnectAuth` signs
  in to the portal and its gateways in the backend, with the gateway mode
  of the request: ask, automatic or a fixed gateway. A gateway is signed in
  to with the portal's cookie when the portal gave one. When it gave none, or
  the gateway refuses it, the backend asks for that gateway's own sign-in,
  whose prompt the client reads with `PromptDetails`, and asks again after a
  wrong password. In automatic mode the portal's gateways are tried in order:
  a gateway that cannot be reached, or whose sign-in fails for another reason
  than a refused cookie, is skipped, and when a tunnel fails before it comes
  up the next gateway is tried. The connection lists the gateways it skipped
  and why; when no gateway is left, the failure names each one and why it
  failed. The portal's and the gateway's MFA codes are asked for, and a code
  the server then refuses fails as such. A gateway session that is not a
  tunnel is logged out and refused.
- **Saved sign-ins.** With "remember sign-in", the portal cookies of a sign-in
  can be taken once with `TakeIssuedSignIn`, when a gateway accepted them. A
  saved sign-in logs in to its gateway directly, without the portal: the
  fixed gateway, or the last one. When that gateway refuses its cookie, or
  it holds none a gateway can take, the sign-in fails as
  `savedSignInRejected`; any other failure, such as a refused MFA code, is
  reported as it is.
  When it cannot be reached, a fixed gateway fails as a network error and the
  sign-in stays saved; in ask or automatic mode the portal is asked once for
  its other gateways.
- **Session extension.** Where the portal allows it, the session can be
  extended on the gateway, on request or automatically, and its new end is
  shown. When the gateway sends no warning before the session ends, the
  backend warns 10 minutes before. A connection made directly to a gateway,
  or with a saved sign-in, cannot be extended, because neither asks the
  portal whether it allows extension. The extension repeats the gateway
  login with `extend-lifetime`; it does not send the gateway the
  `agentmessage.esp` notice that `gpclient` sends after an extension.
- **Client certificates as data.** A protocol 6 sign-in or probe takes the
  certificate and key as bytes, which reach openconnect in sealed memory and
  never as a file. A smart-card URI may name only the token and the object;
  the PIN has its own field.
- **Protocol 6 `Probe`** reports what the server asks for, with the SAML
  binding and whether the system browser may be used, or a typed error.
- **The connection state carries the tunnel details.** Protocol 6 shows in
  `connected` and `reconnecting` the tunnel details openconnect reports and
  whether packets take ESP or TLS. They are sent again when packets switch
  between ESP and TLS and when the tunnel was rebuilt after a drop, and only
  when they changed; openconnect's own reconnect keeps the details of the
  tunnel's setup. The traffic counters come from openconnect, with their age.
- **`SHA256SUMS` on every release.** Each GitHub release carries a
  `SHA256SUMS` file with the SHA-256 checksum of every package and tarball on
  it, so a download can be checked with `sha256sum --check --ignore-missing
  SHA256SUMS`.
- CI builds and tests every push to a feature branch, also with `cargo fmt`,
  `clippy` and the workspace tests, which start a D-Bus daemon of their own.
  The rpm and deb install tests check the installed `gpservice` on such a
  bus: its version as GP Client 1.6.1 reads it, `--protocol`, both D-Bus
  interfaces and `--stop-idle`. Nothing is published from these runs. The
  Nix build also runs on feature branches and when `Cargo.toml` or
  `Cargo.lock` change. Every CI job gets a read-only token, and its checkout
  keeps no credentials; only the job that creates a GitHub release, on a tag
  or a manual run, may write.
- **Release candidate packages.** A `vX.Y.Z-rc.N` tag builds packages whose
  version sorts below the release they lead to and above the one before:
  rpm and deb `1.7.0~rc.1`, Arch `1.7.0rc1` and apk `1.7.0_rc1`. The
  tarballs and the binary package are named `1.7.0-rc.1`; `gpservice
  --version` prints the release version and the commit. A tag that is not
  `vX.Y.Z` or `vX.Y.Z-rc.N` of the version in `Cargo.toml` fails the
  build. `make` takes a release candidate from `PRERELEASE=rc.N` or a
  `PRERELEASE` file.
- **Release candidates are GitHub prereleases.** A `vX.Y.Z-rc.N` tag
  publishes a GitHub prerelease, never marked as the latest release, with
  the packages, `SHA256SUMS` and the notes under `[Unreleased]` in this
  changelog. A tilde in a package's file name becomes a dot, as on GitHub.
  COPR, OBS, the PPA, the AUR and Docker Hub take final releases only.

### Changed

- **openconnect is built from the GlobalProtect branch of yuezk/openconnect.**
  The tunnel uses commit `d5094312` of that branch, the base the upstream
  project uses plus its AES-GCM MTU fix, instead of openconnect's own master
  branch. The local patches that this branch already carries are gone; the
  security fixes of 1.6.1 for the HIP and CSD wrapper are kept.
- **The gateway configuration request now matches the official client.**
  Every connection now sends `clientgpversion`, with the same value as
  `app-version`, which 1.6.1 never sent. ESP is offered as AES-256-GCM,
  AES-128-GCM or AES-128-CBC with SHA-1, where 1.6.1 offered AES-128-CBC or
  AES-256-CBC with SHA-1, MD5 or SHA-256. A gateway whose IPsec crypto profile
  allows neither AES-GCM nor AES-128-CBC with SHA-1 may now keep the tunnel on
  TLS where 1.6.1 used ESP.
- **Connect failures keep openconnect's reason.** When the tunnel cannot be set
  up, the error code openconnect gave is passed on instead of a generic
  failure, so a cookie the gateway no longer accepts can be told apart from an
  unreachable gateway. A disconnect is reported as a disconnect whatever code
  it ended the attempt with, and a pause during the setup is never taken for
  one.
- **openconnect is always built with GnuTLS and its own JSON parser.** The build
  fails instead of falling back to OpenSSL or linking a system json-parser.
- The backend builds on gp-protocol 1.7.0 and speaks to GP Client 1.6.1
  through its frozen protocol 5 types. A test runs a whole portal connect as
  GP Client 1.6.1 does and checks that the client shows the same states as
  with backend 1.6.1. The protocol 5 changes are listed below.
- `gpapi` now owns its gateway, client OS and session types (`Gateway`,
  `PriorityRule`, `ClientOs`, `SessionInfo`, `SessionWarning` and
  `format_duration_secs`) instead of re-exporting them from gp-protocol, and no
  longer depends on gp-protocol.
- **TLS errors say what went wrong.** When the TLS connection to a portal or
  gateway fails, the error now says whether the server's certificate has
  expired, is not valid yet, was issued by an untrusted authority or for
  another host, whether the server requires a client certificate or did not
  accept the configured one, or whether no secure connection could be agreed
  on. `gpclient` and `gpauth` suggest `--ignore-tls-errors` only when the
  server's certificate was refused. GP Client 1.6.1 now also shows its client
  certificate hint when the server's TLS alert says a certificate is
  required.
- **Building needs Rust 1.95.** Building from source now needs Rust 1.95 or
  newer instead of 1.89, as the newest releases of the backend's dependencies
  require it: sysinfo 0.40 and specta 2.0.0-rc.29 need 1.95.
- **Sign-ins send what the official client sends.** Every gateway login now
  also sends `serialno`, `preferred-ip` and `preferred-ipv6`. Gateway logins
  and the portal configuration request now send the portal cookies with
  `empty` for one the portal did not give, `SAMLPASS` as the password after a
  SAML sign-in on Linux, the `portal-userauthcookie` a SAML sign-in returned,
  and always `token`. When `gpclient connect` takes a gateway from the portal,
  the login also names that gateway and how it was chosen (`host`, `gw`,
  `gateway-name`, `internal`, `selection-type`, `connect-method`,
  `client-ip`), sends the gateway's IPv4 address as `server`, and forwards the
  password of a password sign-in.
- **`gpclient` reports the client version of the OS it emulates.** Unless
  `--client-version` or the portal names a version, `gpclient` reports
  GlobalProtect 6.3.3-619 for Linux, 6.3.3-650 for Windows and 6.3.3-915 for
  macOS, as upstream does, instead of 6.3.0-33 for every OS: in its user
  agent, in the tunnel's configuration request and in the HIP report. The
  `common` crate has a constant per OS in place of `GP_CLIENT_VERSION`.
- **SAML answers are checked.** A prelogin that asks for a SAML binding other
  than REDIRECT or POST is refused, with the binding named. A sign-in whose
  SAML status is not 1 fails as refused by the identity provider, with that
  status, instead of as missing sign-in data.
- **The cookie cache of `gpclient connect` is opt-in and bound to the
  computer.** The portal cookie is kept only with `--cookie-cache[=PATH]` or
  `--cookie-file PATH`; 1.6.1 kept it unless `--no-cookie-cache` was given,
  which is still accepted. The cache records the host ID and the user, is
  used only with the same host ID and, with `--user`, the same user, and is
  written only after a gateway accepted the cookie and offered a tunnel. A
  network error keeps it; a password is never written. A cache written by
  1.6.1 is not used. The cache's directory must belong to the user running
  `gpclient` or to root and be writable only by its owner; any other is
  refused and left as it is. A missing one is created private.
- **A gateway that offers no tunnel is recognised.** When a gateway login
  returns a session that is not a tunnel, `gpclient` logs that session out
  and says so instead of starting openconnect with it. A login answer that
  is not a usable session, such as one without a user or connection type, is
  reported as invalid, and a session it issued is logged out. When the
  program that asked for a gateway login stops waiting after the request went
  out, the login is still read to the end and a session it issued is logged
  out.
- `gpservice --version` names the commit, as `gpservice 1.7.0 (abcdef123)`,
  and `gpservice --protocol` prints `5 6`.
- `gpservice --stop-idle` exits with 0 when no backend is left running, 3 when
  the running one has a connection and was left alone, and 1 on any other
  error. Before, it always exited with 0.
- **Protocol 5 changes.** `ConnectAuth` refuses a certificate-only sign-in
  (`CertOnly`), which no released GP Client sends. It also refuses a client
  certificate or key file larger than 64 KiB, where 1.6.1 took up to 1 MiB;
  the error names the file and the limit, and GP Client 1.6.1 shows it.
  `SelectGateway` with a gateway that was not offered is refused and the
  gateway list stays, where 1.6.1 ended the sign-in. During a connect the
  state passes through `connecting` after each answered prompt, and
  `connecting` no longer lists the portal's gateways. A disconnect during the
  sign-in now passes through `disconnecting` as well. A `Connect` or
  `ConnectAuth` sent while the previous connection is still being torn down
  is answered once the teardown has ended, and the new connection starts then.
- **The official client version by default.** A backend sign-in that names
  no client version reports the version of the official client of its OS,
  as `gpclient` does, for GP Client 1.6.1 too.
- **Protocol 5 sign-ins use the same sign-in as protocol 6.** GP Client
  1.6.1 sees the same states as before; a gateway that refuses the portal's
  cookie still ends its sign-in, as protocol 5 has no prompt for the
  gateway's own sign-in. The gateway login now sends what the official
  client sends: it names the gateway and reports the choice as automatic
  (`selection-type=auto`), also for a gateway picked from the list, sends
  the gateway's IPv4 address as `server`, and carries the password of a
  password sign-in to the portal, for a gateway that asks for it again. A
  smart-card error in the portal's prelogin now ends the sign-in, where
  1.6.1 went on without the portal's region.
- **A dropped tunnel is rebuilt with backoff for up to 10 minutes.** When a
  tunnel that was up loses the gateway, openconnect first reconnects in place
  for the connection's reconnect timeout, 300 seconds unless the connection
  sets another, and the state stays `connected` meanwhile, as in 1.6.1. When
  that fails, the backend rebuilds the tunnel after a random wait of up to 2
  seconds, doubling up to a minute, for 10 more minutes, where 1.6.1 gave up
  after 10 quick tries. Before each try it checks that the gateway answers
  on the port of its address, where 1.6.1 always tried port 443. Protocol 6
  shows each try and when the backend gives up. A tunnel that never came up
  is not tried again: the connection fails with openconnect's reason.
- **A session the gateway ended is not tried again.** When the gateway no
  longer accepts the session, the connection ends at once, where 1.6.1 tried
  10 more times. A removed smart card also ends it during the waits between
  tries.
- **The tunnel takes the gateway certificate and the host ID of the
  sign-in.** After the backend's own sign-in, also one GP Client 1.6.1 asked
  for with `ConnectAuth`, the tunnel accepts the gateway certificate that
  sign-in's gateway login verified, by its `pin-sha256:` hash, and sends the
  host ID, OS version and client version that sign-in used. A `Connect` with
  a cookie from a sign-in elsewhere sends no host ID. A protocol 6
  connection tries the gateway's IPv4 or IPv6 address first, as its request
  asks.
- **After a resume the route to the gateway openconnect used is kept.** The
  backend pins the route to the address the tunnel connected to, where 1.6.1
  used the first address of the gateway's name.
- **A new tunnel waits for the previous one.** openconnect starts only once
  the previous tunnel has ended, so two never share the tunnel device, its
  routes or its DNS settings. When the previous tunnel takes longer than 10
  seconds, the new connection fails.
- **Every package stops an idle backend after an install or upgrade.** The
  backend still exits after a minute without use, and D-Bus starts the
  installed version on the next call. Now the rpm also stops an idle backend
  right after an install or upgrade, in `%posttrans`, so a `dnf` upgrade takes
  effect at the next connection without `sudo gpservice --stop-idle` or a
  reboot. The Arch and Alpine packages now also do this after a first
  install, such as a switch from another package of this backend. A backend
  with a VPN connection up keeps running and the install still succeeds; once
  the connection ends, the backend exits within a minute and the next
  connection starts the new version. On rpm-ostree there is no system bus
  while the new deployment is put together, so there the reboot into it
  starts the new version.
- **The AUR packages are `globalprotect-openconnect-dw` and
  `globalprotect-openconnect-dw-git`.** The first builds the release tag, the
  second the newest commit on `main`; they replace this repository's
  `globalprotect-openconnect-git` PKGBUILD. Both provide `gpclient`,
  `gpservice` and `gpauth`, conflict with upstream's
  `globalprotect-openconnect` and with each other, and build with Arch's
  compiler flags, without LTO and stripping, which the bundled C libraries
  need. Their install script only stops an idle backend.
- **The Nix package's `gpclient.desktop` no longer claims
  `globalprotectcallback:` links.** GP Client registers that scheme for
  itself when it opens a browser sign-in. For `gpclient connect --browser`,
  make `gpclient` the handler with `xdg-mime default gpclient.desktop
  x-scheme-handler/globalprotectcallback`, or use `--browser remote` and paste
  the link into the terminal. The other packages do not install
  `gpclient.desktop`.
- `make rpm` and `make srpm` build in `.build/rpmbuild` instead of
  `~/rpmbuild`, which they deleted first, and the rpm's `BuildRequires` names
  the Rust version the build needs.
- **The release packages are built with Rust 1.95 or newer.** The rpm is now
  built on Fedora 44 with Fedora's Rust and needs glibc 2.42 or newer, as in
  Fedora 43 and newer; on Enterprise Linux 10, whose glibc is older, install
  the COPR build. The apk is built on Alpine 3.24 and installs on Alpine 3.24
  and newer. The deb, Arch and binary packages are built on the same distros
  as before, with the Rust of `rust-toolchain.toml`. The rpm's
  `BuildRequires` and the deb's `Build-Depends` take the Rust version from
  the workspace's `rust-version`; a `RUST_VERSION` variable in the
  environment no longer lowers it.
- **The packages name their licences as SPDX identifiers:** `GPL-3.0-only`
  for the backend, `MIT` for gpapi and libxml2, `LGPL-2.1-only` for
  OpenConnect and `GPL-2.0-or-later` for the vpnc-script, instead of `GPL3`
  or `GPL-3.0`.
- The GitHub release notes and the Debian changelog of the OBS package are
  taken from a version's section of this changelog under a `## [1.7.0] -
  <date>` header as well as under the older `## 1.6.1 - <date>`.

### Removed

- `gpapi::service`, which re-exported the wire types and held the unused
  `LaunchGuiRequest` and `UpdateGuiRequest`.
- **`gpclient disconnect` no longer signals the backend.** It looked for a
  backend lock file that is never written; it now stops only a running
  `gpclient connect`. `gpapi::utils::lock_file` and the
  `GP_SERVICE_LOCK_FILE` constant are gone with it.
- **`gpclient connect --hidpi`, `--clean` and `--default-browser`.** They
  belonged to a sign-in window `gpauth` no longer has, and `gpauth` refused
  them, so a sign-in with any of them failed. `--browser default` replaces
  `--default-browser`. The `webview-auth` feature of `gpclient` and `gpapi`
  is gone with them, so a build with default features also refuses a portal
  that does not allow sign-in in the system browser, as packaged builds did.
- **The NetworkManager pre-down hook.** Packages no longer ship
  `gpclient.down`, and `make install` removes a leftover copy. It ran
  `gpclient disconnect --wait 3` before any network interface went down, also
  one the VPN did not use: each one went down 3 seconds late, and a running
  `gpclient connect` was stopped. Connections of the backend were never
  affected.
- The Nix package no longer depends on WebKitGTK, GTK 3, libsoup or
  libappindicator, which nothing in it uses.
- The `webview-auth` feature of the `auth` crate and the `tauri` feature of
  `gpapi`, which nothing builds any more, and with them Tauri, WebKitGTK and
  GTK in `Cargo.lock`. The DevContainer no longer installs the WebKitGTK,
  appindicator, librsvg and libxdo packages.

### Fixed

- **`gpclient connect` no longer makes the directory of its cookie cache
  private.** With a cache path such as `--cookie-file /tmp/cookie.json`,
  1.6.1 run as root changed that directory to mode 0700, so `/tmp` was closed
  to every other user. An existing directory is now left as it is.
- **ESP leaves by the same network as the TLS connection.** With more than one
  uplink, such as Wi-Fi and Ethernet, ESP packets were sometimes sent from
  another address than the HTTPS connection, the gateway dropped them and the
  tunnel fell back to TLS. They are now sent from the HTTPS connection's
  address, unless that address is gone.
- **A disconnect during a reconnect is no longer lost.** A disconnect that
  arrives before the tunnel's command channel exists now ends the attempt as
  it starts, and every later attempt of that connection. Disconnect, pause
  and statistics requests reach only the connection they are meant for. A
  repeated disconnect, or a pause after a disconnect such as on a resume
  from sleep, no longer cuts short the logout of the first.
- **The logout no longer waits for a gateway that does not answer.** It is
  given up after 5 seconds, both on a disconnect and when a lost connection
  ends the session. Before, the tunnel and its routes stayed up for up to
  about 2 minutes, until the network gave up.
- **A disconnect or pause no longer waits for a TLS handshake.** When a
  gateway, or a middlebox in front of it, took the connection but never
  answered the TLS handshake, a disconnect or a resume from sleep took effect
  only after 40 seconds, also while the tunnel reconnected with its routes
  up. Both now take effect at once. Such a handshake is still given up after
  40 seconds, or when the 5 seconds of the logout run out.
- **A failed TLS renegotiation no longer closes a file of the backend.** When
  a gateway asked for a TLS renegotiation and then refused it or stopped
  answering, the tunnel closed the connection's socket twice. The second
  close could hit a file that another part of the backend had opened in
  between.
- **A connect that fails early no longer closes a file of the backend.** A
  connect that failed before openconnect's command pipe existed, such as one
  whose HIP wrapper could not be set up, closed the backend's standard input,
  a descriptor that another connection could be using by then.
- **A HIP wrapper that cannot start no longer risks a hung tunnel.** When the
  wrapper failed to start, its forked process logged the error through the
  backend's logger and could wait forever for a lock that another thread held
  at that moment. The connection then hung with it, and a disconnect could not
  end it. That process now writes to its own error output.
- **Smart-card errors say what went wrong.** A smart-card sign-in that fails
  now says whether the PIN was incorrect, locked or rejected, whether the card
  was removed, or whether it could not be read, instead of a generic login
  failure. `gpclient` and the backend no longer try a PIN the card refused a
  second time in the same connect; cards lock after a few wrong PINs. The
  error for a missing PIN names `gpclient`'s `--key-password` option. When no
  smart-card module could be loaded, the next sign-in tries again, so a
  module installed after the backend started works without restarting it.
  The module stays loaded while the backend runs, as the tunnel uses it too.
- **HIP reports during a `gpclient connect` session.** `gpclient hip`, which
  the HIP wrapper runs while the tunnel is up, no longer refuses to start
  because `gpclient connect` is running.
- **A disconnect during the sign-in ends it.** A disconnect during the
  prelogin, the portal configuration, an MFA prompt, the gateway choice or the
  gateway login now ends the connection within a second, on both protocols.
  A gateway session issued after the disconnect, or for a tunnel that failed
  before it came up, is logged out.
- **The vpnc-script removes every route to the gateway.** A connection adds a
  host route to the gateway through each route that matches its address, such
  as over both Wi-Fi and Ethernet, but the disconnect removed only one of
  them; the others stayed until the network changed. It now removes them all,
  as upstream does.
- **The packages carry the licence texts.** The rpm, Arch, AUR, apk and
  binary packages install the licences of the backend, gpapi, OpenConnect and
  libxml2 in `/usr/share/licenses/<package>`, and the deb names them in its
  `copyright` file. Before, those packages shipped none of them, although
  the MIT licences of gpapi and libxml2 ask for their notice with every copy.
- **A release made again keeps its tag.** When the release job ran again for
  a tag, it deleted the tag with the old release, and the new release
  created it again on the newest commit of `main`, so the tag could name
  another commit than the one built. The tag now stays, and a release is
  only made for a tag that exists.
- **The APKBUILD build-depends on `linux-headers`,** which OpenConnect needs.
  It built only where they were installed already.

### Security

- **libxml2 2.15.4.** Where libxml2 is linked into the backend, in the
  packages on the GitHub release page and the Alpine package, it is now
  2.15.4 instead of 2.9.9 from 2019, with the security fixes of every release
  in between.
- **Dependencies with published advisories are updated.** Every Rust
  dependency is on its newest release, which fixes the advisories that
  affected 1.6.1 in rustls and rustls-webpki (TLS), h2, serde_json, url,
  webbrowser and cryptoki (smart cards).
- **Sign-in secrets are masked in the logs.** Portal and gateway answers are
  logged with every cookie, token, password, key, SAML message and user name
  replaced and the queries of URLs masked; an answer that is not one XML
  document is left out. `gpclient`, `gpauth` and the backend mask the values
  of `authcookie`, `portal-userauthcookie`, `portal-prelogonuserauthcookie`,
  `prelogin-cookie`, `token`, `user` and `passwd` in every log line, also in
  openconnect's dump of the gateway configuration, and `gpclient` and `gpauth`
  mask a smart-card PIN too. SAML sign-in data is logged by length only.
- **Error details are masked as the logs are.** The error details the
  backend sends now mask user names as well, with the same rule as its logs.
  The logs now also mask `password`, `inputStr`, a smart-card PIN and quoted
  values.
- **`GpParams` prints no secrets.** Its debug output showed the key password,
  the MFA answer and a PIN in the certificate URI; it now shows only whether
  the password and the MFA answer are set, and masks the PIN.

## 1.6.1 - 2026-12-04

### Security

- **Custom scripts must come from a system directory.** A custom vpnc-script or
  HIP/CSD wrapper must now be an executable that only root can modify (the file
  and every directory above it), inside `/etc/vpnc`, `/usr/share/vpnc-scripts`,
  `/usr/libexec/vpnc-scripts`, `/etc/gpservice/scripts` or
  `/usr/libexec/gpclient`. The path is looked up with your own rights. Any
  other path fails the connect with an error that names these directories and
  repeats only the path you gave. Spaces around the path are ignored. Leaving
  the field empty keeps the default script.
- **The HIP/CSD wrapper runs as you.** The backend runs it with the user ID and
  primary group of the program that asked for the connection, not as root and
  without root's group. It keeps only the output its report is read from: its
  input and error output go to `/dev/null`, and none of the backend's other
  open files or connections stay open. A custom wrapper that needs a log must
  write its own file, as the bundled one does in `/run/user/<your uid>/`.
- **The HIP report wrapper gets no session secrets.** The `--cookie` value it
  is given holds only the portal, user, domain, computer and preferred
  addresses, without `authcookie` or `persistent-cookie`. Wrappers that read
  the user, domain or computer from it, such as the bundled one and
  openconnect's `hipreport.sh`, keep working.
- **Certificate and key files are read with your own rights.** A client
  certificate or key file must be a regular file of at most 1 MiB that you can
  read yourself; symbolic links, special files and paths through `/proc`
  descriptor links are refused. The backend reads the file once, with your
  rights, and from then on uses only that copy. Reading one of these files, or
  looking up a custom script, gives up after 10 seconds (for example on a
  stalled network mount). Errors repeat only the path you gave, never a PIN.
  A `pkcs11:` URI may only name a token and an object (the
  RFC 7512 attributes for those), with `pin-value` as the only attribute after
  `?`. Any other attribute, such as one that names a module or a PIN source, is
  refused, so only the PKCS#11 modules registered on the system are loaded.
- **Probing a server needs the same authorisation as connecting** (the
  `io.github.techneut92.gpservice.manage` polkit action), and gets the same
  certificate and key checks. A probe that has not finished after 30 seconds
  gives up and stops; only one stuck on a smart card or reader that stops
  responding keeps running until the card answers. At most four probes run
  at once; while four are still running, another one fails with an error.
- **The backend serves one user at a time.** Reading the status needs the same
  authorisation as connecting. The status of a connection goes only to the
  authorised programs of the user who started it, whether they read it or
  receive its changes; other local users, except root, see no connection. So
  their programs no longer see the portal, gateways, session details or
  prompts. While one user's connection is up or starting, another user cannot
  connect, probe a server, disconnect it or answer its MFA or gateway
  prompts; root can still disconnect it. While one user's probe runs,
  including one that gave up but is still stuck on a smart card, another user
  cannot connect or probe either. Such a request fails with an error and
  leaves the connection and its status updates alone. A disconnect also ends
  a sign-in that is still in progress, so a portal or gateway that stops
  answering does not keep the backend busy once you disconnect.
- **A smart card unlocked for one user stays locked for others.** When the
  backend finds a smart card or other PKCS#11 token already unlocked, it uses
  it only for the user who unlocked it, with the same PIN; anyone else gets an
  error. A connect that fails now also closes its session on the token.
- **PINs are masked in full in the log.** A PIN in a `pkcs11:` URI is masked up
  to the next `&` or space, so a PIN that contains `;`, `?`, quotes or brackets
  no longer shows in part.
- **The tunnel verifies the gateway's TLS certificate.** A certificate that fails
  verification is now refused, unless the identity has "ignore TLS errors"
  enabled; the backend then logs a warning with the reason. When this happens
  before the tunnel is up, the connect stops with a warning in the log instead
  of retrying. During a session a refused certificate is retried like any
  other dropped connection, for example behind a captive portal. The tunnel
  checks against the system CA store, including its list of distrusted
  certificates. Add a private CA to that store with `update-ca-trust` (Fedora,
  Arch) or `update-ca-certificates` (Debian, Ubuntu, Alpine): a CA that is only
  linked into OpenSSL's certificate directory lets the sign-in succeed, but the
  tunnel then refuses the gateway and the app only shows that the connection
  ended. `gpclient --ignore-tls-errors` now covers the tunnel too, and without
  it `gpclient` exits with an error that suggests the option.
- **The passwordless pkexec rule for gpservice is gone.** Nothing has used it
  since the backend became D-Bus-only. Packages no longer ship
  `49-gpservice.rules`, and `make install` removes a leftover copy.
- **The NetworkManager resume hook is gone.** `gpclient-nm-hook` has had
  nothing to do since the backend stopped handling the resume signal. Packages
  no longer ship it, and `make install` removes a leftover copy.
- **Upgrades take effect without a reboot.** Installing this version with the
  deb, Arch or Alpine package, or with `make install`, stops a running backend,
  of any earlier version, that has no VPN connection up, so the next
  connection uses the new version. With a connection up, the old version keeps
  running; the package prints a notice. Disconnect, then run
  `sudo gpservice --stop-idle`, or reboot. The rpm package runs no install
  scripts, so it still layers on rpm-ostree: after a `dnf` upgrade, run
  `sudo gpservice --stop-idle` or reboot. From this version on, an upgrade
  also leaves a backend alone while it signs in.

### Changed

- The backend stops after a minute without a VPN connection, a connected client
  or an authorised call, and D-Bus starts it again on the next call. Later
  upgrades take effect that way too. Calls that are not authorised do not keep
  it running. An authorisation prompt that is still open, such as an admin
  password dialog, keeps it running for up to five more minutes.
- The backend and `gpclient` give up on a portal or gateway that has not
  accepted the connection after 30 seconds, or not answered a request in full
  after two minutes, instead of waiting for good.
- The HIP report log moved from `/tmp/gpclient-hipreport.log` to
  `/run/user/<your uid>/gpclient-hipreport.log`. Without that directory the
  report runs without a log.

### Fixed

- A failed sign-in while a VPN connection is up no longer shows that connection
  as disconnected, and a second connect while one is still running or shutting
  down is ignored instead of starting another tunnel. The ignored connect
  reports the current state, so the app stops waiting, and a sign-in that fails
  while a connection is still shutting down shows as disconnected.
- A connect or probe with a control character in one of its text fields, such
  as the user agent, a password or a `pkcs11:` URI, fails with an error that
  names the field, and so does a gateway choice with one. The service log
  shows a rejected request on one line, with control characters escaped.

No GUI update is needed: the wire protocol is unchanged.

## 1.6.0 - 2026-08-09

- **A smart card pulled mid-session now says so.** If your smart card / YubiKey
  is removed while the tunnel is up, the session can't be maintained (the portal
  logs it out at the next hourly HIP recheck). The backend now detects that the
  token is gone, stops immediately instead of silently retrying ten times, and
  reports the reason so the GUI can tell you "Smart card not found — re-insert
  your card and reconnect" rather than dropping quietly to idle (GPS-2). Needs a
  matching GUI (wire-protocol v5).

- **Security: the smart-card PIN can no longer end up in the logs.** A
  `pkcs11:` URI can carry the PIN as `pin-value=…`; the certificate URI is
  logged verbatim on every connect (e.g. openconnect's "Using client
  certificate '…'"), so a PIN supplied that way was written to the system
  journal in plaintext — no debug flag needed, and reconnects multiplied the
  copies. The PIN is now redacted at every logging boundary and in error
  messages, and the "PIN required" hint recommends `--cert-pin` / the GUI PIN
  field instead of `pin-value=`. **If you ever supplied a PIN via `pin-value=`
  on an earlier build, rotate that PIN and purge the journal window that
  contains it** (e.g. `journalctl --vacuum-time=…`).
- **Tunnel log lines with `%` in them are no longer garbled.** openconnect's
  progress messages were run through the formatter a second time, so any `%`
  in the message itself — a `pkcs11:` URI's `id=%03`, percent-encoded URLs,
  server-supplied text — was misparsed as a conversion specifier. Messages are
  now handed to the logger already-formatted (ported from upstream 2.6.5,
  yuezk/GlobalProtect-openconnect `6f860d3`).

## 1.5.1 - 2026-07-20

- **Portal-mode smart-card connect no longer fails on the second sign-in.**
  Connecting to an identity configured for *portal mode* with a PKCS#11 smart
  card could silently return to idle with no error — a retry usually worked, so
  it read as flakiness. Portal mode signs in twice (prelogin, then the
  portal-config fetch); because the token's login is shared process-wide, the
  second sign-in hit `CKR_USER_ALREADY_LOGGED_IN` and the connect was abandoned.
  That state is now treated as already-authenticated, so portal-mode connects go
  through on the first try. (Gateway mode signs in once and was never affected.)
- **Picking a gateway now actually starts the tunnel.** When the portal offers
  several gateways, choosing one and pressing Continue previously did nothing —
  the connect was dropped after the pick and the picker just stayed up. (The
  tunnel-start guard rejected the mid-auth picker state; it now accepts it.)

Verified end-to-end against a live GlobalProtect portal using a PKCS#11 smart
card (portal login, gateway login and tunnel).

## 1.5.0 - 2026-07-19

- **gpservice now advertises its wire-protocol range.** `gpservice --protocol`
  prints the `PROTOCOL_MIN PROTOCOL_MAX` this build speaks (e.g. `2 4`) and
  exits, without activating the service. This lets a GUI detect a backend that's
  *too new* for it — one speaking a protocol the GUI can't — and show an
  "Update GP Client" screen instead of failing to connect (GPC-42 / GPS-18).
  Older backends lack the flag, which a GUI reads as "compatible".
- **Smart-card prelogin now recovers if the reader was busy at startup.** The
  PKCS#11 module scans readers once, at `C_Initialize`, and gpservice caches
  that context for its whole lifetime. If the card was momentarily contended the
  first time gpservice touched it (GNOME's gsd-smartcard, another pcscd client,
  or the card still settling), the module came up seeing no token and every
  later connect failed with "no PKCS#11 token matching …" until the service was
  restarted — even though the card was plainly present. gpservice now detects an
  empty first enumeration on a context it owns and re-runs
  `C_Finalize`+`C_Initialize` once to re-scan readers, so it self-heals instead
  of staying stuck (GPS-15).
- **Disconnect during an auto-reconnect can no longer be lost.** If you hit
  Disconnect in the brief window while the tunnel was being re-established, the
  cancel could miss the session (the openconnect command pipe is a process
  global that's momentarily stale mid-rebuild), and the tunnel would come back
  up. The connection now re-checks for a pending disconnect the instant a
  session becomes live and cancels it on the current pipe, so the request always
  takes effect (GPS-7).
- **Disconnect can no longer hang the service.** A logout against an
  already-dead gateway session could block openconnect's teardown forever;
  because the shutdown path waits on disconnect, systemd would time out stopping
  the service and kill it with SIGABRT. The teardown wait is now bounded (5s):
  on timeout the state is forced to Disconnected and the hung mainloop is reaped
  on process exit (GPS-3).
- **Removed the in-repo `gpgui` GUI.** The bundled Tauri GUI (`apps/gpgui`) and
  its `-gui` package (and the webkit2gtk dependency it pulled in) are gone. The
  graphical client is now the standalone **GP Client** app
  (<https://github.com/techneut92/gp-client>, shipped as a Flatpak); this repo
  is the backend only — `gpservice`, the `gpclient` CLI, and the `gpauth` SAML
  helper. The backend is now fully webkit-free.
- **Portal mode (experimental).** The auth handoff can now run the portal flow,
  not just direct-gateway: when the connect/probe request sets `as_gateway =
  false` (protocol v5 / gp-protocol 1.3), the backend runs the portal prelogin,
  retrieves the gateway list, picks the region-preferred gateway, and logs into
  it with the portal cookie — reusing the same gpapi code the `gpclient` CLI
  uses. Direct-gateway remains the default and is unchanged. Interactive
  MFA/token challenges are answered in *both* flows: a challenged portal
  getconfig is detected the same way as a challenged gateway login (the portal
  answers with the same `Challenge` response) and prompts through the same
  channel — the GUI's MFA dialog over D-Bus, or an inline prompt in the
  `gpclient` CLI. Portal mode is untested against a live portal — see GPS-6.
- **Gateway picker for portal mode.** When the portal returns more than one
  gateway, gpservice now pauses the connect on a `GatewaySelect` state carrying
  the full gateway list (region-preferred first); the client answers with the
  chosen gateway's address via the new `select_gateway` D-Bus method and the
  login continues. Single-gateway portals connect straight through, and
  cancelling the picker aborts the connect like a cancelled MFA prompt. The
  `gpclient` CLI keeps its own interactive prompt. (gp-protocol 1.5.1; no
  protocol-constant change.)
- **DNS is always restored when a session ends.** gpservice now drops the
  per-link systemd-resolved configuration on the tunnel interface
  (`resolvectl revert` + cache flush) on *every* session end — clean disconnect,
  retries exhausted, or service shutdown — and additionally right when a
  disconnect starts. Previously the revert only ran via the vpnc-script's clean
  teardown path, so an abnormal session death (e.g. a portal-side logout while
  the smart card was absent) could leave the dead corporate resolvers pinned as
  the system-wide default DNS route: a total DNS blackout until reboot (GPS-1).
- **Scoped DNS opt-in (protocol v4).** The connect request can now carry a
  `dns_domains` list. When set, the vpnc-script scopes systemd-resolved to
  those domains (`resolvectl domain` + `default-route false`) instead of the
  `~.` default-DNS-route fallback, so only the listed domains resolve through
  the VPN and everything else stays on the LAN resolvers. Server-provided
  split-DNS domains are merged in; without the opt-in the behavior is unchanged
  (GPS-4). Requires gp-protocol 1.2 (older GUIs/backends interoperate — the
  field is simply absent/ignored).

## 1.4.0 - 2026-07-14

- **D-Bus only transport.** The GUI (gpgui) now reaches the `gpservice` backend
  exclusively over the polkit-gated D-Bus system service — native and Flatpak
  alike. The loopback WebSocket server, its shared api-key, and the pkexec
  GUI-launch path are gone. An active local user connects without a password
  prompt; nothing else can drive the root service.
- **Reliable, fast reconnect after resume from sleep.** On resume the backend
  waits for the NIC to come back, re-pins the gateway's host route to the physical
  NIC, and only then triggers an in-place reconnect. A NIC flap on resume drops
  that route, so openconnect's own reconnect/logout sockets would otherwise fall
  back to the still-present-but-dead `tun0` default route and hang for the full TCP
  timeout (~2 min) even though the physical network is already back; re-pinning
  lets them reach the portal immediately. Because the resume signal arrives before
  the NIC has carrier, the re-pin is retried until it succeeds before reconnecting.
  The tunnel is never torn down, so no traffic can leak during the reconnect
  (everything but the pinned gateway stays bound to the dead tunnel). A tunnel that
  dies unexpectedly is still re-established (bounded retries) rather than dropping
  to Disconnected.
- **Smart card:** tolerate an already-initialized PKCS#11 (cryptoki) module on
  repeat connects — the module is kept initialized process-wide, so back-to-back
  smart-card connects no longer fail.
- **Security & reliability hardening:** update versions are validated before they
  reach the root install script; the single-instance socket only trusts same-user
  peers; the vault and config are written atomically (0600) with a stronger
  Argon2id key (existing vaults auto-migrate — no lost identities); no personal
  paths are baked into the release.
- **Moving to GP Client.** This app is being superseded by **GP Client**, a new
  independent GUI. Once it has a public release, gpgui shows a notice linking to
  it and backs up your identities; GP Client imports your settings on first run.

## 1.3.1 - 2026-07-12

- Backend: `gpservice` gained a versioned **authentication handoff** — prelogin
  (including the smart-card mTLS), SAML, and the gateway login can now run in
  the backend, driven by a GUI over the wire protocol. This is the foundation
  for the upcoming independent **GP Client** GUI (which links no GPL code); the
  current app is unchanged and keeps connecting exactly as before.
- Internal: the GUI↔backend **wire protocol now lives in its own project**,
  [`gp-protocol`](https://github.com/techneut92/gp-protocol), consumed as a
  version-pinned dependency. No user-visible change; protocol compatibility is
  guarded in that project.

## 1.3.0 - 2026-07-12

- Ported relevant improvements from upstream GlobalProtect-openconnect 2.6.x:
  - **SAML sign-in fix**: the portal is now sent a stable `host-id`, which it
    requires to issue the authentication-override cookie — without it, gateway
    SAML sign-in could fail with "saml-auth-status=-1".
  - **Faster CLI reconnects**: `gpclient connect` now caches the portal cookie
    (`~/.config/gpclient/cookie.json`, private file permissions) and reconnects
    straight to the last gateway without re-running SAML. Opt out with
    `--no-cookie-cache`; the cache clears itself when the gateway rejects it.
  - **Browser sign-in is more robust**: `--browser` without a value now
    auto-selects Chrome or Firefox before falling back to the system default;
    sign-in launched from a root context (e.g. `sudo gpclient connect`)
    recovers the desktop session environment so the browser can open; and
    HEAD probes (link previews) no longer consume the single-use sign-in URL.
  - **HIP report**: Microsoft Defender (mdatp) is now detected on Linux and
    reported in the anti-malware section.
- Fixed the **remaining intermittent crash** (segfault, roughly daily) during
  **single sign-on**: the SSO window was created — and, if sign-in took more
  than 10 seconds, revealed — from a background thread, which GTK does not
  allow. Both now run on the UI thread. This was the same class of bug as the
  1.2.11 tray fix and explains why the crash correlated with SSO logins: it
  only struck when the sign-in cookie had expired and the login needed
  interaction.
- Releases now **update the Ubuntu apt repo automatically**: the OBS package
  bump that previously required a manual `osc` commit after each release runs
  as a CI job once the GitHub release is published.
- The client now **notices a dead tunnel right after resume from sleep**:
  instead of claiming "Connected" for minutes while traffic times out, it
  immediately re-establishes the tunnel when the system wakes (no re-login
  needed — the existing session is reused) and shows an honest
  **"Reconnecting…"** state (amber tray animation) while doing so. If the
  session expired during sleep, it goes to Disconnected promptly instead of
  hanging. *(Protocol change: GUI and backend must both be ≥ 1.3.0.)*

## 1.2.11 - 2026-07-12

- Fixed an **intermittent crash** (segfault, roughly once a day in long
  sessions) when the window was revealed from the tray or by a second launch:
  the window was shown from a background thread, which GTK does not allow. The
  reveal now runs on the UI thread.

## 1.2.10 - 2026-07-12

- Fixed the **window not coming to the front** when opened from the tray icon or
  the tray menu's "Open GP Client" (and on a second launch): it now reliably
  raises and takes focus, including on Wayland compositors like COSMIC where a
  plain focus request was being ignored.

## 1.2.9 - 2026-07-08

- Fixed **smart-card reconnects failing** ("data not available") on the Flatpak
  build — after the first connect, later connects failed until the backend
  service was restarted. The backend now restarts cleanly between sessions, so a
  fresh smart-card read is used each time.
- **Disabled accidental zoom** in the app windows (Ctrl+scroll / pinch /
  Ctrl+±), which could distort the fixed-size layout.
- Added **Revolut** and **Ethereum (ETH)** options alongside Ko-fi on the Support
  page — each with a scannable QR code (and a copy-address button for ETH).

## 1.2.8 - 2026-07-07

- Fixed **"Start minimized" being ignored at login**: with the option off, the app
  now shows its window when it autostarts, instead of always starting hidden in the
  tray. The toggle now governs both the login launch and manual launches.

## 1.2.7 - 2026-07-07

- Fixed **"Update all" not updating the backend**: it installed the backend at
  the version the app *currently* was, not the new one, so on an atomic (rpm-ostree)
  system the backend stayed behind until you ran the update a second time. A single
  "Update all" + reboot now moves both the app and the backend to the latest version.
- The backend update is no longer skipped when its installed version can't be read
  (the update is offered instead of silently assuming it's up to date).

## 1.2.6 - 2026-07-07

- Fixed the **relaunch-from-tray crash on Flatpak**: with the window minimized to
  the tray, opening the app again from the launcher crashed the running instance
  (and left the VPN tunnel up). The fix in 1.2.4 didn't work inside the Flatpak
  sandbox; it now reliably reveals the existing window instead.
- The **VPN tunnel is now torn down if the app quits or crashes** while connected,
  so `tun0` is never left up without the app controlling it. Minimizing to the
  tray still keeps the tunnel running as before.

## 1.2.5 - 2026-07-07

- Fixed PKCS#11 (smart-card / YubiKey) connections failing with **"data not
  available"** after the card was re-seated, `pcscd` was restarted, or the
  machine resumed from suspend. The long-running backend now re-reads the token
  before each connection, so it recovers automatically instead of needing a
  service restart.

## 1.2.4 - 2026-07-07

- Fixed a **crash on relaunch**: with the window closed to the tray (app still
  running), opening it again from the launcher would kill the running instance
  instead of showing the window. Relaunching now just reveals the existing
  window.

## 1.2.3 - 2026-06-28

- About: the separate "Update GP Client" and "Update backend" buttons are now a
  single **"Update all"** button next to "Check for updates" — it updates whichever
  of the app and backend is behind, **narrates each step**, and then offers a
  **"Restart now"** button (or "Reboot now", when an atomic backend update needs a
  reboot) to actually apply the update.

## 1.2.2 - 2026-06-28

- About (Flatpak): the **backend's version and install type** are now read from
  the host (via `flatpak-spawn`) instead of the sandbox — they previously showed
  `?` and "Flatpak". The "Update backend" action also targets the host package
  manager when running as a Flatpak.

## 1.2.1 - 2026-06-28

- Fixed the **connection timer** on the main screen — it was stuck at `00:00:00`;
  it now counts up while connected.
- The **tray menu** no longer shows the full error text in its status line (just
  "Error"), so a long message can't blow out the menu width.

## 1.2.0 - 2026-06-28

- The **backend is now webkit-free**. The SAML SSO webview moved entirely into the
  GUI (it runs in-process), so the backend package (`gpservice`/`gpclient`/`gpauth`)
  no longer depends on `libwebkit2gtk` — a leaner install that builds on more
  distros. The graphical client keeps webkit, since it owns the webview now.
- As a side benefit, the GUI now **remembers your SSO session across reconnects**
  within a running session, so reconnecting no longer re-prompts for SSO each time.

## 1.1.2 - 2026-06-28

- Fixed the main-screen **"Update" banner button** doing nothing — it invoked the
  updater without the target version, so it failed silently and the banner hung on
  "Starting update…". It now updates correctly (and shows an error if it can't).
  The Settings → About "Update GP Client" button was unaffected.
- Main window is 10px taller so the update banner no longer makes the content
  scroll.

## 1.1.1 - 2026-06-27

- An **update-available badge** (download icon) appears on the settings gear and
  the About item when a newer release exists for **the app or the backend**, and
  the app **checks for updates on startup**.
- The **About screen** now shows the app and the backend side by side — version,
  install type and update status for each — with separate "Update GP Client" and
  "Update backend" actions.
- Removed the GUI/backend **version-mismatch warning**: compatibility is enforced
  by the wire-protocol handshake at connect, so a mere version difference no longer
  warns.
- Fixed **"Update backend" on atomic / rpm-ostree** systems — it failed with
  *"conflicting requests"* when a backend was already layered; it now replaces the
  old layer first. The button also shows clearer, live progress while it runs.

## 1.1.0 - 2026-06-27

- Reliability: the GUI and backend now **negotiate a wire-protocol version** at
  connect — they settle on the highest version both support, so a newer GUI keeps
  working with an older backend and vice-versa. Only a genuine incompatibility is
  refused, and the message says which side to update (and whether to upgrade or
  downgrade GP Client). Under the hood the GUI↔backend protocol moved into a
  shared crate so the two can no longer drift out of sync.
- The `gpservice` system-service journal is much quieter — the verbose D-Bus
  handshake/dispatch logging is capped at `warn`.

## 1.0.5 - 2026-06-27

- Packaging: **Ubuntu 26.04 apt repo** — the backend (and native `-gui`) can be
  installed and auto-updated from an openSUSE Build Service repo
  (`download.opensuse.org/repositories/home:Techneut92:gp-client/xUbuntu_26.04`).
  Other Debian/Ubuntu keep the prebuilt `.deb` + the Flatpak (older distros ship
  Rust too old to build from source).
- CI: a **deb install smoketest** installs the freshly built `.deb` in a clean
  Ubuntu image (apt resolves the runtime deps) and gates the release — the deb
  counterpart of the rpm install test.
- Docs: the Install section is reorganized **per distro**, each distro's repo and
  manual options together.

## 1.0.4 - 2026-06-27

- Packaging: the **Fedora COPR repo now also covers Enterprise Linux 10** — RHEL 10,
  AlmaLinux 10, Rocky 10, CentOS Stream 10 (via EPEL 10), for x86_64 and aarch64.
  (EL 9 isn't built — its Rust 1.84 is older than the dependency tree needs.)
- Packaging: the Fedora COPR publish now runs from the release pipeline **only
  after the RPM install test passes** — a package that fails the smoke test is
  never published to COPR.
- Docs: added a **Quickstart** to the README — one command to install *or update*
  GP Client to the latest Flatpak release (and a CLI-only pointer to the backend
  package); reordered Install so repo-based installs (COPR) come before the
  manual host-package download.

## 1.0.3 - 2026-06-27
- GUI: the GUI↔backend compatibility warning now only appears on a **feature
  (minor) or breaking (major)** version divergence — patch-level differences (the
  `x` in `vz.y.x`) are treated as compatible and no longer show the mismatch
  banner or the "Update backend" prompt.
- Flatpak: the AppStream listing now includes **screenshots**, so they show on
  the app's page in GNOME Software / KDE Discover.
- Packaging: the **Nix flake builds again** — it now builds the whole workspace,
  including the GUI, from source and is verified in CI
  (`nix build 'git+https://github.com/techneut92/GlobalProtect-openconnect-dw?submodules=1#default'`).
- Packaging: **Fedora COPR** — the backend (and an optional native `-gui`) RPM is
  now built on COPR for each release (Fedora x86_64 + aarch64), installable with
  `dnf copr enable techneut92/globalprotect-openconnect-dw` (or layered with
  `rpm-ostree` on atomic Fedora — see the README).
- CI: an **RPM install test** installs the freshly built package in a clean
  Fedora image (resolving the real runtime deps) and checks it layers cleanly on
  atomic (no install scriptlets, `/usr`-only); the release gates on it.
- Docs: added a Ko-fi support link to the README.

## 1.0.2 - 2026-06-26
- GUI: **in-app update** under Flatpak now downloads the new `.flatpak` from the
  release and reinstalls it (keeps your vault/config) instead of a no-op
  `flatpak update`.
- GUI: tidier About update box — larger text, buttons below the status, and
  "Check for updates" hides once an update is found.

## 1.0.1 - 2026-06-26
- Flatpak: fix SSO — run the bundled `gpauth` (`/app/bin/gpauth`) instead of the
  missing `/usr/bin/gpauth`.
- GUI: show an "Installing…" progress message while the backend installs (after
  the password prompt), instead of leaving the "approve the prompt" message.
- GUI: **Update backend** button in Settings → About — when the backend service
  is older than the GUI, update it to the matching version in one click (native;
  under Flatpak the host backend version isn't readable yet).

## 1.0.0 - 2026-06-26
First release of the fork as **GP Client** — a GlobalProtect-compatible VPN
client with smart-card / PKCS#11 (YubiKey PIV) authentication.


- GUI: redesigned tray icon with colour-coded connection states (disconnected /
  connecting / connected) and an animated connecting state; choose a **Shield**
  or **Signal ring** style in Settings → General.
- GUI: closing the window now minimises to the tray and keeps the VPN running —
  left-click the tray icon to reopen, right-click for Open / Disconnect / Quit
  (Quit also disconnects).
- GUI: new **Run at system startup** option (on by default), launching hidden to
  the tray at login.
- GUI: new application icon (shield-and-globe mark).
- GUI: mark the window so tiling window managers (Pop Shell / i3) float it
  instead of tiling; square dropdown corners to fix a webkit rendering glitch.
- GUI: **Connect with…** submenu in the tray to start a connection with any saved
  identity directly; the tray icon reliably resets after connecting/errors.
- GUI: optional **Remember unlock** — store the master PIN in your keyring
  (GNOME Keyring / KWallet / COSMIC) and auto-unlock on launch.
- GUI: **Start minimized** option, and a **Forgot your PIN?** reset on the unlock
  screen (deletes saved identities, with a warning).
- GUI: redesigned main window (taller, footer Connect/Disconnect button), a
  **Support / Ko-fi** option, and clearer connection errors (the real reason is
  shown instead of a generic message).
- GUI: float reliably in tiling shells by registering an app float rule, and use
  a reverse-DNS app-id (`io.github.techneut92.gpgui`).
- GUI: new **About** tab with an in-app **update check** (startup + on demand,
  with an update banner); it warns if the GUI and backend service versions don't
  match.
- GUI: if the backend service isn't installed, an **install screen** with
  instructions fitting your OS (Flatpak / dnf / rpm-ostree / apt / …) and a
  best-effort install button.
- GUI: **Flatpak** build-ready — manifest with the right permissions (network,
  keyring, tray, host commands, autostart) and a build script — built and
  verified end-to-end, including the system-tray icon.
- GUI: redesigned **backend-install screen** — clear, copyable install commands
  for your distro plus a one-click **Install** button that actually reports
  whether it worked.
- GUI: **"Unlock automatically"** opt-in when creating your vault (stores the PIN
  in your keyring), and the **About** page now shows your real OS and, under
  Flatpak, the runtime it's running on.
- GUI: the create/unlock screens are centered, and Manage-identities / Settings
  only show once the vault is open.

> Fork (`globalprotect-openconnect-dw`) entries are versioned independently from
> upstream's releases below.

## 2.5.4 - 2026-05-08

- Add Alpine/musl gpgui release assets for x86_64 and aarch64.
- Use the musl gpgui asset when the helper or package build runs on musl Linux.

## 2.5.3 - 2026-05-08

- Fix systemd-resolved DNS routing when no split-DNS domains are provided (fix [#604](https://github.com/yuezk/GlobalProtect-openconnect/issues/604)).
- Log whether systemd-resolved uses server-provided split DNS or global VPN DNS.

## 2.5.2 - 2026-05-06

- Experimental: GUI/CLI add session expiry warnings and support automatic session extension when allowed by the portal.
- GUI/CLI: expose additional OpenConnect connection options.
- Fix Linux packages to vendor the `vpnc-script`.
- Remove OpenConnect from the packaging dependency.
- Fix reconnect handling by preserving GlobalProtect cookie fields.
- Fix auth callback data parsing
- Improve NixOS packaging and user-level installation docs.
- Upgrade Rust, Tauri, Vite, frontend, and Rust dependencies.

## 2.5.1 - 2025-12-22

- Fix the `.deb` package installation issue (fix [#563](https://github.com/yuezk/GlobalProtect-openconnect/issues/563))
- GUI: fix the tray icon size issue on GNOME Flashback (fix [#564](https://github.com/yuezk/GlobalProtect-openconnect/issues/564))
- Improve the HIP report generation logic

## 2.5.0 - 2025-12-08

- GUI/CLI: statically link OpenConnect
- GUI/CLI: support configure the client version
- CLI: add the `-S/--script-tun` option to pass traffic to the `--script` handler
- GUI: update the branding to `GP Connect`

## 2.4.7 - 2025-11-12

- Support NixOS package installation
- Fix the VPNC script location on Void Linux
- Upgrade to Rust 1.85
- `--browser` without argument uses the system default browser

## 2.4.6 - 2025-10-15

- GUI: support the default configuration file for GUI client (fix [#492](https://github.com/yuezk/GlobalProtect-openconnect/issues/492))
- GUI: add the option to not reuse the authentication cookies (fix [#540](https://github.com/yuezk/GlobalProtect-openconnect/issues/540))
- GUI: improve the license validation logic (fix [#502](https://github.com/yuezk/GlobalProtect-openconnect/issues/502))
- CLI: support the `--browser remote` option to use the remote browser for authentication ([#544](https://github.com/yuezk/GlobalProtect-openconnect/pull/544) by [@dark12](https://github.com/dark12))
- CLI: fix gpclient disconnect bailing with client is already running issue ([#542](https://github.com/yuezk/GlobalProtect-openconnect/pull/542) by [@zeroepoch](https://github.com/zeroepoch))
- CLI: fix the `--passwd-on-stdin` reads again on gateway failure ([#546](https://github.com/yuezk/GlobalProtect-openconnect/issues/546))

## 2.4.5 - 2025-07-16

- GUI/CLI: fix the issue that the custom port is not supported issue (fix [#404](https://github.com/yuezk/GlobalProtect-openconnect/issues/404))
- CLI: add the `--force-dpd` option to specify the interval for DPD (Dead Peer Detection).
- CLI: add the `-i/--interface` option to specify the interface to use.

## 2.4.4 - 2025-02-09

- GUI: fix multiple tray icons issue (fix [#464](https://github.com/yuezk/GlobalProtect-openconnect/issues/464))
- CLI: check the cli running state before running the `gpclient` command (fix [#447](https://github.com/yuezk/GlobalProtect-openconnect/issues/447))

## 2.4.3 - 2025-01-21

- Do not use static default value for `--os-version` option.

## 2.4.2 - 2025-01-20

- Disconnect the VPN when sleep (fix [#166](https://github.com/yuezk/GlobalProtect-openconnect/issues/166), [#267](https://github.com/yuezk/GlobalProtect-openconnect/issues/267))

## 2.4.1 - 2025-01-09

- Fix the network issue with OpenSSL < 3.0.4
- GUI: fix the Wayland compatibility issue
- Support configure the log level
- Log the detailed error message when network error occurs

## 2.4.0 - 2024-12-26

- Upgrade to Tauri 2.0
- Support Ubuntu 22.04 and later

## 2.3.9 - 2024-11-02

- Enhance the OpenSSL compatibility mode (fix [#437](https://github.com/yuezk/GlobalProtect-openconnect/issues/437))

## 2.3.8 - 2024-10-31

- GUI: support configure the external browser to use for authentication (fix [#423](https://github.com/yuezk/GlobalProtect-openconnect/issues/423))
- GUI: add option to remember the credential (fix [#420](https://github.com/yuezk/GlobalProtect-openconnect/issues/420))
- GUI: fix the credential not saved issue (fix [#420](https://github.com/yuezk/GlobalProtect-openconnect/issues/420))
- CLI: fix the default browser detection issue (fix [#416](https://github.com/yuezk/GlobalProtect-openconnect/issues/416))

## 2.3.7 - 2024-08-16

- Fix the Rust type inference regression [issue in 1.80](https://github.com/rust-lang/rust/issues/125319).

## 2.3.6 - 2024-08-15

- CLI: enhance the `gpauth` command to support external browser authentication
- CLI: add the `--cookie-on-stdin` option to support read the cookie from stdin
- CLI: support usage: `gpauth <portal> --browser <browser> 2>/dev/null | sudo gpclient connect <portal> --cookie-on-stdin`
- CLI: fix the `--browser <browser>` option not working

## 2.3.5 - 2024-08-14

- Support configure `no-dtls` option
- GUI: fix the tray icon disk usage issue (#398)
- CLI: support specify the browser with `--browser <browser>` option (#405, #407, #397)
- CLI: fix the `--os` option not working

## 2.3.4 - 2024-07-08

- Support the Internal Host Detection (fix [#377](https://github.com/yuezk/GlobalProtect-openconnect/issues/377))
- CLI: support pass the password from stdin (fix [#381](https://github.com/yuezk/GlobalProtect-openconnect/issues/381))

## 2.3.3 - 2024-06-23

- GUI: add the remark field for the license activation
- GUI: check the saved secret key length

## 2.3.2 - 2024-06-17

- Fix the CAS callback parsing issue (fix [#372](https://github.com/yuezk/GlobalProtect-openconnect/issues/372))
- CLI: fix the `/tmp/gpauth.html` deletion issue (fix [#366](https://github.com/yuezk/GlobalProtect-openconnect/issues/366))
- GUI: fix the license not working after reboot (fix [#376](https://github.com/yuezk/GlobalProtect-openconnect/issues/376))
- GUI: add the license activation management link

## 2.3.1 - 2024-05-21

- Fix the `--sslkey` option not working

## 2.3.0 - 2024-05-20

- Support client certificate authentication (fix [#363](https://github.com/yuezk/GlobalProtect-openconnect/issues/363))
- Support `--disable-ipv6`, `--reconnect-timeout` parameters (related: [#364](https://github.com/yuezk/GlobalProtect-openconnect/issues/364))
- Use default labels if label fields are missing in prelogin response (fix [#357](https://github.com/yuezk/GlobalProtect-openconnect/issues/357))

## 2.2.1 - 2024-05-07

- GUI: Restore the default browser auth implementation (fix [#360](https://github.com/yuezk/GlobalProtect-openconnect/issues/360))

## 2.2.0 - 2024-04-30

- CLI: support authentication with external browser (fix [#298](https://github.com/yuezk/GlobalProtect-openconnect/issues/298))
- GUI: support using file-based storage when the system keyring is not available.

## 2.1.4 - 2024-04-10

- Support MFA authentication (fix [#343](https://github.com/yuezk/GlobalProtect-openconnect/issues/343))
- Improve the Gateway switcher UI

## 2.1.3 - 2024-04-07

- Support CAS authentication (fix [#339](https://github.com/yuezk/GlobalProtect-openconnect/issues/339))
- CLI: Add `--as-gateway` option to connect as gateway directly (fix [#318](https://github.com/yuezk/GlobalProtect-openconnect/issues/318))
- GUI: Support connect the gateway directly (fix [#318](https://github.com/yuezk/GlobalProtect-openconnect/issues/318))
- GUI: Add an option to use symbolic tray icon (fix [#341](https://github.com/yuezk/GlobalProtect-openconnect/issues/341))

## 2.1.2 - 2024-03-29

- Treat portal as gateway when the gateway login is failed (fix #338)

## 2.1.1 - 2024-03-25

- Add the `--hip` option to enable HIP report
- Fix not working in OpenSuse 15.5 (fix #336, #322)
- Treat portal as gateway when the gateway login is failed (fix #338)
- Improve the error message (fix #327)

## 2.1.0 - 2024-02-27

- Update distribution channel for `gpgui` to complaint with the GPL-3 license.
- Add `mtu` option.
- Retry auth if failed to obtain the auth cookie

## 2.0.0 - 2024-02-05

- Refactor using Tauri
- Support HIP report
- Support pass vpn-slice command
- Do not error when the region field is empty
- Update the auth window icon
