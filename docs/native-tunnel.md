# Native GlobalProtect tunnel engine

This document describes the engine that runs the tunnel of a GlobalProtect session: the protocol as the engine speaks it, how the engine behaves, and why. It is the tunnel engine of gpservice, on Linux and Windows, and of `gpclient connect`, which is there on Linux only. Where no system is named, this document describes Linux; §1.3 has the main differences on Windows. Issue: #86.

**Conventions.**

- "The engine" is the one described here, "the core" is its crate `gpst-core` and "the driver" its crate `gpst`. In the log and on D-Bus its name is `native`.
- An attempt is one connect, from its start to its end. A configuration is the gateway's answer to a getconfig. The device is the tun device, or what stands in its place. Work beside the tunnel runs on a connection of its own while the tunnel carries packets (§3.10). An SA is a security association: the keys and the SPIs of ESP.
- HIP is the host information profile, the report about the client machine that a gateway can ask for. GPST is the framing of the tunnel over TLS (§3.6). Names with `csd` belong to the HIP check and its wrapper, and `no_dtls` in a request means no ESP.
- Text in quotation marks is a line of the log or a text for the user, word for word, with `{...}` for what varies. Its level stands behind it. The lines that `scripts/tunnel-watch.py` or a reader of a report looks for are in §6.3; other sections name the event and leave the words to it.
- Code comments refer to this document by section and row number, so those numbers stay as they are.
- Paths are relative to the repository root. L1 to L6 are the test levels of §8.1.

## 1. Purpose and scope

### 1.1 Purpose

The engine runs the tunnel of a gateway session, starting from the cookie of gpapi's sign-in: the getconfig request, the HIP check and report, the TLS tunnel, ESP over UDP, the rekey, the reconnect and the logout.

gpservice and `gpclient connect` run every tunnel on it (§4).

All protocol logic is in a state machine without IO, so every rule can be tested without root, without a gateway and without waiting.

### 1.2 Goals

1. **The tunnel keeps carrying packets.** In every scenario of §8.5 the engine stays within the limits of §8.6 on what a user notices:
   - the HIP check and the preparation of a rekey run beside the tunnel (§3.10);
   - every wait for the gateway, a proxy or the HIP wrapper has a limit (§2.5); one for a vpnc-script has none (§5.3);
   - ESP that loses packets is left for TLS, and TLS stays after early failures that follow a rekey (§3.8);
   - the replay check runs only after authentication, and no packet under the old SPI is accepted after a rekey (§3.7).
2. **The keys stay as long as ESP works.** By default the engine fetches new ones only when ESP was lost (§3.11): at one gateway ESP stopped soon after a timed rekey about 6 hours after the login (#85, §8.11). The policy is a setting, so another gateway needs no new build.
3. **Tests need no privileges:** no root and no real gateway, only loopback addresses and socketpairs.
4. **Builds stay light.** They run one at a time in a memory-capped container, so dependencies are few, and there is no C library beyond what the sign-in needs.
5. **Parsing is safe.** Every parser of gateway input can be fuzzed, no gateway input can cause a panic, and MAC and ICV checks are constant time (§7.1, §7.2).
6. **Nothing is missing.** The engine serves all that gpservice and gpclient offer for a GlobalProtect tunnel (§3.20).

### 1.3 What the engine does

- **Linux:** gpservice's attempts from both sign-in paths, protocol v6 and the v5 `Connect`, and `gpclient connect` (§4.11).
- **Windows:** gpservice's attempts of protocol v6. The device is an adapter of Wintun. Code of gpservice itself sets up the network (`crates/gpst-windows`) and makes the HIP report (`crates/hip-report`), and a request that names a vpnc-script is refused. There is no settings file, so the rekey policy and the proxy come with the request. A smart card signs through Windows, whose calls a process of its own makes (§7.4). The sign-in always uses rustls, while the tunnel chooses its library as on Linux.
- **TLS 1.2 and 1.3** with the library that signed in: OpenSSL without a client certificate or with one from a file, rustls with ring for one on a PKCS#11 token (§3.16).
- **Every ESP suite a gateway may choose,** whatever the engine offered (§3.7): AES-128-CBC and AES-256-CBC, each with HMAC-MD5-96, HMAC-SHA1-96 or HMAC-SHA256-128; AES-128-GCM with an ICV of 16, 12 or 8 bytes; AES-256-GCM with one of 16 bytes.
- **Gateways behind a network load balancer (NLB)** (§3.18). No real gateway has confirmed this part.
- **HTTP CONNECT and SOCKS5 proxies,** with and without a user name and password (§3.19).
- **HIP** through the configured wrapper (§3.9).
- **Network setup** through the vpnc-script, or a program that takes the packets on a socket (§5).

### 1.4 What the engine does not do

| Not done | Why |
|---|---|
| Prelogin, portal and gateway login | gpapi does it; the engine starts from the issued cookie |
| Making the HIP report | the wrapper makes it, as the user (§3.9) |
| `gpclient connect` on Windows | the app connects there, through gpservice (§4.11) |
| macOS | the driver's tun, clock and network setup are those of Linux and Windows. gpclient has no `connect` there (§4.11) |
| vhost-net, GSO, GRO, `recvmmsg`, a tun with several queues | they change the speed, not the behaviour (§8.10, §10) |
| Keeping the old tunnel until a rekey's getconfig is answered | how a gateway treats two tunnels of one cookie is not known (§3.10) |

What a user of gpservice or gpclient could miss is listed at the end of §3.20.

## 2. Architecture

### 2.1 Crates

| Crate | Purpose |
|---|---|
| `crates/tunnel-types` | The types that the engine shares with gpservice and gpclient, and the readers of the configuration files (§2.9) |
| `crates/gpst-core` | The core: codecs, ESP and the session's state machine. No runtime, sockets, TLS, clock or random source of its own; `#![forbid(unsafe_code)]` |
| `crates/gpst` | The driver, and the public `Tunnel`. Linux and Windows |
| `crates/gpst-windows` | The network of a tunnel on Windows: the Wintun adapter, the address, the routes and the DNS settings. What works these out builds on every system, for its tests |
| `crates/gp-testgw` | Dev only: the test gateway, with a proxy in front of it, a device that pings, and the measures (§8) |
| `crates/tunnel-compare` | Dev only: the scenarios in real time, and the comparison tests (§8.5, §8.6) |
| `fuzz/` | A workspace of its own: cargo-fuzz targets for gpst-core, run by hand on nightly (§8.8) |

```
tunnel-types <---- gpst-core <---- gpst <---- gpservice, gpclient (Linux)
     ^                              |                |
     |                              +---> gpapi <----+
     +---- gpst, gpapi, gpservice and gpclient also use it directly
```

- **gp-testgw depends on neither gpst-core nor gpst.** gpst-core can then dev-depend on it without linking a second copy of itself, whose types would not match the first. Tests that would bring such a copy into gpst-core are in tunnel-compare.
- **On Windows** gpst and gpservice also use gpst-windows, which uses gpst-core. gpclient has only the HIP report there and does not use gpst.
- **A shipped build selects the shipped crates only.** Selecting every member would unify the features of the dev-only crates into the binaries; with gpapi's `test-support`, the sign-in ignores the machine's proxy. So the Makefile builds `-p gpclient -p gpservice -p gpauth`, and the workspace's `default-members` are the same three, for builds without `-p` such as the Nix package. `apps/gpservice/tests/shipped_features.rs` checks this, and that gpst-core has neither tokio nor a TLS library (§8.10).
- **Licences.** These six crates and `fuzz/` are GPL-3.0-only. gpapi is MIT.

### 2.2 Dependencies and build profile

| Crate | Dependencies outside the workspace |
|---|---|
| tunnel-types | `libc`, `zeroize` |
| gpst-core | `aes`, `aes-gcm`, `hmac`, `md-5`, `sha1`, `sha2`, `base64`, `httparse`, `xml` (xml-rs), `zeroize` |
| gpst | `tokio`, `rustls` with ring, `rustls-native-certs`, `openssl`, `socket2`, `libc`, `getrandom`, `zeroize`, `anyhow`, `log`; `uzers` on Linux, `windows-sys` on Windows |
| gpst-windows | `ipnet`; on Windows also `log`, `sha2`, `tokio`, `windows-registry`, `windows-sys` |

- **Features.** `aes-gcm` has `hazmat` on, for the 8-byte ICV, and its defaults off. The ciphers, `hmac` and each hash have their own `zeroize` on (§7.5): the one of `hmac` does not cover the keyed states of the hash.
- **No runtime, TLS or C in the core.** It has to run in virtual time and inside a fuzzer.
- **The HTTP client is the core's own.** The tunnel GET and the rekey need the very connection that the requests used (§3.6, §3.10), and in a test its deadlines have to run in virtual time.
- **The TLS libraries are used as sessions without IO** (§3.16), so that a handshake step can run on a blocking thread (§2.3).
- **CBC is written on `aes` in the core,** for control of the IV chain (§3.7).
- **The release profile** builds for size: `opt-level = 'z'`, `lto`, `codegen-units = 1`, `panic = 'abort'`, `strip`. ESP runs for every packet, so `gpst-core`, `aes`, `aes-gcm`, `ghash`, `polyval`, `ctr`, `hmac`, `sha1`, `sha2` and `md-5` have `opt-level = 3`. With `panic = 'abort'` a panic in the engine ends all of gpservice, hence the no-panic rule of §7.1.

### 2.3 Threads, runtime and ownership

```
gpservice process
  tokio multi-thread runtime: D-Bus, the attempt machine, the sign-in
  thread "tunnel-{attempt}" (Worker in vpn_task.rs)
    Link::connect -> gpst::Tunnel::connect
      tokio current_thread runtime, one per connect
        driver: owns the Core, the UDP socket, the tun and the one timer
        one task per TLS connection: owns a TcpStream and a TlsSession
        child processes: vpnc-script or tunnel program, HIP wrapper
      its blocking pool: TLS handshake steps, DNS lookups,
        opening the client certificate before the first connection
  D-Bus threads (statistics, stop, resume): only gpst's Shared and the command channel
```

1. **One owner.** Only the driver touches the `Core`, so it needs no lock.
2. **One way back.** Work outside the driver (a connection, a lookup, a script, a HIP wrapper) reports as an `Input` over one ordered channel, with the id the core gave it.
3. **Late results are dropped.** The core drops every input whose id it no longer tracks, which removes every race with a late result (§2.7).
4. **Callbacks without locks.** Callbacks run on the thread that called `connect`, with no lock held.
5. **Handshakes run off the packet path,** because a signature on a token can block for as long as a touch takes.

`Tunnel::connect` blocks and builds its own runtime, so its thread must not belong to an async runtime; gpclient gives it a thread of its own (`apps/gpclient/src/tunnel.rs`). gpservice's runtime is not shared: a tunnel then never competes with D-Bus work for a worker, and a stuck tunnel cannot starve the service. §3.14 has how long the end waits for a blocked thread.

### 2.4 gpst-core modules

| Module | What it has |
|---|---|
| `time`, `ids`, `rng` | `Time`; `ConnId`, `UdpGen` and `TaskId`; the trait for random numbers |
| `config` | `CoreConfig`, `Limits`, `VerifyPolicy`, `ClientOs`, `IpFamily` |
| `packet`, `cookie`, `line`, `failure` | a packet with room for the ESP and GPST headers, and `Bytes`; the cookie, which is a secret, its fields and the csd token; a line of the log (§6); why an attempt ended, and its errno (§3.15) |
| `codec/`, `form` | `http` with the cookie jar, `gpst` (frames), `tunnel_get`, `xml`, `nlb` (the control exchange) and `proxy` (CONNECT, SOCKS5); the bodies of the requests |
| `esp/` | `suite`, `keys`, `sa` (`Outbound::seal`, `Inbound::open`), `replay`, `probe`, `mtu`, `health` |
| `settings`, `script_env` | a configuration to `Settings`, with the rule for a changed address; the environment of the vpnc-script |
| `reset` | a TCP packet from before the tunnel to the reset that answers it (§5.5) |
| `timers`, `verify` | `Keepalive`, `Schedule`, `rekey_after` and `Backoff`; the verdict on a certificate, a pure function of facts and policy |
| `core/` | `mod` (`Core`), `io` (§2.6), `out` (the action queue, the ids and the account for the invariants), `conn` (the connection of one role and the exchange on it), `setup`, `data` (what carries the tunnel, the TLS tunnel, the queue), `esp`, `tun` (the device, and the scripts one at a time), `background` (§3.10), `nlb`, `hip`, `reconnect` (with the pause), `end` |
| `fuzzing` | one pure entry point per fuzz target, for tests and fuzzers only |

All modules are public, for the tests, the fuzzers and tunnel-compare.

### 2.5 gpst-core API

```rust
impl Core {
    fn new(config: CoreConfig, rng: Box<dyn Rng + Send>) -> Core;
    fn handle(&mut self, now: Time, input: Input);
    fn poll_action(&mut self) -> Option<Action>;
    fn poll_deadline(&self) -> Option<Time>;
    fn accepts_tun(&self) -> bool;             // may the driver read the tun?
    fn accepts_data(&self) -> bool;            // and tunnel_conn() and the UDP socket? (§3.6)
    fn tunnel_conn(&self) -> Option<ConnId>;
    fn transport(&self) -> Option<Transport>;
    fn counters(&self) -> Counters;
    fn check_invariants(&self) -> Result<(), Violation>;   // §2.7
}
```

- **`Time`** is a duration since an arbitrary origin, on the boot clock (§3.1).
- **`Rng`** gives the first CBC IV of each SA, the GCM IV of each packet, the id of the IPv6 probes and the IV of an NLB request.
- **`Counters`** has the packets and bytes of the tun both ways, without what the core answers itself (§5.5), and ESP's datagrams received and sent, probes, answers and drops by kind, over every SA of the attempt.
- **`CoreConfig`** has the settings of `Spec` (§2.8) after its checks and with its defaults filled in: `host`, `port`, `cookie`, `user_agent`, `client_os`, `os_version`, `app_version`, `host_id`, `ipv6`, `proxy`, `esp`, `mtu`, `dpd`, `reconnect_timeout`, `ip_family`, `hip` (its interval), `dns_domains`, `rekey` and `verify`. It adds `pid`, the script's `VPNPID`, and `limits`. `esp` is decided before the first getconfig, and `Core::new` clears it when there is a proxy.

`Limits` holds every number of the engine. Tests shrink them through `CoreConfig::limits` in L1 and L2 and through `TestHooks` above that (§2.8); production has `Limits::default()`:

| Limit | Fields | Default |
|---|---|---|
| TCP connect, per address | `connect` | 10 s |
| one exchange: a request with its lookup, connection, handshakes, answer, and one retry on a new connection | `exchange` | 30 s |
| logout, with its connection | `logout` | 5 s |
| run and output of the HIP wrapper | `hip_run`, `hip_output` | 60 s, 1 MiB |
| wait for ESP after the burst of probes (§3.6) | `esp_wait` | 5 s |
| period of the rounds of probes (§3.6) | `esp_attempt` | 60 s |
| retry of failed work beside the tunnel | `background_retry` | 60 s |
| wait between reconnect tries | `reconnect_first`, `reconnect_step`, `reconnect_max` | 10 s, growing by 10 s to 100 s |
| HIP interval | `hip_interval` | 3600 s |
| dead peer detection and keepalive, unless forced | `dpd` | 10 s |
| queue while no transport carries packets | `queue` | 32 packets |
| ESP health (§3.8) | `health` | window 2 s, at least 5 sent, ratio 2; probe every 1 s, 5 answers enough, 6 lost; pause 10 s; silence 5 s; rekey trial 600 s; starting 5 s; healthy log 600 s |
| NLB control exchange (§3.18) | `nlb` | 3 requests, 1 s apart, of at most 2048 bytes; 2 s for the answer to a restoration keepalive |
| shortest timed rekey the engine sets itself | `rekey_floor` | 60 s, against a storm of rekeys. The gateway's own `<timeout>` minus 60 s is used below it (§3.11) |
| time over TLS before the rekey for a lost ESP | `rekey_after_loss` | 120 s (§3.11) |

The TLS handshake has no limit of its own. Every connection is opened by an exchange (getconfig, HIP check, tunnel GET, logout), and the exchange's deadline, set once, covers it.

### 2.6 Inputs and actions

In the lists, `conn` is a `ConnId`, `task` a `TaskId` and `socket` a `UdpGen`. The types are in `core/io.rs`.

| Input | Meaning |
|---|---|
| `Start { unix }` | begin; the wall clock in seconds, for the end of the login and the time field of an NLB request |
| `Cancel`, `Pause`, `Tick` | a command, a command, time passed |
| `Resolved { task, addrs }`, `ResolveFailed { task }` | a lookup ended |
| `TcpConnected { conn }` | the proxy's handshake starts now, or without one that of TLS |
| `ProxyConnected { conn }` | the proxy leads to the gateway, and the TLS handshake starts now |
| `Connected { conn, local, peer, spki, path, accepted }` | TLS is up. `peer` is the proxy's address with one, `spki` the SHA-256 of the certificate's public key, `path` the path MTU and MSS from `TCP_INFO` |
| `ConnectFailed { conn, error }` | a `ConnError`, below |
| `TlsData { conn, data }`, `TlsClosed { conn, error }` | bytes read; closed, or with `error` a failure to read or write |
| `UdpOpened { socket }`, `UdpOpenFailed { socket, error }` | the result of `OpenUdp` |
| `Udp { socket, datagram }`, `UdpError { socket, error }` | a datagram; a receive error, an ICMP message included |
| `UdpSendFailed { socket, error }` | the last `SendUdp` did not leave the machine |
| `Tun(packet)`, `TunUp { name }`, `TunFailed { error }` | a packet to send; the device exists; it could not be created or is gone |
| `TunProgramExited` | the program in the place of the device ended (§5.1) |
| `ScriptDone { task, status }` | `Exited`, `Killed` or `NotStarted` |
| `HipDone { task, result }` | the report, or `TooBig`, `Exited`, `Killed` or `NotStarted` |

| Action | Meaning |
|---|---|
| `Resolve { task, host, port }` | a DNS lookup |
| `Connect { conn, addr, server_name, port, proxy, verify, keeps_way }` | `addr` is the proxy's with one; name and port are the gateway's. `keeps_way` holds for the logout alone (§3.14) |
| `SendTls { conn, data }` | one TLS record, or as few as its size allows |
| `Close { conn }` | one per connection, whatever its state |
| `OpenUdp { socket, local, remote, send_buffer }`, `SendUdp { socket, datagram }`, `CloseUdp { socket }` | §5.2. One `CloseUdp` per socket that opened |
| `CreateTun`, `WriteTun(packet)` | §5.1 |
| `CloseTun(end)` | the disconnect script is done, so the device can go. The logout can still run; `end` is how the attempt ends unless a cancel comes first (§3.14) |
| `RunScript { task, reason, env }` | `reason` is `PreInit`, `Connect`, `AttemptReconnect`, `Reconnect` or `Disconnect`; a name in `env` without a value is removed |
| `RunHip { task, args, app_version }` | §3.9 |
| `Abandon { task }` | kill a HIP wrapper or drop a lookup; never a script |
| `Log(line)` | §6 |
| `Event(event)` | `Transport`; `Settings`, those the device comes up with; `TunnelUp`, once it is configured; `Reconnected`, after a reconnect or a pause |
| `End(end)` | the attempt ended |

- **`ConnError`** is `Refused`, `Unreachable`, `TimedOut`, `Reset`, `Tls` (any other failure of the handshake), `CertRejected` (with the pin and the reason), `Unsupported` (§4.7), `TokenGone` (the signer failed and the token is absent), `PinRefused` (§3.12) or `Proxy` (§3.19).
- **`End`** has `failure`; `cancelled`; `never_up`, when no setup succeeded and so nothing was logged out; `unsupported` (§4.7); and `rejected`, the certificate whose refusal failed the first setup. `End::connect_end()` maps it to `ConnectEnd` (§3.15).
- **`VerifyPolicy`** is `Main { ignore_errors, pin }` for the main and the logout connection, and `KnownKey` for one beside the tunnel. **`Acceptance`** says why a certificate passed: `WebPki`, or `ErrorsIgnored`, `Pinned` or `KnownKey`, each with what the library said against it, which the core logs (§3.16, §6.3).
- **Actions carry no deadlines.** The core enforces every limit with its own timer, and closes or abandons what ran out. So every limit is exact in virtual time.
- `Debug` of `Packet` and `Bytes` shows only their length.

### 2.7 Ordering rules and invariants

**Ordering rules:**

1. **Clock.** `now` never decreases. The driver reads the clock after the wait that woke it, never before.
2. **Draining.** After each `handle`, the driver takes `poll_action` until it gives `None`, and executes the actions in that order.
3. **Synchronous results.** These have their result at once, and the driver tells it before it takes the next action:
   - `OpenUdp`: `UdpOpened` or `UdpOpenFailed`;
   - `SendUdp`, when it fails: `UdpSendFailed`;
   - `CreateTun`: `TunUp` or `TunFailed`;
   - `WriteTun`, when the device is gone: `TunFailed`, or `TunProgramExited` with a program;
   - `RunScript`, when there is no script, as with a program: `ScriptDone` with `Exited(0)`.

   So the core knows at once whether a probe left the machine. One that did not never counts. A socket that did not open gets no further action, `CloseUdp` included: the core takes back the datagrams it had queued for it.
4. **Per-connection order.** The inputs of one connection come in the order it made them, over one channel.
5. **Ticks.** A `Tick` comes at or after `poll_deadline()`. An extra one does no harm.
6. **Reading the tun.** The driver reads the tun only while `accepts_tun()` holds, the tunnel connection has less than 64 KiB unwritten and the UDP socket holds no datagram back (§5.2). When a script is done, it first reads what the device has by then, at most 512 packets, and only then tells `ScriptDone`.
7. **Reading the tunnel.** The driver reads the connection of `tunnel_conn()` and the UDP socket only while `accepts_data()` holds (§3.6). What the gateway sends meanwhile waits in the socket. Every other connection is always read.
8. **The end.** Nothing comes after `End`, and the core ignores every input after it.

The driver waits for its sources in random order, and takes at most 64 packets of one before the others get a turn. At most 8 results wait for the core, each with at most 32 KiB read from a connection.

**Races, and how each is excluded:**

| Possible race | Exclusion |
|---|---|
| data of a closed connection, or of the previous UDP socket | dropped by `ConnId` or `UdpGen` |
| a HIP result beside the tunnel after a reconnect stopped that work | its ids are gone, so it is dropped |
| a rekey falls due during a run for the HIP check alone | the same run takes the rekey, on one connection |
| a datagram under the old SPI after a rekey | dropped and counted as `unknown_spi` |
| an NLB control response after its exchange ended | only the state `Waiting` reads one (§3.18); later it is a datagram with an unknown SPI |
| the connect script leads a connection past the tunnel (§5.5) and ends while a packet of it waits in the device | the driver reads the device before it tells `ScriptDone` (rule 6), so the core drops the packet |
| the HIP wrapper finishes after its limit | its task was abandoned and its process group killed |
| a pause during a handshake that is signing | the connection's task is aborted; the signature ends on its blocking thread and is dropped; the next handshake waits for its turn at the token |
| a pause or a second cancel after a cancel | the cancel is latched and the later command dropped, so nothing interrupts the logout |
| two scripts at once | the core runs one at a time and queues the rest |
| two tunnels at once | gpservice's `Hub::line` in `vpn_task.rs` allows one. A second `connect` on one `Tunnel` ends at once with "An attempt runs already on this tunnel" |
| a callback calls back into the tunnel | no lock is held, and commands go through a channel |
| `statistics()` during heavy traffic | reads `Shared` and never touches the core |

**Invariants.** `check_invariants()` checks these after every step in L2 and in the fuzz target `core_inputs`. In a build with debug assertions the driver does so too, and panics when one is broken.

- `poll_deadline()` is `None` or later than `now`.
- Every open connection has a role: main, background (that of the work beside the tunnel, the prepared one of a rekey included) or logout. The open connections, tasks and UDP socket are exactly those the core holds.
- There is at most one exchange per connection, one run beside the tunnel, one script, one HIP wrapper and one UDP socket. A script is never abandoned.
- A UDP socket opens only with an SA, and every datagram goes out under the current outbound SPI. The one exception is the NLB control request, only in the states `Pending` and `Waiting`; ESP is not up before that exchange was answered (§3.18).
- With a proxy there is no UDP, every `Connect` carries the proxy, and every `Resolve` asks for its host.
- While ESP has keys there is no request on the main connection, and while ESP carries the tunnel there is no main connection. A tunnel over TLS has an open connection with no exchange on it.
- A setup runs only in the first connect or a reconnect, waits for one thing at a time, and never runs while the device comes up. So the device never comes up with a configuration that is no longer the last one (§3.10).
- A run beside the tunnel needs a tunnel that carries packets and waits for one thing at a time. The step that ends it takes its result.
- Under `on-loss` no rekey is scheduled while there is an SA (§3.11).
- The queue is empty while something carries packets, and within its limit otherwise. Packets wait for the device only while it comes up.
- A logout goes only while the attempt ends. `End` is the last action, and leaves nothing open.

That no packet is accepted under any SPI but the current inbound one is a rule of `Inbound::open`, with tests of its own (§3.7).

### 2.8 gpst modules and API

The modules: `lib` (`Tunnel`), `spec`, `clock` (§3.1), `driver` (the loop, and what the actions do), `conn` (the task of one connection), `proxy` (§3.19), `tls` and `verify` (§3.16), `identity` (the client certificate from gpapi, the turns at the token, a refused PIN), `udp` (§5.2), `tun` (§5.1), `script` (§5.3), `stale` and `netlink` (§5.5), `uplink` (§3.14), `hip` (§7.4), `programs` (§4.2), `hooks` (`TestHooks`) and `shared` (what the getters read).

**`Spec`** has the settings. `Spec::new(server, cookie, network)` gives the defaults, and `Tunnel::new` checks them all: no NUL in a text, no control character but a tab in the user agent, a pin that is a whole SHA-256, an interface name that the kernel takes, and scripts that are executable if they exist. A `SpecError` names the setting, never a value that can be a secret.

| Field | Meaning, and default |
|---|---|
| `server` | a name or address, with a port when it is not 443, and with or without `https://` |
| `cookie` | moved into a zeroizing `Cookie` by `Tunnel::new` |
| `user_agent` | "PAN GlobalProtect" |
| `client_os`, `os_version`, `client_version` | Linux; None is "linux", "win" or "mac-intel"; None is 6.3.0-33 |
| `host_id` | None |
| `client_cert` | None, `Pkcs11 { uri, key_uri, pin, uid }` (the PIN goes before one in the URI) or `File { cert, key, password }` (the bytes of a PEM or PKCS#12 file) |
| `ignore_tls_errors`, `peer_cert_pin` | off; None, or `pin-sha256:` and the base64 of the hash of the public key |
| `hip`, `hip_interval` | None, or the program and the uid it runs as; zero is an hour |
| `reconnect_timeout` | 300 s |
| `mtu` | zero is the MTU of the path; raised to at least 576 |
| `disable_ipv6`, `no_esp` | off |
| `dpd` | seconds between checks for a dead peer; zero is the default interval; raised to at least 2 |
| `ip_family` | the family tried first: `System`, `V4` or `V6` |
| `rekey` | `RekeyPolicy::OnLoss` (§3.11) |
| `proxy` | None. With one, the tunnel runs over TLS whatever `no_esp` says |
| `network` | `Device { interface, script, dns_domains }`; `Script { program }` for gpclient's `--script-tun` (§5.1); in tests `Injected { fd, script }`, one end of a socketpair |

```rust
impl Tunnel {
    fn new(spec: Spec) -> Result<Tunnel, SpecError>;
    fn connect(&self, on_connected: impl FnOnce(VpnSessionInfo) + Send + Sync + 'static) -> ConnectEnd;
    fn set_on_reconnected(&self, f: impl Fn() + Send + Sync + 'static);
    fn set_on_transport_changed(&self, f: impl Fn(Transport) + Send + Sync + 'static);
    fn set_on_device_gone(&self, f: impl Fn(ConnectEnd) + Send + Sync + 'static); // before the logout ends (§3.14)
    fn disconnect(&self);
    fn pause(&self);
    fn configuration(&self) -> Option<Configuration>;
    fn addresses(&self) -> Vec<IpAddr>;                      // of the device, also after its end (§5.5)
    fn transport(&self) -> Option<Transport>;
    fn statistics(&self) -> Option<Statistics>;              // None when no attempt runs; never waits
    fn last_error_line(&self) -> Option<String>;             // §6.6
    fn peer_cert_rejection(&self) -> Option<PeerCertRejection>;
    fn unsupported(&self) -> Option<String>;                 // §4.7
    fn refused_pin(&self) -> Option<TokenErrorKind>;         // §3.12
    fn refuse_pin(&self, error: &TokenError);                // the token refused it to a login beside the tunnel
    fn esp_counters(&self) -> EspCounters;                   // tests and diagnostics
}

fn close_connections(addresses: &[IpAddr]);                  // §5.5
```

`connect` runs one attempt until it ends. `disconnect` is latched: it ends the attempt that runs, and every later one of this `Tunnel` at its start. `addresses` and `close_connections` are there on Linux only.

**Test hooks.** With the feature `testing`, `Tunnel::with_test_hooks(spec, hooks)` replaces production paths. A hook that is None keeps its path:

| Hook | Replaces |
|---|---|
| `roots` | the system's trusted certificates |
| `limits` | the default `Limits` |
| `client_cert` | the client certificate, by a signer that is slow or fails; goes before `open_token` |
| `open_token`, `token_present` | how a token opens, or fails to; whether it is there |
| `resolve` | the system's resolver |
| `slow_script` | the 10 s after which a running script gets its line (§5.3) |

A tunnel with hooks panics before it would open `/dev/net/tun`. A run with `client_cert` or `open_token` uses rustls, and the rules of §3.12 and §4.7 apply to the test signer as to gpapi's. gpst (through a dev-dependency on itself), tunnel-compare and gpservice enable the feature, for their tests only. Resolver 2 keeps it out of a normal build, which §8.10 checks.

**gpapi's part.** gpapi gives the client identity without a verifier, since the engine has its own (§3.16):

| Function | Gives |
|---|---|
| `utils::pkcs11::client_cert_resolver` | rustls's resolver for a token. The certificate is sent whatever CAs the server names. A signature blocks its thread, and one is made at a time |
| `utils::pkcs11::protocol_versions` | the TLS versions to offer: 1.2 alone for a key that signs no scheme of TLS 1.3 |
| `utils::pkcs11::token_present` | whether the token is there (§3.12) |
| `utils::cng::CardIdentity`, on Windows | the same for a smart card as Windows has it: the resolver, and whether the card is there. A process of its own makes the calls (§3.12, §7.4) |
| `TokenError::unsupported_algorithm` | the `{algorithm}` of §4.7, when nothing can sign with the key |
| `utils::request::openssl_identity` | certificate, key and chain from PEM (encrypted keys included) or PKCS#12. The certificate is the one that belongs to the key, wherever it stands in the file; the chain follows in the order of its issuers. A key that belongs to none is an error |

**The PKCS#11 signer** serves the sign-in and the engine alike:

| Case | The signer |
|---|---|
| ECDSA | P-256 with SHA-256, P-384 with SHA-384 and P-521 with SHA-512; under TLS 1.2, where a scheme names the hash alone, each curve also with the other two hashes. The signature is encoded as DER for TLS |
| Ed25519 | `CKM_EDDSA`. Ed448 and other curves cannot be used (§4.7) |
| RSA | PSS and PKCS#1 with SHA-256, SHA-384 and SHA-512 |
| RSA on a token without PSS | PKCS#1 and TLS 1.2 only, with "Private key appears not to support RSA-PSS. Disabling TLSv1.3" |
| no combined mechanism | the digest is made on the host, then `CKM_ECDSA`, `CKM_RSA_PKCS` or `CKM_RSA_PKCS_PSS` signs it |
| finding the key | by the URI, then by the certificate's `CKA_ID`, unless the key has a URI of its own. Of several, the one with the certificate's modulus or `CKA_ID`; else an error, never simply the first |
| issuing CAs | added from the system's store, then the token, without the root |
| `CKA_ALWAYS_AUTHENTICATE` (PIV slot 9c) | a context-specific login with the same PIN before each signature |
| a token that needs no login | no PIN is needed, and a given one is not used |
| a token that is already unlocked | used only if this process unlocked it, for the same user with the same PIN. The token looks at no PIN then, so after three other PINs of that user the signer refuses the right one with the same words, until the login ends (`utils/guesses.rs`) |
| several tokens | those that the `token`, `manufacturer`, `model` and `serial` of the URIs fit; of these the first that shows the certificate without a login, else the first that opens. The PIN goes to no other (§3.17, rows 41 and 42) |
| a session that ended: the card was pulled and put back, or the module finalized | a new session on the same token, with a login and the signature again, once |
| a refused PIN | never tried again by the same identity, since a card locks after a few |

The schemes on offer come from what the token says of each mechanism the signer can use (`C_GetMechanismInfo`). Its list of mechanisms is not read, as cryptoki logs an error for each entry it does not know. A token that says it has none gets the usual ones with SHA-256, and one that says it signs with none of those it has gets them all. An RSA key on either is tried for one PSS signature, and gets TLS 1.2 alone when that fails (§3.17, row 43).

### 2.9 tunnel-types

| Module | What it has |
|---|---|
| `tunnel` | `Transport` (`Negotiating`, while packets wait, `Esp` or `Tls`; §3.2), `InterfaceAddress`, `Configuration`, `Statistics`, `CertificateProblem`, `PeerCertRejection` |
| `session` | `ConnectEnd` (`PeerCertRejected`, `Cancelled` or `Exited(i32)`; §3.15), `VpnSessionInfo`, `VpnSessionWarning`, `LOGOUT_TIMEOUT` (5 s) |
| `rekey` | `RekeyPolicy`: `OnLoss`, `Gateway`, `Lifetime`, `Interval` of 60 to 86400 s, or `Off` (§3.11) |
| `configuration` | `build`: settings to a `Configuration`, within 1024 bytes per text, 256 entries per list and 16 KiB in total; what does not fit is left out, routes first, and `truncated` is set. `split_route` normalises a gateway's route |
| `cparse` | parsers of numbers and addresses with the rules of C's `strtol`, `strtoul`, `atoi`, `atol`, `inet_aton` and `inet_pton` on 64-bit Linux (§3.5) |
| `address` | `host_port`: a server's text to host and port |
| `proxy`, `proxy_credentials` | `Proxy`, with a redacted `Debug` and a password zeroized on drop, which gpapi takes as well; the reader of `/etc/gpservice/proxy-credentials` (§3.19) |
| `settings_file` | the reader of `/etc/gpservice/tunnel.conf`, and the rekey policy and the proxy that an attempt gets, each with the place it comes from (§4.5, §4.6) |
| `trusted_file` | the trust checks that both readers share (§7.6) |

The root of the crate has `cannot_serve`, the text of §4.7, and `ISSUES`, the address in it.

## 3. Behaviour

This section describes the protocol as the engine speaks it, and what the engine does with the gateway's answers. The limits are those of §2.5. §3.17 gives the reasons for the choices that need one.

### 3.1 Time

- **One clock.** `Time` is the boot clock (`CLOCK_BOOTTIME`), which also counts during suspend. It serves every timer, and timers are not rounded. Only `dpd/5` is cut to whole seconds (§3.6).
- **No clock in the core.** `now` comes with every `handle` and never goes back: an earlier one counts as the last.
- **Wall time** is needed in two places: the end of the login when the gateway names none (§3.5), and the time in an NLB request (§3.18). `Start` brings it, and the core adds what the boot clock counted since.
- **Suspend.** tokio's timers stand still meanwhile. `gpst::clock` converts the deadline at every wait, and the core judges by the boot clock at the wake. gpservice pauses the tunnel after a resume (§3.13).

### 3.2 Phases and data-plane states

| Phase | What happens | Next |
|---|---|---|
| `Idle` | nothing | `FirstSetup` at `Start`, `Ended` at a cancel |
| `FirstSetup` | the first setup (§3.3) | `Running`; `Ended`, without a logout, at a failure, a cancel or a pause |
| `Running` | the data plane, in a state below | `Reconnecting` at a lost tunnel, a rekey, or a pause without an SA (§3.13); `Quitting` at a cancel or a failure that no reconnect can mend, such as a failed HIP check |
| `Reconnecting` | tries of a setup, with waits (§3.12) | `Running`; `Quitting` at a cancel, a refusal or a spent budget |
| `Quitting` | the main connection closes, the disconnect script runs if the device is up, and beside it the logout gets 5 s (§3.14) | `Ended` |

| Data plane | Meaning | `Transport` reported |
|---|---|---|
| `Off` | exactly while the phase is not `Running` | see below |
| `Probing` | there is an SA, but no probe is answered yet, or ESP failed. The UDP socket is open, or closed until the next probe | `Negotiating` |
| `Esp` | a probe was answered; ESP carries the tunnel | `Esp` |
| `Fallback` | the SA is gone and the tunnel GET is under way; nothing carries the tunnel | the last report stays |
| `Tls` | the main connection carries the tunnel, after its `START_TUNNEL` | `Tls` |

**Reports** come after a `handle` that changed the transport. The first comes when the first setup succeeds. A reconnect reports only when its setup succeeds, and the end of a session reports nothing. A fallback counts as TLS once the gateway answered the tunnel GET, or at a pause meanwhile, which reports at once.

**ESP is off for the whole attempt** (`Attempt::esp_off`) with:

- `no_esp`, or a proxy (§3.19), from the start;
- a first configuration without usable ESP (§3.5);
- a first setup whose SA cannot be set up (§3.3);
- the verdict "until the next login" of the ESP health (§3.8).

### 3.3 Session setup

A setup (`core::setup`) serves the first connect, each reconnect try and each rekey:

1. **Main connection.** After a rekey was prepared, it is the prepared connection (§3.10). Otherwise it opens on first use (§3.4).
2. **The old data plane ends.** The work beside the tunnel stops, `CloseUdp` goes out and the SA is dropped, since a new configuration ends the old keys.
3. **getconfig:** `POST /ssl-vpn/getconfig.esp` with the body below.
4. **The configuration is applied** (§3.5), and the rekey schedule starts again (§3.11).
5. **HIP check** (§3.9).
6. The HIP schedule starts again, and the "failed once" flag of §3.10 clears.
7. **Transport.** With usable keys ESP starts (§3.6) and no tunnel GET is sent. Otherwise the tunnel GET goes out on the main connection. If the SA cannot be set up, as when the random generator gives no first IV, the engine logs "Failed to setup ESP keys." (error) and sends the tunnel GET.
8. **Result:** `Probing` or `Tls`.

**The getconfig body** (`form::getconfig`), in this order:

```
client-type=1&protocol-version=p1&internal=no&app-version=V&ipv6-support=yes|no
&clientos=Linux|Windows|Mac&os-version=O&hmac-algo=sha1,
&enc-algo=aes-256-gcm,aes-128-gcm,aes-128-cbc,&clientgpversion=V[&host-id=H]
&<session>[&<the cookie's own serialno, clientgpversion and host-id>]
```

- `<session>` is the whole cookie on the first connect. Later it is `preferred-ip` and `preferred-ipv6` with the current tunnel addresses, a missing one empty, and then the cookie without those two.
- The cookie goes in raw. Every other value in a request is URL-encoded: ASCII letters, digits and `-_.~` stay, any other byte becomes `%xx` in lowercase. So the commas above are `%2c`.
- The golden vectors pin every request byte for byte (§8.7).

**A failure** is a `Failure` (§3.15). In a first setup it ends the attempt without a logout, which is then left to gpservice (§4.4) or gpclient (§4.11). In a reconnect it leads to the backoff of §3.12.

### 3.4 Connections and HTTP

**Opening a connection:**

1. The core resolves the gateway, or the proxy if there is one. Addresses of the preferred family (`gateway_ip_family`) come first, each family in the resolver's order.
2. Each address gets 10 s until `TcpConnected`. The driver sets `TCP_NODELAY`. The handshake has only the deadline of its exchange.
3. At the timer or a TCP error (`Refused`, `Unreachable`, `TimedOut`, `Reset`) the core sends `Close` and tries the next address under a new `ConnId`. With none left the exchange fails as `OutOfReach`, and the next exchange resolves again.
4. From the first TCP success on, every connection of the session goes to that address, until a redirect moves the session to another host or port.
5. A failed handshake tries no other address: `Tls` is `OutOfReach`; for `CertRejected` see §3.15, `Proxy` §3.19, `TokenGone` and `PinRefused` §3.12, `Unsupported` §4.7.

**An exchange** is one request and its answer. Its deadline is 30 s after its start, 5 s for the logout, with the lookup, the connection and the handshake in it. Bytes that trickle in do not move it. The request is one `SendTls`, so one TLS record while it fits. At the deadline the core sends `Close`, logs what the gateway did not answer, and fails with `OutOfReach`.

**A POST** (`codec::http`) is HTTP/1.1 with these headers, in this order: `Host` (with the port unless it is 443), `User-Agent`, `Cookie` (when the jar holds something), `X-Pad`, `Content-Type: application/x-www-form-urlencoded`, `Content-Length`. `X-Pad` is `64 * (1 + len/64) - len` characters `0` for a body of `len` bytes. There is no `Connection` header.

**Reading the answer** (`codec::http::ResponseParser`):

- **Head.** At most 64 headers in 16 KiB. The parser looks at each byte once and refuses a head at the same byte, however the reads cut it. Only a 65th header in a head that never ends is refused later: beyond 16 KiB, or at the close.
- **Header lines.** A line without a colon or with an invalid name is skipped without a log line. Folded values lose their line breaks. A NUL, a CR without a LF, or a control character other than a tab in the status line is `Invalid`. Such a control character in a value skips the header, but is `Invalid` in one that the engine reads (`Set-Cookie`, `Connection`, `Location`, `Content-Length`, `Transfer-Encoding`), since skipping that would hide a loss (§3.17, row 28).
- **`100 Continue`** is skipped, and only the first is logged (§3.17, row 47).
- **Body.** By `Content-Length`, in chunks, or until the close; at most 1 MiB. `Invalid` are: none of the three, a negative length, another `Transfer-Encoding`, a chunk line over 1024 bytes, and trailers. The error line of a broken chunk gives only a number of bytes, since the bytes may be a key (§7.5).
- **Cookies.** The jar keeps `name=value` only. An empty value removes the cookie; a `Set-Cookie` without `=` is `Invalid`. The jar holds 64 cookies and 16 KiB. What goes beyond is dropped, with one warning per answer that gives the number, and so is the cookie it would have replaced (§3.17, row 32).
- **Close.** `Connection: close` and HTTP/1.0 close the connection after the answer. A close before the head is whole is `Invalid`; a failure, or a close within the body, is `OutOfReach` (§3.17, row 34).

**Keep-alive.** A connection that closed while idle is replaced at the next request. If a POST fails on a connection that served before, because the connection ends before the whole answer or the answer breaks the protocol, it is tried once more on a new connection, within the same deadline. An error status is an answer and brings no second try, and the tunnel GET never has one. Bytes that nobody asked for close the connection (§3.17, row 30).

**Status,** checked in this order:

| Status | Result |
|---|---|
| 401, whatever else the answer holds | `Invalid` (§3.17, row 26), "Unexpected 401 result from server" (error) |
| 200 with a body | the body, whatever `Location` says |
| any but 200, with a `Location` | a redirect, below |
| 403 | `Refused` |
| 512 | `BadCredentials` |
| 405 | `NotSupported` |
| any other, or 200 with an empty body | `Invalid` |

**Redirects** are never followed. The request fails with `Invalid`, whatever the status. The `Location` decides what else happens:

| `Location` | Effect |
|---|---|
| `https://` (exactly so) with another host or port | the session moves there: the connection closes, the jar is cleared, and the new host is resolved (with a proxy the proxy's address stays) |
| `https://` with the same host, in any case, and port | none |
| `https://` with port 0 or one out of range | "Failed to parse redirected URL '{url}': Invalid argument" (error) |
| another scheme with `://`, `HTTPS://` included | "Cannot follow redirection to non-https URL '{url}'" (error) |
| empty, `#...` or a path | none: every request has its own fixed path |

After a move the new name gets the full certificate check under the main policy. So a first setup that is redirected fails, and a reconnect can succeed on its next try. A redirect on a connection beside the tunnel changes only that run's copy of the session (§3.10).

**XML or error** (`codec::xml`), for the body up to its first NUL, checked in this order:

| Body | Result |
|---|---|
| none | `Invalid`, "Empty response from server" (error) |
| not XML | JavaScript, below |
| `<response status="error">` | the text of `<error>`, by the table below; without that element `Invalid` |
| `<prelogin-response>` with a `<status>` other than `Success` | the text of `<msg>`, by the same table |
| `<challenge>` | `Invalid` |
| `<html>` | the text of its `<body>` as JavaScript; without one `Invalid` |
| any other root | the request's own parser: getconfig and the HIP check need `<response>`, the HIP report and the logout take any |

`Invalid` here logs "Failed to parse XML server response" (error), never the content.

| Error text, compared exactly | Result | Logged at |
|---|---|---|
| "GlobalProtect gateway does not exist", "GlobalProtect portal does not exist" | `NoSuchGateway` | debug |
| "Invalid authentication cookie", "Portal name not found", "Valid client certificate is required", "Allow Automatic Restoration of SSL VPN is disabled" | `Refused` | error |
| any other | `Invalid` | error |
| none, or only white space and control characters, also in JavaScript | `Invalid`, "The gateway answered with an error, without a reason" | error |

A getconfig body that is exactly `errors getting SSL/VPN config` is `Refused` too, though it is not XML.

**JavaScript** is `var respStatus = "..."`, `var respMsg = "..."` and `thisForm.inputStr.value = "..."`, separated by `;` or white space, with nothing after it. The message is read as a JSON string, or as it is if it is none. The result is always `Invalid`:

- a status that starts with `Error`: the message at error (§3.17, row 20);
- a challenge: the message at debug;
- anything else: "Failed to parse non-XML server response" (error), and the length at debug.

**What counts as XML.** The body is parsed strictly, with the `xml` crate 1.x and an iterative builder of at most 256 levels (more bounds in §7.1). One with `<!DOCTYPE` or `<!ENTITY`, in any case and anywhere, is not XML (§3.17, row 21). If the parse fails, one recovery pass, linear in the body, repairs the text, and the result is parsed again:

- `&` becomes `&amp;`, unless it starts a predefined reference or the number of an allowed character;
- `<` becomes `&lt;` where no whole tag follows before the next `<`; `]` becomes `&#93;`;
- bytes outside the encoding become U+FFFD, and characters that XML forbids are dropped;
- comments, processing instructions and the XML declaration go; CDATA becomes text. One of these without an end cuts the document there.

The encoding is UTF-8 unless the declaration says ISO-8859-1. Of US-ASCII and windows-125x only the ASCII characters are read, and a document in any other encoding is not recovered. A byte-order mark overrides the declaration. The pass does not repair the structure: §3.17, row 27, lists what it leaves alone. What still fails is not XML.

### 3.5 Gateway answers and the settings

`codec::xml::getconfig` reads the document, and `settings::apply` applies it. The children of `<response>` are read in document order, and a later one overrides an earlier one. A number is leading white space, a sign and digits up to the first other character; text that is none is 0.

| Element | Use |
|---|---|
| `ip-address`, `netmask`, `mtu`, `ip-address-v6` | the last one only while IPv6 is on |
| `lifetime`, `user-expires` or `user_expires`, `lifetime-notify-prior`, `lifetime-notify-message` | go to gpservice in the `VpnSessionInfo` of `Event::TunnelUp`; not enforced. Without a `user-expires` above 0 the core gives the time of the configuration plus `<lifetime>` (`Core::session_info`) |
| `disconnect-on-idle` | for the script's environment, with a line; not enforced |
| `ssl-tunnel-url` | the path of the tunnel GET, as given; missing keeps the path in use. Other than `/ssl-tunnel-connect.sslvpn` is logged. A space or control character is `Invalid` (§3.17, row 17) |
| `timeout` | the rekey schedule (§3.11), for this configuration only |
| `gw-address`, `gw-address-v6` | the address that the ESP probes ping; `0.0.0.0` is allowed |
| `dns`, `dns-v6` | one list of at most 3, without duplicates |
| `wins` | at most 3 |
| `dns-suffix` | joined with spaces; `;` and `,` become spaces |
| `access-routes`, `exclude-access-routes`, and both with `-v6` | four lists, the last received first |
| `ipsec` | the ESP keys, below; read only while ESP is not off |
| `hs-key`, `enc-hs-key`, `tunnel-opaque` | NLB (§3.18) |
| `valid-period`, `default-gateway`, `in-tunnel-gw-cert-chksum` | only for NLB; no line |
| `quarantine` other than `no` | the line "WARNING: Config XML contains <quarantine> tag with value of ..." (debug), and nothing else |
| `connected-gw-ip` other than the peer address | a debug line, which asks to report it to this project, without the addresses; not compared behind a proxy (§3.17, row 24) |
| the list `IGNORED` in `codec::xml` | nothing, no line |
| any other | "Unknown GlobalProtect config tag <{name}>: {content}" (debug); with a `6` in its name "Potential IPv6-related GlobalProtect config tag <{name}>: {content}" (error), which can become the last error line (§6.6) |

**The children of `<ipsec>`:**

- **`udp-port`**, with the peer address of the main connection, is the UDP target. A first configuration without it means TLS only, with "No ESP UDP port received; the tunnel will be TLS only." (debug); a later one keeps the target it had.
- **SPIs** are hexadecimal, with an optional sign and `0x`, up to the first other character. Beyond 32 bits the low 32 count, with a warning.
- **`enc-algo`** is `aes128` or `aes-128-cbc`, `aes-256-cbc`, `aes-128-gcm` or `aes128gcm16`, `aes128gcm12`, `aes128gcm8`, or `aes-256-gcm`. **`hmac-algo`** is `md5`, `sha1` or `sha256`. Another name is an error line.
- **Keys.** `<bits>` is a multiple of 8 and matches the number of hexadecimal pairs in `<val>`; a digit that is not hexadecimal counts as 0; at most 64 bytes. An encryption key that is too long is cut to the cipher's length, and with GCM its next 4 bytes are the salt. One that is too short, or a missing salt, is filled with zeros. Both are logged at debug. A MAC key is used at its own length (§3.17, row 19).
- An `ipsec-mode` other than `esp-tunnel` only logs "GlobalProtect config sent ipsec-mode={mode} (expected esp-tunnel)" (error). Other children are ignored.

The keys are usable with a known `enc-algo`, both SPIs, both encryption keys and, except for GCM, a known `hmac-algo` with both MAC keys. Otherwise: "Server's ESP configuration is incomplete or uses unknown algorithms." (error).

**The probe address** is `gw-address-v6`, if the client has an IPv6 address, else `gw-address`, if it has an IPv4 address. "ESP magic selected from {element}" (info) names it.

With NLB the VIP candidate (§3.18), when there is one, takes the place of either until the exchange, though the line still names the element. When neither element applies, a client with an IPv4 address gets the candidate too, with "ESP magic initialized from NLB virtual IP pending tunnel control" (info).

While ESP is not off, a configuration without usable keys or without a probe address means TLS, with "Did not receive ESP keys and matching gateway in GlobalProtect config; tunnel will be TLS only." (error). If that is the first configuration, ESP is off for the whole attempt, and keys that come later are ignored.

**Applying a configuration:**

1. **No address** is `Invalid`, "No IP address received. Aborting" (error).
2. **On a reconnect or a rekey,** each address and netmask that the session had, IPv4 and IPv6, must come again unchanged. Otherwise it is `Refused`, "Reconnect gave different {what} ({new} != {old})" (error). One that it did not have may appear, and NLB has exceptions (§3.18, N5). Routes and DNS may change, but the device, the reported `Configuration` and the script's environment stay as they came up.
3. **MTU.** A `<mtu>` other than 0 is used as given. Without one a later configuration keeps the MTU in use, and the first computes it (`esp::mtu`), with "No MTU received. Calculated {mtu} for ..." (error):
   - It starts from the user's MTU, if set. Otherwise from the path MTU (1406 if unknown, at least 1280), less the IP header (20, IPv6 40) and that of UDP (8) or TCP (20); TLS takes the MSS of the main connection instead, if known.
   - For TLS, 5 bytes go off.
   - For ESP, the 8 bytes of its header, the IV and the ICV go off, the rest is rounded down to a multiple of 16, and 2 bytes go off for the trailer. With GCM the 8 bytes of the IV go off after the rounding instead.
   - The TLS calculation applies without an SA and with ESP off (§3.17, row 1).

   A given or kept MTU below 1280 with IPv6 logs "IPv6 configuration received but MTU {mtu} is too small." (error). A computed one is not checked.
4. **The interval of dead peer detection** (`dpd`) is the forced one, else 10 s. The keepalive interval is the same.

### 3.6 Transport

**ESP starts,** when a setup brought an SA:

1. The probe counter is 0, and `OpenUdp` opens the socket from the main connection's local address, or unbound if that bind fails.
2. Three probes go out, with the sequence numbers 0, 1 and 2. The counter is then 2.

A socket that does not open logs "Connect UDP socket: {error}" (error), once per burst, and the next probe tries again (§3.17, row 35). With NLB each probe here and in §3.8 is a probe call of §3.18, which may send a request, a keepalive or nothing.

**Back to `Probing`.** A dead peer, a lossy verdict, a receive error (all below) and a pause (§3.13) bring the state back there. The SA and the counter stay, the socket closes and the work beside the tunnel stops. There is no burst: the next probe opens a new socket.

**The rules of `Probing`.** Probes go out in rounds:

1. **Repeat:** with the counter at 5 or less, and 1 s after the last transmission, the counter goes up by one and a probe goes out. After a burst these are the numbers 3 to 6.
2. **New round:** else, from 60 s after the start of the round, the counter becomes 1, a new round starts now, and a probe goes out.
3. **Fallback:** from 5 s after the start of the round, or at once after a lossy verdict, the tunnel falls back to TLS. This is checked after 1 and 2, in every `handle`.

- **The round starts** with the burst or with rule 2. The HIP check between the configuration and the burst does not count in the 5 s: far away it alone can take that long (§8.3, `far.rs`). A pause puts the start long ago.
- **The last transmission** is the burst, a probe of rule 1 or 2 whether or not it left, or a data packet that left. Probes of dead peer detection and of the health raise the counter but do not count here.

**When a probe is answered,** in this order: the main connection closes, the health check starts (§3.8), and the queued packets go out over ESP. Data that comes in `Probing` is delivered too.

**Dead peer detection in `Esp`.** A probe goes out `dpd` after the last authentic packet, and again every `dpd/5` in whole seconds, at least 1. So with the default of 10 s five can be answered in time, and four at a round trip of 2 s: a path that loses some datagrams does not count as dead. More than `2 * dpd` after that packet the peer is dead, and the state is `Probing`, whose rules run in the same `handle`. There is no keepalive on ESP. The health follows (§3.8); its lossy verdict brings the fallback at once. While the driver creates the device it reads nothing, so `TunUp` counts as a sign of the gateway, over TLS too: on Windows a new adapter can take longer than `2 * dpd`.

**A receive error,** such as ECONNREFUSED after an ICMP port unreachable, in `Esp` or `Probing`:

- The socket closes, and the state is `Probing`. The health counts no failure.
- Rules 1 and 2 are skipped in that `handle`, but rule 3 applies. So once ESP has carried the tunnel for a while, the tunnel goes to TLS at once and stays there until the next configuration.
- Within the 5 s the rules go on at the next `handle`, so ESP can still come up when the gateway opens its port late. If nothing else wakes the core, that `handle` comes when the 5 s are over, or already 1 s after the error as long as the engine has not begun to bring up the device (§5.1).

**The fallback:**

1. The SA is retired and the socket closes.
2. The tunnel GET goes out on the main connection if that is still open, as in the first 5 s after a setup, else on a new one.
3. At `START_TUNNEL` the state is `Tls`, and the health hears of it (`replaced`, §3.8). Under the policy `on-loss` a rekey may be due later (§3.11). `OutOfReach` starts a reconnect. Any other failure quits with "GPST connect failed".

**The tunnel GET** (`codec::tunnel_get`) is the one line `GET <path>?<user and authcookie> HTTP/1.1` and an empty line, without headers, in one record. The two cookie fields are raw and in the cookie's order. With NLB `&install=yes`, `&preferred-ip=` and `&preferred-ipv6=` follow, the last two only when set. The answer is:

| Answer | Result |
|---|---|
| `START_TUNNEL` | the tunnel; what follows goes to the frame decoder |
| a line that starts with `110 ` | the NLB form (§3.18) |
| a line that starts with `HTTP` | 502 `Refused`, any other `Invalid` |
| anything else, or 512 bytes undecided | `Invalid`, with the length only |
| closed before any byte | `GatewayClosed`, "Gateway disconnected immediately after GET-tunnel request." (error) |
| closed or failed later | `OutOfReach` |

**Frames** (`codec::gpst`) have a header of 16 bytes: the magic `1a2b3c4d`, the ethertype (2), the length (2), and `01 00 00 00 00 00 00 00`. The ethertype is `0800` or `86dd` for a packet and 0 for a sign of life. A request for one is the magic and 12 zero bytes. The engine sends one frame per record but reads a byte stream, since TLS does not show the bounds of a record. Every whole frame counts as a sign of life. A wrong magic or another ethertype is logged with a dump of the header and quits with "Unknown packet received"; odd bytes 8 to 15 are only a debug line.

**Timers in `Tls`:**

- Dead peer detection as above, with a request frame for the probe.
- A request frame also goes out one keepalive interval (§3.5) after the last transmission, unless data waits.
- A write that stalls does not stop dead peer detection, and does not hold up a rekey (§3.17, row 18).
- A dead peer, a closed or failed tunnel connection, and a rekey lead to a reconnect (§3.12).

**The queue** holds at most 32 packets from the device while nothing carries the tunnel. When it is full, `accepts_tun()` is false. A packet that the core answers itself (§5.5) takes no room in it.

**Before the device is up** (§5.3) what the gateway sends waits, and goes to the device in order right after `Event::TunnelUp`, also if the connection is gone by then. From 64 KiB on, with the room around each packet, `accepts_data()` is false and the driver leaves the rest in the socket (§2.7). As nobody hears the gateway then, the timers of the tunnel stand still, ESP probes and fallback included, and start again when the device is up.

### 3.7 ESP data path

The client offers the algorithms of the getconfig body (§3.3) and accepts every suite of §1.3.

**Sending** (`Outbound::seal`):

- **Next header** 41 for a packet whose first nibble is 6, else 4.
- **Sequence numbers** start at 1 for each SA. From 2^32 - 2^20 on (`SEQ_REKEY`) the engine asks for a rekey under any policy (§3.11). 2^32 - 1 (`SEQ_END`) is never sent: "ESP sequence numbers used up" (info), and the fallback to TLS.
- **CBC.** The padding is the bytes 1 to `padlen`, with `padlen = 15 - ((len + 1) % 16)`. Encryption comes first, then the MAC over SPI, sequence number, IV and ciphertext, cut to 12 bytes for MD5 and SHA-1 and 16 for SHA-256. The first IV of an SA is random, and each next one is `AES_k(MAC[0..16] XOR last ciphertext block)`, which nobody can predict without the key.
- **GCM.** `padlen = (16 - ((len + 2 + 8) % 16)) % 16`, with the same padding bytes. The nonce is the salt (4) and the IV (8), and each packet gets a fresh random IV. If none can be had, the packet is dropped with "Failed to generate ESP GCM IV" (error). The additional data is SPI and sequence number, and the tag is cut to the ICV's length.

The golden vectors pin the bytes (§8.7). A `Packet` has 24 bytes of room before it and 81 after it, and is sealed in place.

**Receiving** (`Inbound::open`), in this order:

1. **Length:** a datagram that is not longer than its header and ICV is dropped, uncounted.
2. **SPI:** only that of the current SA (`unknown_spi`).
3. **Authentication,** in constant time (§7.2), then decryption. A CBC ciphertext that is not whole blocks fails here too (`forged`).
4. **Replay:** each number once, and none more than 64 behind the highest accepted (`stale`).
5. **Trailer:** the next header is 4 or 41 (§3.17, row 48), and at least one byte of packet is left. CBC padding must be the bytes 1 to `padlen`, for any length up to 255; GCM padding is not checked. The first such packet of each kind of an SA logs an error line (`malformed`; §3.17, row 11).

A datagram that fails is as if it never came. One that passes counts as a sign of life. A probe answer never goes to the device. A data packet does, waits while the device comes up (§3.6), and is dropped before that.

**Probes** (`esp::probe`) are ICMP echo requests from the client's tunnel address to the probe address of §3.5:

- **IPv4:** id `4747` in both headers, DF, TTL 64. **IPv6:** hop limit 128 and a random id.
- **The source** is `255.255.255.255`, or `::`, when the client's address does not parse, as an IPv6 address with a prefix length does not.
- **The sequence number** is the probe counter, which bring-up, dead peer detection and the health share.
- **The payload** is `monitor`, two NUL bytes and `pan ha ` with a space at the end (16 bytes) for CBC. GCM adds ``0123456789:;<=>? !"#$%&'()*+,-./`` (48 bytes). With NLB the bytes `10` to `17` (hexadecimal) follow that for every suite (56 bytes).

**An answer to a probe** is a packet from the probe address with that payload:

- IPv4: version 4, at least 21 bytes, protocol 1, type 0 at `4 * IHL` and the payload at `4 * IHL + 8`;
- IPv6: version 6, at least 41 bytes, next header 58, type 129 at byte 40 and the payload at byte 48.

More bytes may follow. The id, sequence number, checksums and destination are not checked. With NLB an answer counts only after a control request was answered (§3.18).

### 3.8 ESP health

Dead peer detection sees only silence. `esp::health::EspHealth` also finds an ESP that loses most packets, and one that fails after each rekey. Its numbers are in `HealthLimits`.

**What it is told:** each data packet sent, and taken back if it did not leave; each authentic packet received, in any state; each datagram dropped as unknown SPI, forged or stale; ESP coming up; each failure, by a dead peer or a lossy verdict but not by a receive error; new keys after each reconnect, and whether a rekey brought them; each fallback that succeeded.

**Suspicion.** A window starts with the first data packet sent, and is judged at the first `poll` 2 s later. If it holds at least 5 packets sent and fewer than half as many received, a check starts, unless the last one ended less than 10 s ago.

**The check** sends a probe at once, and then one each second (`poll` runs in `Esp`, after dead peer detection):

- The counts of probes and answers start again at the first packet heard. One silence of 5 s per check is forgiven: they start again at the packet that ends it.
- A probe that did not leave does not count, and an NLB request or keepalive is no probe.
- **5 answers:** ESP is healthy, and the check ends. The line that says so comes at most once in 10 minutes.
- **6 probes unanswered** when the next is due, with a packet heard in the last 5 s: ESP is lossy, but only if this gateway is known to answer probes. Otherwise the check just ends. A total silence is left to dead peer detection.

**A gateway is known to answer** once it answered a probe more than 5 s after ESP came up, for the rest of the attempt. A late answer to the burst does not show it.

**A failure** logs how long ESP carried the tunnel and what came in, and during a check also the counts of that check.

**Until the next login.** When a fallback succeeds, and a rekey brought the failed keys less than 10 minutes before, ESP is off for the rest of the attempt if the failure was lossy, or was the second of this kind. An ESP that was up for 10 minutes with its keys sets the count back to 0.

**Waking.** `deadline` gives the next probe during a check, and otherwise the end of a window that holds at least 5 packets sent: one with fewer cannot be bad.

### 3.9 HIP

**The check** runs in every setup (`core::hip`):

1. `POST /ssl-vpn/hipreportcheck.esp` with `client-role=global-protect-full&<cookie>[&client-ip=A][&client-ipv6=A6]&md5=M`.
2. `<hip-report-needed>` is `no` (done) or `yes`. Anything else is `Invalid`.
3. Without a wrapper the check is done. At the first setup an error line says that the gateway wanted a report.
4. `RunHip` starts the wrapper (§7.4), with these arguments, in this order. After 60 s it is stopped with `Abandon`.

   ```
   --client-version V --client-os Linux|Windows|Mac --os-version O [--host-id H]
   --cookie <portal, user, domain, computer, preferred-ip, preferred-ipv6>
   [--client-ip A] [--client-ipv6 A6] --md5 M
   ```

   Any process can read a command line, so `authcookie` and `persistent-cookie` are never in it.
5. `POST /ssl-vpn/hipreport.esp` with the fields of step 1, but `&report=<the output, URL-encoded>` in place of `md5`. Any XML that is no error is a success.

**`M`, the csd token** (`Cookie::csd_token`), is computed once per `Core`: the lowercase hexadecimal MD5 of the raw cookie without `authcookie`, `preferred-ip` and `preferred-ipv6`, the rest joined by `&` in the cookie's order.

**A wrapper that fails** gives `Invalid`: a timeout, a non-zero or abnormal exit, a missing wrapper or home directory, no output, a NUL in it, or a shell that cannot start. Output over 1 MiB gives `HipTooBig`. None of them is `OutOfReach`, since they say nothing about the gateway.

**The schedule.** The next check is due an interval after the last setup or the last scheduled check. The interval is 3600 s by default, and 0 means the default. The check goes out without a wrapper too.

### 3.10 Work beside the tunnel

A gateway can take seconds over its first answer on a new connection. So the scheduled HIP check runs on a connection of its own, and a rekey is prepared there: it starts with a HIP check, and the tunnel moves to that connection once the gateway answers on it.

**State** (`core::background`): at most one run, with its own connection and its own copy of the session's host, address and cookies; the two schedules; the "failed once" flag.

**When.** Only in `Esp` and `Tls`. In `Esp` the core looks for due work once dead peer detection and the health have run. In `Tls` it does so after the frames read and the packets written, but before dead peer detection, so that a run that ends in the same `handle` as a dead peer still counts.

**Start.** The run connects to the session's address and does the check of §3.9. A certificate that the TLS library refuses passes there only with the key of the main connection (`VerifyPolicy::KnownKey`, §3.16). A rekey that falls due during a HIP check takes over its run.

**End:**

| Run | Result | Then |
|---|---|---|
| rekey | success | the attempt-reconnect script, if the device is up or on its way, while the tunnel still carries (§3.17, row 36); then the reconnect on this connection, or on a new one if it closed |
| rekey | failure | the connection closes, and the reconnect uses a new one |
| rekey for a lost ESP | failure, or the connection closed before the tunnel moved to it | the tunnel stays on TLS: the run ends as the HIP check that it is (below), and the rekey is due again after `rekey_after_loss` (§3.17, row 50) |
| HIP | success | "failed once" clears |
| HIP | `Refused`, `BadCredentials` | quit |
| HIP | `OutOfReach`, `TokenGone`, `PinRefused` | "failed once" clears; again in 60 s, without a limit |
| HIP | any other | the first time "failed once" is set, and again in 60 s; the second time quit |

After a HIP check that failed, a rekey for a lost ESP that falls due before the next try waits for that try and takes it over. A check of its own could meet the same trouble at once and count as the second failure.

**Stop.** A return to `Probing`, a fallback, a reconnect (except for the connection that it takes over), a pause and the end stop the work. Its connection closes, its wrapper is abandoned, a script that has not started is taken back, and the work is due again at once. A new configuration clears a stopped rekey.

**If the tunnel fails during the script of a prepared rekey,** through a dead peer, a closed connection, a receive error, a lossy verdict, the last sequence number or an unknown packet, the failure is logged, the old transport is left at once, and the rekey goes on from that script on its prepared connection. Over ESP a dead peer in the same `handle` as the end of the run comes first, and stops the run. A pause stops the rekey (§3.13).

**The rekey itself:** the main connection closes, then ESP, and then getconfig, the HIP check and, if needed, the tunnel GET run on the prepared connection. So that connection carries a HIP check, getconfig and a second HIP check, with a second report if the gateway asks each time.

- The old transport closes first, because nobody knows how a gateway treats two tunnels of one cookie. A packet on its way at that moment can be lost (§8.6).
- While the device comes up, a rekey can be prepared, but its script waits for the connect script. So no second configuration is fetched before the device is up.

### 3.11 Rekey policy

`RekeyPolicy` (in tunnel-types) is chosen per attempt (§4.6). The default has no timed rekey: new keys come when ESP was lost.

`T` is the `<timeout>` and `L` the `<lifetime>` of the latest configuration, in seconds, `L` with its low 32 bits. The schedule counts from that configuration. The floor is 60 s (`Limits::rekey_floor`).

| Policy | Value | Rekey |
|---|---|---|
| `OnLoss`, `rekey = on-loss`, the default | | none on a timer; one when ESP was lost and the tunnel has run over TLS for 120 s (below) |
| `Gateway`, `rekey = gateway` | `T > 60` | after `T - 60` s, without a floor |
| | `0 < T <= 60` | at the floor, with a warning |
| | `T <= 0` | none, with a warning |
| `Lifetime`, `rekey = lifetime` | `L > 0` | after `L - 60` s, at least the floor; `<timeout>` is not used |
| | `L <= 0` | none, with a warning |
| `Interval`, `rekey = <60 to 86400>` | | after that many seconds, at least the floor, with a warning below it |
| `Off`, `rekey = off` | | none |

A missing element means no timed rekey and no warning.

**New keys for a lost ESP,** under `on-loss` alone:

1. **What asks for them.** ESP carried the tunnel with the present keys, and a fallback succeeded: after a dead peer, a lossy verdict, a receive error, or a pause after which the old keys got no answer. ESP that never came up with its keys asks for nothing, as with a blocked UDP port. Neither does one that is off until the next login (§3.8). There it stays on TLS until the next reconnect.
2. **The wait,** `Limits::rekey_after_loss`, counts from the start of the tunnel over TLS. A session that ended lost ESP 48 s before TLS (§8.11), and it has to end without a rekey in between. Short trouble of the network is over by then too.
3. **The rekey** is that of §3.10. If it cannot be prepared, the tunnel stays on TLS, and the rekey is due again after another wait. Only the rules for a failed HIP check can end the session.
4. **One loss gives one rekey.** Its keys are on trial like those of a timed one (§3.8), and if ESP does not come up with them, nothing more is asked for. A new configuration takes back a rekey that was asked for.
5. **After two tries in a row that were in vain** nothing is asked for until the next reconnect. In vain is a rekey after which ESP is lost again within the 10 minutes of the trial, whatever the cause: §3.8 counts no receive error. So is a preparation that succeeded, but whose connection the gateway closed before the tunnel moved to it. A path that refuses ESP a while after each configuration, or a gateway that closes each connection after its answer, would else cost a try every two minutes. A loss that comes later, or with the keys of a reconnect, starts the count again.

**The `<timeout>` is most likely no age of the keys.** The vendor's manual describes an "Inactivity Logout" of a gateway, 180 minutes by default: it logs a user out when no traffic or no HIP check came for that long. The HIP check of each hour starts that time again. A gateway with a `<timeout>` of 180 minutes kept one set of keys for 12 hours (§8.11).

**What the default costs** depends on what the gateway does at its `<timeout>` without a rekey:

- It keeps the keys: nothing. One set of keys lasts for the session.
- It drops the keys: each time a gap until dead peer detection finds out (`2*dpd`) and the new probes got no answer (5 s), with the default of 10 s some 25 s in all; then about two minutes over TLS (`a_gateway_that_drops_the_keys_at_its_timeout`, §8.3).
- It ends the session: the login is over at `<timeout>`. Such a gateway needs `rekey = gateway`.

If ESP stays blocked after a loss, as on a network that lets no UDP through, the rekey costs the tunnel over TLS a gap of up to 5 s and gives nothing for it. That is why ESP that does not come up asks for no other one.

**Under every policy:**

- **The floor** keeps a value from causing a storm of rekeys. Only the gateway's own `T - 60` is used below it (§3.17, row 7).
- **`<lifetime>`** may be the total of the session or what is left of it; no real gateway has confirmed either. Both stay bounded. A total gives a rekey every `L - 60` s. A remainder gives the first rekey 60 s before the end, and at most one more at the floor, not a shrinking series. Each configuration logs `L`, which shows which it is (§8.11).
- **Used-up sequence numbers** (§3.7) bring a rekey under every policy.
- **Under `Off`** an ESP that fell back to TLS returns only at the next reconnect, and the rule "until the next login" (§3.8) comes into play only after a rekey for used-up numbers. Timed rekeys bring ESP back at the next one that is due.
- **The HIP schedule** does not depend on the policy.
- **The log** has a line with the lifetime, the policy and the next rekey at each configuration, and one with the reason at each rekey (§6.4).

### 3.12 Reconnect

**Triggers:** a TLS dead peer; a tunnel connection that closed or failed; a rekey; `OutOfReach` from the tunnel GET of a fallback. Any other failure of that GET quits the session with "GPST connect failed" (§3.14). An ESP death is no trigger: it goes back to the probes (§3.6).

**Steps:**

1. Stop the work beside the tunnel, but keep the connection that a rekey prepared. A trigger that comes during the script of a prepared rekey starts that rekey (§3.10).
2. Close the main connection and the UDP socket. The data plane goes `Off`. The device stays up, and packets wait in the queue (§3.6).
3. The budget is `reconnect_timeout`. The first wait is 10 s.
4. **Each try:**
   1. If the device was up or on its way when this reconnect began, run the attempt-reconnect script and wait for it. The packaged script restores the host route to the gateway there. A prepared rekey has run it already, or waits for the run that began beside the tunnel (§3.10).
   2. Run a setup (§3.3).
5. **Success:**
   - report the transport;
   - if the device was up or on its way when this reconnect began, run the reconnect script, then log it and give `Event::Reconnected`. A reconnect that began before that gives neither;
   - tell the health check of the new keys (§3.8), and with an SA start the probes with a burst.
6. **Failure,** checked in this order:
   1. The token is gone or refused the PIN, or the budget is spent: stop.
   2. `Refused`: the session is over, stop.
   3. Otherwise wait. The wait is taken from the budget and grows by 10 s, up to 100 s. The time of the try itself is not counted, and a budget of 0 means one try.
7. **Stop:** quit with "GPST connect failed", which logs out (§3.14). The attempt ends with the code of the last failure. What gpservice does then is in §4.1.

`BadCredentials` (HTTP 512) is retried here like any other failure: only `Refused` says that the session is over.

**Interruptions.** A pause restarts the loop at once with a fresh budget (§3.13). A cancel quits with a logout.

**A removed smart card.** When a signature fails and gpapi's `token_present` says that the token is gone, the attempt ends at once with `TokenGone`, since the session cannot sign again. gpservice makes `SmartCardRemoved` of it. A HIP check beside the tunnel that meets this counts as `OutOfReach`, and the tunnel goes on. On Windows `CardKey::present` in gpapi says it (`utils/cng.rs`), from the code that the provider gives:

- Only a code that says that the card is gone counts, such as `SCARD_W_REMOVED_CARD` or `SCARD_E_NO_READERS_AVAILABLE`, and only when a second look says so too. The first one can be about a card that is back, or that another program reset. Any other failure says nothing of the card, so the reconnect goes on and meets it itself. Neither look gives a PIN.
- At `NCryptOpenKey` two more codes count: `NTE_BAD_KEYSET`, since no card that is in has the key, and `NTE_SILENT_CONTEXT`, since the only window that this call can need asks for the card. So a tunnel ends for another card in the reader too. Microsoft does not say which code a silent call gives when the card was pulled from a reader that stays, and no real card has shown it.
- When the computer wakes up, the reader and the smart card service of Windows come back some seconds after it. So a card that seems to be gone counts as there from the order to sleep until 25 s after the wake-up (`Resumer` in `apps/gpservice/src/vpn_task.rs` tells it). A card that was taken out meanwhile ends the tunnel at the first try after that.
- Windows ends its smart card service with the last reader. A process that used it before can go on to hear that afterwards, so the next opening of the key starts a new one.

**A refused PIN is never tried again,** since a card locks after a few wrong ones:

- The identity is opened once per attempt, before the first connection, and serves every handshake of it.
- When the token answers with `TokenErrorKind::PinIncorrect`, `PinLocked` or `PinRejected` while the identity opens or during a signature, the `Tunnel` keeps the token's words. From then on nothing of it asks the token again: no later `connect()`, no HIP check, no logout. Signatures take turns under the same lock, so two handshakes at once give a wrong PIN once.
- The attempt ends with `PinRefused`, at the first setup and at a reconnect, without another try. The line with the token's words stays the last error line (§6.6). A HIP check beside the tunnel counts it as `OutOfReach`, and the tunnel goes on until the next connection it needs.
- **In gpservice** a new link has a new `Tunnel`, which would give the wrong PIN again. So this end is final there too: `Tunnel::refused_pin()` tells it apart, not the code. The sign-in, the ticket, the extension and the `TunnelSpec` share one `RefusedPin` (`apps/gpservice/src/client_identity.rs`), which also asks the running tunnel, and tells it with `Tunnel::refuse_pin` what the others met. Once the PIN is refused, the ticket logs out without the certificate (§4.4), an extension fails before any request, a tunnel that ends is not built again, and automatic mode gives the PIN to no other gateway. The user reads that the PIN is wrong or that the card is locked.
- **On Windows** the PIN holds for one attempt or one look at a server. Windows keeps the PIN of a card for a process and has no documented call to forget it, so gpapi (`utils/cng.rs`) has each `CardIdentity` make its calls in a process of its own (§7.4). All copies of the identity share that one, and it ends with the last of them. The next attempt gives its PIN to the card again: one that the user changed works there, and the card itself counts a wrong one, of whichever user. When the process ends, hangs or answers nonsense while it has a PIN that no signature came of yet, nobody knows what the card made of it. The identity then gives the PIN to no other process either, and the error has the kind `PinRejected`: it ends the attempt as a refused PIN does, also when the tunnel was up, and GP Client gives such a PIN to the card again only when the user types it. The text says what happened, and that nobody knows whether the PIN is right. An extension that meets it later says that the card refused the PIN or failed while it had it. After such an end at another time only that call fails, and the next one starts a new process. Whether the key signs with RSA-PSS stays known for as long as the service runs, since each trial can take a touch.
- **How long Windows keeps the PIN** the driver of the card says (`NCRYPT_SCARD_PIN_INFO`). When it does not, the log has the reason, and it goes as if Windows keeps the PIN for the process. That costs no try, whatever the truth is. Without a kept PIN a signature fails for the want of it, and the card gets the PIN once more only when a signature came of it before. A card that gets the PIN for each signature gets it again after `SCARD_E_UNSUPPORTED_FEATURE` or `NTE_NOT_SUPPORTED` too, as its driver had the PIN by then. After `NTE_BAD_FLAGS` or `NTE_BAD_ALGID` it does not, since Windows can give these before it asks a card. When only a window of Windows could ask for the PIN, the first signature fails without it.

### 3.13 Pause

gpservice calls `Link::pause` after a resume from sleep (`Run::resume` in `apps/gpservice/src/vpn_task.rs`).

| Where the attempt is | What happens |
|---|---|
| before the first setup succeeded, also while the client certificate still opens | an error line says so (§6.3); everything closes and the attempt ends with `Interrupted`, `never_up`, without a logout |
| running or reconnecting | the steps below |
| quitting or ended, or after a disconnect | nothing |

1. Stop the work beside the tunnel, which becomes due again. Close every connection and the UDP socket.
2. Give `Event::Reconnected` at once, before the gateway answers and whether or not the device is up.
3. **Without an SA, over TLS, or with a fallback under way:** a reconnect (§3.12). In the reconnect loop that starts it again with a fresh budget.
4. **With an SA** in use: the probes go on with the same keys. There is no burst, the probe counter and the time of the last ESP transmission keep their values, and the round counts as long past. The rules of §3.6 then apply in the same `handle`:
   - rule 1 applies when the counter is at 5 or less and nothing went out over ESP in the last second: one probe, and rule 3 falls back to TLS at once;
   - otherwise, which is the usual case while traffic flows, rule 2 starts a new round: one probe, up to 5 s of repeats, then ESP or the fallback.

   The first probe opens a new socket from the last local address, or unbound when that address is gone. A fallback sends the tunnel GET on a new connection, without a new getconfig.

### 3.14 Cancel, quit and logout

**A cancel before the first setup succeeded** closes everything and ends with `cancelled` and `never_up`, without a logout, which is then left to gpservice (§4.4). `Tunnel::disconnect()` latches, so a `connect()` after it returns `Cancelled` at once and contacts no gateway. A second `connect()` while one runs returns `Exited(1)`, with a warning.

**Once a setup has succeeded,** a cancel, or a failure that no reconnect can mend, makes the session quit, with a logout. "Ending the session: {reason}" (debug) names the reason:

| Reason | When |
|---|---|
| "Aborted by caller" | a cancel |
| "GPST connect failed" | the reconnects stopped, or the tunnel GET of a fallback failed other than by `OutOfReach` (§3.12) |
| "HIP check or report failed" | a HIP check beside the tunnel gave `Refused` or `BadCredentials`, or failed in another way for the second time (§3.10) |
| "Unknown packet received" | a frame of an unknown type on the TLS tunnel (§3.6) |
| "Set up tun device failed" | the device, or a script that cannot start while it comes up |
| "Tunnel script exited" | the program in the place of the device ended (§5.1) |

Then, in this order:

1. Stop the setup and the work beside the tunnel, and close the main connection and the UDP socket. Packets that wait are dropped, and so are scripts that did not start yet. From here on no line becomes the last error line (§6.6).
2. **The device goes down:** run the disconnect script if the device is up, after a script that still runs. Then `CloseTun`: on Linux the driver drops the device. On Windows the setup has given the network back by then, and the adapter goes at the end, since to remove it can block the thread that serves the logout. On both it calls `on_device_gone`.
3. **Logout,** in the same step as 2 and beside it, on a new connection to the address of the session, under the main `VerifyPolicy`: `POST /ssl-vpn/logout.esp`, with the whole cookie as its body, verbatim. It has 5 s, the connect included.
4. `End`, after both.

- **The machine does not wait for the gateway:** a logout takes three round trips, and 5 s when nobody answers (#126). Nor does the logout wait for a script, which can hang.
- **The way of the logout.** The disconnect script takes the gateway's host route away under it. What is left can be the better route of another uplink or another VPN, whose network does not know the address of the connection, or the default route into the tunnel, until its device is down. So the driver asks the kernel which interface leads to the gateway, before the script can start, and binds the socket of a `Connect` with `keeps_way` to it (`crates/gpst/src/uplink.rs`): the routes over that interface stay.
  - Not over IPv4 when another interface is in the same network, as with a cable beside Wi-Fi. Linux answers there for each of its addresses on every interface, so the answers of the gateway can come in over the other one, where a bound socket refuses them. Without the binding the logout goes on over either: both lead to the same router. It gets lost there only when the tunnel takes every route and the script then hangs.
  - When the kernel gives no interface, the logout goes without a binding too.
  - Windows needs none: it sends what has the address of an interface over that interface.
- **The next tunnel** waits for both (§2.7). gpservice shows `Disconnecting` until then, or until its `STOP_LIMIT` (5 s), which an unanswered logout can use up: the session still exists at the gateway, and a new connect could not begin. The service then logs a warning and lets the tunnel end by itself.
- **After a failure** gpservice leaves `Connected` as the device goes, since everything goes outside the tunnel from then on, though the logout can take its 5 s (`Run::device_gone`). It shows the end of a session that is over. Else it shows `Reconnecting`, whose first wait begins after the logout; a removed card or a refused PIN is known only then, and ends it. A resume from sleep does nothing from there on: the route that it would pin nobody would take back.
- A cancel during the logout of a failure makes the end `Cancelled` and changes nothing else; a second cancel does nothing.

**On `Action::End`, the driver:**

1. drops the connections, whose tasks end;
2. kills the process group of the HIP wrapper;
3. drops the UDP socket, stops the program in the place of the device, and drops the device if it is still there;
4. waits at most 1 s for the wrapper to end.

`connect` then maps `End` to `ConnectEnd` (§3.15) and shuts the runtime down with a limit of 500 ms, so that a cancel ends within 1 s also while a signature or a lookup blocks its thread, which then ends by itself. After that the next `connect()` can start. What programs still have over the tunnel is closed by whoever knows that no other tunnel follows (§5.5).

### 3.15 Failures and how an attempt ends

| `Failure` | errno | From |
|---|---|---|
| `Refused` | -EPERM | 403; the four error texts that end a session (§3.4); "errors getting SSL/VPN config"; 502 on the tunnel GET; a changed address |
| `BadCredentials` | -EACCES | 512 |
| `NoSuchGateway` | -EEXIST | the error text that the gateway or portal does not exist (§3.4) |
| `NotSupported` | -EOPNOTSUPP | 405; a first setup that §4.7 classifies as unsupported, a client key that nothing here signs with included |
| `Invalid` | -EINVAL | a 401 (§3.4), any other error text, malformed answers, a close before the head of an answer is whole, a JavaScript error or challenge, redirects of any status, a HIP wrapper that failed or ran out of time (§3.9) |
| `OutOfReach` | -EIO | connect, any other handshake failure, a certificate refused after the first setup, a proxy that refuses (§3.19), a deadline, a read or write error, a close within a body, an unknown frame |
| `GatewayClosed` | -EPIPE | the gateway closed right after the tunnel GET |
| `Interrupted` | -EINTR | a pause before the tunnel was first up |
| `HipTooBig` | -E2BIG | the HIP wrapper wrote over 1 MiB |
| `TokenGone` | -ENODEV | a signature failed and the token is absent (§3.12) |
| `PinRefused` | -EKEYREJECTED | the token refused the PIN, or can have done so (§3.12) |
| `TunProgramExited` | -EPIPE | the program in the place of the device ended (§5.1) |
| `Local` | 1 | the device; a script that cannot start while the device comes up; a runtime that cannot start; a second `connect()` while one runs (§3.14) |

**From `End` to `ConnectEnd`** (`End::connect_end`), in this order:

1. `PeerCertRejected`, when no setup ever succeeded and the certificate of the main connection was refused. Later a refused certificate is `OutOfReach` and is tried again.
2. `Cancelled`, when cancelled.
3. `Exited(errno)`. Only `Exited(-EPERM)` says that the session is over (`ConnectEnd::session_ended()`).

`ended_failure` in `apps/gpservice/src/vpn_task.rs` makes the user's message of it. §4.1 has the ends after which gpservice builds no new tunnel.

### 3.16 Certificates

**The tunnel uses the TLS library that signed in:** rustls with ring for a client certificate on a PKCS#11 token, and OpenSSL for one from a file or for none. A gateway or a key that the sign-in handled then works for the tunnel too. rustls alone would not do: it has no CBC suite and no RSA key exchange, and ring signs neither with P-521 nor with an RSA key outside 2048 to 4096 bits. Both sit behind `TlsSession` in `crates/gpst/src/tls.rs`. The connection task has one pump and one handshake offload for both (§2.3), and the core does not know which one runs.

**The check of the gateway's certificate** (`crates/gpst/src/verify.rs`; `Verifier` for rustls, a callback for OpenSSL):

1. The library's own check comes first, with the host name or address, against the system's CA certificates, which are loaded once per `Tunnel`. No other CA file is read. Only a test can give other roots (`TestHooks::roots`), with a feature that no shipped build has (§8.10). There is no environment variable for it, as that would hold for the whole process.
2. When that check fails, `gpst_core::verify::decide` gives the verdict from the pin, the reason and the policy. The pin is `pin-sha256:` and the SHA-256 of the certificate's SubjectPublicKeyInfo in base64 (44 characters), as gpapi computes it at the sign-in. A certificate whose key cannot be read matches no pin.

| Policy | Accepted when |
|---|---|
| `Main { ignore_errors: true }` | always |
| `Main { pin: Some(p) }` | the pin equals `p`, all of it |
| `KnownKey(k)`, for a connection beside the tunnel | the key is that of the session's last main connection. The session's `ignore_errors` and pin do not count |
| otherwise | never; `peer_cert_rejection()` then has the pin and the reason |

**What is logged.** Every verdict other than the library's own yes comes after "Server certificate verify failed: {reason}" (info).

| Verdict | Line |
|---|---|
| accepted by the library, or as the known key | none |
| accepted as errors are ignored | "Accepting the server certificate though {reason} (TLS errors are ignored for this connection)" (warning) |
| accepted by the pin | "Accepting the server certificate though {reason}: it is the one the gateway sign-in verified" (info) |
| refused under `Main` | "Rejecting the server certificate {pin}: {reason}" (error), which stays the last error line (§6.6); "Failed to open HTTPS connection to {host}" follows as a warning |
| refused under `KnownKey` | none |

| rustls | OpenSSL's verify result | Reason |
|---|---|---|
| unknown issuer | 2, 18, 19, 20, 21, 27 | "signer not found" |
| expired | 10 | "certificate expired" |
| not yet valid | 9 | "certificate not yet activated" |
| wrong name | 62, 64 | "certificate does not match hostname" |
| anything else | anything else | "certificate invalid" |

`PeerCertRejection::problem()` in `crates/tunnel-types` reads these words.

**A pin replaces the check of the chain and the name, never that of the handshake's signature.** Both libraries check the signature themselves, whatever the verdict.

**TLS settings,** built once per `Tunnel`:

- **rustls:** TLS 1.2 and 1.3, or 1.2 alone for an RSA key on a token without PSS (`protocol_versions` in gpapi).
- **OpenSSL:** TLS 1.2 or later. Suites, groups and signature algorithms are the system's, so its crypto policy holds as for the sign-in, and so does what `gpclient --fix-openssl` sets.
- No ALPN. SNI has the host name, and is absent for an address.
- No session resumption.
- **Renegotiation** under TLS 1.2: OpenSSL answers the gateway's request within the session. The gateway must show the certificate of the first handshake again, whatever the policy says, and it is not judged again; another one, also a valid one, ends the connection with "Server presented different cert on rehandshake". rustls refuses a renegotiation, in the sign-in as well, and a gateway that then closes gives a reconnect.
- **The client certificate** comes from gpapi (§2.8). An error line tells of one that has expired or does so within 60 days, and of one that does not open.

### 3.17 Choices that need a reason

Where the protocol leaves room, or where a gateway, a token or this machine can do something unexpected, the engine chooses as follows. Comments in the code refer to the numbers, so a number that is gone is not used again.

| # | The engine | Why |
|---|---|---|
| 1 | With ESP disabled for a connection, ESP is off before the first getconfig: the first setup sends the tunnel GET, and a computed MTU comes from the TLS calculation. On a 1500-byte IPv4 path that is 1455, the MSS of 1460 less the 5 bytes of a record; for ESP with AES-CBC and SHA-1 it is 1422. A gateway `<mtu>` other than 0 is used as given. A user MTU is a payload budget from which the overhead goes off: 1400 gives 1395 over TLS, and 1358 for that ESP suite | no detour through the fallback, and an MTU that fits the transport that carries the tunnel |
| 2 | GPST frames are read from a byte stream, however TLS records cut them, and bytes behind `START_TUNNEL` belong to the tunnel | rustls does not show records, and whether every gateway sends one frame per record is not known |
| 3 | The MAC and the ICV are compared in constant time (§7.2) | side channels |
| 4 | No secret and no body of an answer is logged, at any level (§7.5) | logs leave the machine |
| 5 | All timers use one boot clock, in milliseconds (§3.1) | a suspend counts, and a step of the wall clock does not |
| 6 | A rekey comes before the 32-bit ESP sequence number wraps; at the limit TLS takes over (§3.7, §3.11) | RFC 4303 forbids the reuse of a number under one key |
| 7 | A `<timeout>` of 1 to 60 s gives a rekey every 60 s; 0, a negative value or text that is no number gives none, as a missing element does. Both warn (§3.11) | a gateway must not cause a storm of rekeys |
| 8 | A HIP wrapper that cannot start is `Invalid` | a fault of this machine is not the gateway's verdict on the session |
| 9 | `statistics()` never waits | it answers a D-Bus call |
| 11 | Of the malformed ESP packets (an unknown next header, bad padding) the first of each kind of each SA gets its error line; all count as `malformed` | a gateway must not fill the log |
| 12 | A pause before the tunnel was first up is `Interrupted`, whatever the setup waited for (§3.13) | the end names the cause, not the stage |
| 13 | `TokenGone` ends the attempt at once, without the reconnect budget | the session cannot sign again |
| 14 | A gateway text with a NUL is left out of the script environment, with a warning that names the variable | an environment variable cannot hold a NUL |
| 15 | A request never goes on a connection that the gateway closed while it was idle, the tunnel GET included: a new one is opened | a request there can only fail (§3.4) |
| 17 | `<ssl-tunnel-url>` is used as given for the path of the tunnel GET, except that one with a space or a control character is `Invalid` (§3.5) | it would break the request line |
| 18 | Every rekey is prepared beside the tunnel (§3.10), also while a TLS write is stalled; dead peer detection catches the stall at two intervals | one path for all rekeys. It costs at most a HIP check and a getconfig on a connection of their own |
| 19 | Each ESP key is used at its own length. An encryption key of another length than its cipher's is cut or filled with zeros; one that does not parse or has more than 64 bytes makes the keys unusable (§3.5) | no read beyond a key, and no direction keyed with the other one's length |
| 20 | A JavaScript answer with `respStatus = "Error"` is `Invalid`, with the gateway's message as an error line | the user sees that message as the cause, and the session is not taken for over |
| 21 | A body with `<!DOCTYPE` or `<!ENTITY`, in any case and anywhere, is not XML: `Invalid`, with "Failed to parse non-XML server response" (§3.4). A JavaScript answer in HTML that starts with `<!DOCTYPE html>` therefore gives this line instead of the gateway's message | no XML of a gateway is known to have a DTD, and the entities of a body of a few hundred bytes could expand to gigabytes (§7.1) |
| 22 | The TLS library is the one that signed in (§3.16) | one TLS behaviour from the sign-in to the logout |
| 23 | With a proxy the HIP check and the rekey still run beside the tunnel (§3.19) | each connection has a proxy handshake of its own, so nothing is shared |
| 24 | With a proxy `<connected-gw-ip>` is not compared with the peer's address | the peer is the proxy, so the line would always appear and say nothing |
| 25 | A certificate on a token with a key in a file, or the reverse, is refused before the first connection | nothing here joins the two, and the sign-in refuses it as well |
| 26 | A 401 is `Invalid` every time (§3.4) | the engine has no user name or password for the gateway, and the session may still be good, so it is tried again |
| 27 | A document that the repairs of §3.4 leave broken is `Invalid`, with "Failed to parse non-XML server response", and no part of it is used. That holds for one that is cut short; a wrong or broken end tag; an attribute that is given twice, or without a value, or with a `<` in it; a name with a misplaced colon or a namespace prefix that is undeclared, emptied or misused; more levels, attributes or namespaces than §7.1 allows; and an encoding other than UTF-8, US-ASCII, ISO-8859-1 and windows-125x | an element that is missing or in the wrong place may be a route or a key |
| 28 | An answer is `Invalid`, with "Failed to parse HTTP response: {error}" or "HTTP response headers too large", for a control character other than a tab in the status line or in a header the engine reads; for a NUL, or a CR without a LF, in any header; and for more than 64 headers or 16 KiB (§3.4) | none of these may reach a later request or a log line, and to skip the header would lose a cookie or the length of the body without a sign |
| 29 | Every control character in a log line other than a tab becomes a space, and so do U+2028 and U+2029 (§6.1) | a gateway must not write log lines of its own |
| 30 | Bytes that no request asked for close the connection, as they come or once the answer before them is done; the next request opens a new one (§3.4) | such bytes are never taken for the answer to a later request, the tunnel GET included |
| 31 | A vpnc-script that cannot be started ends the attempt with `Local`, after a logout, while the device comes up; later it is only logged | a tunnel without routes looks connected and carries nothing |
| 32 | A session keeps at most 64 cookies with 16 KiB of names and values; one beyond that is dropped with a warning (§3.4) | a gateway that sets new names in every answer must not make the jar and each request grow |
| 33 | After a refused certificate, "Rejecting the server certificate {pin}: {reason}" stays the last error line (§3.16) | the user sees the pin and the reason |
| 34 | A connection that closes within a body is `OutOfReach` at once, with one retry on a reused connection (§3.4) | an answer that breaks off is none, and must not hold the session until a deadline |
| 35 | A burst of probes tries once to open the UDP socket; when that fails, the next probes try again, 1 s apart | three tries within a millisecond meet the same failure, and a socket that opens a second later still gives ESP |
| 36 | The attempt-reconnect script of a prepared rekey runs while the tunnel still carries packets (§3.10). If the old transport fails meanwhile, the rekey goes on without it, on the prepared connection. A pause meanwhile stops the rekey (§3.13) | the script restores the route to the gateway, which exists at that time anyway, and its run would be a gap in the traffic at every rekey |
| 37 | A P-521 key on a token works with TLS 1.3. With TLS 1.2 an OpenSSL gateway refuses it, "wrong curve" | OpenSSL wants the curve of the certificate among the groups of the ClientHello, and rustls with ring has no key exchange on P-521. A key in a file goes through OpenSSL and works |
| 38 | An Ed448 key on a token gives "client key: Ed448 is not supported" before any connection (§4.7) | rustls has no such scheme |
| 39 | A key with `CKA_ALWAYS_AUTHENTICATE` signs through `C_SignUpdate` and `C_SignFinal`, after a login for that signature. A token without these for its mechanism refuses, and the handshake fails with its error | cryptoki has no login between `C_SignInit` and `C_Sign` |
| 40 | A reader that asks for the PIN on its own pad gives "a PIN is required for the PKCS#11 token" | the sign-in does not know such readers, so no session gets as far as the tunnel |
| 41 | When a URI fits several tokens, the one that shows the certificate without a login is used, else the first that opens. Only that one gets the PIN | a card locks after a few wrong PINs. A `serial` in the URI names the token |
| 42 | URIs that name two tokens, one for the certificate and one for its key, give "no PKCS#11 token matching {names}" before any login | the signer has one session and one login, and a card holds a certificate with its key |
| 43 | Whether an RSA key can do PSS is the word of the token, and a trial signature only when it gives none. When a token says it has PSS and refuses it, the handshake fails with a gateway that takes PSS | each trial can ask for a touch on the card, and the sign-in opens the card again for each of its requests |
| 45 | `PinRefused` ends the attempt at once, and nothing of the same `Tunnel` gives the token a PIN again; gpservice builds no other one for it (§3.12) | a card locks after a few wrong PINs |
| 46 | After a getconfig without an address, "No IP address received. Aborting" stays the last error line, and an IPv6 address gives no error line | the user sees the last error line when a session ends, and it must say why |
| 47 | Of the `100 Continue` answers before an answer only the first logs its status line (§6.3) | a gateway can send them until the deadline of the request |
| 48 | An ESP packet with next header 5 (compressed), or any other than 4 and 41, is of an unknown type: dropped, counted as `malformed` with the line of row 11, and not heard by the probes, the health check and dead peer detection (§3.7) | the engine asks for no compression, so no gateway has a reason to send one |
| 49 | `0.0.0.0` and an empty entry are left out of the WINS servers for the script (§5.3) | a badly configured gateway sends them, and neither is a server |
| 50 | A rekey for a lost ESP moves the tunnel only to a connection that is prepared and open. A timed one, and one for used-up sequence numbers, goes on on a new connection when its preparation failed (§3.10) | the first gives up a tunnel that works, for one that may be faster. The others have a time after which the keys may no longer work |

### 3.18 NLB

A gateway behind a network load balancer (NLB) gives the client its tunnel address, the virtual IP (VIP), after the getconfig: in an exchange over the ESP socket, or in the answer to the tunnel GET.

**No real NLB gateway has confirmed any of this section.** The least certain points stand at its end. The code is `codec::nlb` and `core::nlb` in gpst-core.

**What turns it on,** for each configuration on its own:

- `<hs-key>` with a key that parses, `<enc-hs-key>`, even an empty one, or `<tunnel-opaque>` with a `<val>` child. "NLB enabled: ..." (info) gives lengths and addresses, never a key or a blob.
- The exchange needs an `hs-key` of 32 bytes and a non-empty `enc-hs-key` and `tunnel-opaque`. Otherwise the line is "NLB requires a 256-bit hs-key for the tunnel-control exchange" or "NLB requires enc-hs-key and tunnel-opaque for the tunnel-control exchange" (error), and the configuration counts as one without usable ESP keys (§3.5): TLS only, and in the first configuration for the whole attempt.
- **The VIP candidate** is the first of these that holds an IPv4 address other than `0.0.0.0`: the last `gw-address`, `default-gateway`, `ip-address`. It is the ESP target until the exchange, also beside a `gw-address-v6`.

**The states of `NlbControl`.** Every configuration starts in `Pending`. The reported transport is `Negotiating` until ESP or TLS carries the tunnel. A probe call is what §3.6 makes at each burst and repeat.

| State | A probe call does |
|---|---|
| `Pending` | sends the first control request; when it left, `Waiting` |
| `Waiting` | nothing within 1 s of the last request; then the next one, up to 3 in all; 1 s after the third, `Failed` |
| `Ready` | the first call sends three NLB keepalives, the activation burst; later ones send a probe |
| `Restoring` | the first call sends one NLB keepalive; then nothing for 2 s; then `Pending`, and a request in the same call |
| `Failed` | nothing |

- **Without an answer** three requests go out, 1 s apart, and the exchange fails 1 s after the last. TLS takes over 5 s after the first one, by rule 3 of §3.6. At a round trip of 2 s only the first can be answered in time, so there one lost datagram means TLS. The line of the fallback comes after one with the reason, by state; after a lossy verdict (§3.8) it comes alone, as the reason would be false.
- **One datagram is on its way at a time:** the next request or keepalive is made once the driver has told that the last one left.
- **What does not leave** changes no count. A request is tried again at the next call. A keepalive of the activation burst stops the burst, and the next call sends all three again. A restoration keepalive gives `Pending`, and a request in the same call. A request that is too long can never leave (N10).
- **An NLB keepalive** is an ESP packet with an ICMP echo request from the VIP to the private gateway, with the payload of §3.7 and a sequence counter of its own from 0.
- Every request and keepalive that left counts as the last ESP transmission (§3.6).
- **A probe answer counts only once the gateway answered a request** under these keys. Before that the client has no address that a probe could have come from, so an echo reply is a packet like any other.

| When | Line | Level |
|---|---|---|
| the exchange is set up | "NLB tunnel control ready: vip={} connected_gw={} hs_key=32 bytes enc_hs_key={} bytes tunnel_opaque={} bytes opaque_valid_for={}s" | debug |
| a request left | "Sent NLB tunnel-control request {n} ({len} bytes)" | debug |
| it did not | "Failed to send NLB tunnel-control request: {error}" | error |
| the third went unanswered | "NLB tunnel-control failed: no valid response after {n} requests" | error |
| a keepalive left | "Send NLB ESP keepalive packet to {address}: wire_len={len}", with "ESP magic" in place of an IPv6 address | debug |
| it did not | "Failed to send NLB ESP keepalive: {error}" | debug |
| the activation burst left | "Sent NLB ESP activation burst (3 keepalives)" | debug |
| it stopped | "Failed to send NLB ESP activation keepalive {n} of 3" | error |
| the restoration keepalive left | "Sent NLB restoration keepalive; waiting 2 seconds for ESP response" | debug |
| it did not | "NLB restoration keepalive failed; restarting tunnel control" | debug |
| it went unanswered for 2 s | "NLB restoration keepalive timed out; restarting tunnel control" | info |
| fallback in `Ready` | "NLB tunnel control succeeded, but no valid ESP keepalive response was received" | error |
| fallback in `Restoring` | "NLB tunnel restoration did not receive a valid ESP response" | error |
| fallback in another state | "NLB tunnel control did not complete after {n} request(s)" | error |

**The request** is one datagram on the ESP socket, at most 2048 bytes, with big-endian numbers:

| Bytes | Value |
|---|---|
| 0 to 3 | zero, where ESP has its SPI |
| 4 to 9 | `GPTC`, `01`, `01` |
| 10 to 11 | zero |
| 12 to 15 | the wall-clock time in seconds, 32 bits |
| 16 | `04`, the number of fields |
| 17 to 36 | per field its type (1 byte), offset (2) and length (2) |
| from 37 | the fields back to back: 1, the `enc-hs-key` text; 2, the `<val>` text of `tunnel-opaque`; 4, the client info; 5, the 64 characters `75cd47bf39517f376924a519c2355292a26ce63fd04eca117fb566aa0a222b41` |

Fields 1 and 2 are the element's text with its entities decoded and its white space kept. The client info is built like this:

1. The plaintext is `<client-info>`, a tab, `<preferred-ip>A</preferred-ip>`, a tab, `<preferred-ipv6>B</preferred-ipv6>`, `</client-infor>` with that spelling, and a NUL. A and B are the client's current addresses, or empty.
2. It is encrypted with AES-256-GCM under the `hs-key`, without additional data. The IV comes from 32 random bytes, taken from the `Rng` in one call: read as eight little-endian `u32`, each ANDed with `0x7fffffff` and written in decimal without padding, one after another. The IV is the first 12 characters. With fewer than 12, or an `Rng` that fails, the request does not leave.
3. The ciphertext becomes base64 text of E bytes, with a line feed between lines of 64 characters.
4. The field is the 16-byte tag, 12 zero bytes and the base64 text, cut to E bytes in total.

The last 28 characters of the base64 text are thus missing, and the IV is not in the datagram, so no gateway can decrypt the field. The engine sends it in this form all the same, as nothing shows what a real gateway makes of it.

**The response.** In `Waiting`, a datagram of at least 17 bytes is one when its first four bytes are zero or bytes 4 to 7 are `CTPG`. All checks come before anything changes:

1. Byte 16 counts the fields. Their table must fit, every field must lie behind it and inside the datagram, and exactly one must have type 4. Other types are ignored.
2. Field 4, without white space and up to a NUL, is base64 (trailing bits that are not zero are allowed) of more than 28 bytes: the tag (16), the IV (12) and the ciphertext.
3. AES-256-GCM under the `hs-key`, without additional data, opens it. The tag is checked in constant time (§7.2).
4. The plaintext up to its first NUL is XML under the rules of §3.4, with the root `<response status="success">`.
5. The tunnel info: names match at any depth, and the last valid value counts. `ip-address` and `ipv6-address` are the VIPs, `in-tunnel-gw-ip` and `in-tunnel-gw-ipv6` the private gateways, `dns` or `dns-v6` has at most 3 members, `wins` or `wins-v6` at most 2. A `-v6` list goes before the plain one.
6. Each family in which the getconfig gave the client an address needs a VIP and a private gateway.

A response that fails a check logs that check's line (error) and "Dropped invalid NLB tunnel-control response" (info), and the exchange goes on. Anybody can send such a datagram, so only the first 8 refused responses of an exchange are told. A valid one:

1. The VIPs become the client's addresses, and the DNS and WINS lists replace those of the getconfig where present. The ESP target becomes the private gateway (N14).
2. Routes to the private gateways, `/32` and `/128`, join the access routes (N6), with "NLB: add an access route for NLB private ip: {address}." (info).
3. The state is `Ready`, with "NLB tunnel-control established: vip={} inner_gw={}" (info). The probe counter is 0, and a probe call follows at once.

An answer of the private gateway then brings `Esp` (§3.6), and the device comes up with these settings.

**The TLS tunnel.** The answer to the tunnel GET is `START_TUNNEL` as in §3.6, or one line, whatever the getconfig said:

| Characters | Content |
|---|---|
| 0 to 3 | `110 ` |
| 4 to 18, 19 to 33 | the IPv4 VIP and private gateway, padded with white space at the end; both must be there |
| 98 to 136, 137 to 175 | the IPv6 VIP and private gateway, both, and only when `START_TUNNEL` stands at 176 |
| anywhere from 34 on | `START_TUNNEL`, before the end of the line and within the first 512 bytes |

- What stands between the fields is skipped, and the length of the line does not matter, since its exact form is not confirmed. A line feed or a NUL ends it.
- **After `START_TUNNEL`** the tunnel runs. Text is skipped up to and including the first line feed, or up to the GPST magic `1a2b3c4d` when that comes first, or up to byte 512 of the answer. The rest goes to the GPST decoder. The result does not depend on how the bytes are split over reads.
- The addresses and routes are applied as after an exchange, with "NLB SSL tunnel response: vip={} inner_gw={} ipv6={present or absent} cert_hash={present or missing}" (info). `cert_hash` only says whether the getconfig had a checksum.
- A `110 ` line without its IPv4 fields, or without `START_TUNNEL`, is `Invalid`, with "Got unexpected SSL tunnel response ({n} bytes)" (error).
- With NLB the tunnel GET carries `install=yes` and the client's current addresses as `preferred-ip` and `preferred-ipv6`, each only for a family it has.

**After the UDP socket closes** (a dead peer, a lossy verdict, a receive error, a pause):

- `Ready` becomes `Restoring`, with "NLB UDP socket closed; restoration will try ESP before tunnel control" (debug). `Restoring` stays, with its keepalive due again. Every other state becomes `Pending`.
- The request count and the time of the last send start again.
- A probe answer in `Restoring` brings `Ready` and `Esp`, without another activation burst, with "NLB tunnel restored by ESP keepalive; tunnel-control exchange not required" (info). One that comes after the 2 s, while the exchange has begun again, does the same: the gateway still knows the client.

**Together with the rest of the core:**

- **Reconnect and rekey.** Each configuration has an exchange with its own keys. The getconfig offers the current address, the VIP, as `preferred-ip` (N5). Once the device is up, its address and the script environment stay; a later VIP that differs logs "The gateway gives the client the address {address} in the tunnel, but the interface keeps {address}" (warning).
- **A rekey beside the tunnel** (§3.10) starts its exchange with the new keys after the switch, so its gap has one round trip more than without NLB. A lost request or response costs 1 s, and an exchange that stays unanswered 5 s: no probe can go before the answer, because the client knows neither its address nor the gateway's. One request a second is a rule of the engine; asking faster would be a guess.
- **A HIP check beside the tunnel** has the VIP as its `client-ip` and does not touch the exchange.
- **A pause** (§3.13) and a dead peer keep the keys, so one keepalive restores the tunnel in one round trip. If the gateway forgot the client, that costs 2 s, and then the exchange.
- The device comes up with the settings of the last response or `110 ` line.

**The rules N1 to N15** decide what a real gateway may do differently from what the engine expects. Comments and tests refer to their numbers.

| # | The engine | Why |
|---|---|---|
| N1 | Each configuration starts from its own elements. Nothing of an earlier one, NLB or not, goes on | an old key or address would only cost the 5 s of an exchange without an answer |
| N2 | A `110 ` line gives the client its addresses and turns nothing on: whether there is an exchange depends on the getconfig alone | the line has no key, so an exchange from it could only fail |
| N3 | Incomplete NLB elements mean TLS only, not a failed setup | the TLS tunnel works without them |
| N4 | Only a response or a `110 ` line changes the client's address. A plain `START_TUNNEL` leaves the one of the getconfig | the VIP candidate can be the gateway's own address |
| N5 | A getconfig of a reconnect or a rekey may name the address that the last getconfig named, or the last VIP. Any other address is `Refused` (§3.5) | which one a gateway repeats is not known, and both are the client's |
| N6 | The route to a private gateway is added only for a family that already has access routes | on a full tunnel it would be the only access route, and the default route would go |
| N7 | A response that fails any check, one with two fields of type 4 included, is refused as a whole | no half of it may move the client |
| N8 | `0.0.0.0` and `::` are no VIP and no private gateway, and a DNS or WINS member that is no address is left out. A response that then lacks an address of check 6 is refused. In a `110 ` line each address counts for itself: a VIP of zeros keeps the getconfig's address, and a private gateway of zeros adds no route | a value of zeros says that there is none |
| N9 | In `Waiting`, a datagram that is no response goes to ESP, which authenticates it. One that is neither gives one line per exchange | an ESP packet during the exchange is a good packet |
| N10 | A request over 2048 bytes fails the exchange at once, with one error line, "Failed to send NLB tunnel-control request: Argument list too long". The fallback follows by rule 3 of §3.6 | no later try can fit |
| N11 | Only a probe that left counts for the health check (§3.8), not a call that sent a request or nothing | the loss would be counted too high |
| N12 | Of the plaintext of a response nothing is logged but the text of an error that the gateway sends in it (§7.5). "NLB SSL tunnel response: START_TUNNEL len={n}" (info) appears with NLB only | the plaintext came under a secret key |
| N13 | The `110 ` line ends at its line feed or NUL. Its IPv6 fields count when `START_TUNNEL` stands at 176, and are left out when they do not parse. Every byte behind the line goes to the decoder | a frame in the same read must neither hide the fields nor get lost |
| N14 | The ESP target is the IPv4 private gateway for a client with an IPv4 address, and the IPv6 one for a client with IPv6 alone, also when the response names both | a client can only send from an address it has |
| N15 | A CDATA section in the tunnel info is text like any other | it is, in XML |

**The least certain points** (§8.11):

- the client info: its cut, its zero bytes, `</client-infor>` and the NUL;
- the 64 characters of field 5, the same for every client, and what the gateway does with the time;
- the IPv4 private gateway as the only ESP target of a client with both families;
- the 56-byte payload of a keepalive, and whether the gateway needs the activation burst;
- `install=yes` and the preferred addresses in the tunnel GET;
- the address that a getconfig names at a reconnect (N5);
- the form of the `110 ` line: where `START_TUNNEL` stands (expected at 75 with IPv4 alone and at 176 with both families, and taken anywhere from 34 on), whether it ends the line, how long the line is, and what characters 34 to 97 hold, which are skipped;
- `in-tunnel-gw-cert-chksum`, and the 40 hexadecimal digits expected from character 34 of the `110 ` line. Neither is compared with anything.

### 3.19 Proxies

One proxy carries the whole attempt: the sign-in, the session extension, the logout and the tunnel. Nothing goes past it.

**What is taken,** by the sign-in and the engine alike:

| Setting | Protocol | Authentication |
|---|---|---|
| `http://host:port` | HTTP CONNECT, without TLS to the proxy | none, or Basic |
| `socks5://host:port` | SOCKS5 (RFC 1928); the proxy resolves the gateway's name | none, or user name and password (RFC 1929), each at most 255 bytes |

**What is not, and why:**

- **NTLM, Digest and Kerberos.** The HTTP client of the sign-in (reqwest) sends a proxy Basic or a fixed header only, so the sign-in would fail first. A relay on this machine that speaks these to the proxy behind it covers them, set as `http://127.0.0.1:<port>`.
- **PAC files and the desktop's proxy settings.** gpservice runs as root outside the user's session, where the desktop's settings do not exist, and a PAC file is JavaScript from the network that would need an interpreter inside a root service.
- **An `https://` proxy.** It would need a second TLS session around the gateway's, with a certificate to judge of its own.
- **The environment, for the tunnel.** Without a setting the sign-in still follows it, since reqwest reads `HTTPS_PROXY`, `https_proxy`, `ALL_PROXY`, `all_proxy` and `NO_PROXY`; the tunnel does not. gpclient then logs "{variable} applies to the sign-in only; use --proxy for the tunnel as well" (info), with the variable's name and never its value. With a setting the environment is off, so sign-in and tunnel agree.

**In the engine:**

1. **Addresses.** The core looks the proxy up, orders its addresses by the preferred family and keeps the one that worked, as §3.4 does for a gateway, also when a redirect leads to another gateway. It never looks up the gateway's name: the proxy does that.
2. **Every connection goes through it,** each with a proxy handshake of its own: the main one, the one of a HIP check or a rekey, that of a fallback, and the logout. The work beside the tunnel stays beside it (§3.10).
3. **The handshake** runs in the connection task between TCP and TLS, through the pure `codec::proxy::Handshake`. The exchange's deadline covers it (30 s, and 5 s for a logout), with "The proxy {host}:{port} did not answer the request for the gateway within {n} s" (error). A disconnect ends it at once.
   - **HTTP:** `CONNECT host:port HTTP/1.1` with `Host` (without `:443`), `User-Agent`, `Proxy-Connection: keep-alive`, `Connection: keep-alive`, `Accept-Encoding: identity` and last, when it has one, `Proxy-Authorization`. The first request carries no password, so only a proxy that asks for one gets it. A 407 that offers `Basic`, alone or among others, brings one more request, with the password (X1). Only 200 opens the tunnel, in HTTP/1.0 or 1.1; a 100 before it is skipped. A body that its headers announce is none, since what follows the empty line belongs to TLS. A head has at most 16 KiB. Nothing else in the proxy's headers counts: no cookie, no `Location`.
   - **SOCKS5:** the methods "none" and, with a login, "user name and password"; then a CONNECT with the gateway's name, or its address (X3). The address in the answer can be of any type and is not used.
   - A name with more than 255 bytes, which SOCKS5 cannot carry, is a refusal for it, and so is, for both kinds, an empty name or one with white space or a control character. That also holds when a redirect gave the name.
   - Bytes behind the proxy's last answer go to TLS, whose handshake fails when they are not the gateway's.
4. **A refusal** counts as `OutOfReach` and tries no other address: a first setup fails, a reconnect tries again. Its line is an error and stays the cause (§6.6). It is "The proxy {host}:{port} ..." with one of these:
   - "refused the user name or password";
   - "asks for a user name and password";
   - "asks for {schemes} authentication, which is not supported", with the names of the schemes it knows (NTLM, Digest, Negotiate, Kerberos, Bearer, GSSAPI), or "asks for an unknown kind of authentication, which is not supported";
   - "did not connect to the gateway: {why}", where `why` is a status or SOCKS5 error with its words, "its name is longer than 255 bytes", "its name is not valid", "it closed the connection", "its answer is not HTTP", "its answer is not SOCKS5", "its answer has more than 16 KiB of headers" or "its answer has an address of an unknown type".

   The proxy knows the login, so no line repeats what it wrote: the words of a status and of a scheme are the engine's own.
5. **ESP is off** from the start, with "A proxy is set, so ESP is off and the tunnel runs over TLS" (info). An HTTP proxy carries no UDP, and few SOCKS5 proxies allow it.
6. **Routes.** `VPNGATEWAY` and `Configuration.gateway_ip` are the proxy's address, since that is what must stay outside the tunnel. gpservice's route pinning then holds the route to the proxy.
   - A proxy on this machine has no route to pin: the vpnc-script skips a loopback `VPNGATEWAY`, and gpservice captures none for one, nor for another address of this machine, which the kernel reaches over `lo`.
   - The connections of such a relay are unknown here. When the tunnel takes all traffic of a family, its default route would lead them into the tunnel, which then stops. The engine warns once, as the tunnel comes up: "The proxy {host}:{port} is on this machine and the tunnel takes all {IPv4, IPv6, or IPv4 and IPv6} traffic. The server that the proxy connects to needs a route of its own outside the tunnel, or the tunnel stops". A tunnel takes all traffic of a family when it has an address of it, and no access route or one that is a default route or half of one. The proxy is on this machine when its address is a loopback one or that of this end of the connection. A secondary IPv4 address of this machine gets no warning, since the kernel connects to it from the primary one. The README says what to do.
7. **gpservice's reachability check** before a reconnect (`Host::reachable` in `apps/gpservice/src/vpn_task.rs`) connects to the proxy, not to the gateway, whose name it does not look up. A proxy that does not answer gives "The proxy {host}:{port} did not answer".

**The rules X1, X3, X5 and X6:**

| # | The engine | Why |
|---|---|---|
| X1 | sends the password once in each connection attempt, with both kinds of proxy, and again at the next try | a proxy that refuses a good password for a while must not end a session |
| X3 | gives a SOCKS5 proxy an address as an address (type 1 or 4), and a name as a name (type 3) | a proxy cannot resolve a bracketed IPv6 address |
| X5 | reads no body of a 407 that it does not need. The request with the password goes on the same connection when the 407 is in HTTP/1.1, says no `close`, and gives the length of its body plainly, up to 64 KiB, which are skipped. Else, and when the connection closes without an answer to it, it goes on a new one, and never on a third | a proxy may end the connection, or a body that has no end, after its 407 |
| X6 | says in the last error line what the proxy did (point 4), or that it was silent (point 3) | the user can act on it |

**In the sign-in:**

- `client_builder` in `crates/gpapi/src/gp_params.rs`, which every gpapi client goes through, sets the proxy: prelogin, portal, gateway login, session extension and logout. SOCKS5 has the proxy resolve the names.
- The gateway login does not look up the gateway for its `server` and client address fields. The portal's internal host detection, which needs this machine's resolver, is skipped with "A proxy is set, so internal-host-detection is skipped and the external gateways are used" (info): a machine that needs a proxy to the portal is outside its network.
- **The login.** It is sent with the first CONNECT, and in UTF-8 to both kinds of proxy, percent-encoded before reqwest decodes it. A SOCKS5 proxy with a login is offered only "user name and password", so one that takes none refuses the sign-in: "The proxy {host}:{port} does not take a user name and password". Its handshake has room for 249 bytes of user name, password and server name together, or a name of 252 alone; more is an error that says so. RFC 7617 leaves the encoding of Basic open, so with a proxy that wants another one the login has to stay within ASCII.
- **The certificate of the gateway** is not given back by reqwest behind an HTTP proxy, and not behind SOCKS5 when the client certificate is on a smart card. The sign-in then has no pin for the tunnel (§3.16), which takes only a certificate whose CA is in the system's store. When it is refused, the error ends in "Through this proxy the sign-in could not remember the certificate of the gateway, so the tunnel takes only one whose CA is in the CA store of the system".
- **One try with the login.** An account locks after a few wrong passwords. When the proxy refuses the login, asks for one, takes none or cannot be reached, every other request would end the same way, so gpservice ends the attempt there, and gpclient its connect. Not sent then: the portal's config request after its prelogin, the request to the portal after a saved sign-in, the login to the next gateway of automatic mode, and the gateway's own sign-in after a login with the portal's cookie. After another failure at the proxy, such as a gateway that it cannot reach, these go on as without a proxy, except the config request, which is for the server of the prelogin.
- **A refusal** reads as in point 4, with "to the server" in place of "to the gateway", and further "The proxy {host}:{port} cannot be reached", and "The connection through the proxy {host}:{port} failed" for one that ends before the server's TLS handshake is done. reqwest tells neither the status nor the schemes, so any status but 200 and 407 is "its answer was not 200", and a 407 for another scheme reads as a refused, or a missing, user name and password. gpservice's `FailureKind` is `Network` for all of them.
- `gpauth` asks for its prelogin itself, so it takes `--proxy` and `--proxy-credentials`. gpclient makes that request for it.
- An external browser follows its own proxy settings.

**Where the setting lives.** The first that names a proxy counts:

| Place | Login |
|---|---|
| a request's `Target.proxy` (gp-protocol 1.8.0), or `gpclient connect --proxy URL` | in the request, as a `Secret`; for `--proxy` a file named with `--proxy-credentials PATH`, owned by the caller or root |
| `proxy` in `/etc/gpservice/tunnel.conf` (§4.5), for gpservice and gpclient | `/etc/gpservice/proxy-credentials`, owned by root and closed to group and others |

- **One proxy per attempt.** The proxy of a request or of `--proxy` does not take the login of the file. "The proxy in /etc/gpservice/tunnel.conf does not count, as {the request or the command line} names one" (warning) comes also when the file's line could not be used, so an administrator's line is never lost unseen.
- gpclient logs "The sign-in and the tunnel go through the proxy {url} (from {place})" (info), without the login; gpservice logs "Attempt {n}: the sign-in and the tunnel go through the proxy {url} (from {place})".
- A URL with a user name or password in it is refused everywhere, with a line that points to the credentials file, or in the app to its fields, and does not repeat the URL. §7.5 has the rules for the password.
- **The URL** (`tunnel_types::Proxy::parse`): the scheme `http://` or `socks5://` in lower case; a host of ASCII letters, digits, `-`, `.` and `_`, at most 255, or an IPv6 address in brackets; and a port from 1 to 65535, with nothing behind it. There is no default port, since programs do not agree on one.
- **The login:** for HTTP at most 4096 bytes each, without a `:` in the user name; for SOCKS5 1 to 255 bytes each. A NUL and an empty user name are refused, and an empty password for SOCKS5 ("a SOCKS5 proxy takes no user name without a password"). The limit for HTTP keeps the proxy's URL far below 64 KiB: from there on reqwest drops the proxy without an error, and the sign-in would connect past it.
- **The credentials file** has a `username` and a `password` line, each once, in UTF-8. A value is all that follows the first `=`, without the spaces and tabs around it, so a password that starts or ends with a space cannot be given. A control character in it is refused. Everything else is part of the value: `=`, `#`, quotes, inner spaces. Only a whole line can be a comment, and any other line is refused.

### 3.20 What the engine serves

Each row is something that gpservice or gpclient uses. "gpclient" marks what only gpclient sets. The rows of the scenario matrix are in §8.5; the core's tests are in `crates/gpst-core/src/core/tests`, those of the driver in `crates/gpst/tests/l3`.

| What | Section | Tests |
|---|---|---|
| gateway address, name lookup and address family | §3.4 | core `conn`; driver `udp` |
| cookie, user agent, the client as Linux, Windows or macOS, its version, host ID | §3.3, §3.9 | `form`, `cookie`, `crates/gpst-core/tests/requests.rs` |
| the getconfig and its elements, the session's lifetime | §3.5 | `codec::xml`, `settings`, `crates/gpst-core/tests/env.rs` |
| MTU, from the gateway, the user or the path | §3.5 | `esp::mtu` |
| IPv6, and turning it off | §3.5 | `form`, `settings`, `codec::gpst` |
| routes, DNS, split DNS and the vpnc-script with its environment | §5.3, §5.4 | `script_env`; driver `script` |
| the device, and its name (gpclient) | §5.1 | core `tun` |
| a program in the place of the device, `--script-tun` (gpclient) | §5.1, §4.11 | driver `a_script_tun_gets_the_packets_and_the_environment` |
| HIP check, report and wrapper | §3.9, §7.4 | core and driver `hip`; `hip_*` rows |
| HIP check and rekey beside the tunnel | §3.10 | core `background`; `*_beside_*` rows |
| TLS tunnel, framing, dead peer detection, keepalive | §3.6 | `codec::gpst`, `timers`, core `data`; `outage_on_tls` |
| ESP with every suite, probes, replay window, fallback | §3.6, §3.7 | `esp`, core `esp`; driver `link`; `total_silence`, `udp_port_unreachable` |
| ESP health | §3.8 | `esp::health`; `loss_*` rows |
| NLB | §3.18 | `codec::nlb`; core and driver `nlb`; `nlb_*` rows |
| no ESP, a forced interval for dead peer detection | §3.2, §3.5 | core `setup`, `timers` |
| rekey by the gateway's `<timeout>` or a policy | §3.11 | `timers`, core `background`; `rekey_*` rows |
| reconnects and their budget | §3.12 | core `reconnect`; `outage_*`, `reconnect_budget_spent` |
| time limits | §2.5, §3.4 | core `conn`; `silent_*`, `full_backlog` |
| redirects | §3.4 | `codec::http`; `getconfig_redirected_to_another_host` |
| pause | §3.13 | core `reconnect`, `esp`; `pause_*` rows |
| cancel and logout | §3.14 | core `end`; `unanswered_logout` |
| last error line, levels, redaction | §6 | driver `logging` |
| events, transport, statistics | §4.4 | driver `link`; gpservice's `link_contract_native` |
| the gateway's certificate: system store, ignored errors, pin, refusal | §3.16 | `verify`; driver `certs` |
| client certificate in a file: PEM, encrypted key, PKCS#12, chain | §2.8, §3.16 | gpapi's `utils::request`; `every_file_identity_signs_in_both_versions` |
| client certificate on a PKCS#11 token, with a fresh session per attempt | §2.8, §3.12 | gpapi's `card_tests` and `softhsm`; driver `signer` |
| TLS versions, suites and renegotiation | §3.16 | `crates/gpst/src/tls/tests.rs` |
| HTTP CONNECT and SOCKS5 proxies | §3.19 | `codec::proxy`; core and driver `proxy`; gpapi's `proxy_tests`; `proxy_*` rows |

**What this backend does not offer** (§1.4 has the limits of the engine itself):

| What | Why |
|---|---|
| the client as iOS or Android | the app and `gpclient --os` know Linux, Windows and macOS |
| a login that the gateway asks for with a 401 | gpapi signs in before the tunnel, and the engine has no user name or password; a 401 is `Invalid` (§3.17, row 26) |
| signing in, one-time password tokens and browser forms inside the engine | gpapi, gpauth and the app do that |
| proxy authentication other than Basic, PAC files, `https://` proxies | §3.19 |
| client keys in a TPM or a system key store | gpservice takes a `pkcs11:` URI or a file that it opened itself, and the sign-in loads no other. On Windows it also takes a smart card that Windows lists, but no other key of Windows |
| a certificate on a token with its key in a file, or the reverse | §3.17, row 25 |
| a `winsign:` certificate for the tunnel | it signs through Windows, for the sign-in only. gpservice refuses it, and gpclient connects the tunnel without it, with a warning |
| a CA file, a server name or cipher settings of the caller's own | the system's CA store and crypto policy count, as for the sign-in (§3.16) |
| compression, that of ESP included | the engine asks for none, and no GlobalProtect gateway is known to send it (§3.17, row 48) |
| DTLS | GlobalProtect's transport over UDP is ESP |

## 4. Integration with gpservice and gpclient

gpservice and `gpclient connect` run every tunnel on this engine. There is no other one and no choice: up to 1.8.0 there was openconnect as well (§4.9).

### 4.1 How gpservice runs the engine

All of it is in `apps/gpservice/src/vpn_task.rs` and `native.rs`.

- **`TunnelSpec`** is what one attempt asks of a tunnel (§4.3). Of the choices of §4.6 it has `requested_rekey` (what the client asked) and `rekey` (what was chosen), and `proxy`, the proxy with the place it comes from. `requested_engine` is there for the notices about openconnect only.
- **`trait Link`** is what gpservice uses of a tunnel: `connect`, `disconnect`, `pause`, the callbacks, `configuration`, `addresses`, `transport`, `statistics`, `last_error_line`, `peer_cert_rejection`, `unsupported` (§4.7), `refused_pin` and `refuse_pin` (§3.12). `native.rs` implements it for `gpst::Tunnel`.
- **`trait LinkBuilder`** builds the `Link`. `native::Builder` maps the spec (§4.3) and makes a `gpst::Tunnel`. Its test constructor, `injected`, gives each build one end of a socketpair and `gpst::TestHooks` (§2.8), so no gpservice test opens `/dev/net/tun`.
- **`Host`** is what gpservice does to the machine besides the engine: waits, the probe of the gateway, its route, the DNS revert, the connections to close (§5.5), the smart-card check, and reading `tunnel.conf` (`engine_settings`). Tests use a fake.
- **`VpnTunnel::launch`** chooses the rekey policy as a tunnel starts, logs it, and stores it in the spec. `Worker::reconnect` rebuilds from that spec, so a tunnel keeps its policy. Each tunnel has a thread of its own, `tunnel-{attempt}`.
- **One tunnel at a time:** a new one waits up to 10 s for the previous one to end, and else fails with "The previous connection is still shutting down".

The log lines of an attempt:

| Line | Level |
|---|---|
| "Attempt {n}: tunnel engine native, rekey {policy} (from {place})" (§4.6) | info |
| "Attempt {n}: the request asks for openconnect, which is no longer a tunnel engine; using the native engine. If that does not work, report it at {issues}", once in an attempt (§4.6) | warning |
| "Attempt {n}: the native tunnel started for {server}" | info |
| "Attempt {n}: the native tunnel cannot take the request: {why}"; the user reads "The tunnel cannot start: {why}" | warning |
| "The session on {gateway} now belongs to the tunnel" | info |
| "Attempt {n}: the tunnel ended ({end}): {detail}", or "... the tunnel ended as asked ({end})" | warning, or info |

**After an end** that nobody asked for, `Worker::work` decides in this order:

1. The smart card of the sign-in is gone: the attempt ends with that as its reason.
2. The tunnel was never up: the attempt fails, with the last error line (§6.6) as the detail.
3. The gateway no longer accepts the session (`-EPERM`): the session has ended.
4. The card refused the PIN or can have done so (§3.12), or the engine cannot serve the gateway: "a reconnect cannot help; not reconnecting", and the attempt ends with that failure.
5. Anything else: new tunnels with the same cookie, with backoff, for at most 600 s. Before each, `Host::reachable` tries the gateway, or the proxy, at two addresses at once, for 4 s.

### 4.2 Shared types and programs

`crates/tunnel-types` has what the engine shares with gpservice and gpclient (§2.9): `Transport`, `Configuration`, `Statistics`, `PeerCertRejection`, `ConnectEnd`, `VpnSessionInfo` and the limit of a logout; the budget and the normal form of the gateway's routes (§7.1); `Proxy` with its login (§3.19); and `RekeyPolicy` and the reader of `tunnel.conf` with its trust rules (§4.5, §4.6).

The paths of the packaged vpnc-script and HIP wrapper are in `crates/gpst/src/programs.rs`: `vpnc_script` and `csd_wrapper` give the program of the request, or else the first installed one of a list that starts with the packaged one, and refuse a file that is not executable. **Rule:** `flake.nix` rewrites the packaged paths in this file (`substituteInPlace` with `--replace-fail`), so a change that moves them updates `flake.nix` in the same commit, or the Nix build breaks.

### 4.3 From TunnelSpec to gpst::Spec

`gpst_spec` in `native.rs`:

| `gpst::Spec` | From |
|---|---|
| `server`, `cookie` | `gateway`, `cookie` |
| `user_agent`, `os_version`, `client_version`, `host_id` | the fields of the same name |
| `client_os` | `os`, which is Linux when a v5 client names none |
| `client_cert` | `vetted.certificate`, with its key. **On a token:** the URI, the key's URI, the uid, and `key_password` as the PIN unless a URI has a `pin-value`. **From files:** the bytes of the sealed copies that `guard.rs` checked, with `key_password`. A certificate and a key of different kinds are an error; a key without a certificate counts for nothing |
| `ignore_tls_errors`, `peer_cert_pin` | `vetted.ignore_tls_errors`, `peer_cert_pin` |
| `hip` | when `hip` is set: `csd_wrapper(vetted.csd_wrapper)`, run as `vetted.uid` |
| `reconnect_timeout`, `mtu`, `disable_ipv6`, `no_esp`, `dpd`, `ip_family` | `reconnect_timeout` (300 s by default), `mtu`, `disable_ipv6`, `no_dtls`, `dpd_interval`, `gateway_ip_family` (0, 4 or 6) |
| `network` | `Network::Device` without a name of its own, with `vpnc_script(vetted.vpnc_script)` and `scoped_dns_domains(dns_domains)` |
| `rekey`, `proxy` | the choice of §4.6, the proxy of §3.19 |

- `scoped_dns_domains` keeps names of dot-separated labels of letters, digits, `-` and `_` that neither start nor end with `-`. It drops any other with a warning, since a script reads the list.
- `gpst` checks the spec and fills in its defaults (§2.8).
- Not passed on: `local_hostname` and `no_xmlpost` of a request, which gpservice checks and then uses nowhere, the sign-in included; `portal`, which stays in gpservice. gpclient does sign in with its `--local-hostname`, and the tunnel has that name from the cookie.

Tests: `the_spec_reaches_the_engine` holds the mapping, and `the_gateway_gets_the_client_os_in_the_same_words` what the gateway then reads of the client's system.

### 4.4 What gpservice relies on

| gpservice uses | The engine gives |
|---|---|
| `on_connected(info)` | at `Event::TunnelUp`, after the connect script |
| `on_transport_changed` | at each change of the reported transport, the first when the first setup succeeds (§3.2) |
| `on_reconnected` | after a reconnect that began with the device up or on its way (§3.12); at once at a pause (§3.13) |
| `on_device_gone(end)` | once the disconnect script is done and the device is gone, or on Windows no longer used, while the logout can go on (§3.14, §5.5) |
| `statistics()` for D-Bus | at once, from `Shared` (§2.3), without a word to the driver; `None` outside `connect` |
| `pause()` on resume from sleep | §3.13. gpservice first pins the gateway's route again, with up to 10 tries, 1 s apart |
| `disconnect()` | cancel, with a logout once the first setup has succeeded (§3.14) |
| `Configuration.gateway_ip`, for the route that `gateway_pin.rs` captures | the address of the connected peer, which every connection and the UDP socket use (§3.4). With a proxy it is the proxy's, and a proxy on this machine has no route to pin (§3.19) |
| the interface's name, for the DNS revert | the kernel's name for the device |
| the two reconnect budgets | `reconnect_timeout` inside the engine; then new tunnels for 600 s (§4.1) |

The callbacks run on the tunnel's thread and may call back into the link. Test: `link_contract_native` in `apps/gpservice/src/vpn_task/engine_tests.rs`.

**Who logs out.** gpservice holds a session that it signed in as a `Ticket` (`apps/gpservice/src/gateway_sessions.rs`), until the tunnel is up:

| Phase | gpservice, a session it signed in for itself | The engine |
|---|---|---|
| the first setup failed or was cancelled, or the engine cannot serve the gateway | logs out within `LOGOUT_LIMIT` | no logout |
| after the first setup, before `Up` | logs out | logs out; the second one does no harm |
| from `Up` on (`Ticket::hand_over`) | never | on a cancel and on every quit |
| pause | never | never |
| the smart card refused the PIN | before `Up`: without the certificate. A gateway that demands one refuses that, and the session is left to expire | without the certificate |

A cookie that a v5 client brought is not gpservice's to log out: only the engine does it. So when that tunnel does not come up, the session is left to expire.

**PKCS#11 in one process.** The sign-in and the tunnel share one module. `crates/gpapi/src/utils/pkcs11.rs` never finalises it once it is in use, since that would end the sessions and the login of every user in the process. The engine opens its PKCS#11 session at each `connect`.

### 4.5 `/etc/gpservice/tunnel.conf`

The file is optional and no package ships it; the README documents it under "Tunnel engine". `tunnel_types::settings_file` reads it, for gpservice and for `gpclient connect` on Linux.

```
# When the tunnel gets new keys: on-loss (default), gateway, lifetime, off,
# or 60 to 86400 seconds.
rekey = on-loss
# Optional: http://host:port or socks5://host:port.
# A user name and password go into /etc/gpservice/proxy-credentials.
proxy = http://proxy.example.com:3128
```

- **Trust.** The file counts only when it is a regular file owned by root, not writable by group or others, of at most 4096 bytes, in directories for which the same ownership holds, up to `/`. A symbolic link in the place of the file or of one of its directories is refused, and so is a file that changes while it is read. Otherwise: "Ignoring /etc/gpservice/tunnel.conf: {why}. None of its settings count, a proxy included" (warning), and the defaults hold. No file gives the defaults without a warning.
- **Format.** `key = value` lines, `#` comments, blanks around both ignored, upper and lower case alike. A carriage return without a line feed ends a line too: a `proxy` behind one would else be part of a comment, and nothing would say so. A byte order mark at the start is skipped.
- **Bad lines.** An unknown key or a bad value is ignored with "/etc/gpservice/tunnel.conf, line {n}: {what}" (warning), which never repeats the value. So a bad `rekey` gives the default policy. Of a repeated key the last good line counts, with a warning.
- **`engine`, `gateways` and `native`** chose between two engines up to 1.8.0. Each is ignored with "/etc/gpservice/tunnel.conf, line {n}: {key} does nothing any more, as every tunnel runs on the native engine; remove the line" (warning), whatever its value. `engine = openconnect` and `native = off` have one more effect, that of a request for openconnect (§4.6).
- **`proxy` fails closed,** since a connection past the proxy sends traffic where the administrator did not want it. One bad `proxy` line, also beside a good one, ends every attempt that brings no proxy of its own, with "Cannot use the proxy in /etc/gpservice/tunnel.conf: {why}". Beside a proxy of the request or of `--proxy` that text is a warning (§3.19). As bad counts also a line that may be meant as one and cannot be read: `proxy` within its name (`https_proxy = ...`), a character in its name that belongs in none (a NUL, a file in UTF-16), or `proxy` behind a control character that an editor may show as a new line. A file that is not trusted names no proxy, so there the warning is all.
- **When it is read.** The proxy before the first request of an attempt (`ChosenProxy::choose`), the rekey policy as its tunnel starts (`launch`). A change takes effect at the next connection, without a restart.
- **Scope.** Every attempt that gpservice starts, those of a v5 client included. A v5 client that signed in by itself comes with a cookie, so there the proxy covers the tunnel and the logout only.

### 4.6 What an attempt can choose

| Setting | From, the first that has it | Source in the log |
|---|---|---|
| rekey policy (§3.11) | the request of the app; `rekey` in the file; `RekeyPolicy::default()`, which is `on-loss` | "the request"; "tunnel.conf"; "the default" |
| proxy (§3.19) | the request, or `--proxy`; `proxy` in the file; none | "the request" or "the command line"; "tunnel.conf" |

`EngineSettings::choose_rekey` and `ChosenProxy::choose` decide, for gpservice and gpclient alike.

**A request for openconnect** is no error: it gets this engine. An attempt counts as one when its request names `Openconnect` (§4.8), when the request names no engine and the file has `engine = openconnect`, or when the file has `native = off`. Its user has to know that the choice is gone:

- the log has the warning of §4.1 for the request, and that of §4.5 for the file;
- `ConnectedInfo.advised_engine` is `Native` in every state that shows the connection. GP Client 2.1.0 shows its notice about openconnect for that;
- a reason of §4.7 says that openconnect is gone.

gpclient has no option for the engine any more: `--engine` is an unknown argument.

### 4.7 When the engine cannot serve a gateway

The attempt ends at once, and the user reads why, and where to report such a gateway without its name.

**The causes** are few, so a gateway that is down or that refuses the session never gives this text:

1. **Before any connection:** a client key that has no signature scheme, "client key: {algorithm} is not supported". That is a token key without a mechanism for its kind, or a file key that is not RSA, RSA-PSS, EC, Ed25519 or Ed448.
2. **In a handshake,** as long as no handshake of the session has succeeded (`Site::served`). A gateway that completed one can serve the engine, so afterwards the same failure is `OutOfReach`.
   - no common version, cipher suite or group: `PeerIncompatible` of rustls, "unsupported protocol" and "no protocols available" of OpenSSL;
   - the alert `handshake_failure`, `protocol_version` or `insufficient_security` as the gateway's very first record, so against the hello itself;
   - "client key: no signature scheme the gateway accepts", when the signer found none and the handshake then failed. Under TLS 1.3 the client's side is done before the gateway can refuse, so there the refusal is a closed connection, which is `OutOfReach`.

A refused certificate, a refused PIN, a token that is gone and a failed signature go first, in that order, and keep their own class (§3.15). Everything else, such as an alert after the ServerHello, a reset or an EOF, is `OutOfReach`. After such a handshake the engine tries no other address of the gateway (§3.4). The sign-in ran shortly before with the same library and key (§3.16), so a cause here means that something changed in between.

**The way to the user:**

1. **The engine** ends with `Exited(-EOPNOTSUPP)`, without a tun, a script or a logout. `unsupported()` gives the reason. The last error line is "The tunnel engine cannot serve this gateway: {reason}. Report it at {issues}, without the name of your gateway", of `tunnel_types::cannot_serve`.
2. **gpservice** gives the failure `TunnelFailed` with that line as `detail` and the reason alone in `Failure.unsupported`. A reconnect that ends this way ends the attempt (§4.1). For an attempt that asked for openconnect, in the request or in the file, the reason ends with "(openconnect is gone, so choosing it does not help)". GP Client 2.1.0 shows the first 120 characters of the reason and then its own advice to choose that engine, so the reason with this end is at most as long.
3. **Automatic mode** goes on to the next gateway and keeps the reason in `SkippedGateway.unsupported`. When a later gateway works, `ConnectedInfo.skipped` has it. When none does, `cannot_serve` in `failure.rs` puts the same text, with the address of the gateway, in front of the list of gateways. Address and reason have at most 128 characters each there, so the limit of 512 for a detail never cuts it.
4. **The app** has the reason through D-Bus and words it itself, since it only logs `detail`. A v5 client gets no reason for any failed tunnel; there the journal has it.
5. **gpclient** prints the line and exits with an error (§4.11).

Tests: §8.4 gives each cause its reason and each neighbouring failure its class; §8.9 follows the reason to the D-Bus state.

### 4.8 gp-protocol and the app

The workspace pins `gp-protocol = "=1.9.0"`. For the engine it has the same types as 1.8.0:

| Type | Field | Meaning |
|---|---|---|
| `TunnelOptions` | `engine: Option<TunnelEngine>` | `Openconnect` or `Native`. Every value gives this engine; `Openconnect` also gives the notices of §4.6 |
| `TunnelOptions` | `rekey: Option<TunnelRekey>` | `Gateway`, `Lifetime`, `Off` or `Seconds(u32)`; `None`: the file's, or else the default. It has no value for `on-loss` |
| `Target` | `proxy: Option<ProxyOptions>` | URL, user name and password; `None`: the file's, if any (§3.19) |
| `ConnectedInfo` | `engine`, `advised_engine` | `Native`; `Native` too when the attempt asked for openconnect, else `None` (§4.6) |
| `Failure`, `SkippedGateway` | `unsupported: Option<String>` | the reason of §4.7 |

- **Features.** The D-Bus property `Features` lists what a backend can do within a protocol version: `tunnelEngine` for the fields `engine` and `rekey`, `proxy` for the proxy. A backend without the property has neither.
- **Compatibility.** `PROTOCOL_MIN` and `PROTOCOL_MAX` are 6. Each of these fields has a default and unknown fields are ignored, so 1.7 and each later version work together, either way round. A new `FailureKind` would not decode in 1.7, so the kind of §4.7 is `TunnelFailed`. A v5 state has none of the fields.
- **What gpservice refuses.** An engine or a policy it does not know is `InvalidRequest`, never replaced by the default. `Seconds` outside 60 to 86400 gives a warning and the `gateway` policy, the nearest to a request for timed rekeys, also when the file has another one. `guard.rs` checks the proxy by §3.19 and refuses a bad one with `Rejected` and "Cannot use the proxy of the request: {why}", which repeats nothing of it; the app shows the detail of that error and not the one of `InvalidRequest`. Who may name any server may also name any proxy, so no further trust is checked.
- **The app** is in another repository. GP Client 2.1.0 offers the engine and the policy only to a backend that lists `tunnelEngine`, and does not connect an identity with a proxy through a backend that does not list `proxy`, which would connect past it. GP Client 2.2.0 has no choice of an engine any more; the policy is still there.

### 4.9 The openconnect engine, which is gone

1.8.0 had the openconnect engine beside this one, deprecated, for whoever chose it. #115 removed it, with `crates/openconnect`, `--engine`, the choice by `engine`, `gateways` and `native` in the file, and the refusal of a proxy for it. macOS had no other engine, so gpclient lost `connect` and `disconnect` there (§4.11).

What is left of it:

- the warnings and notices for whoever still asks for it (§4.5, §4.6, §4.7);
- the name `Openconnect` in gp-protocol (§4.8);
- the recorded runs and vectors in the tests (§8.6, §8.7);
- `exclude` in the workspace's `Cargo.toml`, for a checkout that had the submodules: git leaves their directory there, and cargo would refuse it as a member without a manifest;
- `LIBXML2_STATIC` in `scripts/build-package.sh`, for a rebuild of 1.8.0 or older by the release workflow.

There is no way back within this version. A gateway that the engine cannot serve ends with a line that asks to report it (§4.7); until that is solved, its users need the packages of 1.8.0.

### 4.10 Packaging

- The engine needs no system library of its own. `gpservice` and `gpclient` link to the C library, libgcc and OpenSSL, which the sign-in needs as well; `packaging/tests/needed/` lists them (§8.10).
- The packaged vpnc-script calls `ip`, so the rpm, deb, Alpine and Arch packages depend on iproute2 (iproute on Fedora).
- It builds on musl, for Alpine.
- The offline tarball (`make tarball OFFLINE=1`) has the crates vendored and builds with `--frozen`, so `Cargo.lock` must be up to date.
- Nix rewrites the paths of the packaged scripts (§4.2).

### 4.11 `gpclient connect`

`gpclient connect` runs the tunnel in its own process, on a thread of its own (`apps/gpclient/src/connect/native.rs`, `connect/proxy.rs`, `apps/gpclient/src/tunnel.rs`).

- **The rekey policy** has no option; the file's applies, or else the default (§4.6). The line is "Tunnel engine native, rekey {policy} (from {place})" (info).
- **The options** map as in §4.3, except:
  - `--interface` names the device, and `--script-tun` with `--script` gives `Network::Script` (§5.1);
  - no DNS domains and no address family;
  - an option without a use gives a warning with the reason: `--interface` with `--script-tun`, `--no-xmlpost`, a `winsign:` certificate, a key without a certificate, `--hip-user` without `--hip`, and an `--mtu` from 1 to 575, which becomes 576.
- **The PIN:** `--key-password` goes before a `pin-value` in the URI, the reverse of §4.3, because gpclient's sign-in opened the card with it. The session extension uses the card beside the tunnel. A PIN that the card refuses to one of the two reaches the other (`Tunnel::refuse_pin`), so neither gives it again.
- **The ends.** An end after the tunnel was up returns success. So does a stop by the user, also one that comes while a failed attempt is still cleaned up; before the first setup has succeeded it lets the session expire. A tunnel that never came up is an error, with the last error line:
  - A gateway that the engine cannot serve gives the line of §4.7.
  - gpclient logs the session out, as gpservice does (§4.4). It does not when the gateway refused the cookie, or when the engine did so itself, once the first setup had succeeded.
  - The logout goes without the client certificate when the smart card refused the PIN. A gateway that demands the certificate then lets the session expire.
  - After a sign-in with the cookie of the cache another sign-in follows. None does after a refused certificate, on a gateway that the engine cannot serve, after a refused PIN, or after a failure of this machine: settings that the engine cannot start with, such as a script that is not executable, or an end with `Local` (§3.15).
  - The PID file for `gpclient disconnect` is there while the tunnel is up. One that cannot be written or removed gives a warning and changes no end, and one of another process stays.
- **SIGINT and SIGTERM** call `Tunnel::disconnect`. After a tunnel that never came up they end the process, with code 130.
- **`--proxy URL` and `--proxy-credentials PATH`** apply to the sign-in, the extension, the tunnel and the logout; without them the file's `proxy` does. A proxy that cannot be used, that refuses the login or that cannot be reached (§3.19) ends the command, and no other way in follows.
  - The credentials file belongs to root or to the caller; with sudo that is the user behind it.
  - Neither gpauth nor the vpnc-script, the HIP wrapper or the program of `--script-tun` gets the login, in an argument or in the environment.
  - Without a proxy, but with `HTTPS_PROXY` or `ALL_PROXY` set, a line says that the variable applies to the sign-in only.
- **On macOS and Windows** gpclient has no `connect` and no `disconnect`. `hip` is there on every system, `launch-gui` on Linux and macOS.

Tests: `apps/gpclient/src/connect/engine_tests.rs` and its `through_a_proxy.rs` run gpclient as a process against gp-testgw, with a program in the place of the device. `apps/gpclient/tests/container.rs` uses `/dev/net/tun`, in CI only; each of its tests runs only when `GPCLIENT_CONTAINER_TEST` has its name, in a network namespace that is not the machine's and has no routes and no interface but `lo`.

## 5. Network setup

### 5.1 Tun

- **The device** (`crates/gpst/src/tun.rs`): `/dev/net/tun`, non-blocking and close-on-exec, then `TUNSETIFF` with `IFF_TUN | IFF_NO_PI`, without a name or with that of `--interface`. The kernel's name is read back. The device is not persistent, so it goes away with its descriptor.
- **An injected descriptor,** one end of a `SOCK_DGRAM` socketpair in tests (§2.8), takes the same path.
- **A program instead of a device** (`Network::Script`, `crates/gpst/src/script.rs`): `/bin/sh -c <program>` in a process group of its own, with stdin null and one end of a socketpair as `VPNFD`. Its environment is that of §5.3 for `pre-init`, without `TUNDEV` and `reason`. No script runs beside it: the driver answers each `RunScript` at once, so the program starts once per tunnel. The interface is named "(script)". When the program ends, so does the tunnel, with "Tunnel script exited" (error) and `-EPIPE`. At the end its group gets SIGTERM, and SIGKILL after 2 s.
- **Reads** take up to the MTU per packet, and never more than 65535 bytes, whatever MTU the gateway names. The script sets the device to the same MTU (§5.4), so no packet is longer. An empty packet, which a program can send, is ignored and hides none behind it. The driver waits for an event only after a read that would block, since epoll tells once.
- **Writes:**
  - would block, or ENOBUFS: wait for room, 2 ms after ENOBUFS, with at most 32 packets queued; further ones are dropped;
  - ENOTCONN, ECONNREFUSED, EPIPE or EBADFD, at a read as well: the device is gone, `TunFailed`, or `TunProgramExited` with a program;
  - any other error drops the packet, and the first of a run logs "The tun device refuses packets: {error}" (warning). A device that is not up refuses every packet, so the core sends none before the connect script is done (§3.6).

**When.** The first time ESP or TLS carries the tunnel, `Core::bring_up` does this in order:

1. the environment (§5.3) is built, and `RunScript(pre-init)`, without `TUNDEV`;
2. `CreateTun`;
3. `Event::Settings`, then `RunScript(connect)` with the kernel's name in `TUNDEV`;
4. `Event::TunnelUp`, which is gpservice's `on_connected`, then the packets that came meanwhile (§3.6).

A device that cannot be opened logs "Failed to open the tun device: {error}", one that fails later "The tun device failed: {error}" (both error), and the attempt ends.

### 5.2 UDP

**`OpenUdp`** (`crates/gpst/src/udp.rs`): a datagram socket of the remote's family with a send buffer of 32 packets of the MTU, bound to the main connection's local address so that ESP leaves by the same path. If the bind fails, the socket stays unbound. Then a non-blocking connect, and `UdpOpened` or `UdpOpenFailed` at once ("Connect UDP socket: {error}", error).

**Receive:** each datagram goes into a buffer of 24 + clamp(MTU + 256, 2048, 65535) + 81 bytes: `Packet::HEADROOM`, the packet and `Packet::TAILROOM`. That is 2153 bytes for any MTU up to 1792 and never more than 65640. Some gateways send packets larger than the MTU, and a datagram cut short would count as forged. Test: `a_datagram_beyond_the_mtu_is_opened_up_to_the_limit`.

An error of the socket, the ECONNREFUSED of an ICMP port unreachable included, becomes `UdpError` (§3.6).

**Send:** at once. The driver asks the kernel itself, here and for the device, because tokio refuses a `try_send` until its reactor has polled the socket once.

- Would block, or ENOBUFS: the datagram is held and counts as sent, until the socket is writable or, after ENOBUFS, for 2 ms, since the kernel tells no one when it has buffers again. Meanwhile the device is not read. A second datagram meanwhile, such as a probe, is `UdpSendFailed`.
- Any other error is `UdpSendFailed`, and the datagram is dropped: "Failed to send ESP packet: {error}" (error), or "Failed to send ESP probe" (debug).

**NLB** uses this same socket. The load balancer's address is the gateway's one address, and the core tells its datagrams apart (§3.18).

### 5.3 vpnc-script

**The run** (`crates/gpst/src/script.rs`): `/bin/sh -c <script>`.

- The environment is that of the process, with the core's list applied on top, each name set or removed, and `reason`.
- Stdin is null. Stdout and stderr are inherited, so they reach the journal.
- It has a process group of its own: a Ctrl-C in gpclient's terminal goes to gpclient's whole group, and must not stop a script halfway.
- Scripts run strictly one after another. A cancel never kills one; the disconnect script waits for the one that runs. There is no time limit, but after 10 s "The vpnc-script still runs (reason {reason}) after 10 s" (warning), once.
- A failure is logged at error and else ignored: "The vpnc-script returned error {status} ({reason})", "The vpnc-script exited abnormally, signal {signal} ({reason})", "Failed to run the vpnc-script ({reason}): {error}". The last one, a script that does not start, ends the attempt at `pre-init` and `connect` (§3.17, row 31).

| Reason | When |
|---|---|
| `pre-init` | before the device exists |
| `connect` | after the device exists, before `Up` |
| `attempt-reconnect` | before each reconnect try, while the device exists |
| `reconnect` | after a successful reconnect |
| `disconnect` | at the end, if the device exists, beside the logout (§3.14) |

ESP coming up, the fallback to TLS and a pause run no script.

**The environment** (`crates/gpst-core/src/script_env.rs`) is built once, from the settings the device comes up with, and used for every reason; only `TUNDEV` changes. A later configuration does not change it, so the disconnect script undoes what the connect script did.

| Variable | Value |
|---|---|
| `VPNGATEWAY` | the numeric address of the peer; with a proxy, the proxy's (§3.19) |
| `TUNDEV` | unset at `pre-init`, then the kernel's name |
| `VPNPID` | the pid of the process that holds the tunnel, on which a script keys its backups |
| `LOG_LEVEL` | `3` |
| `INTERNAL_IP4_MTU` | the MTU of §5.4 |
| `IDLE_TIMEOUT` | `<disconnect-on-idle>` in seconds; unset without one |
| `INTERNAL_IP4_ADDRESS`, `INTERNAL_IP4_NETMASK`, `INTERNAL_IP4_NETMASKLEN`, `INTERNAL_IP4_NETADDR` | the IPv4 address and its network |
| `INTERNAL_IP6_ADDRESS`, `INTERNAL_IP6_NETMASK` | the IPv6 address, and the address with its prefix length |
| `INTERNAL_IP4_DNS` | the first three name servers, those of IPv6 as well |
| `INTERNAL_IP4_NBNS` | the WINS servers (§3.17, row 49); unset without any. The packaged script does not read the variable |
| `CISCO_DEF_DOMAIN` | the search domains |
| `CISCO_SPLIT_INC`, `_EXC`, and `_{n}_ADDR`, `_MASK`, `_MASKLEN` | the number of IPv4 routes, and each; the count is unset without routes |
| `CISCO_IPV6_SPLIT_INC`, `_EXC`, and `_{n}_ADDR`, `_MASKLEN` | the same for IPv6 |
| `CISCO_CSTP_OPTIONS` | the gateway's options as `name=value` lines |
| `CISCO_BANNER` | unset |
| `GP_DNS_DOMAINS` | the scoped DNS domains, comma-joined; empty without any |

- Routes and options stand in the reverse of the gateway's order, the last one first. The scripts in use read them that way.
- A route that is no route is left out with a line, and not counted.
- A value with a NUL cannot be passed, so its name is unset: "Leaving {name} out of the script environment: its value holds a NUL byte" (warning). Nothing else is filtered.
- `GP_DNS_DOMAINS` is always set, on the child alone, so no value of an earlier tunnel can reach a script.

### 5.4 MTU, routes and DNS

- **MTU.** The core computes it (§3.5). The script sets it on the device from `INTERNAL_IP4_MTU`; the engine never does.
- **Routes** are all the script's, the gateway's host route through `VPNGATEWAY` included. gpservice captures that one and restores it on resume (`gateway_pin.rs`).
- **DNS.** The packaged script sets it through `resolvectl`, scoped by `GP_DNS_DOMAINS`. gpservice reverts the interface's DNS on every stop as well: the disconnect script can wait for another one, or hang. Once the device is gone it does not: another program can have its name.

### 5.5 Connections that programs still have

A program can have connections that a change of the network leaves to hang (#124): those over a tunnel that ends, and those from before a tunnel that comes up.

#### When the tunnel ends

A TCP connection over the tunnel has the address of the tunnel as its own. When that address goes away, Windows ends the connection. Linux does not: a program that sends or waits hears nothing until it gives up, though a new connection would work at once. So on Linux `gpst::close_connections` closes them (`crates/gpst/src/stale.rs`), and the program gets ECONNABORTED.

**When.** Only the caller knows whether another tunnel follows, which can have the same address again and carry the connections on. So the caller of the engine calls it:

| What happens | Connections |
|---|---|
| `gpclient connect` ends, by a signal or by itself | closed as soon as the device is gone (`on_device_gone`, `apps/gpclient/src/tunnel.rs`) |
| a disconnect or the end of the service, or a session that ended | closed as soon as the device is gone (`Run::device_gone`), beside the logout. The next tunnel waits, and so does the end of the service |
| a tunnel of gpservice ends for good otherwise: a removed card, a refused PIN, a spent budget | closed as its thread ends (`Worker`): only then does it know that no other link follows. No state waits for it |
| a reconnect in place (§3.12), a pause, a rekey | kept: the device and its address stay. A gateway that names another address ends the session (§3.5), and with NLB the interface keeps its own (§3.18) |
| gpservice builds a new tunnel after a failure (§4.1) | kept until that is up. Then those from an address that it does not have are closed |
| the process is killed | they stay |

**What.** In this order:

1. Of the addresses only those that a network can have given: never a wildcard, loopback, link-local, multicast or broadcast address. Text that is no address counts for nothing, and `--script-tun` gives the machine none.
2. The addresses of all interfaces (`RTM_GETADDR`). One that an interface still has is left alone, since another VPN can have the same.
3. The kernel's lists of the TCP sockets of IPv4 and IPv6, and with an IPv6 address of the UDP sockets of IPv6 (`NETLINK_SOCK_DIAG`). A socket counts when its own address is exactly one of these, also as IPv4 in IPv6, and it has another end. One that listens does not.
4. `SOCK_DESTROY` for each, with the whole id that the list gave. In it is a number of that one socket, so the kernel never takes another one in its place.

**UDP.** Once the address is gone, a send on a connected socket fails with ENETUNREACH for IPv4. For IPv6 it succeeds and nothing comes back, so only those are closed.

**When it fails.** A list that is not whole, changed while the kernel wrote it (tried 5 times) or cannot be read closes nothing. So does a kernel without `CONFIG_INET_DIAG_DESTROY`, or a caller without `CAP_NET_ADMIN`. The end of the tunnel stays as it is.

**When it takes long.** The kernel needs some milliseconds, but to close a socket it waits until no program is busy with it. One that sends is busy until it has the bytes, and those can come from a mapped file on a file system that does not answer, such as one that is reached over the tunnel. So a thread of its own does the closing. After 500 ms `close_connections` returns, with what was closed by then, and the thread sends the kernel nothing more. The state, the next tunnel and the end of the service go on. Two things stay:

- The sockets that would have come after the one that is held are not closed, and hang as before.
- Nothing ends that wait of the kernel, and SIGKILL does not either. When gpclient or gpservice ends meanwhile, all its work is done, but its process stays until that program goes on. By then gpservice has given its name on the bus back, so D-Bus can start the next one.

**The line,** once per call: "Connections closed from an address that the tunnel no longer has: {n}", and after an error "; others can be left: {error}" (info; debug when there was nothing to close).

#### When the tunnel comes up

A connection from before the tunnel keeps the address of the network card as its own. Once the tunnel has the route, its packets come out of the device with that address, which the gateway gave to nobody, so no answer would ever come. The core does not send them. It answers them, into the device, with the reset of an end that knows no such connection (RFC 9293, 3.10.7.1; `crates/gpst-core/src/reset.rs`). The program gets ECONNRESET at the next packet of its connection, be it data, a keepalive or the acknowledgment of what still came by the card.

**Which packets.** TCP from another address than the one that the device came up with, also when a later configuration names another one (§3.18). Everything else goes on to the gateway:

- a family of which that address is not known or cannot be read;
- a link-local, multicast, broadcast, loopback or unspecified address at either end;
- a reset, so an answer never has an answer;
- what is cut off, a later fragment, a first one without an ACK, and IPv6 with another header before that of TCP.

**A connection that is led past the tunnel,** by a route or a rule for a mark, does not get into the device, so it goes on. That is why the engine goes by the packets: a list of sockets does not say which way a connection takes. This holds as long as its route is there. Without it the kernel takes the next route that fits, after the table of a rule that of the main table, which leads into the tunnel, and the connection ends like the others. An unreachable default route with a high metric in the table of the rule keeps its packets out.

**When.** Once the connect script is done, and also during a reconnect or a pause. While that script runs, one of its hooks can still lead the connection past the tunnel. So the core then drops such a packet without an answer, and TCP sends it again. A route or a rule that comes after the script is too late.

The reset takes no place in the queue. But when the queue is full the driver reads nothing from the device (§3.6), so the reset comes only when something carries the tunnel again. Neither packet counts in `Counters`, since the tunnel carried neither.

**Also ended:**

- with a program in the place of the device, a connection from an address that is not in its environment;
- a connection that this machine forwards, such as a container's, with an address that is not the device's. Behind a masquerade the kernel gives its packets the device's address once the route changes, so they go to the gateway and get no reset here;
- the engine's own connection to the gateway, when its route is lost and it would run into the tunnel. The reconnect then begins at once, without a wait for dead peer detection, and its script sets the route again. When nothing else leads to the gateway at that moment, the first try fails and the next one comes 10 s later (§3.12), also when the route was only gone for a second.

**What stays.** A connection on which neither end sends anything is not ended until one does.

**The line** (info), at the first reset of a tunnel: "Ending connections from before the tunnel, which cannot go on in it".

## 6. Logging

### 6.1 Bridge and levels

- Each `Action::Log` goes to the `log` crate under the target `gpst`: error as `warn!`, info, debug and trace as themselves.
- "A warning" in this document is a line at error level with `cause: false` (`Line::warning`). It too is written as `warn!`, and it never becomes the last error line (§6.6).
- gpservice's logger prints `[time LEVEL module] message` and applies its redaction.
- Lines per packet are trace.
- **One line stays one line.** Many lines carry a text of the gateway. Each is a `gpst_core::Line`, which replaces every control character other than a tab, U+2028 and U+2029 included, with a space. So a gateway can neither start a log line of its own nor hide one with an escape sequence (§3.17, row 29). No caller cleans a text itself.

### 6.2 Settings at the start

Each `connect` logs its settings at info, one `KEY: value` per line, "(not set)" where there is none:

- always: `ENGINE` (native), `USER_AGENT`, `OS`, `CLIENT_VERSION`, `HOST_ID`, `VPNC_SCRIPT`, `SCRIPT_TUN`, `CSD_USER`, `CSD_GROUP`, `CSD_WRAPPER`, `RECONNECT_TIMEOUT`, `MTU`, `DISABLE_IPV6`, `GATEWAY_IP_FAMILY`, `NO_DTLS`, `DPD_INTERVAL`, `IGNORE_TLS_ERRORS`, `SERVER_CERT_PIN`, `REKEY`;
- when there is one: `PROXY` ("{scheme}://{host}:{port}, with a password" or "without a password"), `DNS_DOMAINS`, and `CLIENT_CERT` (the URI without its PIN, or "from a file").

### 6.3 Exact log lines

`scripts/tunnel-watch.py` (§6.5) finds the events of a tunnel by these words, and issue reports are read by them, so a change of a text here is a change of an interface. In bold: what the script matches. The lines that only their own section needs stand there.

| Event | Text | Level |
|---|---|---|
| Connection | "Connected to HTTPS on {host}" | info |
| | "**Failed to connect** to {address}: {error}", and the next address is tried | info |
| | "**Failed to connect** to host {host}", when none is left; "**Failed to reconnect** to host {host}: {error}", or "to proxy {host}"; "SSL connection failure: {text}"; "Failed to open HTTPS connection to {host}" (§6.6) | error |
| ESP up | "ESP session established with server"; "**ESP tunnel connected**; exiting HTTPS mainloop." | info |
| ESP does not come up | "Failed to connect ESP tunnel; **using HTTPS instead**." | error |
| ESP dead | "ESP detected **dead peer**" | error |
| TLS dead | "GPST Dead Peer Detection detected **dead peer**!" | error |
| ESP health (§3.8) | "ESP **loses most packets**" | error |
| | "**ESP carried the tunnel** for {n} s and received {n} packets, the last {n} ms ago"; "**Since few packets** came in: ..."; "**Few ESP packets** came in, but the gateway answered {n} of {n} probes"; "ESP failed soon after a rekey, while HTTPS works; using HTTPS **until the next login**" | info |
| ESP receive error | "**ESP receive error**: {error}" | error |
| Malformed ESP packet, the first of each kind per SA (§3.7) | "Received ESP packet of {n} bytes with unrecognised payload type {xx}"; "Short ESP GCM packet"; "Invalid padding length {xx} in ESP"; "Invalid padding bytes in ESP" | error |
| HIP (§3.9) | "GlobalProtect **HIP check due**; doing it beside the tunnel"; "GlobalProtect **HIP check done**"; "GlobalProtect **HIP check failed**; **trying again in** 60 seconds"; "**HIP report submitted** successfully." | info |
| | "**HIP check or report failed**"; "Gateway requested a HIP report, but HIP reporting is not configured. VPN connectivity may be disabled or limited without HIP report submission.", at the first setup only | error |
| Rekey (§3.11) | "GlobalProtect **rekey due**; preparing it beside the tunnel"; "GlobalProtect **rekey due**"; "Tunnel timeout (rekey interval) is {n} minutes." | info |
| | "ESP was lost; **fetching new keys** in {n} seconds"; "ESP was lost, and two tries to bring it back were in vain; using HTTPS **until the next reconnect**" | info |
| Reconnect (§3.12) | "sleep {n}s, **remaining timeout** {n}s"; "**Tunnel re-established**", after the reconnect script | info |
| | "**Reconnect failed**"; "Cookie is **no longer valid**, ending session" | error |
| Pause (§3.13) | "Caller paused the connection"; "**Resuming after a pause**; reconnecting" | info |
| | "The tunnel was paused before it was up" | error |
| Logout | "Logout successful." | info |
| | "**Logout failed**." | error |
| No answer in time | "The gateway **did not answer** {what} **within** {n} s" | error |
| Certificates | "**Rejecting the server certificate** {pin}: {reason}", for the main connection and the logout; the lines of the other verdicts are in §3.16 | error |
| Client certificate | "Using client certificate '{name}'" | info |
| | "Client certificate has expired at: {date}"; "Client certificate expires soon at: {date}", within 60 days; "Loading certificate failed: {text}" | error |
| Tunnel path | "Non-standard SSL tunnel path: {path}" | info |
| HTTP status | "Got HTTP response: {status line}"; of several `100 Continue` only the first (§3.17, row 47) | debug for 200 and 407, else info |
| Gateway answers | the gateway's error text or JavaScript message, and the lines of §3.4 and §3.5 | as there |
| First setup failed | "Connecting the tunnel failed: {failure}" | warning |
| Cannot serve (§4.7) | "The tunnel engine **cannot serve this gateway**: {reason}. Report it at {issues}, without the name of your gateway" | error |
| NLB (§3.18) | "**NLB tunnel-control failed**: ..."; "**NLB tunnel control did not complete** after {n} request(s)" | error |
| Proxy (§3.19) | "**The proxy** {address} ...", with "**refused**", "**asks for**", "**did not connect**" or "**did not answer** ... **within**" | error |

- When a deadline passes, no second connection is tried and no line tells of one: there is no time left for it.
- A pause before the first `Up` has a line of its own, since an older error that ended nothing would else be the last error line. A stop there logs no error: gpservice reads none after it.

### 6.4 Diagnostic lines

- **Per SA, when it ends** (info):

  ```
  ESP keys 0x{spi out}/0x{spi in} retired after {n} s ({why}): in {n}, out {n}, probes {answers}/{sent} answered;
  dropped {n} with an unknown SPI (last 0x{spi}), {n} not authentic, {n} old or repeated, {n} malformed;
  {n} send errors, {n} receive errors
  ```

  It gives the drops of every SA, not only of failed ones, so a long log shows silent drops before a failure. SPIs are public header values. `{why}` names what stopped ESP first: "dead peer", "most packets lost", "receive error", "pause", "sequence numbers used up", "no probe answered", "a new configuration", "a reconnect", "a rekey" or "the end of the session". A datagram that did not leave counts as a send error and not as sent, the last ones of an SA included: the core writes the line when the driver takes it, behind those datagrams.
- **Rekey** (info, §3.11):
  - after each configuration "Session lifetime is {n} minutes; rekey policy {policy}: next rekey in {n} s", with "not given" and "no timed rekey" where that holds, and under `on-loss` "no timed rekey, but new keys when ESP is lost";
  - when a lost ESP asks for new keys, and again after a rekey for it that could not be prepared, "ESP was lost; fetching new keys in {n} seconds", or after two tries in vain the line of §6.3 that says so;
  - at each rekey "Rekey {n} by policy {policy} ({reason}): {n} s after the start, {n} s after the one before", the last part from the second on. The reason is "timer", "ESP sequence numbers used up" or "ESP was lost".
- **The rekey policy of an attempt,** and a request for openconnect: §4.1, §4.6.
- **A proxy:** §3.19. **A script that takes long:** §5.3. **Connections that were closed, or ended by a reset:** §5.5.

### 6.5 The watch script

`scripts/tunnel-watch.py OUT HOURS [--interface tun0]` watches a tunnel for hours without touching it. It reads `journalctl _COMM=gpservice` and `/sys/class/net/<interface>/statistics`, and appends to `OUT`:

- the lines that match its pattern `PROBLEM` or, else, `EVENT`, with secrets, addresses of people and long tokens masked and cut to 400 characters;
- each gap in which at least 5 packets went out and none came in for 2 s.

`PROBLEM` also has `Ignoring /etc/gpservice/tunnel.conf`, `panicked` and an attempt that ended for another reason than the user's.

`crates/tunnel-compare/src/watch.rs` has a copy of the two patterns, for the tests of §8.6 that compare what the script reports. It leaves out the two parts of `PROBLEM` that only gpservice logs, the ignored `tunnel.conf` and the end of an attempt. A new line of the engine that the script must find goes into both. The script itself is tested by `packaging/tests/tunnel-watch.py` in CI.

### 6.6 The last error line

`Tunnel::last_error_line()` is what gpservice shows the user as the detail of a failure (`ended_failure`), so it must say what ended the session, not what failed afterwards. It is the last error-level line with `cause: true`, written before the attempt began to quit: from then on no line counts (`Out::quitting`), so a failed logout never hides the cause. It is kept without a PIN and cut to 1024 bytes, and it is cleared when the next attempt starts.

Every error-level line has `cause: true`, except:

- warnings (§6.1), "Connecting the tunnel failed: {failure}" among them, which would hide the cause at the end of every failed setup;
- "Failed to open HTTPS connection to {host}" after a refused certificate, whose line has the pin and the reason (§3.17, row 33), and after "The proxy {address} {reason}";
- "Failed to open HTTPS connection to {host}" and "Reconnect failed" after a token that is gone or a refused PIN. There "SSL connection failure: {text}" stays, with "the smart card is gone" or the token's words about the PIN.

## 7. Security

### 7.1 Gateway input: parsers, bounds and the no-panic rule

- **Pure parsers.** Every parser of input from the network is a pure function of bytes or strings: HTTP, GPST frames, the answer to the tunnel GET, NLB responses, XML, ESP, probe answers, a proxy's answers and the gateway's routes. Each is a fuzz target (§8.8).
- **No panic.** `panic = 'abort'`, so a panic would end gpservice. `gpst-core` is `#![forbid(unsafe_code)]`. Its modules `codec`, `core`, `esp`, `settings`, `script_env` and `cookie`, and `configuration` and `cparse` of tunnel-types, deny `clippy::unwrap_used`, `expect_used`, `panic`, `indexing_slicing` and `arithmetic_side_effects`. Only their test modules are excepted. The fuzz entry points also run in every `cargo test` (`crates/gpst-core/src/fuzzing.rs`), where an overflow panics.
- **Bounds.** Everything that input can make the engine allocate has one:

| Input | Bound |
|---|---|
| HTTP headers | 64 headers, 16 KiB with the status line |
| HTTP body | 1 MiB |
| bytes after an HTTP answer | those of the read that completed it; a later read is refused |
| cookies of a session | 64 cookies, 16 KiB of names and values (§3.4) |
| answer to the tunnel GET | 512 bytes before a decision, a `110 ` line and the text skipped after it included |
| GPST frame | 16 + 65535 bytes |
| packets before the device is up | 64 KiB, the room around each packet included, and what the reads under way bring; the rest stays in the socket (§3.6) |
| ESP datagram | 2153 bytes up to an MTU of 1792, at most 65640 (§5.2) |
| packet from the device | the MTU, at most 65535 bytes (§5.1) |
| NLB response | its datagram; at most 255 fields, exactly one of type 4; 3 DNS and 2 WINS servers. Of one exchange, the lines of 8 refused responses and of one stray datagram |
| proxy's answer to CONNECT | 16 KiB of headers; the body of a 407 is skipped up to 64 KiB, no other is read |
| proxy's answers of SOCKS5 | 2, 2 and at most 262 bytes |
| output of the HIP wrapper | 1 MiB; one byte more is read, then refused |
| gateway XML | no DTD; 256 levels; 256 attributes per element, 4 KiB per value; 8 MiB of copied namespaces per document, since the parser copies those in scope for each element |
| `Configuration` | 1024 bytes per text, 256 entries per list, 16 KiB in total |

- **Time** is linear in the input, whatever its shape and however small the reads: for a gateway document from the XML to the script environment, for HTTP answers, frames, datagrams, NLB responses and a proxy's answers (`crates/gpst-core/tests/linear.rs`).

### 7.2 Constant-time checks

- **CBC:** `verify_truncated_left` of the `hmac` crate. **GCM,** for ESP and for NLB responses: the detached decryption of `aes-gcm`. Both compare through `ctutils`.
- `crates/gpst-core/src/esp/sa.rs` compares no MAC and no tag with `==`. The test `a_flipped_byte_fails_without_touching_the_window_or_another_count` changes each byte of a datagram.
- Probe payloads and hashes of public keys are not secret and need no constant time.

### 7.3 Certificates and connections

- Every connection to the gateway is checked by §3.16, one beside the tunnel too, and after a redirect against the new name (§3.4).
- The engine opens no listening socket. All its traffic goes to the gateway's one address, or with a proxy to the proxy's.
- **A proxy** is an ordinary path: the gateway's certificate is checked inside the connection through it, against the gateway's name. A proxy that intercepts TLS is accepted only when its CA is in the system store, as in the sign-in, and it still fails the pin.

### 7.4 Privileges and processes

gpservice runs as root, and the engine inside it needs that for the device and the connections of §5.5 (`CAP_NET_ADMIN`) and the scripts only.

**The vpnc-script** runs as root. Its path is the packaged one, or one that `guard.rs` checked.

**The HIP wrapper** (`crates/gpst/src/hip.rs`) runs as the user the request names:

| Property | How |
|---|---|
| process group of its own | `process_group(0)` |
| the user's uid and primary group, no supplementary groups, when the uid differs from the process's | `uid`, `gid`; std drops the supplementary groups. A user without a passwd entry is refused, and so is group root for any user but root |
| `HOME` and the working directory from the passwd entry, when the uid differs | looked up before the start; the shell changes to it |
| no descriptor but stdout, a pipe; stdin and stderr are `/dev/null` when the uid differs | `close_range` with `CLOSE_RANGE_CLOEXEC` in `pre_exec`, or `fcntl` for each where the kernel has none |
| an empty signal mask | std empties it |
| `APP_VERSION` set for it | §3.9 |
| no secret of the cookie on the command line | only the fields that §3.9 names |
| killed with its whole group after 60 s, with too much output, or at the end of the attempt | SIGKILL to the group, then a wait |

What is started is `/bin/sh`, which changes to the home directory and becomes the wrapper (`exec`). A start holds the tunnel's thread until its exec, and the file system of a home directory or a wrapper can hang, perhaps for want of this very tunnel. This way that hang is the wrapper's: the tunnel goes on, and the limit of 60 s ends it. `pre_exec` makes system calls only and takes no lock.

**The process for a smart card,** on Windows only, is `gpservice smart-card`, a hidden command. It makes the calls to one card for one `CardIdentity` (§3.12), and starts at the first of them:

| Property | How |
|---|---|
| it goes no further than its service | it runs as LocalSystem too, takes no name and opens no pipe that another program could reach. A user who starts it by hand has only the rights of that user, and without the right first message it ends with an error |
| what it is told: the name of the key and its certificate, the PIN, and what to sign | over its input and output, two pipes without a name. Each message has its length first, 80 KiB at most, and one strict form (`utils/cng/wire.rs`). An answer to another question, or of another form, ends the process and is no signature |
| no handle but its ends of the two pipes, no window and no console | `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, `DETACHED_PROCESS`. A program that the service starts in the same moment can get these ends as well. That is only `ipconfig` of Windows |
| the folder of the program as its working directory | only administrators can change that one |
| no link that a user made leads it elsewhere, where Windows can do that | `ProcessRedirectionTrustPolicy`, before it does anything. The service sets that for itself only, and the driver of the card is code of others with the same rights |
| one call at a time, all on one thread | a driver that hangs holds up nobody but its own attempt |
| ended when a call takes longer than two minutes, or when it goes on for 5 s after the last copy of the identity | a thread of the service waits for that, so no drop does |
| ended with the service, also after a crash of that | a job object that it is in from its start, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. A crash of its own shows no window and leaves no copy of its memory for Windows to report |

An administrator can read the memory of this process as well as that of the service. What it limits is time: Windows has no PIN any more once the attempt is over.

### 7.5 Secrets

- **Never logged, at any level:** ESP keys, the cookie and its values, the PIN, the getconfig and HIP documents, the proxy's password, and of NLB the `hs-key`, the texts of `enc-hs-key` and `tunnel-opaque` and the decrypted response, but for the text of an error in it. A URL that carries a password is never repeated in an error (§3.19). The types that hold them (`Cookie`, `Key`, `Packet`, the XML elements, `Proxy`) show none of it in `Debug`. The test `secrets_never_reach_the_log` searches every line of whole sessions for each secret, in every form a line could carry it.
- **Zeroized on drop:** the cookie and the request that carries it, the cookie jar, the ESP keys with the cipher state of the SAs, the secrets of NLB, the proxy's login on its way, the client certificate's key and passwords, and the messages with the PIN on both sides of the process for a smart card.
- **Never on a command line:** `authcookie`, `persistent-cookie`, the proxy's password and the PIN for the process of a smart card. gpclient takes that password only from a file (§3.19), and no child has it in its environment.
- **Never in the repository:** material of a real gateway, such as getconfig answers, captures and logs with addresses. The golden vectors have test keys only.

### 7.6 The configuration file

`tunnel.conf` counts only under the rules of §4.5. It can choose a rekey policy and a proxy, nothing more: no paths, no programs, no certificates. The proxy sees the gateway's name and the size and timing of the TLS traffic, not its content (§7.3).

`/etc/gpservice/proxy-credentials` has the proxy's login (§3.19). It is read under the same rules and must also be closed to group and others. If it cannot be used, an attempt that takes the proxy of `tunnel.conf` fails with "Cannot use /etc/gpservice/proxy-credentials: {why}", which repeats nothing of it.

## 8. Tests

### 8.1 Levels and ground rules

| Level | What | Place | Runs |
|---|---|---|---|
| L1 | codecs and components | the modules and `tests/` of `crates/gpst-core`, `crates/tunnel-types` | `cargo test`, CI |
| L2 | the core in virtual time against a model of the gateway, every scenario | `crates/gpst-core/tests/sim/` | `cargo test`, CI |
| L3 | the driver on loopback: TCP, UDP, both TLS libraries, proxies, child processes, a socketpair as the tun | `crates/gpst/tests/`, and the modules of `crates/gpst` | `cargo test`, CI |
| L4 | the scenarios of L2 in real time, and those through a proxy | `crates/tunnel-compare` | `#[ignore]`, by hand |
| L5 | gpservice and gpclient with the engine | `apps/gpservice`, `apps/gpclient` | `cargo test`, CI |
| L6 | a real gateway | §8.11 | the maintainer only |

Ground rules for every automated test:

- Gateways and proxies listen on loopback addresses only.
- A socketpair or a program is the device. Only the container tests of gpclient (§8.10) open `/dev/net/tun` and close connections, each in a network namespace of its own.
- A recorder takes the place of the vpnc-script. It writes down its environment and never touches the host.
- No system D-Bus, no root, no sudo. A test that needs root, SoftHSM or real time is `#[ignore]` and says so.
- Every random choice comes from a fixed seed.
- The proxy settings of the machine have no part in any test. On Linux a process with gpapi's `testing` module in it drops `http_proxy`, `HTTPS_PROXY`, `ALL_PROXY`, `no_proxy` and the like (`PROXY_VARIABLES`) before `main`. In gpapi, gpservice, gpclient and tunnel-compare, `no_test_uses_the_proxy_of_this_machine` runs tests again in a process that starts with all of them, and counts the connections to the proxy they name.
- On a workstation, builds and tests run one cargo command at a time, through `scripts/cargo-serial`.

### 8.2 L1: unit tests

A test's name says what it holds, so this table has the subject of each module's tests and where its rules stand.

| Module | Subject |
|---|---|
| `codec::gpst`, `codec::tunnel_get` | the frames and the answers to the tunnel GET, over any split of the reads (§3.6, §3.18; §3.17, row 2) |
| `codec::http` | requests, heads and bodies, the cookie jar with its bounds, the failure of each status, redirects (§3.4; §3.17, rows 28, 32 and 34) |
| `codec::xml`, `settings` | each getconfig element, present, absent and malformed, with its line or none; the MTU, the keys and the SPIs; what a later configuration keeps and what it replaces (§3.5); which elements turn NLB on (§3.18); each branch of a gateway's error (§3.4; §3.17, row 20); what the recovery pass repairs and what stays refused (§3.17, row 27); the bounds of §7.1 |
| `codec::nlb` | the control request to the byte; each check of the response on its own, with nothing changed by a refused one; both forms of the `110 ` line (§3.18) |
| `codec::proxy` | both handshakes, each form of a 407, each refusal, and that no refusal and no `Debug` has the login (§3.19) |
| `form`, `cookie` | the bodies for each client system, the csd token, a HIP report that is too long or has a NUL (§3.3, §3.9) |
| `esp::sa`, `esp::replay`, `esp::keys`, `esp::suite` | sealing and opening with every suite, and where the IVs come from; a forged packet moves neither the window nor another count; no packet under the old SPI after new keys; the end of the sequence numbers (§3.17, row 6); each kind of malformed packet (rows 11 and 48); the window against a plain reference model; no direction gets the key of the other; the ciphers clear their state on drop (§3.7, §7.5) |
| `esp::mtu` | a packet of the MTU fits the path and one byte more does not, for every suite and both families (§3.5) |
| `esp::probe`, `esp::health` | the probe to the byte and each check of its answer (§3.7); the rules of §3.8 one by one, a window that spans a suspend included |
| `timers` | dead peer detection and the keepalive (§3.6), each rekey policy (§3.11), the waits of a reconnect (§3.12) |
| `verify`, `script_env` | each row of the tables of §3.16; the environment, and the values left out of it (§5.3) |
| `reset` | the numbers of the reset for each kind of segment; no answer where none belongs; whatever a packet has, an answer is whole and has no answer (§5.5) |
| `line`, `failure`, `packet`, `config` | no text of a gateway starts a log line of its own (§6.1); the codes of §3.15; no `Debug` form shows content; the default limits |
| `crates/gpst-core/tests/linear.rs` | documents, HTTP answers, frames, datagrams and proxy answers are read in linear time, whatever their shape and however the reads cut them: a body of 1 MiB may take at most three times the thread's CPU time of eight runs of one an eighth as long (§7.1) |
| `tunnel_types`: `configuration`, `cparse`, `address` | the budget, which cuts routes first (§7.1); the forms of numbers and addresses (§3.5) |
| `tunnel_types`: `proxy`, `proxy_credentials`, `settings_file` | the URL and the login of a proxy, and that nothing repeats them (§3.19); the settings with their bad values, the keys that do nothing any more, the trust checks (§4.5) and the order of §4.6 |

The tests of the core are in `crates/gpst-core/src/core/tests/`, one file per subject. They drive `Core::handle` input by input and look at each action:

| File | Subject |
|---|---|
| `setup.rs` | the order and the deadlines of a first setup (§3.3); ESP off (§3.17, row 1); what the engine cannot serve (§4.7); a refused certificate (§3.17, row 33) |
| `conn.rs` | addresses, deadlines, the second try on a reused connection, cookies and redirects (§3.4; §3.17, row 32) |
| `data.rs` | the TLS tunnel, the queue, and packets from before the device is up (§3.6; §3.17, row 2) |
| `esp.rs` | the probes, the moves between ESP and TLS, receive errors, a pause with keys (§3.6, §3.13; §3.17, rows 35 and 48); the line of retired keys (§6.4) |
| `reconnect.rs` | the waits and the budget, each source of `Refused`, a 401 or a 512, a pause in the loop, a token that is gone, a refused PIN (§3.12, §3.13) |
| `hip.rs` | the arguments, the failures and the time limit of the wrapper (§3.9) |
| `background.rs` | after each step of the work beside the tunnel a packet goes out and one comes in at once, over ESP, over TLS and with NLB; what stops is due again (§3.10); the policies (§3.11); each cause that brings new keys under `on-loss`, the wait, a rekey for it that cannot be prepared, and the end of the tries; "until the next login" (§3.8); §3.17, rows 6, 36 and 50 |
| `nlb.rs` | the state table of §3.18 call by call, each of its lines at its level, and N1 to N15 as far as the codecs or `settings` do not hold them |
| `proxy.rs` | every connection goes through the proxy, ESP is off, only the proxy is looked up, and what a refusal ends (§3.19) |
| `tun.rs`, `end.rs` | the order of scripts and device (§5.1, §5.3); the logout, and that nothing comes after the end (§3.14) |

The rules that `check_invariants()` and the action queue hold (§2.7) are broken once each, in `core/out.rs` and `core/background.rs`.

### 8.3 L2: the core in virtual time

The harness, `crates/gpst-core/tests/sim/`, runs a `Core` against the `GatewayModel` of gp-testgw, with one virtual clock for both and a device that pings every 50 ms. Nothing in it reads a clock or sleeps. The scenarios are those of `gp_testgw::matrix`, which L4 runs too.

**What a run is:**

- **Seeds.** Every row runs at 100 seeds. The seed gives the latency and the jitter of the network, the time of scripts, HIP wrapper and lookup, and how a read cuts the gateway's bytes. A result that is on its way when the core drops its connection or its task still arrives.
- **The signer.** Some handshakes take up to 400 ms longer, as with a slow smart card.
- **The device** takes packets, and pings, once the connect script is done. A packet before that fails the run. What the core does not read while `accepts_data()` is false waits in the connection.
- **UDP.** Datagrams keep their order, apart from one that now and then passes its neighbour. A gateway whose socket is closed gives a receive error.
- **Limits.** They are those of `Limits::default()`, with the scenario's dead peer detection, rekey and HIP intervals, which are short.

**What every run has to give:** no violation of the gateway's strict rules (below); no ping lost outside the fault window; no packet at the device that nobody asked for; each connection beside the tunnel belongs to a HIP check or a rekey that is due, and asks for the session's key; `check_invariants()` holds after each step; `End` is final. A run to the end then gets a disconnect, which gives `Cancelled`, one logout, and the disconnect script last.

**With NLB too.** Every row without NLB runs a second time at its 100 seeds, against the same gateway behind a load balancer and with the same expectation. At the end the client must have the VIP. Where a run counts the probes of a new socket, it counts control requests instead.

**Work beside the tunnel** is measured in two ways. A HIP check must go unnoticed: no ping lost, no gap above 60 ms. A rekey must hardly be noticed: a gap of at most one round of its requests, and at most the ping that was on its way (§8.6).

**Runs that are no rows:**

| Run | What it adds |
|---|---|
| `a_rekey_with_a_report` | a gateway that asks for a report after every configuration: only the wrapper's second run holds the tunnel up |
| `a_rekey_waits_for_the_device` | a connect script of 6 s: no configuration comes before the device is up (§3.10) |
| `a_session_of_twelve_hours_keeps_its_keys` | the default policy with `<timeout>` 10800: one set of keys, no rekey, and the HIP check of each hour (#85) |
| `a_session_of_seven_hours_stays_on_esp` | `rekey = gateway` with `<timeout>` 10800: a rekey about every three hours, and the HIP check of each hour (#85) |
| `a_gateway_that_drops_the_keys_at_its_timeout` | 12 hours under the default policy: ESP is back after each loss, with a gap of 25 to 27 s and about two minutes over TLS |
| `the_end_of_a_session_brings_no_rekey` | ESP stops, the gateway closes the tunnel 48 s later and refuses the cookie: the same requests, lines and end as under `off`, but for the policy's own lines |
| `a_rekey_for_a_lost_esp_that_fails_is_tried_again` | the preparation meets a gateway out of reach, one that closes the connection, or one that does not answer: the tunnel over TLS loses nothing, and the next try brings ESP back |
| `esp_that_never_comes_up_brings_no_rekey` | 8 hours without ESP from the start, or from a loss on: no rekey, or that one alone |
| `esp_that_is_refused_soon_after_each_rekey_is_left_to_the_next_reconnect` | 8 hours with a receive error 20 s after each configuration: two rekeys and no third, until the gateway closes the tunnel after 4 hours and it starts again |
| `esp_is_back_at_the_rekey_after_a_closed_port` | the rekey that `udp_port_unreachable` lacks |
| `far.rs` | a round trip of 1 and 2 s, also with 2 % loss each way (#126): a disconnect gives the network back at once whatever the logout does; ESP comes up behind a slow HIP check, at a rekey and with NLB; an hour of each traffic (idle, bursts, an upload, a download, and TLS) without a dead peer, a lossy verdict or a reconnect |
| `a_udp_port_that_opens_late_still_gives_esp` | the port closed for the first 0.5, 2.5 or 6 s of a first setup; the last one gives TLS after four more probes (§3.6) |
| `packets_from_before_the_device_is_up_reach_it`, `packets_from_before_a_tunnel_closed_reach_the_device` | up to 200 KB behind `START_TUNNEL` or right after ESP came up; in the second one the gateway also closes the tunnel around then |
| `a_disconnect_at_any_moment_ends_the_session_in_time`, `pauses_at_any_moment_leave_the_session_running` | a disconnect or pauses at any moment of `outage_on_tls`, `outage_18_s`, `pause_during_the_reconnect_loop` and `pause_on_esp` |
| `a_disconnect_at_any_moment_of_the_work_beside_the_tunnel`, `pauses_at_any_moment_of_the_work_beside_the_tunnel` | the same with a rekey every 5 s and a HIP check with a report every 2 s; what a pause stops is done after it |
| `a_keepalive_lost_after_a_pause_gives_a_new_exchange`, `a_keepalive_refused_after_a_pause_goes_out_again`, `a_split_tunnel_has_a_route_to_the_private_gateway_over_tls_too` | NLB (§3.18) |

**Controls.** The harness can break itself, to see that its checks notice: `a_lost_packet_shows`, `two_frames_in_one_record_show`, `a_packet_for_a_device_that_is_not_up_shows`, `a_tunnel_that_waits_for_the_work_beside_it_shows`. `a_run_repeats_itself_and_seeds_differ` holds the seeds.

**gp-testgw,** the test gateway, serves L2 to L5.

- **`GatewayModel`** has no I/O. Inputs are an accept, bytes and a close per connection, a datagram and a tick; outputs are bytes, a close, a datagram and the state of a listener. It parses HTTP and frames as streams, echoes ICMP over ESP and TLS and, over TLS, what comes on a TCP connection, and records every request in full and every packet with its time, transport, SPI and sequence number. With `Setup::packets_kept` it forgets the oldest packets and only counts them. Keys and SPIs are random, and distinct per direction and per configuration.
- **Strict mode** makes these a violation: a request or a frame that does not come in a TLS record of its own, an ESP sequence number that a 64-packet window refuses, and a next header or an ethertype that does not match the packet. So an engine that started its numbers again under the same keys would fail every strict run.
- **Its own cryptography.** ESP and the framing are its own, on OpenSSL. The engine's are on RustCrypto, so two implementations have to agree. A test can put another one in with `gp_testgw::esp::EspCodec`.
- **The real shell** runs the model on loopback sockets, with OpenSSL for TLS, one thread per connection and one each for UDP, time and accepting. `Gateway::with_parts` takes another address, certificates issued before, or a TLS side per connection.
- **On its own** it runs as the program `examples/serve.rs`, for a client in another process, which may have a real tun. It listens on 127.0.0.1 and gives its ports, its pin and a cookie in lines for a script. Every address and route is in 198.18.0.0/15 (`ConfigTemplate::on_an_adapter`), and it does not start with another one: with the default configuration, which names no route, the client would take the default route of the machine. The top of the file describes the options, among them rekeys and faults at given times.
- **Certificates.** gpapi's `testing` module issues a test CA, and under it a valid, an expired, a not yet valid and a wrong-host certificate; there is a self-signed one as well. The engine trusts the test CA through `TestHooks::roots` (§3.16).
- **Faults** stand on the scenario's timeline (`Fault` in `scenario.rs`): a late first answer, an outage that also freezes open connections, ESP loss, answers on a wrong SPI, probes or data unanswered, strays on the old SPI, any answer to any request on chosen connections, a session that has ended, a report asked for, the states of a listener (gone, refusing, full, closing at the accept, silent in the handshake), a closed UDP socket, a tunnel that is not read, a closed tunnel, and a refused renegotiation. ESP loss is keyed on the content of a packet (seed, direction, ICMP id and sequence number), so two clients that send the same pings lose the same ones.
- **NLB** (`Setup::nlb`). The configurations carry the NLB elements, all or some of them, with new keys and texts each time. Every address (`ip-address`, `gw-address`, `default-gateway`, `connected-gw-ip`, VIP, private gateway) differs from every other one, so a client that takes the wrong one shows. The UDP socket has a control side that checks each request byte for byte and answers with a response sealed by OpenSSL, late, damaged or not at all. ESP probes are answered only from the VIP to the private gateway. The model follows §3.18 and no capture of a real gateway, so it shows that the engine keeps to that section and not that such a gateway works.
- **Proxies.** `gp_testgw::proxy` is an HTTP CONNECT or a SOCKS5 proxy in front of its own test gateway. It knows the gateway by a name that no resolver has, so a client that looks the name up itself fails. A request for any other host is refused and is a violation. It records a hash in the place of a login. Its faults (`ProxyFault`, `After407`) are the ones that the rows `proxy_*` of §8.5 name. It counts the datagrams that come to the ESP port at its address.

### 8.4 L3: the driver on loopback

The tests are in `crates/gpst/tests/l3/`, one file per subject, and in the modules of `crates/gpst`. `Network::Injected` and `TestHooks` (§2.8) exist only under the `testing` feature, which §8.10 keeps out of a package.

| Subject | Tests | What they hold |
|---|---|---|
| the contract of `Tunnel` | `link.rs`: `the_configuration_is_the_one_of_the_gateway`, `a_stop_is_latched_and_contacts_no_gateway`, `each_pause_is_told_before_the_gateway_answers`, `a_stop_or_a_pause_reaches_every_wait_of_the_first_setup`, `a_refused_session_ends_the_attempt_for_good`, `a_second_attempt_at_the_same_time_is_refused` | what §4.4 asks of a link, on the engine itself |
| suites | `every_suite_carries_pings_and_ends_with_a_logout` | each suite against ESP on OpenSSL |
| statistics | `statistics_count_tun_packets_and_bytes`, `statistics_count_a_packet_that_never_leaves` | packets at the tun count; probes, keepalives, dead peer detection and HTTP do not |
| certificates | `certs.rs`: `each_defect_of_a_certificate_has_its_reason_and_its_exceptions`, `the_background_connection_needs_the_sessions_key`, `a_redirected_session_verifies_the_new_host` | each row of §3.16 with its line, on OpenSSL and on rustls |
| roots | `the_tunnel_trusts_the_system_store_alone` | a check of the source: the roots come from the system store alone, no CA file, no check turned off |
| what the TLS library cannot serve (§4.7) | `signer.rs`: `a_gateway_the_library_cannot_serve_ends_the_first_setup_with_the_reason`, `an_unsupported_gateway_has_the_same_line_before_any_connection`, `a_client_key_without_a_scheme_says_so`; the neighbours that are `OutOfReach`: `a_gateway_that_worked_once_is_retried`, `a_refused_client_certificate_is_out_of_reach`; in `tls/tests.rs`, `a_refused_hello_is_told_apart_from_a_refused_certificate` | on both libraries, at the first setup only, without a second address |
| the TLS sessions, in memory (`tls/tests.rs`) | `every_file_identity_signs_in_both_versions`, `a_gateway_with_cbc_suites_or_rsa_key_exchange_only_works_without_a_token`, `a_renegotiation_is_answered_on_openssl_and_refused_on_rustls`, `a_renegotiation_with_another_certificate_ends_the_session_whatever_the_policy`, `a_session_is_not_resumed`, `a_pin_never_overrides_a_bad_handshake_signature` | §3.16 and §3.17 |
| slow work beside the tunnel | `a_handshake_that_blocks_in_the_signer_does_not_stop_the_tunnel`, `a_slow_wrapper_does_not_stop_the_tunnel`, `a_wrapper_whose_start_hangs_does_not_stop_the_tunnel` | every ping is answered meanwhile, over ESP and over TLS; a disconnect ends a start that hangs within 1 s. `a_slow_signer_and_a_slow_wrapper_leave_no_gap` is the same in real time (ignored): 3 s each, no gap of 100 ms |
| a slow signer at a reconnect | `a_slow_signer_delays_only_the_reconnect`, `a_slow_signer_during_a_dead_peer_delays_only_the_reconnect`, `a_cancel_during_a_blocking_signature_ends_within_1_s` | the first try succeeds as soon as the signer signs |
| tokens and PINs | `a_vanished_token_ends_the_attempt_at_once`, `a_refused_pin_is_never_tried_again`, `a_pin_refused_while_the_token_opens_is_never_tried_again`, `a_pin_refused_beside_the_tunnel_ends_its_next_handshake_without_a_signature`, `a_card_whose_process_ends_with_the_pin_ends_the_reconnect_at_once` | -ENODEV and -EKEYREJECTED without a second try; a refused PIN reaches the token once in the life of a `Tunnel`, the logout included (§3.12) |
| the process for a smart card on Windows (§7.4) | `crates/gpapi/tests/card_process.rs`, on every system, with a card in memory and real processes: a refused and a changed PIN, copies that share one, one that ends before, during and after a call, answers nonsense, hangs or does not end | the PIN reaches the card once, no call waits for ever, and no process is left |
| back pressure | `load.rs`: `a_flood_waits_in_the_socket_until_the_device_is_up`, `nothing_that_came_before_the_device_was_up_is_lost`; `a_rekey_during_a_stalled_write_is_prepared_beside_the_tunnel` | §2.7 and §5.1; a tunnel that the gateway does not read delays no rekey (§3.17, row 18) |
| HIP wrapper | `hip.rs`, and `gpst::hip`: `the_wrapper_gets_its_arguments_and_its_report_is_sent`, `a_disconnect_kills_a_wrapper_that_runs`, `it_has_no_descriptor_but_its_own_no_blocked_signal_and_its_own_group`, `a_stop_kills_its_whole_group`, `it_starts_in_the_home_directory_of_its_user` | §3.9 and §7.4. The change of user runs only as root: `the_wrapper_runs_as_its_user` (ignored) |
| scripts | `script.rs`: `scripts_run_one_after_another_at_their_times`, `a_cancel_waits_for_the_script_that_runs`, `an_interrupt_of_the_clients_group_stops_no_script`, `no_script_runs_before_a_transport_carries` | §5.3 |
| a program as the tun | `a_script_tun_gets_the_packets_and_the_environment`, `a_program_that_ends_under_traffic_ends_the_attempt_as_a_program` | §5.1; the program is started once, also over a reconnect |
| tun | `a_device_whose_other_end_is_closed_ends_the_attempt`, `an_empty_packet_from_the_device_hides_none_behind_it`, `an_mtu_beyond_any_packet_costs_no_memory_and_carries`, `the_tunnel_never_opens_dev_net_tun_in_tests` | with `<mtu>2147483647</mtu>` a packet of 9000 bytes passes and the process stays below 1 GiB |
| UDP | `udp.rs`: `an_icmp_port_unreachable_moves_the_tunnel_to_tls`, `the_first_address_that_connects_is_kept`, `a_datagram_beyond_the_mtu_is_opened_up_to_the_limit`; in `gpst::udp`, `it_is_bound_to_the_address_of_the_connection` | §3.6 and §5.2 |
| NLB | `the_client_gets_its_address_from_the_load_balancer` | VIP, DNS servers and the private gateway's route in the script environment and in `Configuration` |
| proxies | `proxy.rs`: `everything_goes_through_the_proxy`, `each_refusal_has_its_line_and_ends_a_first_setup`, `a_tunnel_outlives_its_proxy`, `a_disconnect_ends_the_handshake_of_the_proxy`, `a_password_that_is_refused_for_a_while_ends_no_tunnel` | tunnel, HIP check, rekey and logout each through the proxy, no other connection and no datagram at the gateway (§3.19) |
| logging | `logging.rs`: `secrets_never_reach_the_log`, `the_lines_keep_their_words_and_levels`, `the_retired_keys_line_names_every_drop_class`, `the_last_error_line_is_the_cause_not_the_logout` | §6 and §7.5. The secrets come from the gateway's records, and each is searched in every form that a line could give it |
| leftovers | `crates/gpst/tests/leaks.rs`: `an_attempt_leaves_nothing_behind` | a process of its own, without a file descriptor, thread or child more after attempts that ended by a stop, a pause or the owner's end at every stage |

### 8.5 The scenario matrix

The rows are in `gp_testgw::matrix`: `ROWS`, the four of `ENGINE_ROWS`, and `PROXY_ROWS`. L2 runs `ROWS` and `ENGINE_ROWS` at 100 seeds with exact expectations. L4 runs all of them in real time, the loss rows with three seeds. L2 has no `proxy_*` rows, as the handshake with a proxy is the driver's work.

The last column is what the native engine must do. It runs `ENGINE_ROWS` and `PROXY_ROWS` alone. What the reference engine did in a row of `ROWS` is recorded in `crates/tunnel-compare/reference/matrix/` (end of §8.6).

Unless a row says otherwise: the tunnel runs over ESP, dead peer detection is 3 s, `reconnect_timeout` is 300 s, and times count from the start. "Gap" is the longest time without an answer at the device. In L4 each row also asserts that its fault took effect, and that no ping was lost outside the fault window (§8.6). `dpd` is the interval of dead peer detection, so a peer is dead at the last packet + `2*dpd`.

**Work beside the tunnel**

| Scenario | Setup | What the engine must do |
|---|---|---|
| `hip_check_beside_esp`, `hip_check_beside_tls` | HIP check every 15 s; the first answer on a later connection takes 7 s | no ping lost, no gap (L2 60 ms, L4 0.1 s); each check on a connection of its own, [hipreportcheck] |
| `rekey_beside_tls` | TLS only, rekey after 15 s, first answer 7 s | the rekey on one connection, [hipreportcheck, getconfig, hipreportcheck, tunnel GET]; gap at most a round of those requests (L4 0.1 s) |
| `rekey_beside_esp_with_a_slow_gateway` | rekey 1 s after each configuration, first answer 3 s | connection 0 = [getconfig, hipreportcheck], each rekey = [hipreportcheck, getconfig, hipreportcheck]; the same gap |
| `hip_check_dropped`, `hip_check_redirected` | HIP check every 15 s; the check on a later connection closed unanswered, or answered with a redirect | a second try after 60 s, whose failure ends the session with a logout and `Exited(-EINVAL)`; the tunnel carries until then |
| `hip_check_refused` | the same, with a 403 | a logout and `Exited(-EPERM)` at the first check, without a second try |
| `hip_report_needed` | the gateway asks for a report | one report, tunnel up, nothing lost |
| `gateway_gone_after_the_first_connection` | HIP check every 15 s; the listener refuses every connection after the first | the tunnel stays; the check is tried again every 60 s, without an end |
| `rekey_policy_gateway`, `rekey_policy_lifetime`, `rekey_policy_interval`, `rekey_policy_off` | 55 s; `<timeout>` 75, `<lifetime>` 85, HIP check every 20 s, the floor shrunk to 10 s, `Interval` 12 s | rekeys, in seconds after the first configuration: `gateway` 15, 30, 45; `lifetime` 25, 50; `interval` 12, 24, 36, 48; `off` none. HIP checks beside the tunnel: `off` 20, 40; `lifetime` 20, 45; else none, as the setup of each rekey restarts the HIP clock (§3.9) |
| `rekey_policy_on_loss` | the same gateway, which also drops the keys 20 s after each configuration; the wait after a loss shrunk to 10 s | TLS as in `total_silence`; one rekey 10 s later, and ESP is back on the new keys within its round of requests (L4 1.5 s) |

**Loss and outages on ESP**

| Scenario | Setup | What the engine must do |
|---|---|---|
| `total_silence` | all ESP lost from 3 s after the configuration | dead at the last packet + `2*dpd`, with the tunnel GET in the same step; with a configuration over 60 s old a new round of probes and 5 s more |
| `outage_18_s` | an outage from 10 to 28 s | the session goes on; the tunnel GET gives up after 10 s, then the tries of the backoff; ESP back at the first connect that gets through; two getconfigs |
| `outage_right_after_a_rekey` | rekey after 18 s, an outage from 20 to 32.5 s, which ends between two repeats of the SYN of the fallback's connection | dead at the last packet + `2*dpd` (L4 within 0.1 s); TLS with the SYN 7 s after that connect; ESP back at the next rekey, as one failure keeps no ESP off |
| `loss_25_percent` | from 3 s after each configuration | stays on ESP |
| `loss_60_percent`, with `loss_60_percent_after_a_rekey` | from 8 s after each configuration; with a rekey after 18 s, from 6 s after the second configuration | a verdict exactly when §3.8 calls for one. Within 10 min of a rekey it means TLS until the next login. A verdict during the script of a prepared rekey starts that rekey instead (§3.10) |
| `loss_90_percent` | rekey after 18 s, from 6 s after the second configuration, dead peer detection at its default of 10 s | the same rule |
| `loss_95_percent` | from 8 s after the first configuration | a verdict, then TLS; or a dead peer; or it stays on ESP when no probe was answered. In L4 a verdict in each of the three seeds |
| `loss_answered_with_an_unknown_spi` | 90 % of the answers on SPI `0xbad`, from 8 s | every such answer counts as unknown SPI; ESP is left only after a probe answered more than 5 s after ESP came up (§3.8) |
| `one_way_traffic` | data unanswered from 9 s, probes answered | stays on ESP, with "Few ESP packets came in, but the gateway answered 5 of 5 probes" |
| `stray_packets_on_old_spis` | rekey after 12 s, every fifth answer on the previous SPI | gap at most 0.15 s, with NLB 0.16 s for the extra round trip; the strays count as unknown SPI, and the replay window is undamaged |
| `upload_with_few_answers` | probes unanswered from 3 s, one data packet in four answered | stays on ESP |
| `probes_answered_only_while_esp_comes_up` | rekey after 12 s; from the second configuration on only the first probe of each is answered, and one data packet in 50 | TLS after the first rekey, and never ESP again; connections [getconfig, hipreportcheck], [hipreportcheck, getconfig, hipreportcheck], [tunnel GET], [hipreportcheck, getconfig, hipreportcheck, tunnel GET] |
| `udp_port_unreachable` | the gateway closes its UDP socket 10 s after ESP came up | "ESP receive error", TLS in the same step, no failure of ESP's health (§3.6) |

The test of the rows `loss_60_percent`, `loss_90_percent`, `loss_95_percent` and `loss_answered_with_an_unknown_spi` replays the rule of §3.8 over the probes and packets of each run: a verdict comes exactly when it is due. Over the 100 seeds of the first two both ends occur, a verdict and a run that stays on ESP. In `loss_answered_with_an_unknown_spi` no probe goes out before the loss begins, so a run can stay to its end on an ESP that hardly works. Whether the engine should leave it sooner is open (§10).

**Setup, reconnects, pause and disconnect**

| Scenario | Setup | What the engine must do |
|---|---|---|
| `silent_at_handshake`, `silent_at_getconfig`, `silent_at_hip_check` | TLS only; the gateway never answers there | `Exited(-EIO)` exactly 30 s after the request, without a logout |
| `no_listener` | nothing listens | `Exited(-EIO)` at once |
| `full_backlog` | the listener's queue is full, so a SYN goes unanswered | `Exited(-EIO)` after 10 s per address |
| `getconfig_redirected_to_another_host` | the first getconfig is redirected to a second listener with its own certificate | `Exited(-EINVAL)`, and not a word to the second host; at a reconnect the next try, 10 s later, goes there |
| `unanswered_logout` | a disconnect at 10 s; the logout is never answered | the disconnect script at once, `Cancelled` after 5 s; the failed logout is not the last error line |
| `pause_and_disconnect_at_each_stage` | a pause or a disconnect at 2 s in a silent handshake, getconfig or HIP check, and at 5 s on a running tunnel | a pause before the tunnel is up `Exited(-EINTR)`, a disconnect `Cancelled`, each at once; a pause on a running tunnel reconnects at once |
| `pause_on_esp`, with `pause_on_esp_quiet` | a pause at 20 s; in the second one no ping from 18 to 21 s | `on_reconnected` before the gateway answers. The first: one probe from a new socket, ESP on its answer, no tunnel GET. The second: one probe and the tunnel GET in the same step, so TLS (§3.13) |
| `outage_on_tls` | TLS only, an outage from 10 to 28 s | the dead peer line at the last packet + `2*dpd`, a try that times out after 10 s, "sleep 10s, remaining timeout 300s", then "Tunnel re-established" |
| `reconnect_budget_spent` | TLS only, `reconnect_timeout` 60 s; the tunnel closes at 10 s and every connection is refused from then on | tries at 10, 20, 40 and 70 s; "Reconnect failed", a logout that fails, `Exited(-EIO)` |
| `refused_at_a_reconnect` | TLS only; the tunnel closes at 10 s, and the next getconfig gets `<error>Invalid authentication cookie</error>` | "Cookie is no longer valid, ending session" after one try, one logout, `Exited(-EPERM)` |
| `bad_credentials_at_a_reconnect`, `unauthorized_at_a_reconnect` | the same with one 512, or one 401 | up again at the second try 10 s later, on the same connection, with `Event::Reconnected` |
| `pause_during_the_reconnect_loop` | TLS only; the tunnel closes at 10 s, connections are refused from 10 to 14 s, a pause at 15 s | "Resuming after a pause; reconnecting" and `Event::Reconnected` at 15 s, and a try at once with a fresh budget |

**Behind a load balancer (§3.18)**

| Scenario | Setup | What the engine must do |
|---|---|---|
| `nlb_on_esp`, with `nlb_on_esp_as_a_full_tunnel` | all elements, a response to every request; a split tunnel, and a full one | one request, three probes in the step of the response, ESP; the VIP and the DNS servers of the response; the private gateway's route only beside access routes (N6) |
| `nlb_answer_lost_twice` | the first two requests unanswered | requests at 0, 1 and 2 s; the third brings ESP up |
| `nlb_without_an_answer` | a silent control side | requests at 0, 1 and 2 s, failed at 3 s, the tunnel GET with `install=yes` at 5 s, and the VIP of its `110 ` line |
| `nlb_on_tls`, with `nlb_on_tls_with_a_longer_line`, and `nlb_on_tls_ipv6` | ESP off by the setting | the addresses and routes of the line for each family; no control request, one getconfig (§3.17, row 1) |
| `nlb_rekey` | rekey after 15 s, new keys and texts each time | an exchange per configuration; the VIP stays; the gap is one round trip more than without NLB |
| `nlb_outage_18_s` | as `outage_18_s` | as `outage_18_s`, with a new getconfig and one answered request after the outage |
| `nlb_pause` | a pause at 20 s | one keepalive brings ESP back ("NLB tunnel restored by ESP keepalive"), without a request and without a getconfig |
| `nlb_110_line_without_elements` | ESP off, no NLB element, `reconnect_timeout` 20 s; the tunnel GET gets a `110 ` line, and the tunnel closes at 10 s | back at the first try; the address is the line's VIP before and after (N2) |
| `nlb_plain_start_tunnel` | a silent control side, and a plain `START_TUNNEL` | as `nlb_without_an_answer`; the address stays the getconfig's `ip-address` (N4) |
| `nlb_incomplete` | an `hs-key` of 128 bits | TLS in the first setup, with "NLB requires a 256-bit hs-key for the tunnel-control exchange" (N3) |
| `nlb_first_address_repeated`, with `nlb_first_address_repeated_at_a_rekey` | every configuration names the first address: over TLS with a tunnel that closes at 10 s, and with a rekey over ESP | reconnects at the first try, and the VIP stays (N5) |

**Through a proxy (§3.19)**

No other run stands beside these rows, so each of them also asserts:

- that the gateway got no connection but those that the proxy opened, also where the setup fails at the proxy;
- the requests on each connection, and each request byte for byte as the golden vector of its kind (§8.7), also when the gateway is asked for by its name or by an IPv6 address;
- the settings, the session and the environment of the script, whole;
- the transports and reconnects that the client was told of, the traffic counters, and how the client ended at the disconnect;
- the events of §6.5 and the last error line;
- the first answer within 1 s, and without an outage no gap of 0.2 s and a `rtt_p99` of at most 0.05 s; after an outage the pings of it are answered as the tunnel is back, but for at most two that the close cut off.

`broken_engine::that_sends_another_request_through_a_proxy_is_found` is the control for the requests, and `broken_engine::that_connects_past_the_proxy_is_found` the one for the connections.

| Scenario | Setup | What the engine must do |
|---|---|---|
| `proxy_http`, `proxy_socks5` | without and with a password; HIP check after 8 s with a report, rekey after 12 s, first answer 2 s | the check, the rekey and the logout each on a connection of their own with its own handshake at the proxy, in the order of the rows without one; gap below 0.2 s; no datagram |
| `proxy_addresses` | the gateway by an IPv4 and an IPv6 address; the proxy on `[::1]` | up with all of them; SOCKS5 gets address types 1 and 4 (X3) |
| `proxy_407_forms` | a 407 whose body has a length, comes in chunks or has none; the connection stays, or closes with or without a word; HTTP/1.0 | up with all of them, with the login on a new connection where the old one closes (X5) |
| `proxy_answer_forms` | the answer byte by byte; HTTP/1.0; a `Set-Cookie`; a SOCKS5 answer with an IPv6 address, and with a name of 127, 128 and 255 characters | up with all of them; no cookie of the proxy reaches the gateway |
| `proxy_names_another_host` | the proxy's 200 has a `Location`; the tunnel closes at 3 s, the next getconfig gets a 512; `reconnect_timeout` 20 s | every CONNECT names the gateway; back at the try at 13 s |
| `proxy_redirected_to_a_long_name` | SOCKS5; the tunnel closes at 3 s, and the gateway redirects the next getconfig to a name of 255, 256 or 1100 characters; `reconnect_timeout` 5 s | 255 characters go to the proxy, which cannot find the host. A longer name gives "its name is longer than 255 bytes" and not one byte to the proxy, at the try and at the logout. "Reconnect failed", `Exited(-EIO)` |
| `proxy_bytes_behind_the_answer` | `hello` behind the answer, with and without a `Content-Length` | TLS gets it: "SSL connection failure: wrong version number", `Exited(-EIO)` |
| `proxy_wrong_password` | Basic, and SOCKS5 | `Exited(-EIO)` after one connection, with "refused the user name or password" (X6) |
| `proxy_asks_for_a_login` | a password asked for and none set, with both kinds; NTLM and Digest only; no SOCKS5 method; Basic among other schemes | the line that says which, `Exited(-EIO)`, and no password goes out; with Basic among the schemes it is up |
| `proxy_refuses` | a 502, SOCKS5 error 5 | "did not connect to the gateway: HTTP 502 Bad Gateway", or "SOCKS5 error 5, connection refused by destination host"; `Exited(-EIO)` after one connection |
| `proxy_closes` | a close at the accept, and at the request | "it closed the connection", `Exited(-EIO)` after one connection |
| `proxy_silent` | the proxy never answers; the same with a disconnect at 2 s | `Exited(-EIO)` at 30 s with its line; `Cancelled` at 2 s |
| `proxy_gone_for_18_s` | the proxy refuses connections and drops the open ones from 3 to 21 s | the session goes on: tries at 3, 13 and 33 s, and back at the last one |
| `proxy_password_refused_once` | the tunnel closes at 3 s, and the proxy takes no password from 2 to 8 s; `reconnect_timeout` 20 s | back at 13 s, with both kinds (X1) |
| `proxy_esp`, with `proxy_esp_port_closed` | ESP is not switched off; the proxy swallows datagrams, or has the port closed | TLS from the start, with "A proxy is set, so ESP is off and the tunnel runs over TLS"; no datagram; the first answer within 1 s |

### 8.6 Measures, and when a run is good enough

**The measures** of a run (`gp_testgw::measures`), from the device's log, the gateway's records and what the client told its caller:

| Measure | Definition |
|---|---|
| `gap_rtt` | the longest time between two answers at the device, after the first one, or from the last one to the end of the run |
| `gap_up` | the longest time between two pings that arrive at the gateway, or from the last one to the end of the run |
| `first_answer` | from the start to the first answer |
| `time_to_tls` | from the start of the fault to the first ping over TLS at the gateway |
| `time_back_to_esp` | from the end of the fault to the first ping over ESP |
| `lost` | pings without an answer, in total and outside the fault window |
| `answers`, `rtt_p50`, `rtt_p99` | how many, and their round trips |
| `switches` | moves between ESP and TLS; `Negotiating` is none |
| `end` | the `ConnectEnd` and when, or still running |
| gateway load | connections, getconfigs, HIP checks, HIP reports, logouts |
| requests per connection | the sequence on each |
| ESP drops | the client's, by reason: unknown SPI, not authentic, old or repeated, malformed |

**Pings that do not count as lost:** those of the last second of the run (`ANSWER_GRACE`), whose answers may still be on their way. **Pings that do not count as lost outside the window:** those sent within 10 ms (`IN_FLIGHT`) before the fault window, a reconnect or the gateway's close of the tunnel, or within 10 ms after that close. Any client can lose them, and a rekey is a reconnect.

**What holds for every run in real time:**

- the row's fault took effect;
- no ping is lost outside the fault window;
- the ESP drops are 0. Only `unknown_spi` has the number of answers that the gateway sent on another SPI, in `loss_answered_with_an_unknown_spi` and `stray_packets_on_old_spis`, but for the last few on their way.

The rows measure time, so they run one at a time, also with `cargo test -p tunnel-compare --test matrix -- --ignored`. One row runs with `--exact engine::<row>`. A row that the engine runs alone is `engine_alone::<row>`. The default test `every_row_is_run` holds that no row of §8.5 is left out. Each run writes a report under `target/tmp/tunnel-compare/`.

#### The comparison with the reference engine

tunnel-compare holds the native engine to what the engine that 1.8.0 had beside it did. That is the reference engine. Its runs and its golden vectors (§8.7) were recorded before 1.9.0 and are frozen: nothing in the repository can record them again.

**Row by row** (`tests/matrix.rs`), for `ROWS`:

- **`crates/tunnel-compare/reference/matrix/<row>.txt`** has the runs of the reference engine, with the build they came from: the numbers, and everything of "Beside the numbers" below. The README there gives the format.
- **`engine::<row>`** runs each seed on the native engine. It checks the last column of §8.5, and all that follows here against the recorded run.
- **`broken_engine::<fault>`** is the control: a native engine with other dead peer detection, with another request, or whose datagrams are damaged goes through the same judges, which have to find the fault.

The rules (`tunnel_compare::rules`), for the native engine against the reference:

| What | At most, or at least |
|---|---|
| `gap_rtt`, `gap_up` | at most x 1.10 + 0.25 s |
| `rtt_p50`, `rtt_p99` | at most x 1.10 + 0.05 s, unless only one of the sessions ended |
| `answers` | at least x 0.95 |
| `first_answer`, `time_to_tls`, `time_back_to_esp` | at most 1 s later |
| `switches` | at most one more |
| gateway load | a count is too high when both the count and its rate per minute are |
| `end` | no session ends that the reference kept; the same end within 1 s, but for a pause before the tunnel is up, where the native engine's -EINTR also stands for a -EIO |

- **Loss rows** run three seeds. Each number is ranked by itself, and the worst and the median must both pass. `time_to_tls` and `time_back_to_esp` are held to the same seed as well.
- **Beside the numbers** (`tunnel_compare::compare`) these are equal: each request byte for byte, the requests per connection, the settings, the script environment, the traffic counters, the transports and reconnects that the client was told of, the events of §6.5, and the last error line.
- **`INTENDED`** lists, per scenario, each difference that is meant, with the value of the native engine. It covers nothing else: another value fails the row, and so does a listed difference that does not show.
- **What is left out.** The reference engine counted whole seconds and the native engine counts milliseconds (§3.1), so what only one of the two did in the last second before a disconnect is no difference. `BY_CHANCE` leaves out one line of `loss_60_percent_after_a_rekey` that comes in the same milliseconds as a rekey; the row checks it by the gateway's records.

**The recorded files.** The default test `every_row_has_its_recorded_runs` holds that each scenario and seed of `ROWS` has a run, and `the_recorded_files_are_read_whole` that the reader leaves nothing of a file out.

**Generated documents** (`tests/parity.rs`, ignored): `generated_documents_give_the_recorded_settings_environment_and_requests` gives the native engine 150 seeded getconfig documents, with every element in any order, some twice, and with values that a gateway should not send, and compares it with `documents.txt` of `crates/tunnel-compare/reference/`. The one difference that is meant is the WINS servers in the environment of the script (§5.3). `the_watch_script_reports_what_is_recorded` holds the lines of §6.5 to `an_eventful_run.txt`. The default test `the_recorded_documents_are_the_generated_ones` fails when the generator gives other documents than those recorded.

### 8.7 Byte exactness

**Golden vectors** in `crates/gpst-core/tests/vectors/` hold the bytes of the protocol, with test keys and a test cookie only. The README there gives the format. `resets.txt` is not of the protocol: a Linux kernel sent both packets of each case.

| Files | What | Tests in default `cargo test` |
|---|---|---|
| `esp/<suite>.txt` | a security association, and its first packets with their plaintext | `the_vectors_seal_in_sequence_to_the_same_bytes`, which holds the chain of CBC IVs too, `every_vector_seals_to_the_same_bytes_with_its_iv`, `every_vector_opens_to_its_inner_packet`, `the_probes_in_the_vectors_are_the_engines` |
| `frames.txt` | the frames of a tunnel over TLS | `frames_equal_the_golden_vectors_byte_for_byte`, `the_frames_decode_over_any_split` |
| `requests/<client>.txt` | every request of a run, for each client system, with a rekey for Linux; one cookie also has `serialno`, `clientgpversion` and `host-id` | `requests_equal_the_golden_vectors_byte_for_byte` |
| `getconfig/*.xml`, `env/<document>.txt` | a fixed set of getconfig documents, and for each the `Configuration` and the environment of the script. Each has an MTU, from the document or the user, so none depends on the loopback connection. `env-differences.txt` has the variables that the engine sets otherwise: the WINS servers (§5.3) | `settings_and_environments_equal_the_golden_vectors`, and with a real process `the_script_gets_the_environment_of_the_golden_vectors` (L3) |
| `mtu.txt`, `routes.txt` | the MTU of the tunnel per carrier, address family, path and user MTU, and 660 split routes as the script gets them | `the_mtu_equals_the_golden_vectors`, `split_routes_equal_the_golden_vectors` |
| `resets.txt` | packets of connections from before a tunnel, and the reset of a kernel for each, or none (§5.5) | `resets_equal_those_of_a_kernel_byte_for_byte` |
| `nlb/{requests,responses,answers,client}.txt` | control requests, responses, answers to the tunnel GET, and the tunnel GETs of such a client, with fixed keys, times and random numbers | `the_request_equals_the_golden_vectors`, `the_response_reads_as_in_the_golden_vectors`, `the_110_line_reads_as_in_the_golden_vectors` |

A case of `nlb/` with a `difference` line names the rule of §3.18 by which the engine gives another result than the file, and the test has the engine's own there.

**Known answers of the standards,** in `esp::sa` and `verify`: `aes_cbc_matches_rfc_3602`, `esp_cbc_matches_rfc_3602_cases_7_and_8`, `hmac_matches_rfc_2202_and_4231`, `gcm_matches_the_esp_test_vectors`, `gcm_nonces_aads_and_icvs_are_rfc_4106s`, `base64_matches_rfc_4648`.

**An independent gateway.** In `crates/tunnel-compare/tests/interop.rs`, `the_engine_works_with_an_independent_gateway` (every suite) and `the_engines_frames_work_with_an_independent_gateway` run the engine against ESP and framing on OpenSSL, with pings that grow, so that every length of padding occurs. They take real time and are ignored.

All but `resets.txt` are of the reference engine, as the end of §8.6 has it, and are frozen too.

### 8.8 Property and fuzz tests

**Fuzz targets** are in `fuzz/fuzz_targets/`, a workspace of its own. Each calls one function of `gpst_core::fuzzing`:

| Target | Input | What holds, beside no panic |
|---|---|---|
| `http_response` | bytes, in any split of the reads | the same answer and the same rest over any split; the bounds; no control character but a tab in a cookie or a location |
| `gpst_stream` | the same | the same frames over any split; encoding and then decoding gives the packet back |
| `tunnel_get_answer` | the same | only `START_TUNNEL`, or a `110 ` line with that word, starts a tunnel; neither the result nor the bytes left depend on the split |
| `gateway_xml` | error forms, HIP check answers, getconfigs | the recovery pass changes nothing in a document that parses without it |
| `cookie` | cookies and names | nothing more |
| `script_env` | settings strings | no NUL reaches the environment; no name is in it twice |
| `configuration` | settings with long lists | the budget of §7.1 |
| `esp_open` | per suite: datagrams, authentic datagrams with any payload and trailer, packets with one byte flipped | an authentic datagram opens only with a trailer that fits, and moves the window once; a flipped byte changes no count but `forged` or `unknown_spi`; a repeated packet is refused |
| `replay_window` | sequence numbers | the verdicts of a plain reference model |
| `probe_answer` | inner packets | the reply to a probe is an answer, and the probe itself is not |
| `nlb_response` | datagrams, and authentic responses with any text | a refusal has its error line and changes nothing; an accepted one has a usable address for each family of the client; either header form gives the same |
| `proxy_answer` | what an HTTP or a SOCKS5 proxy sends on two connections, for any name of the gateway | nothing depends on the split; the login goes out at most once on a connection, and only when asked for; no line of a request comes from the name; no refusal repeats the proxy |
| `core_inputs` | inputs and time steps, packets from before the tunnel among them (§5.5), with a gateway behind a load balancer or not, through a proxy or not | `check_invariants()` after each step; `End` is the last action; no line has the cookie or the proxy's password; a cancel ends every attempt; the device gets nothing before the connect script is done; an answer to a packet from before the tunnel has no answer |

- **Fuzz-lite.** In default `cargo test` each target has a test `<target>_lite`: its committed corpus, and 20,000 seeded inputs, half of them random and half mutations of the corpus. `parsing_does_not_depend_on_where_unknown_tags_sit` covers what a mutation seldom hits.
- **The corpus** in `fuzz/corpus/` holds synthetic inputs only. A crash that cargo-fuzz finds goes in as a regression input. `the_core_corpus_reaches_every_phase`, `through_a_proxy_the_core_corpus_reaches_every_phase_without_esp` and `the_nlb_corpus_has_responses_of_both_kinds` keep it useful.
- **cargo-fuzz** itself runs by hand, on nightly, when a parser changes.

### 8.9 L5: gpservice and gpclient

The other tests of gpservice use a fake link and know no engine. Most of those below run the engine itself, built by the test constructor of `native::Builder` and so always with `Network::Injected` (`no_test_opens_dev_net_tun`). Those of the engine are in `apps/gpservice/src/vpn_task/engine_tests.rs`, and those of a proxy in `src/auth_flow/tests/through_a_proxy.rs`, unless the table says otherwise.

**The engine behind `Link`**

| Tests | What they hold |
|---|---|
| `link_contract_native` | the contract of §4.4 |
| `the_spec_reaches_the_engine`, `the_gateway_gets_the_client_os_in_the_same_words`, `a_spec_that_the_engine_cannot_take_is_refused`, `the_client_certificate_reaches_the_native_engine_with_its_user` | the mapping of §4.3 |
| `the_service_runs_the_native_engine_on_a_thread_of_its_own` | the attempt as gpservice starts it, with a script and a HIP wrapper as processes, a resume and a disconnect |
| `the_native_engine_logs_out_only_after_its_main_loop` | no logout for a cancel during the setup, one within 5 s after it |
| `callbacks_may_call_back_into_the_native_link`, `statistics_of_the_native_engine_answer_at_once` | no deadlock; an answer in under 10 ms |
| `an_nlb_gateway_connects_on_the_native_engine` | the VIP in `ConnectedInfo` |
| `the_native_engine_names_what_it_cannot_serve`, `only_an_end_for_something_unsupported_has_a_reason`, `a_reconnect_the_engine_cannot_serve_ends_at_once`, `a_user_who_asked_for_openconnect_reads_that_it_does_not_help` | the reason in `unsupported`, the line in `detail`, no loop of 600 s (§4.7) |
| `a_failure_of_the_engine_maps_to_its_kind` | the `FailureKind` of a tunnel that never came up |
| in `src/auth_flow.rs`: `a_gateway_the_engine_cannot_serve_ends_with_its_reason`, `automatic_mode_names_the_reason_when_no_gateway_is_left`, `automatic_mode_keeps_the_reason_when_a_later_gateway_works`, `automatic_mode_keeps_the_reason_when_a_later_gateway_fails` | the same end in a whole attempt, and which gateway's reason stays |
| `a_removed_smart_card_ends_the_native_reconnects_at_once` | `SmartCardRemoved`, without waiting for `reconnect_timeout` |
| `a_refused_pin_reaches_the_card_once_in_an_attempt`, `a_pin_refused_while_the_tunnel_is_up_is_not_given_again`, `a_card_that_fails_with_the_pin_while_the_tunnel_is_up_ends_it_at_once`, `a_pin_refused_beside_the_tunnel_is_not_given_by_its_reconnect`, `a_refused_pin_ends_the_reconnects_of_any_link`, `a_pin_refused_beside_the_link_ends_its_reconnects_too`; in `src/auth_flow.rs` `automatic_mode_gives_a_refused_pin_to_no_other_gateway`, `a_pin_refused_in_the_tunnel_is_given_to_the_card_no_more`, `a_logout_asks_the_card_unless_it_refused_the_pin`, `a_dropped_session_asks_the_card_unless_it_refused_the_pin`, `an_extension_does_not_give_a_refused_pin_again` | a PIN that a card refused reaches no card again: not at a reconnect, at another gateway, at the logout or at a session extension. The logout still goes out |
| `a_token_signs_for_the_native_engine_and_gets_a_wrong_pin_once` | the same on SoftHSM (ignored). It needs `GP_PKCS11_MODULE` and `SOFTHSM2_CONF`, as the signer's own tests in `crates/gpapi/src/utils/pkcs11/softhsm.rs` do |

**A proxy (§3.19)**

| Tests | What they hold |
|---|---|
| `the_proxy_reaches_the_sign_in_and_the_tunnel`, `the_sign_in_the_extension_and_the_logout_go_through_the_proxy` | HTTP and SOCKS5, without and with a login, from the request and from the file: every connection at the gateway comes from the proxy, only the proxy is looked up, no route is pinned for a proxy on this machine, and the login is in no line, state, argument or environment |
| `the_proxy_of_the_request_goes_before_the_one_of_the_file`, `a_tunnel_with_a_cookie_of_a_v5_client_goes_through_the_proxy_of_the_machine` | where the proxy comes from |
| `a_proxy_that_is_gone_leaves_the_attempt_no_other_way`; in `src/vpn_task.rs` `a_reconnect_through_a_proxy_asks_the_proxy_whether_the_network_is_back` | for a gateway, a portal and a saved sign-in: the line, one try with the login, nothing at the gateway; the reachability probe |
| `automatic_mode_gives_a_login_that_the_proxy_refused_to_no_other_gateway`, `a_proxy_that_works_leaves_the_attempt_its_other_ways` | one try at the first gateway, and the controls: a gateway that the proxy cannot reach, a portal that refuses the prelogin |
| in `src/gateway_pin.rs` `only_a_route_over_a_physical_interface_is_pinned` | an address of this machine, a tunnel interface and a physical one, with and without a next hop |
| `a_proxy_line_that_cannot_be_used_ends_an_attempt_before_its_first_request`; in `src/dbus/tests.rs` `a_probe_goes_through_the_proxy_of_the_machine_or_not_at_all`, `a_request_whose_proxy_cannot_be_used_is_refused` | nothing goes past a proxy that is wrong, and nothing of it is repeated |
| `the_tunnel_gets_the_proxy_and_the_pin_that_the_sign_in_could_take`, `a_certificate_refused_through_a_proxy_without_a_pin_is_explained` | no pin behind HTTP, one behind SOCKS5 |
| `without_a_proxy_no_line_names_one` | a whole attempt in a process of its own |

**The settings of an attempt, and a request for openconnect (§4.5 to §4.8)**

| Tests | What they hold |
|---|---|
| `the_rekey_policy_follows_the_file`, `the_request_goes_before_the_file`, `a_rekey_interval_out_of_range_is_warned_about`, `a_request_of_a_1_7_client_leaves_the_rekey_policy_to_the_file`, `a_tunnel_conf_not_owned_by_root_or_writable_by_others_is_ignored`, `the_log_names_the_engine_and_where_its_rekey_policy_comes_from`, `a_reconnect_keeps_the_rekey_policy_of_its_attempt` | the file, and the rekey policy of an attempt |
| `an_old_choice_in_the_file_is_warned_about_and_changes_nothing` | the keys of the file that do nothing any more |
| `an_attempt_that_asks_for_openconnect_is_known_as_one`, `a_request_for_openconnect_over_d_bus_gets_the_native_engine`, `the_log_says_once_in_an_attempt_that_openconnect_is_gone`, `every_state_of_a_connection_says_whether_it_asked_for_openconnect`; in `through_a_proxy.rs` `an_attempt_that_asks_for_openconnect_goes_through_the_proxy` | a request for openconnect, and what its user is told |
| in `src/dbus/tests.rs` `an_engine_or_rekey_policy_this_backend_does_not_know_is_refused`; in `tests/dual_iface.rs` `the_features_are_read_without_starting_anything`, `a_request_of_a_1_7_client_starts_an_attempt`; in `tests/compat_v5.rs` `a_1_7_client_finds_its_fields_in_every_state`, `a_request_of_a_1_7_client_names_no_engine`, `the_engine_and_its_reason_change_nothing_for_a_v5_client` | the protocol of §4.8, with what gp-protocol 1.7.0 wrote |

**gpclient** (§4.11). `apps/gpclient/src/connect/engine_tests.rs` runs gpclient as a process against gp-testgw, with a program in the place of the tun: `a_tunnel_runs_until_a_signal_and_logs_out`, `there_is_no_engine_to_choose`; the ends (`a_gateway_the_engine_cannot_serve_is_an_error_with_its_line`, `a_refused_certificate_is_an_error_and_another_end_is_none`, `a_tunnel_that_never_came_up_is_an_error_and_its_session_is_logged_out`, `a_stop_before_the_tunnel_is_up_is_no_error`, `a_stop_while_a_failed_tunnel_is_cleaned_up_is_no_error`, `a_lock_that_cannot_be_removed_changes_no_end`, `a_session_that_the_engine_logs_out_is_not_logged_out_again`, `another_sign_in_follows_a_cached_one_without_a_tunnel`, `a_fresh_sign_in_follows_a_cached_one_only_where_it_can_help`); and the PIN rules (`a_pin_the_card_refuses_to_the_tunnel_is_given_once`, `an_extension_and_the_tunnel_share_a_refused_pin`). `engine_tests/through_a_proxy.rs` has the same for a proxy, `a_whole_connect_goes_through_the_proxy_and_shows_its_login_nowhere` first of all, and `a_cached_sign_in_goes_through_the_proxy` for the sign-in that comes before the portal.

### 8.10 CI, packaging and build cost

The workflow `.github/workflows/build.yaml` runs:

- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo test --workspace --locked`, without a session bus;
- `connect_over_a_tunnel_interface` (`apps/gpclient/tests/container.rs`), as root in a network namespace of its own: gpclient with `/dev/net/tun`. `connections_over_a_tunnel_end_with_it` beside it does the same for §5.5: connections through the device to a host behind the gateway end with the tunnel, and those from another address, on loopback, or from an address that another interface has too go on, as do sockets that listen. In `a_connection_that_a_program_holds_does_not_hold_up_the_end` a program sends from a mapped file of a file system that does not answer, over FUSE: gpclient closes what comes before that socket and goes on. In `connections_from_before_a_tunnel_end_when_it_is_up` connections over a network card to addresses that the tunnel takes over end once it is up, with one that only listens among them, and those to another address go on, as do those that a rule leads past the tunnel, be it there before or set by the connect script after its routes. Each refuses to run without its name in `GPCLIENT_CONTAINER_TEST`, in the machine's own namespace, and in one that has routes or an interface other than `lo`;
- the job `test-windows`, on Windows: clippy and the tests of the crates that are built for Windows. The tests that make an adapter, change the network or install a service are ignored ones, also there;
- the scripts of `packaging/tests`, `tunnel-watch.py` for the patterns of §6.5 among them;
- `a_logout_stays_on_its_way_while_the_routes_go` (`apps/gpclient/tests/container/uplinks.rs`), under the same rules as the other tests of `container.rs`: the packaged vpnc-script, and a gateway behind a router and 200 ms away. The gateway gets the logout and gpclient its answer (§3.14) with one uplink and a DNS restore that hangs, with a second and better uplink in another network or in the same one, and with another VPN;
- `packaging/tests/needed.sh` on the installed gpservice and gpclient of the rpm and the deb: the libraries they link to must be those of `packaging/tests/needed/`. The names have no version, as those differ between distributions. `libm` may be missing, as on musl;
- the builds for Alpine and arm64. Nix has a workflow of its own.

`apps/gpservice/tests/shipped_features.rs` holds the shape of a normal build with `cargo tree`:

- `the_shipped_crates_have_no_test_features`: over the default members together, as a package build takes them, for Linux and for Windows, no crate has its `testing` or `test-support` feature (`TEST_FEATURES`), and openconnect is not among the crates. `a_build_of_every_member_shows_every_test_feature` is the control.
- `the_tunnel_core_has_no_runtime_and_no_tls`: gpst-core has none of `tokio`, `rustls` and `openssl`, which gpst has.

**Build cost,** measured on 2026-12-23 from an empty `target/release`, in a container with 8 CPUs and two build jobs on an AMD Ryzen 9 9950X3D2:

| Release build | Time | Peak memory, anonymous | Stripped size | Of which the engine |
|---|---|---|---|---|
| `gpservice` | 62 s, 244 crates | 0.77 GiB | 7,094,512 bytes | 711 KiB |
| `gpclient` | not measured | not measured | 6,912,752 bytes | 719 KiB |

These are figures of that day, when both programs still had the openconnect engine too, and not of the latest commit. The engine adds no library to those that the sign-in links to. The release profile is built for size, except gpst-core and its ciphers, which have `opt-level = 3`.

**Throughput** on the same machine, with IPv4 packets of 1400 bytes. ESP alone, `cargo test -p gpst-core --release --test throughput -- --ignored --nocapture`:

| Suite | Seal | Open |
|---|---|---|
| aes-128-cbc-md5 | 3.37 Gbit/s | 5.63 Gbit/s |
| aes-128-cbc-sha1 | 5.25 Gbit/s | 14.35 Gbit/s |
| aes-128-cbc-sha256 | 5.16 Gbit/s | 14.11 Gbit/s |
| aes-256-cbc-md5 | 3.13 Gbit/s | 5.58 Gbit/s |
| aes-256-cbc-sha1 | 4.73 Gbit/s | 14.05 Gbit/s |
| aes-256-cbc-sha256 | 4.65 Gbit/s | 13.28 Gbit/s |
| aes-128-gcm-16 | 28.08 Gbit/s | 28.77 Gbit/s |
| aes-128-gcm-12 | 30.42 Gbit/s | 28.23 Gbit/s |
| aes-128-gcm-8 | 30.33 Gbit/s | 28.24 Gbit/s |
| aes-256-gcm-16 | 28.06 Gbit/s | 24.27 Gbit/s |

Sealing CBC is serial, while opening decrypts eight blocks at a time.

The whole driver, from a socketpair in the place of the tun to a gateway on 127.0.0.1 and back, `cargo test -p gpst --release --test l3 throughput -- --ignored --nocapture`:

| Tunnel | To the client | From the client |
|---|---|---|
| TLS, OpenSSL | 8.07 Gbit/s | 8.88 Gbit/s |
| TLS, rustls | 8.54 Gbit/s | 8.86 Gbit/s |
| ESP, aes-128-cbc-sha1 | 5.08 Gbit/s | 2.59 Gbit/s |
| ESP, aes-256-cbc-sha256 | 4.73 Gbit/s | 2.42 Gbit/s |
| ESP, aes-128-gcm-16 | 5.59 Gbit/s | 3.76 Gbit/s |
| ESP, aes-256-gcm-16 | 5.51 Gbit/s | 3.67 Gbit/s |

The driver runs on one thread. From the client over ESP it was busy for 75 to 82 % of the time, so there the test's own sender is a part of the limit. A real tun device costs more per packet than a socketpair.

### 8.11 What needs a real gateway, and #85

**What a simulation cannot show:**

| Area | Why |
|---|---|
| the gateway's TLS | its versions, suites and chain, and the client certificate on a real token. SoftHSM covers only the mechanics |
| ESP across NAT and the real path | UDP 4501 through a home or office NAT, fragmentation and the real MTU, the source address with two uplinks |
| the gateway's habits | when it answers probes, how long its first answer takes, its `<timeout>` and `<lifetime>`, its XML, IPv6 |
| NLB | the whole list at the end of §3.18. No gateway behind a load balancer has confirmed any of it |
| HIP | that the gateway accepts the check and the report, also those of each hour |
| long runs | whether ESP still carries hours into a login (#85) |
| the host | routes, DNS, sleep and resume through logind, a move between Wi-Fi and Ethernet; these need gpservice as root |

**The stage** is run by the maintainer alone, one step at a time, with the VPN off at the install and nothing done by automation. A second session of the same user can end the first.

1. **Gate.** L1 to L5 are green, every row of L4 passes, and so do the ignored tests of §8.7 and of the end of §8.6.
2. **TLS.** The engine uses the library of the sign-in (§3.16), so a gateway whose sign-in works has settled that question.
3. **Install** the packages of 1.8.0 for the baseline, and a test build after that.
4. **Day runs.** One working day as the baseline, on 1.8.0 with `engine = openconnect` in `tunnel.conf`, since no later version has that engine (§4.9). Then, without that line, three on the test build with the default policy. Each runs with the `scripts/tunnel-watch.py` of its version and a ping every 50 ms to an internal host. The three days pass with:
   - no problem line (§6.5) that the baseline day does not have;
   - no gap above the longest of the baseline day;
   - the HIP check of each hour, on each day, and no rekey but after a loss of ESP;
   - five or more cycles of sleep and resume in total, and at least one move between Wi-Fi and Ethernet, without a lost session;
   - the routes and the DNS servers of the baseline day. This is also the check of how the engine reads the gateway's real getconfig, which no test sees. Such a document never enters the repository (§7.5).

**#85** is the question why ESP can die about six hours into a login. The rekey policy (§3.11) is the instrument. Before a run, note the `<timeout>` and `<lifetime>` of the gateway, which the journal has at each configuration. Each run then takes one policy for a working day of 12 hours or more, with a login at a known time, and the watch log is read around the sixth hour:

| Run | Setting | What it tells |
|---|---|---|
| A | `rekey = gateway` | the baseline: whether ESP is lost, and the move to TLS of §3.8 with it |
| B | `rekey = lifetime` | whether rekeys matter at all. Skip it when `<lifetime>` is at least as long as the session, since it then equals C |
| C | `rekey = off` | whether ESP dies at a fixed age of the login without any rekey, which is a limit of the gateway, or only after rekeys |
| D | `rekey = 1800` | whether failures follow the number of rekeys or the age of the login |
| E | `rekey = 21600` | the same with a single rekey, six hours after the login |

**What A, C and E gave** at a gateway with a `<timeout>` of three hours:

- **A:** in every long session ESP stopped 3.5 to 5.5 minutes after the second timed rekey, about 6 h 2 min after the login.
- **C:** ESP carried the whole session of 12 hours (43210 s) on its first keys, well past the `<timeout>`, with the HIP check of each hour beside it. It stopped at the very end. 48 s later the gateway closed the TLS connection and refused the cookie, which is the normal end of a session.
- **E:** the first keys carried ESP for 21607 s, with every probe answered. ESP came up on the new keys at once and lost most packets 9 s later. The tunnel went on over TLS.

So it is not the number of rekeys: in E the first one was enough. In A the rekey at 3 hours did no harm, and those at 6 hours and later did. Keys that are fetched about 6 hours after the login or later do not last at this gateway, while the first ones do when nothing replaces them. Why is not known.

So the default has no timed rekey. C and E are one session each at one gateway: a second long one has to show what C showed, under `off` or under the default, which does the same as long as ESP carries. If ESP is lost there after about 6 hours, the new keys of `on-loss` probably do not bring it back either; no run has shown that yet.

What to read in each run:

- whether ESP still carries after about six hours: the "ESP keys ... retired" lines, the lines of §3.8, and the counters of the tun;
- whether the gateway ends the session or the keys at `<timeout>` without a rekey: "Cookie is no longer valid, ending session" with -EPERM, or a dead ESP at that age;
- whether a move to TLS then lasts for the rest of the day;
- whether `<lifetime>` is the whole of the session or what is left of it: the same value in each configuration, or one smaller by the time since the last one.

Known limits of B to D:

- In C, ESP that gave way to TLS comes back only with the next reconnect (§3.11).
- The rule "until the next login" of §3.8 needs a recent rekey, so in C it never applies. A lossy ESP still goes to TLS.
- If the gateway ends the keys at `<timeout>`, the tunnel goes to TLS after a gap of `2*dpd` and 5 s (§3.11). In C it stays there until the next reconnect.

## 9. What is left

- **The rest of the real-gateway stage of §8.11.** 1.8.0 and 1.9.0 came before all of it had run. `changelog.md` and the README say so of NLB and a proxy, and `changelog.md` of a sleep and a card that is taken out on Windows.
  - **On Linux** there were, on one gateway, sign-ins with a smart card, connects after a disconnect, and sessions of up to 12 hours on ESP with the HIP check of each hour. A resume from sleep, another network, a card that is taken out, NLB and a proxy have not been tried there.
  - **On Windows 11** there were a sign-in at a portal and a gateway with a smart card, and a tunnel over ESP (#121). There is no record of a sleep, of a card that is taken out, of NLB or of a proxy on a real gateway.
- **A gateway far away** (#126). Round trips of 1 and 2 s have run in the simulator (`far.rs`, §8.3), and the logout beside the routes at 200 ms in CI (§8.10). No real gateway with such a round trip was used.
- **A second long session without timed rekeys** (#85, §8.11). It has to show what run C showed, before `on-loss` counts as settled.

## 10. Decisions that can be reopened

Settled choices, each with the reason it was made and what else there is. A rule that nobody has a reason to reopen stands in its own section only.

**Protocol**

| Decision | Instead | Reason |
|---|---|---|
| The 5 s that ESP gets to come up count from the burst of probes (§3.6) | from the configuration | with a gateway far away or a slow HIP check ESP would miss them, and stay off until the next reconnect. Where UDP is blocked, TLS comes later by the time of the HIP check |
| After a UDP receive error the tunnel stays on TLS until the next configuration (§3.6) | try the same keys again after a while | one rule for every such error; how often a real path gives one, and for how long, is unknown |
| A pause keeps the old keys and asks for no configuration (§3.13) | a full reconnect on every resume | a configuration costs a HIP round; data of real resumes may say otherwise |
| At a rekey the old transport closes before the new getconfig goes out (§3.10) | overlap the two | how a gateway treats two tunnels of one cookie is unknown; the gap is a round of requests |
| A HIP check at every setup, and twice around a rekey (§3.9, §3.10) | once an hour alone | the gateway may expect one after each configuration |
| ESP whose answers come on an unknown SPI is left only by the rules of §3.8 | leave it sooner | seen in simulation only (`loss_answered_with_an_unknown_spi`) |
| HTTP 512 is tried again at a reconnect and ends the session in the HIP check beside the tunnel (§3.10, §3.12) | one meaning for both | no real gateway has shown what it means there |
| A short encryption key and a missing GCM salt are filled with zeros, with a line (§3.5) | refuse the keys | refusing would cost ESP where the gateway does the same. If it does not, no packet can be read (with GCM not authentic, with CBC malformed), no probe is answered, and the tunnel goes to TLS |
| XML is read strictly, with one pass that repairs text and the declaration but not the structure; a DTD is refused (§3.4) | repair more | a document with elements missing should not be applied |
| The NLB exchange keeps to §3.18, its odd fields included | change what looks wrong | nothing in it can be checked without a real gateway |
| The engine ends no session at the `<lifetime>` or the idle timeout; it passes the first on (§3.5) | end it | ending it is left to the gateway. Whether and when one does so is not confirmed; the engine then meets a refused session or a dead peer (§3.12) |
| No TLS session resumption (§3.16) | resume | handshakes are few: one per HIP check, rekey, fallback, reconnect and logout |
| The pin helps only a certificate that the system store does not trust (§3.16) | enforce it always | a publicly trusted certificate may be renewed within a session |
| `rekey = on-loss` is the default (§3.11) | `gateway` | at one gateway ESP stopped after a timed rekey about 6 hours after the login in every long session that had one, and lasted for the whole of one without any (§8.11). A gateway that needs the rekey at its `<timeout>` would reopen it |
| The rekey for a lost ESP waits for 120 s over TLS (§3.11) | at once, or with a growing wait | a session that ends loses ESP some 48 s before TLS |
| Two rekeys in vain leave a lost ESP to the next reconnect (§3.11) | go on every two minutes | each costs handshakes, which a smart card signs, two HIP checks and a gap, and what refuses ESP twice in a row will mostly go on to |

**Program**

| Decision | Instead | Reason |
|---|---|---|
| The TLS library is that of the sign-in, OpenSSL or rustls, and the other one is never tried (§3.16) | one library for all | rustls has no CBC suites and no RSA key exchange, and OpenSSL cannot use the PKCS#11 signer; a second try would hide which one works |
| One thread carries the packets, with one system call per packet | GSO and GRO, `recvmmsg` and `sendmmsg`, vhost-net, a multi-queue tun | the rates of §8.10 are above most lines; each of these is work on its own |
| The CBC suites run on RustCrypto | an `openssl` backend for them; the crate is linked anyway | AES-128-CBC with SHA-1 seals at 5 Gbit/s. Below 1 Gbit/s on a machine that matters, the backend is the way out |
| No ESP behind a proxy (§3.19) | UDP ASSOCIATE of SOCKS5 | HTTP CONNECT carries no UDP, and not every SOCKS5 proxy offers it |
| Basic, or the user name and password of SOCKS5, and no other scheme (§3.19) | NTLM, Digest, Negotiate | a relay on the machine can do those |
| No proxy settings of the desktop and no PAC file | read them, or suggest them in the app | a root service has no desktop session, and a PAC file is a script from the network |
| The engine does not run on macOS | a driver with utun; the core needs no change | `gpclient connect` is for Linux only (§4.11) |

## 11. Risks

| Risk | Effect | What limits it |
|---|---|---|
| A gateway's TLS offer fits neither library | the engine cannot connect there | the sign-in uses the same library and fails first; else the attempt ends with the line of §4.7, which asks to report it |
| A token behaves differently from SoftHSM, in its mechanisms or its logins | the sign-in or the engine cannot sign | the signer asks the token about each mechanism it can use, and can compute the digest itself (§2.8); a real token is part of §8.11 |
| `panic = 'abort'`: a panic of the engine ends gpservice | every client loses the service and the tunnel | lints against panics, fuzz-lite in every test run, bounded allocation, checked arithmetic (§7.1) |
| A gateway's habits that nobody knows: frames per record, header order, keep-alive | a fault that shows only there | the golden vectors (§8.7), strict mode (§8.3), the stage of §8.11 |
| A getconfig with a broken structure or a DTD | refused, so no tunnel | the recovery pass (§3.4); gpapi reads the same gateway's XML just as strictly at the sign-in |
| NLB is confirmed by no real gateway (§3.18) | the exchange fails behind a real load balancer | the tunnel then goes over TLS with the `110 ` line, which needs no exchange |
| Timers stop while the machine sleeps | a late wake after the resume | the core judges by the boot clock at every wake; gpservice pauses the tunnel at the resume (§3.13) |
| Two tokio runtimes in one process, both with children | a child that is not reaped | tokio reaps for the whole process; `the_service_runs_the_native_engine_on_a_thread_of_its_own` runs a script and a wrapper beside gpservice's runtime |
| The token signs for one handshake at a time | a reconnect waits behind a handshake beside the tunnel | one signature long; `a_slow_signer_delays_only_the_reconnect` |
| Under any policy but `gateway`, the default included, the gateway may end the keys or the session at `<timeout>` | a gap and some minutes over TLS each time, or the end of the session | `on-loss` fetches new keys; the README names `rekey = gateway` for the other case (§3.11) |
| A redirect moves the session to a host that gpservice pinned no route for | after a reconnect, the traffic to the new gateway may go into the tunnel | the new host is logged |
| Two TLS libraries behind one interface | a rule holds on one and not on the other | one function gives the verdict for both (§3.16), and the tests of §8.4 run on both |
| There is no other engine to go back to (§4.9) | a fault reaches every user at once | the stage of §8.11; the packages of 1.8.0, which the README and the changelog name |
| A relay on the same machine as the proxy, with a full tunnel | the relay's own traffic goes into the tunnel, which then stops | the engine's warning and the advice of §3.19: a route of its own for the relay's server |
| A proxy password in the wrong place | it leaks through a log, a list of processes or a file | refused in a URL everywhere; the rules of §7.5 and §7.6; tests that search logs, arguments and the environment of scripts |
| A second session of the same user during a real-gateway test | the live session ends | only the maintainer runs one, with the VPN off (§8.11) |
