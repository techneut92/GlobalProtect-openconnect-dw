# Golden vectors

What the reference engine, the one that 1.8.0 had beside the native engine, put on the wire and made of its input (design §8.7). Recorded before 1.9.0, with test keys and a test cookie only; each recorded file names the build it came from. The files are frozen: nothing in this repository can record them again, so a test that disagrees with one is not made to pass by a change here.

- `esp/<suite>.txt`: the SA, then the first packets the reference engine sealed under it, from sequence number 1: the inner packet and the datagram on the wire.
- `frames.txt`: the GPST frames it sent over TLS, header and packet, in order.
- `requests/<client>.txt`: the cookie the client started from, then every request of a run, escaped, with the gateway's address as `{gateway}`. The cookies are shaped as gpapi builds them, with `persistent-cookie`, `preferred-ip` and `preferred-ipv6`; the one of `linux-cookie-fields` also carries `serialno`, `clientgpversion` and `host-id`. The Linux clients rekey, so their files hold the getconfig of a rekey as well.
- `getconfig/*.xml`: the fixed corpus of getconfig documents. The gateway serves each as it is, but for `<udp-port>`, which names a socket of the test.
- `env/<document>.txt`: for each document, the user MTU of its run, the `Configuration` the reference engine gave, and the tun program's environment, escaped, less the variables it inherits unchanged and those `/bin/sh` sets (`PWD`, `SHLVL`, `_`); `VPNPID` and `VPNFD` read `{pid}` and `{fd}`.
- `env-differences.txt`: per document the variables that the engine sets otherwise. This one is written by hand.
- `mtu.txt`: the MTU of the tunnel for each `carrier`, an ESP suite or `tls`, and each address family of the `gateway`. A line `path` has the MTU of the path (0 for an unknown one) and the tunnel's; a line `user` has the MTU the user set, on a path of 1500, and the tunnel's.
- `routes.txt`: 660 split routes, 22 addresses each with 30 masks. Each line has the route as the script gets it, or `none` when it is left out, and then the route given, both escaped, with `\x20` for a space.
- `nlb/requests.txt`: control requests to a gateway behind a load balancer: the getconfig's elements, the client's addresses, the random bytes and the time each was built from; then the request, or the negative errno the reference engine gave instead.
- `nlb/responses.txt`: datagrams to a client that sent such a request. The block at the top has what holds for every case: the `hs-key` they are sealed under, and the getconfig's `gw-address`, which is the VIP candidate, and its DNS server, `dns`. Each case has the client's addresses and access routes; then whether the reference engine accepted, refused or passed on the datagram, its error and info lines, and the settings the client had after one it accepted.
- `nlb/answers.txt`: the same for answers to the tunnel GET, escaped, each as one read, with the same `gw-address` and `dns` at the top. The client's getconfig had all NLB elements and no `in-tunnel-gw-cert-chksum`. A case with a `difference` line, in any of the three, falls under the points of design §3.18 it names, where the engine does otherwise.
- `nlb/client.txt`: a client of such a gateway in the format of `requests/`: tunnel GETs with `install=yes` and the client's addresses, those of the getconfig and those of the `110 ` line.

One file is not from that engine, and can be recorded again:

- `resets.txt`: packets of TCP connections from before a tunnel, as a Linux kernel sent them into a tun device, and the reset with which a kernel without the connection answered each, or `none`. That kernel put no flow label in what it sent over IPv6 (`net.ipv6.auto_flowlabels=0`).

The format: `#` comments, blocks separated by blank lines, and lines of a name, a space and a value.
