# opnsense-tunnel-guard

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=igortoledo007_opnsense-tunnel-guard&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=igortoledo007_opnsense-tunnel-guard) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/igortoledo007/opnsense-tunnel-guard/badge)](https://scorecard.dev/viewer/?uri=github.com/igortoledo007/opnsense-tunnel-guard)

OPNsense plugin that watches WireGuard client tunnels, repairs the ones that stop, and negotiates post-quantum
pre-shared keys with the VPN providers that support it. It adds **VPN: WireGuard: Tunnel Guard** to the web GUI.

> Independent project, not affiliated with or supported by the OPNsense project, Deciso B.V., Mullvad VPN AB,
> Proton AG or Surfshark. Experimental: read [Limits](#limits) before using it on a firewall you depend on.

![Monitor](screenshots/monitor.png)

## What it does

- **Monitor**: a tree, WAN > tunnel > handshake > key, checked every 10 seconds. When a tunnel stops, the peer is
  created again and a new key is negotiated. The WireGuard interface itself is never restarted or destroyed.
- **VPNs**: the WireGuard client tunnels that already exist. Tick the ones to watch and press Apply. The provider is
  asked from the server at the other end, through the tunnel.
- **Quantum Lockdown** (optional, per tunnel): blocks the tunnel, in both directions, until a post-quantum key
  negotiated by the plugin is in use. Only the key exchange itself and the ping of the gateway monitor still go out.
- **Activity**: what was noticed and what was done, also in syslog. Never a key.
- **System Status** (the indicator next to the user name): a notice when a tunnel stays without its post-quantum key for
  2 minutes, or loses it 3 times in an hour. For information only; it is not an OPNsense error, please do not report it there.

![VPNs](screenshots/vpns.png)

## Providers

| Provider | Key exchange | State |
|---|---|---|
| Mullvad | Classic McEliece 460896 + ML-KEM-1024, or ML-KEM-1024 alone if that fails; relay API inside the tunnel | in use on the author's firewall |
| Proton VPN | random key over TLS 1.3 with X25519MLKEM768, local agent inside the tunnel | in use on the author's firewall; needs a client certificate, see below |
| Surfshark | X25519 + Kyber768 (round 3), ML-DSA-87 signature, outside the tunnel | **never tested with a real account**, only against a simulated server |
| any other | none | monitoring and repair only |

A provider is a directory with a small manifest and up to two scripts:
[`providers/README`](net/tunnel-guard/src/opnsense/scripts/tunnelguard/providers/README).

None of these providers offers this officially for a tunnel configured by hand in OPNsense. It can stop working any day.

## Requirements

- OPNsense 26.7, amd64. Tested on 26.7.11.
- A WireGuard client tunnel that already works: one enabled instance with one peer, no pre-shared key of
  your own, and a persistent keepalive (25 is fine). Without a keepalive a dead tunnel cannot be told from an idle one.
- For Quantum Lockdown, the tunnel assigned under **Interfaces: Assignments**.
- **Proton VPN**: a client certificate issued with the post-quantum option. The account page does not offer it; how to
  request it from your own session is described in
  [opnsense-proton-pq](https://github.com/igortoledo007/opnsense-proton-pq#the-certificate). It is valid for one year.

## Installation

The plugin is not in the official repository, so it does not appear under System: Firmware: Plugins until it is
installed by hand. Take a configuration backup first (System: Configuration: Backups).

1. On the firewall, as root (console or SSH, option 8), one line:

   ```sh
   fetch -o - https://raw.githubusercontent.com/igortoledo007/opnsense-tunnel-guard/main/install.sh | sh
   ```

   [install.sh](install.sh) downloads the release package, checks it against the checksum written in the script and
   against its Ed25519 [signature](#signature), and installs it (or updates an older version). By hand:

   ```sh
   V=0.4.8
   cd /tmp
   fetch https://github.com/igortoledo007/opnsense-tunnel-guard/releases/download/v$V/os-tunnel-guard-$V.pkg
   fetch https://github.com/igortoledo007/opnsense-tunnel-guard/releases/download/v$V/os-tunnel-guard-$V.pkg.sha256
   sha256 -q os-tunnel-guard-$V.pkg; cat os-tunnel-guard-$V.pkg.sha256      # the two sums must be equal
   pkg add ./os-tunnel-guard-$V.pkg
   ```

   The checksum only proves that the download is complete; the [signature](#signature) shows who made the package.
   To trust nothing but the source, [build it yourself](#build).

2. Reload the web GUI and open **VPN: WireGuard: Tunnel Guard**, tab **VPNs**.
3. Tick **one** tunnel, leave Quantum Lockdown off, press **Apply**. For Proton VPN, paste the certificate (PEM) when asked.
4. In **Activity**, wait for `post-quantum key active`. The tunnel stops for a few seconds.
5. Only then tick the next one, or Quantum Lockdown.

**Update**: the same line, or the steps by hand with `pkg add -f`. Keys and Quantum Lockdown stay in place. If the web GUI still shows the old
pages afterwards (it does with os-cache installed), run `configctl webgui restart`.

**Remove**: untick everything and Apply, then `pkg delete os-tunnel-guard`. The tunnels go back to the classical handshake.
The activity log (`/var/db/tunnelguard`) and the plugin section of `config.xml`, certificate included, stay; delete the
entries under **Advanced** before removing the package if you do not want that.

A major OPNsense upgrade may remove packages that are not in its repository; check after upgrading.

If the scripts of [opnsense-mullvad-pq](https://github.com/igortoledo007/opnsense-mullvad-pq) or
[opnsense-proton-pq](https://github.com/igortoledo007/opnsense-proton-pq) are installed, the plugin comments a tunnel out
of their lists when you tick it (`#tunnelguard#`), and gives it back when you untick it. This needs their default paths.
Never let both manage the same tunnel.

## Limits

- **Quantum Lockdown covers the tunnel, not your routing.** If the gateway goes down and a rule or a gateway group sends
  the traffic to the WAN, the plugin does not stop it. Block that with your own rules.
- If something else recreates the peer (an instance restart, for example), it is noticed within about one second with
  Quantum Lockdown on, ten without. Until then packets can leave with a classical handshake.
- No key from the provider means no traffic while Quantum Lockdown is on. An expired Proton VPN certificate counts too.
- A failed key exchange can leave the tunnel without a handshake for about 30 seconds.
- After a failed key exchange the next try comes after 30 seconds, and the wait doubles with each failure up to the
  retry time of the tunnel (5 or 10 minutes by default). A failure that took the tunnel down for a moment (key applied,
  no handshake) starts at 2 minutes. With Quantum Lockdown on, the tunnel stays blocked meanwhile. The refresh button of
  the tunnel on the Monitor tab tries at once.
- Mullvad replaces the private key of the interface with an ephemeral one, so the instance name is empty on the
  WireGuard status page. This is expected.
- Mullvad's relay API has no certificate. The provider column relies on it answering and on the tunnel address.
- Several Proton VPN tunnels work: the local agent has the same address (10.2.0.1) in all of them, so each one gets a
  routing table (`net.fibs`) for the key exchange. This does not configure NAT, gateways or rules for you.
- It does not change the port of a blocked endpoint. IPv6 endpoints were not tested. High availability was not tested.

## What it sends and stores

- For the ticked tunnels the plugin contacts the VPN server of that tunnel. No telemetry, no update check, nobody else.
- The server receives what the provider's own application would send: the public key of the tunnel and, depending on
  the provider, a one-time public key, a random pre-shared key or your client certificate.
- Opening the **VPNs** tab asks who the server is, also for tunnels that are not ticked. The question depends on the
  tunnel address: 10.2.0.2 is asked as Proton VPN and 10.64.0.0/10 as Mullvad, both inside the tunnel; 10.14.0.0/16 as
  Surfshark, with a TLS connection to port 27000 of the endpoint, outside the tunnel. No key or certificate is sent.
- `config.xml` gets the list of tunnels and, for Proton VPN, the client certificate (no private key), so both are part of
  your configuration backups. Negotiated keys are not written there.
- No account name, password or session is asked for or stored.

## Build

The three helpers are Go programs, cross-compiled on any system with Go 1.27 or newer
(the script uses the official toolchain, 1.27.5). The package is then built with the
official [plugin framework](https://github.com/opnsense/plugins) on an OPNsense or FreeBSD machine:

```sh
HOST=<ssh host of the build machine> ./build-package.sh     # -> dist/os-tunnel-guard-<version>.pkg
```

`build-helpers.sh` gives the same bytes every time; the release notes list their checksums.

| Path | What it is |
|---|---|
| `net/tunnel-guard/` | the plugin, in the layout of opnsense/plugins |
| `helpers/pqpsk`, `helpers/pqproton`, `helpers/pqsurf` | the key exchange with Mullvad, Proton VPN and Surfshark; they print a key and never touch the interface |
| `helpers/fakeagent` | simulated Proton VPN agent, only for the tests of `pqproton` |

It cannot go into the official repository as it is: that one takes no precompiled binaries and asks for the 2-Clause BSD
licence, while part of this work derives from GPL-3.0 code.

## Signature

Every release file has a detached Ed25519 signature beside it (`<file>.sig`), made with the key in
[igortoledo-pkg.pub](igortoledo-pkg.pub). SHA-256 of the public key (DER): `f4b8106502ac77152453e15664e876e3e3490d6225cbb8d5ab3df3dc4b52c521`.
The one-line installer checks it before installing. By hand, with the OpenSSL that ships with OPNsense:

```sh
openssl pkeyutl -verify -rawin -pubin -inkey igortoledo-pkg.pub -in <file> -sigfile <file>.sig
```

## Disclosure

Developed with AI assistance: Claude (Anthropic), a mix of the Fable 5.2 and Opus 5.5 models.

## License

GPL-3.0-or-later, except the Mullvad helper and module, which are GPL-3.0-only (derived from
[wgephemeralpeer](https://github.com/mullvad/wgephemeralpeer)); the package as a whole is therefore under GPL-3.0. See
`LICENSE.md` and, for the libraries inside the helpers, `THIRD-PARTY.md`. No warranty.
