# Changelog

## 0.4.8 - 2026-12-31

- A post-quantum key that goes away without the plugin taking it is logged as `post-quantum key lost`, with what
  happened in the 3 minutes before (the WireGuard configuration was written, the default route changed) or `cause
  unknown`. It is a coincidence in time, not a proof. `post-quantum key back after Ns` closes it, counted from the detection.
- Notice in System Status, the indicator next to the user name:
  - warning: a tunnel that had a key has been without one for 2 minutes. It goes away when the key is back.
  - notice: the key was lost 3 times in an hour. It stays until dismissed.
  - It is for information only: nothing is collected or sent, and the text asks not to report it to OPNsense.
  - A dismissed notice comes back with the next loss. No notice while the WAN is down or for a disabled instance.
- The Monitor tab shows the key losses of the last hour.
- The three helpers are byte for byte the ones of 0.4.7. The third-party notice in the package has the right versions again.
- Going back to 0.4.7 with `pkg add -f` leaves one file behind, delete it by hand:
  `/usr/local/opnsense/mvc/app/library/OPNsense/System/Status/TunnelGuardStatus.php`.
- Not tested: a real WAN failover (the change of route was simulated) and IPv6 endpoints.

## 0.4.7 - 2026-12-31

- Detects a route to the VPN server that leads into the tunnel itself. It happens when the address of the server was
  used as the gateway monitoring address: OPNsense adds a host route for it through the tunnel and keeps the route
  after the address is changed. No handshake can leave from then on.
  - The Monitor tab names it. **Repair the route** deletes it and recreates the peer, after a confirmation that shows
    the route. The interface is not restarted.
  - The button is there only when no gateway monitor, DNS server or static route asks for the route. Otherwise the
    page says to change it there, because it would come back. The address is never taken from the request.
  - The peer is no longer recreated every few minutes while the route makes a handshake impossible.
- Detects a Proton VPN client certificate that belongs to another WireGuard key, as after a new key on the instance.
  **Replace the certificate** shows the public key to request it for and refuses a certificate of another key.
- The three helpers are byte for byte the ones of 0.4.6.
- Known: the third-party notice inside the package shows the 0.4.5 versions of gRPC, protobuf and genproto; the one in
  this repository is right.
- Not tested: the route check with an IPv6 endpoint.

## 0.4.6 - 2026-12-22

- `pqpsk` (the Mullvad helper): gRPC 1.86.0 (was 1.83.2), with `protobuf` 1.36.12 and the matching `genproto`.
  A dependency update: no change to the code or to the protocol, and `govulncheck` reported nothing reachable before
  or after. `pqproton` and `pqsurf` are byte for byte the ones of 0.4.5.
- OpenSSF Scorecard, `govulncheck` and Dependabot run on the repository; GitHub Actions are pinned by commit.
- `SECURITY.md`: how to report a vulnerability.

## 0.4.5 - 2026-12-22

- Quantum Lockdown: the two rules that let the key exchange and the gateway monitor out of a closed tunnel matched on
  the tunnel address as source. The filter sees the packet after outbound NAT, so with NAT on the tunnel they never
  matched and the tunnel could stay closed. They now match any source.
  Security note: while a tunnel is closed, forwarded traffic from clients can also reach these two destinations through
  it (the provider's key exchange port over TCP, and ICMP to the gateway monitor address). Nothing else leaves the
  tunnel. Limiting the rules to packets from the firewall itself is open work.
- Checks on every push: go vet and the Go tests, ShellCheck, CodeQL (Go and Python), and SonarQube Cloud.
- Result of a code and security review (CodeQL, SonarQube Cloud and two manual passes):
  - Apply no longer switches the plugin off while a ticked tunnel is out of the list for now (its WireGuard
    instance disabled, or not exactly one peer with an endpoint). Before, it removed the Lockdown rules, and the tunnel
    came back without a post-quantum key and without the block.
  - Surfshark is confirmed by a certificate that chains to the Surfshark ML-DSA-87 root and to nothing else. Before,
    openssl checked only the classical certificate, so a Surfshark server was never confirmed. This remains a
    classification; the key is authenticated by the signature pqsurf verifies.
  - Recreating a peer with an IPv6 endpoint also removes its old pf states.
  - Lockdown needs a persistent keepalive on the peer; without one an idle tunnel would stay blocked.
  - Provider error text is reduced to printable ASCII without <, > and & before it reaches the log and the GUI.
  - Lockdown on a tunnel whose interface is no longer assigned and enabled is logged on every filter reload.
  - install.sh refuses to install a version older than the installed one (TG_DOWNGRADE=1 to do it anyway).
  - The TLS verification that pqsurf skips (CodeQL go/disabled-certificate-check, Sonar S4830/S5527) and the integer
    conversions in pqproton (CodeQL go/incorrect-integer-conversion) were reviewed and are not issues.

## 0.4.4 - 2026-12-21

- Key exchange: after a failure the next try comes after 30 seconds and the wait doubles up to the retry time of the
  tunnel, instead of the full retry time (10 minutes with Mullvad) from the first failure on. With Quantum Lockdown a
  short failure no longer keeps the tunnel blocked for that long. A failure that cost the tunnel its traffic (key
  applied, no handshake) starts at 2 minutes.
- A tunnel that comes back after being down retries the key exchange at once when the last failure was a negotiation
  over the dead tunnel.
- "Retry after" is now the longest wait, not the only one.

## 0.4.3 - 2026-12-21

Result of a second review of the code that was running, with stability and cost in mind.

Kill switch (Quantum Lockdown)
- A full disk could end the thread that closes a tunnel without a key. Logging never raises now, the thread starts before anything else, and one bad pass no longer ends the monitor.
- New backstop outside the monitor: the cron job closes, within a minute, any Lockdown tunnel that has no key of ours. It also replaces a monitor that never reported, and one that outlived its supervisor.
- Switching Lockdown off no longer cuts new connections until the firewall is reloaded.

Cost
- The monitor asked WireGuard once a second per tunnel; it asks once for all of them (about 70% fewer processes started, measured).
- A tunnel that stays in the same bad state is looked at every 30 s instead of every 10 s. The activity file is only read when it can be too long. Status reads no longer write a line to the configd log. A check that found the lock busy is tried again on the next pass.

Interface
- A failed read keeps the last tree, dimmed, with a warning and the time of the last good read. It used to say "There is no WireGuard client tunnel."
- New line "Key exchange": how long the post-quantum exchange with the server took, and how long after it the first handshake came.
- A tunnel is as bad as its worst line (it could be green over a missing rule or an expired certificate). "Open without a key" and "saved but not applied" are shown as errors. A monitor that is late says so, and the WAN is not shown as good from an old look.

Other
- Apply generates the configuration file under the same lock as the checks. The configuration is no longer locked while the servers are asked who they are. Lock files are kept (lockf -k).

## 0.4.2 - 2026-12-21

First public release. Earlier versions were only used in a lab and on the author's firewall.
