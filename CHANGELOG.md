# Changelog

## Unreleased

- Quantum Lockdown: the two rules that let the key exchange and the gateway monitor out of a closed tunnel matched on
  the tunnel address as source. The filter sees the packet after outbound NAT, so with NAT on the tunnel they never
  matched and the tunnel could stay closed. They now match any source.
  Security note: while a tunnel is closed, forwarded traffic from clients can also reach these two destinations through
  it (the provider's key exchange port over TCP, and ICMP to the gateway monitor address). Nothing else leaves the
  tunnel. Limiting the rules to packets from the firewall itself is open work.
- Checks on every push: go vet and the Go tests, ShellCheck, CodeQL (Go and Python), and SonarQube Cloud.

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
