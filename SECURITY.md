# Security policy

## Supported versions

Only the latest release of opnsense-tunnel-guard gets fixes. Please check that the problem is still there in it.

## Reporting a vulnerability

Please do not open a public issue. Use **Report a vulnerability** on the
[Security tab](https://github.com/igortoledo007/opnsense-tunnel-guard/security/advisories/new) of this repository, which
sends a private report that only the maintainer can read.

Helpful in a report: the version, the OPNsense version, what an attacker needs (network position, GUI access,
a local account), the steps to reproduce and what happens. Leave out real addresses, keys and logs of your own
network, or mask them.

This is a personal project maintained on a best-effort basis. Reports are answered in the same advisory; a fix
is released as a new signed version, and the advisory is published after that, with credit if you want it.

## Verifying a release

Release files are signed with an Ed25519 key. SHA-256 of the public key (DER):
`f4b8106502ac77152453e15664e876e3e3490d6225cbb8d5ab3df3dc4b52c521`. See the README for how to check a file.
