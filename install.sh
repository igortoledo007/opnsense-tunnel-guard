#!/bin/sh
# Tunnel Guard for OPNsense: fetch the release package, check its checksum and signature, install it.
#   fetch -o - https://raw.githubusercontent.com/igortoledo007/opnsense-tunnel-guard/main/install.sh | sh
# Remove with: pkg delete os-tunnel-guard (untick the tunnels and Apply first).

main() {
	V=0.4.6
	SUM=b1d824f7c5dae62259e3dae7182eb7ff84f460ee9910575b478bc6573b3abad2
	BASE=${TG_BASE:-https://github.com/igortoledo007/opnsense-tunnel-guard/releases/download/v$V}
	P=os-tunnel-guard-$V.pkg

	[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
	[ -x /usr/local/sbin/opnsense-version ] || { echo "this is not an OPNsense system" >&2; exit 1; }
	have=$(pkg query %v os-tunnel-guard 2>/dev/null)
	if [ "$have" = "$V" ]; then echo "os-tunnel-guard $V is already installed"; exit 0; fi
	if [ -n "$have" ] && [ "$(pkg version -t "$have" "$V")" = ">" ] && [ -z "${TG_DOWNGRADE:-}" ]; then
		echo "os-tunnel-guard $have is newer than $V, nothing installed (TG_DOWNGRADE=1 installs $V anyway)" >&2
		exit 1
	fi

	T=$(mktemp -d /tmp/tunnelguard.XXXXXX) || exit 1
	trap 'rm -rf "$T"' EXIT
	fetch -q -o "$T/$P" "$BASE/$P" || { echo "download failed, nothing installed" >&2; exit 1; }
	[ "$(sha256 -q "$T/$P")" = "$SUM" ] || { echo "checksum mismatch, nothing installed" >&2; exit 1; }
	cat > "$T/key.pub" <<'K'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAREC5dtDOdk/MozojF0euFaIPoYYZGL3adwAAQ+egTV8=
-----END PUBLIC KEY-----
K
	fetch -q -o "$T/$P.sig" "$BASE/$P.sig" || { echo "signature download failed, nothing installed" >&2; exit 1; }
	openssl pkeyutl -verify -rawin -pubin -inkey "$T/key.pub" -in "$T/$P" -sigfile "$T/$P.sig" >/dev/null 2>&1 ||
		{ echo "signature check failed, nothing installed" >&2; exit 1; }
	echo "signature ok (Ed25519 key f4b8106502ac77152453e15664e876e3e3490d6225cbb8d5ab3df3dc4b52c521)"

	if [ -n "$have" ]; then
		echo "updating os-tunnel-guard $have -> $V"
		pkg add -f "$T/$P" || exit 1
	else
		pkg add "$T/$P" || exit 1
	fi
	if pkg info -e os-cache; then configctl webgui restart >/dev/null 2>&1; fi
	echo "installed: VPN: WireGuard: Tunnel Guard (tick a tunnel and Apply; nothing changes before that)"
}

main "$@"
