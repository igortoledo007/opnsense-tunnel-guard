// SPDX-License-Identifier: GPL-3.0-only

// pqpsk negotiates an ephemeral WireGuard peer with a post-quantum pre-shared
// key on a Mullvad relay. It only talks to the relay (gRPC + KEMs) and never
// touches the WireGuard interface, so it builds without cgo and runs on
// FreeBSD/OPNsense. Applying the key and the PSK is left to `wg set`.
//
// Output (stdout, two lines):
//
//	<ephemeral private key, base64>
//	<pre-shared key, base64>
//
// Copyright (C) 2026 Igor Toledo.
// Portions derived from github.com/mullvad/wgephemeralpeer (grpc.go, pq.go),
// Copyright (C) Mullvad VPN AB, GPL-3.0. Not affiliated with Mullvad VPN AB.
//
// This program comes with ABSOLUTELY NO WARRANTY; see LICENSE.md.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mceliece/mceliece460896"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/mullvad/rsw-proto/ephemeralpeer"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type keypair struct {
	scheme kem.Scheme
	sk     kem.PrivateKey
}

func algorithmName(n string) string {
	if n == "mceliece460896" {
		return "Classic-McEliece-460896f-round3"
	}
	return n
}

func fail(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "pqpsk: "+f+"\n", a...)
	os.Exit(1)
}

func main() {
	parent := flag.String("parent-pubkey", "", "current WireGuard public key of the interface (base64)")
	api := flag.String("api", "", "gRPC address (host:port) of the relay API, reachable inside the tunnel (required)")
	bind := flag.String("bind", "", "source IP address (the tunnel address), optional")
	kems := flag.String("kem", "cme-mlkem", "mlkem | cme-mlkem")
	timeout := flag.Duration("timeout", 10*time.Second, "overall timeout")
	flag.Parse()

	if *api == "" {
		fail("missing -api: the in-tunnel address of the relay API, see the README")
	}
	pk, err := wgtypes.ParseKey(*parent)
	if err != nil {
		fail("invalid parent-pubkey: %v", err)
	}
	var schemes []kem.Scheme
	switch *kems {
	case "mlkem":
		schemes = []kem.Scheme{mlkem1024.Scheme()}
	case "cme-mlkem":
		schemes = []kem.Scheme{mceliece460896.Scheme(), mlkem1024.Scheme()}
	default:
		fail("unknown kem: %s", *kems)
	}

	var keys []keypair
	req := &ephemeralpeer.PostQuantumRequestV1{}
	for _, s := range schemes {
		pub, sk, err := s.GenerateKeyPair()
		if err != nil {
			fail("generating %s key pair: %v", s.Name(), err)
		}
		pb, _ := pub.MarshalBinary()
		keys = append(keys, keypair{s, sk})
		req.KemPubkeys = append(req.KemPubkeys, &ephemeralpeer.KemPubkeyV1{AlgorithmName: algorithmName(s.Name()), KeyData: pb})
	}

	eph, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		fail("generating ephemeral key: %v", err)
	}
	ephPub := eph.PublicKey()

	// No TLS on purpose: the API is only reachable inside the WireGuard
	// tunnel, and no secret crosses it, only KEM public keys and ciphertexts.
	opts := []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())}
	if *bind != "" {
		ip := net.ParseIP(*bind)
		if ip == nil {
			fail("invalid bind address: %s", *bind)
		}
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: ip}}
		opts = append(opts, grpc.WithContextDialer(func(ctx context.Context, a string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", a)
		}))
	}
	conn, err := grpc.NewClient(*api, opts...)
	if err != nil {
		fail("grpc: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	resp, err := ephemeralpeer.NewEphemeralPeerClient(conn).RegisterPeerV1(ctx, &ephemeralpeer.EphemeralPeerRequestV1{
		WgParentPubkey: pk[:], WgEphemeralPeerPubkey: ephPub[:], PostQuantum: req,
	})
	if err != nil {
		fail("registering on the relay: %v", err)
	}
	// Fail closed: never print a key without the post-quantum part.
	if resp.PostQuantum == nil || len(resp.PostQuantum.Ciphertexts) != len(keys) {
		fail("relay did not return the post-quantum ciphertexts")
	}

	// PSK = XOR of every KEM shared secret: it only falls if all KEMs fall.
	var psk []byte
	for i, k := range keys {
		ss, err := k.scheme.Decapsulate(k.sk, resp.PostQuantum.Ciphertexts[i])
		if err != nil {
			fail("decapsulating %s: %v", k.scheme.Name(), err)
		}
		if psk == nil {
			psk = make([]byte, len(ss))
		}
		for j := range ss {
			psk[j] ^= ss[j]
		}
	}
	key, err := wgtypes.NewKey(psk)
	if err != nil {
		fail("psk: %v", err)
	}
	fmt.Println(eph.String())
	fmt.Println(key.String())
}
