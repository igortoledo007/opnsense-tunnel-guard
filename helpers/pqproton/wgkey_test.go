// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Igor Toledo.

package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/edwards25519"
)

// scalarFromSeed derives, from an Ed25519 seed, the value the Proton VPN
// portal writes as the WireGuard private key: the clamped first half of
// SHA-512(seed).
func scalarFromSeed(seed []byte) []byte {
	h := sha512.Sum512(seed)
	h[0] &= 0xf8
	h[31] &= 0x7f
	h[31] |= 0x40
	return h[:32]
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func mustSigner(t *testing.T, key []byte) *wgSigner {
	t.Helper()
	s, err := newWGSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The key pair of RFC 8032, section 7.1, test 1.
const (
	rfcSeed   = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	rfcPublic = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)

func TestSignerMatchesStandardEd25519(t *testing.T) {
	seed, _ := hex.DecodeString(rfcSeed)
	wantPub, _ := hex.DecodeString(rfcPublic)
	std := ed25519.NewKeyFromSeed(seed)

	s := mustSigner(t, scalarFromSeed(seed))
	pub, ok := s.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatalf("Public() returned %T, want ed25519.PublicKey", s.Public())
	}
	if !bytes.Equal(pub, wantPub) || !pub.Equal(std.Public()) {
		t.Fatalf("recomputed public key %x differs from the standard one", pub)
	}

	for _, msg := range [][]byte{nil, []byte("x"), bytes.Repeat([]byte("message "), 500)} {
		sig, err := s.Sign(rand.Reader, msg, crypto.Hash(0))
		if err != nil {
			t.Fatal(err)
		}
		if len(sig) != ed25519.SignatureSize {
			t.Fatalf("signature has %d bytes", len(sig))
		}
		if !ed25519.Verify(std.Public().(ed25519.PublicKey), msg, sig) {
			t.Fatalf("signature of a %d-byte message does not verify", len(msg))
		}
		if len(msg) > 0 {
			tampered := append([]byte(nil), msg...)
			tampered[0] ^= 1
			if ed25519.Verify(pub, tampered, sig) {
				t.Fatal("signature verifies for another message")
			}
		}
	}

	// The same holds for arbitrary seeds.
	for range 50 {
		seed := randomBytes(t, ed25519.SeedSize)
		std := ed25519.NewKeyFromSeed(seed)
		s := mustSigner(t, scalarFromSeed(seed))
		if !std.Public().(ed25519.PublicKey).Equal(s.Public()) {
			t.Fatal("recomputed public key differs for a random seed")
		}
		msg := randomBytes(t, 100)
		sig, err := s.Sign(nil, msg, &ed25519.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if !ed25519.Verify(std.Public().(ed25519.PublicKey), msg, sig) {
			t.Fatal("signature does not verify for a random seed")
		}
	}
}

func TestSignaturesAreRandomized(t *testing.T) {
	s := mustSigner(t, scalarFromSeed(randomBytes(t, 32)))
	msg := []byte("the same message")
	seen := map[string]bool{}
	for range 20 {
		sig, err := s.Sign(nil, msg, crypto.Hash(0))
		if err != nil {
			t.Fatal(err)
		}
		if !ed25519.Verify(s.pub, msg, sig) {
			t.Fatal("signature does not verify")
		}
		// R, the first half, is the commitment to the nonce.
		r := string(sig[:32])
		if seen[r] {
			t.Fatal("a nonce was used twice for the same message")
		}
		seen[r] = true
	}
}

func TestSignRejectsOtherVariants(t *testing.T) {
	s := mustSigner(t, scalarFromSeed(randomBytes(t, 32)))
	digest := sha512.Sum512([]byte("m"))
	if _, err := s.Sign(nil, digest[:], crypto.SHA512); err == nil {
		t.Error("Ed25519ph accepted")
	}
	if _, err := s.Sign(nil, []byte("m"), &ed25519.Options{Context: "ctx"}); err == nil {
		t.Error("Ed25519ctx accepted")
	}
	if _, err := s.Sign(nil, []byte("m"), nil); err != nil {
		t.Errorf("nil options refused: %v", err)
	}
}

// TestSameIdentityAsWireGuard proves that the Ed25519 key the signer uses and
// the X25519 key WireGuard uses come from the same secret: the WireGuard
// public key is the Montgomery form of the Ed25519 public key.
func TestSameIdentityAsWireGuard(t *testing.T) {
	check := func(t *testing.T, key []byte) {
		t.Helper()
		priv, err := ecdh.X25519().NewPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		wgPublic := priv.PublicKey().Bytes()

		s := mustSigner(t, key)
		point, err := new(edwards25519.Point).SetBytes(s.pub)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(point.BytesMontgomery(), wgPublic) {
			t.Fatalf("Ed25519 public key %x does not map to the X25519 public key %x", s.pub, wgPublic)
		}
	}

	seed, _ := hex.DecodeString(rfcSeed)
	t.Run("known seed", func(t *testing.T) { check(t, scalarFromSeed(seed)) })
	t.Run("random clamped keys", func(t *testing.T) {
		for range 50 {
			check(t, scalarFromSeed(randomBytes(t, 32)))
		}
	})
	// X25519 clamps on use, so an unclamped key names the same WireGuard
	// identity; the signer has to clamp to stay on it.
	t.Run("unclamped keys", func(t *testing.T) {
		for range 50 {
			key := randomBytes(t, 32)
			key[0] |= 0x07
			key[31] |= 0x80
			check(t, key)
		}
	})
	t.Run("clamping is idempotent", func(t *testing.T) {
		key := randomBytes(t, 32)
		clamped := append([]byte(nil), key...)
		clamped[0] &= 0xf8
		clamped[31] &= 0x7f
		clamped[31] |= 0x40
		if !mustSigner(t, key).pub.Equal(mustSigner(t, clamped).pub) {
			t.Fatal("clamped and unclamped forms of a key give different public keys")
		}
	})
}

func TestNewWGSignerRejectsWrongLength(t *testing.T) {
	for _, n := range []int{0, 31, 33, 64} {
		if _, err := newWGSigner(make([]byte, n)); err == nil {
			t.Errorf("%d bytes accepted", n)
		}
	}
}

// testConf is a WireGuard configuration in the layout of the Proton VPN
// portal. Every key in it is random and the addresses are documentation
// addresses (RFC 5737).
func testConf(t *testing.T, privateKey string) string {
	t.Helper()
	other := func() string { return base64.StdEncoding.EncodeToString(randomBytes(t, 32)) }
	return strings.Join([]string{
		"[Interface]",
		"# Key for test-device",
		"# NetShield = 0",
		"PrivateKey = " + privateKey,
		"Address = 192.0.2.2/32",
		"DNS = 192.0.2.1",
		"",
		"[Peer]",
		"# TEST#1",
		"PublicKey = " + other(),
		"PresharedKey = " + other(),
		"AllowedIPs = 0.0.0.0/0",
		"Endpoint = 198.51.100.7:51820",
		"",
	}, "\n")
}

func TestParseWGKey(t *testing.T) {
	key := scalarFromSeed(randomBytes(t, 32))
	b64 := base64.StdEncoding.EncodeToString(key)
	conf := testConf(t, b64)

	good := map[string]string{
		"wg genkey":          b64 + "\n",
		"no final newline":   b64,
		"surrounding blanks": "\n  " + b64 + "  \r\n\n",
		"with comment":       "# my key\n" + b64 + "\n",
		"configuration":      conf,
		"CRLF configuration": strings.ReplaceAll(conf, "\n", "\r\n"),
		"no spaces":          "[Interface]\nPrivateKey=" + b64 + "\n",
		"lower case name":    "[Interface]\nprivatekey = " + b64 + "\n",
		"tabs":               "[Interface]\n\tPrivateKey\t=\t" + b64 + "\n",
	}
	for name, in := range good {
		got, err := parseWGKey([]byte(in))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !bytes.Equal(got, key) {
			t.Errorf("%s: wrong key extracted", name)
		}
	}

	short := base64.StdEncoding.EncodeToString(key[:31])
	long := base64.StdEncoding.EncodeToString(append(append([]byte(nil), key...), 1))
	bad := map[string]string{
		"empty":                    "",
		"only comments":            "# nothing\n; here\n",
		"invalid base64":           strings.Replace(b64, b64[5:6], "!", 1) + "\n",
		"unpadded base64":          strings.TrimRight(b64, "=") + "\n",
		"31 bytes":                 short + "\n",
		"33 bytes":                 long + "\n",
		"two bare lines":           b64 + "\n" + b64 + "\n",
		"configuration, no key":    "[Interface]\nAddress = 192.0.2.2/32\n\n[Peer]\nPublicKey = " + b64 + "\n",
		"configuration, two keys":  conf + "PrivateKey = " + b64 + "\n",
		"configuration, empty key": "[Interface]\nPrivateKey =\n",
		"configuration, 31 bytes":  testConf(t, short),
		"only a public key":        "PublicKey = " + b64 + "\n",
		"only a preshared key":     "PresharedKey = " + b64 + "\n",
	}
	for name, in := range bad {
		got, err := parseWGKey([]byte(in))
		if err == nil {
			t.Errorf("%s: accepted (%d bytes)", name, len(got))
			continue
		}
		// An error must not repeat anything from the file.
		for _, secret := range []string{b64, short, long} {
			if strings.Contains(err.Error(), secret[:8]) || strings.Contains(err.Error(), secret[len(secret)-8:]) {
				t.Errorf("%s: the error quotes the file: %v", name, err)
			}
		}
	}
}

func TestPubkeyFlag(t *testing.T) {
	cases := []struct {
		args []string
		want string
		fail bool
	}{
		{[]string{"-wg-key", "k", "-print-pubkey"}, pubkeyPEM, false},
		{[]string{"-print-pubkey", "-wg-key", "k"}, pubkeyPEM, false},
		{[]string{"-wg-key", "k", "-print-pubkey=pem"}, pubkeyPEM, false},
		{[]string{"-wg-key", "k", "-print-pubkey=raw"}, pubkeyRaw, false},
		{[]string{"-wg-key", "k", "-print-pubkey=der"}, "", true},
		{[]string{"-print-pubkey"}, "", true},
		{[]string{"-key", "k", "-print-pubkey"}, "", true},
		{[]string{"-key", "k", "-wg-key", "k", "-print-pubkey"}, "", true},
		{[]string{"-cert", "c", "-key", "k", "-wg-key", "k", "-ca", "a"}, "", true},
		{[]string{"-cert", "c", "-ca", "a"}, "", true},
		{[]string{"-wg-key", "k", "-ca", "a"}, "", true},
		{[]string{"-cert", "c", "-wg-key", "k", "-ca", "a"}, pubkeyOff, false},
		{[]string{"-cert", "c", "-wg-key", "k", "-ca", "a", "-print-pubkey=false"}, pubkeyOff, false},
	}
	for _, c := range cases {
		var stderr bytes.Buffer
		o, err := parseFlags(c.args, &stderr)
		if (err != nil) != c.fail {
			t.Errorf("%v: err = %v", c.args, err)
			continue
		}
		if err == nil && o.printPub != c.want {
			t.Errorf("%v: printPub = %q, want %q", c.args, o.printPub, c.want)
		}
	}
}

// wgKeyFile writes content as a key file with the given mode.
func wgKeyFile(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wg.key")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// startAgentFor asks pqproton for the public key of keyFile, as a user would
// before requesting a certificate, and starts an agent that issues the
// certificate for it. It returns the agent and a complete command line.
func startAgentFor(t *testing.T, keyFile string) (*agent, []string) {
	t.Helper()
	r := runClient(t, "-wg-key", keyFile, "-print-pubkey")
	if r.code != 0 {
		t.Fatalf("-print-pubkey: exit status %d; stderr: %s", r.code, r.stderr)
	}
	pubFile := filepath.Join(t.TempDir(), "client-pub.pem")
	if err := os.WriteFile(pubFile, []byte(r.stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	a := startAgent(t, "ok", testServerName, "-client-pubkey", pubFile)
	return a, []string{
		"-agent", a.addr,
		"-cert", a.file("client-ext.pem"),
		"-wg-key", keyFile,
		"-ca", a.file("ca.pem"),
		"-server-name", testServerName,
		"-timeout", "5s",
	}
}

// checkDelivered asserts a successful run: the PSK on stdout is the one the
// agent received over the hybrid group.
func checkDelivered(t *testing.T, a *agent, r result) {
	t.Helper()
	if r.code != 0 {
		t.Fatalf("exit status %d; stderr: %s", r.code, r.stderr)
	}
	psk := strings.TrimSuffix(r.stdout, "\n")
	if raw, err := base64.StdEncoding.DecodeString(psk); err != nil || len(raw) != 32 {
		t.Fatalf("stdout is not base64 of 32 bytes: %q", r.stdout)
	}
	a.waitLog(t, "fakeagent: psk "+psk+"\n")
	if got := a.receivedPSKs(); len(got) == 0 || got[len(got)-1] != psk {
		t.Fatalf("the agent did not receive the printed PSK (%d received)", len(got))
	}
	if !strings.Contains(a.log.String(), "fakeagent: negotiated X25519MLKEM768\n") {
		t.Errorf("hybrid group not negotiated; agent log:\n%s", a.log.String())
	}
}

func TestExchangeWithWireGuardKey(t *testing.T) {
	key := randomBytes(t, 32) // as "wg genkey" would write, not derived from a seed
	key[0] &= 0xf8
	key[31] = key[31]&0x7f | 0x40
	b64 := base64.StdEncoding.EncodeToString(key)

	keyFile := wgKeyFile(t, b64+"\n", 0o600)
	a, args := startAgentFor(t, keyFile)

	r := runClient(t, args...)
	checkDelivered(t, a, r)
	if r.stderr != "" {
		t.Errorf("stderr is not empty on success: %q", r.stderr)
	}

	// A second handshake signs again, with another nonce, and is accepted too.
	r2 := runClient(t, args...)
	checkDelivered(t, a, r2)
	if r2.stdout == r.stdout {
		t.Fatal("the same PSK was sent twice")
	}
	if len(a.receivedPSKs()) != 2 {
		t.Fatalf("agent received %d PSKs, want 2", len(a.receivedPSKs()))
	}
}

func TestExchangeWithWireGuardConfiguration(t *testing.T) {
	key := scalarFromSeed(randomBytes(t, 32)) // as the portal derives it
	b64 := base64.StdEncoding.EncodeToString(key)
	for name, conf := range map[string]string{
		"LF":   testConf(t, b64),
		"CRLF": strings.ReplaceAll(testConf(t, b64), "\n", "\r\n"),
	} {
		t.Run(name, func(t *testing.T) {
			confFile := wgKeyFile(t, conf, 0o600)
			a, args := startAgentFor(t, confFile)
			r := runClient(t, args...)
			checkDelivered(t, a, r)
			if r.stderr != "" {
				t.Errorf("stderr is not empty on success: %q", r.stderr)
			}

			// The key alone and the whole configuration are the same identity.
			bare := runClient(t, "-wg-key", wgKeyFile(t, b64, 0o600), "-print-pubkey=raw")
			fromConf := runClient(t, "-wg-key", confFile, "-print-pubkey=raw")
			if bare.code != 0 || fromConf.code != 0 || bare.stdout != fromConf.stdout {
				t.Fatalf("public keys differ: %q and %q", bare.stdout, fromConf.stdout)
			}
		})
	}
}

func TestPrintPubkey(t *testing.T) {
	seed := randomBytes(t, 32)
	want := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	b64 := base64.StdEncoding.EncodeToString(scalarFromSeed(seed))
	keyFile := wgKeyFile(t, b64+"\n", 0o600)

	r := runClient(t, "-wg-key", keyFile, "-print-pubkey")
	if r.code != 0 || r.stderr != "" {
		t.Fatalf("exit status %d; stderr: %q", r.code, r.stderr)
	}
	if !strings.HasPrefix(r.stdout, "-----BEGIN PUBLIC KEY-----\n") || !strings.HasSuffix(r.stdout, "-----END PUBLIC KEY-----\n") {
		t.Fatalf("stdout is not a PEM public key: %q", r.stdout)
	}
	block, rest := pem.Decode([]byte(r.stdout))
	if block == nil || len(rest) != 0 {
		t.Fatalf("stdout is not exactly one PEM block: %q", r.stdout)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := parsed.(ed25519.PublicKey); !ok || !got.Equal(want) {
		t.Fatalf("printed key is %T and does not match the Ed25519 public key of the seed", parsed)
	}

	raw := runClient(t, "-wg-key", keyFile, "-print-pubkey=raw")
	if raw.code != 0 || raw.stderr != "" {
		t.Fatalf("raw: exit status %d; stderr: %q", raw.code, raw.stderr)
	}
	if raw.stdout != base64.StdEncoding.EncodeToString(want)+"\n" {
		t.Fatalf("raw: stdout %q is not the base64 public key", raw.stdout)
	}

	// Nothing is contacted: flags of the exchange are neither needed nor used,
	// and an unreachable agent does not matter.
	offline := runClient(t, "-print-pubkey=raw", "-wg-key", keyFile, "-agent", "192.0.2.1:9", "-timeout", "1ms")
	if offline.code != 0 || offline.stdout != raw.stdout {
		t.Fatalf("with exchange flags: exit %d, stdout %q, stderr %q", offline.code, offline.stdout, offline.stderr)
	}

	// The private key is never printed.
	for _, out := range []string{r.stdout, r.stderr, raw.stdout, raw.stderr} {
		if strings.Contains(out, b64) {
			t.Fatal("the private key was printed")
		}
	}
}

func TestWarnsAboutKeyFilePermissions(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString(scalarFromSeed(randomBytes(t, 32)))
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604} {
		t.Run(fmt.Sprintf("%04o", mode), func(t *testing.T) {
			keyFile := wgKeyFile(t, b64+"\n", mode)
			r := runClient(t, "-wg-key", keyFile, "-print-pubkey=raw")
			if r.code != 0 || len(r.stdout) != 45 {
				t.Fatalf("exit status %d, stdout %q", r.code, r.stdout)
			}
			if !strings.HasPrefix(r.stderr, "pqproton: warning: ") || !strings.Contains(r.stderr, "group or others") {
				t.Fatalf("no warning on stderr: %q", r.stderr)
			}
			mustNotLeak(t, r.stderr, b64)
		})
	}

	// The warning does not stop the exchange either.
	keyFile := wgKeyFile(t, b64+"\n", 0o644)
	a, args := startAgentFor(t, keyFile)
	r := runClient(t, args...)
	checkDelivered(t, a, r)
	if !strings.Contains(r.stderr, "pqproton: warning: ") {
		t.Fatalf("no warning on stderr: %q", r.stderr)
	}
}

func TestWireGuardKeyErrors(t *testing.T) {
	key := scalarFromSeed(randomBytes(t, 32))
	b64 := base64.StdEncoding.EncodeToString(key)
	short := base64.StdEncoding.EncodeToString(key[:31])
	goodFile := wgKeyFile(t, b64+"\n", 0o600)
	a, good := startAgentFor(t, goodFile)

	files := map[string]string{
		"empty file":                "",
		"file without a key":        "[Interface]\nAddress = 192.0.2.2/32\n",
		"invalid base64":            "!!" + b64[2:] + "\n",
		"31 bytes":                  short + "\n",
		"31 bytes in a conf":        testConf(t, short),
		"two PrivateKey lines":      testConf(t, b64) + "PrivateKey = " + b64 + "\n",
		"a PEM private key":         "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n",
		"oversized file":            strings.Repeat("# padding\n", maxKeyFile/10+1) + b64 + "\n",
		"key followed by garbage":   b64 + "\nextra\n",
		"key with trailing garbage": b64 + "AAAA\n",
	}
	for name, content := range files {
		t.Run(name, func(t *testing.T) {
			bad := wgKeyFile(t, content, 0o600)
			for _, r := range []result{
				runClient(t, "-wg-key", bad, "-print-pubkey"),
				runClient(t, "-wg-key", bad, "-print-pubkey=raw"),
				runClient(t, with(good, "-wg-key", bad)...),
			} {
				mustFail(t, r)
				mustNotLeak(t, r.stderr, b64)
				mustNotLeak(t, r.stderr, short)
			}
		})
	}

	missing := filepath.Join(t.TempDir(), "missing.key")
	pemKey := a.file("client.key")
	cases := map[string][]string{
		"missing file":                     with(good, "-wg-key", missing),
		"missing file, print":              {"-wg-key", missing, "-print-pubkey"},
		"-key and -wg-key":                 with(good, "-key", pemKey),
		"-key and -wg-key, print":          {"-key", pemKey, "-wg-key", goodFile, "-print-pubkey"},
		"-print-pubkey without -wg-key":    {"-print-pubkey"},
		"-print-pubkey with -key":          {"-key", pemKey, "-print-pubkey"},
		"-print-pubkey with a bad format":  {"-wg-key", goodFile, "-print-pubkey=der"},
		"-wg-key without -cert":            {"-wg-key", goodFile, "-ca", a.file("ca.pem"), "-agent", a.addr},
		"-wg-key given a PKCS#8 key":       with(good, "-wg-key", pemKey),
		"certificate of another key":       with(good, "-cert", a.file("client.pem")),
		"certificate file is the key file": with(good, "-cert", goodFile),
		"missing certificate":              with(good, "-cert", missing),
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			r := runClient(t, args...)
			mustFail(t, r)
			mustNotLeak(t, r.stderr, b64)
		})
	}

	r := runClient(t, with(good, "-cert", a.file("client.pem"))...)
	if !strings.Contains(r.stderr, "was not issued for the key in -wg-key") {
		t.Errorf("certificate of another key: stderr %q", r.stderr)
	}
	r = runClient(t, with(good, "-key", pemKey)...)
	if !strings.Contains(r.stderr, "mutually exclusive") {
		t.Errorf("-key and -wg-key: stderr %q", r.stderr)
	}

	if n := len(a.receivedPSKs()); n != 0 {
		t.Fatalf("%d PSKs were sent despite bad input", n)
	}
}

// TestWireGuardKeyWithUntrustedCertificate checks the signer on the
// refusal path too: the handshake signature is valid, the certificate is not
// trusted, and the client reports the failure without printing anything.
func TestWireGuardKeyWithUntrustedCertificate(t *testing.T) {
	keyFile := wgKeyFile(t, base64.StdEncoding.EncodeToString(scalarFromSeed(randomBytes(t, 32)))+"\n", 0o600)
	trusted, args := startAgentFor(t, keyFile)
	other := startAgent(t, "ok", testServerName)

	// The certificate was issued by the first agent's authority; the second
	// agent does not know it.
	r := runClient(t, with(with(args, "-agent", other.addr), "-ca", other.file("ca.pem"))...)
	mustFail(t, r)
	if len(other.receivedPSKs()) != 0 || len(trusted.receivedPSKs()) != 0 {
		t.Fatal("a PSK was sent with an untrusted certificate")
	}
}
