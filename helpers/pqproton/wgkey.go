// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Igor Toledo.

package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"

	"filippo.io/edwards25519"
)

// A WireGuard configuration downloaded from the Proton VPN portal carries no
// Ed25519 key, yet it is enough to authenticate to the local agent. The portal
// generates an Ed25519 key pair, registers its public key, and writes to the
// configuration, as the WireGuard private key, the first half of
// SHA-512(seed) after clamping. That value is exactly the secret scalar "a"
// Ed25519 signs with (RFC 8032, section 5.1.5), and the Ed25519 public key is
// A = a*B. The seed itself is discarded, and with it the second half of the
// hash, which standard Ed25519 only uses to derive the per-signature nonce.
//
// wgSigner therefore signs with "a" directly and picks the nonce itself. The
// signatures are ordinary Ed25519 signatures: any verifier accepts them.

const (
	wgKeyLen = 32

	// maxKeyFile bounds what is read from -wg-key; a configuration file is
	// a few hundred bytes.
	maxKeyFile = 64 << 10
)

// wgSigner is a crypto.Signer backed by an Ed25519 secret scalar instead of
// an Ed25519 seed.
type wgSigner struct {
	a   *edwards25519.Scalar // secret scalar, reduced modulo the group order
	pub ed25519.PublicKey    // A = a*B
}

// newWGSigner builds a signer from the 32 bytes of a WireGuard private key.
//
// The key is clamped as X25519 and Ed25519 do (the three low bits and the top
// bit cleared, bit 254 set) before it is used. Keys written by the portal or
// by "wg genkey" are already clamped, so for them this changes nothing. A key
// that is not clamped is accepted and clamped here: WireGuard itself clamps on
// every use, so the clamped value is the one that defines the tunnel's
// identity, and the X25519 public key is the same either way.
//
// The caller keeps ownership of key and should wipe it afterwards.
func newWGSigner(key []byte) (*wgSigner, error) {
	if len(key) != wgKeyLen {
		return nil, fmt.Errorf("a WireGuard private key has %d bytes, this one has %d", wgKeyLen, len(key))
	}
	a, err := edwards25519.NewScalar().SetBytesWithClamping(key)
	if err != nil {
		return nil, errors.New("invalid WireGuard private key")
	}
	if a.Equal(edwards25519.NewScalar()) == 1 {
		// Unreachable for a random key; refuses the identity element as a
		// public key in any case.
		return nil, errors.New("invalid WireGuard private key")
	}
	pub := new(edwards25519.Point).ScalarBaseMult(a).Bytes()
	return &wgSigner{a: a, pub: ed25519.PublicKey(pub)}, nil
}

// Public returns the Ed25519 public key, as an ed25519.PublicKey.
func (s *wgSigner) Public() crypto.PublicKey {
	return s.pub
}

// Sign returns a standard 64-byte Ed25519 signature of message:
//
//	R = r*B
//	S = r + SHA-512(R || A || message)*a  mod L
//
// The nonce r is hedged: r = SHA-512(z || a || message) mod L, where z is 32
// fresh bytes from the operating system. Mixing in the secret scalar and the
// message keeps r unpredictable and bound to the message even if the random
// source were weak; the fresh bytes make every signature different. A nonce
// is never reused and never depends on the message alone.
//
// Only pure Ed25519 is supported (no pre-hashing, no context), which is what
// TLS 1.3 uses. The random source argument is ignored: crypto/rand is read
// directly.
func (s *wgSigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != crypto.Hash(0) {
		return nil, errors.New("wgSigner: only pure Ed25519 is supported, the message must not be pre-hashed")
	}
	if o, ok := opts.(*ed25519.Options); ok && o != nil && o.Context != "" {
		return nil, errors.New("wgSigner: Ed25519 contexts are not supported")
	}

	var z [32]byte
	if _, err := rand.Read(z[:]); err != nil {
		return nil, fmt.Errorf("wgSigner: reading random bytes: %w", err)
	}
	aBytes := s.a.Bytes()
	var digest [sha512.Size]byte

	h := sha512.New()
	h.Write(z[:])
	h.Write(aBytes)
	h.Write(message)
	h.Sum(digest[:0])
	r, err := edwards25519.NewScalar().SetUniformBytes(digest[:])
	wipe(z[:])
	wipe(aBytes)
	wipe(digest[:])
	if err != nil {
		return nil, errors.New("wgSigner: deriving the nonce failed")
	}
	bigR := new(edwards25519.Point).ScalarBaseMult(r).Bytes()

	h.Reset()
	h.Write(bigR)
	h.Write(s.pub)
	h.Write(message)
	h.Sum(digest[:0])
	k, err := edwards25519.NewScalar().SetUniformBytes(digest[:])
	if err != nil {
		return nil, errors.New("wgSigner: hashing the message failed")
	}
	bigS := edwards25519.NewScalar().MultiplyAdd(k, s.a, r)
	r.Set(edwards25519.NewScalar())

	sig := make([]byte, 0, ed25519.SignatureSize)
	sig = append(sig, bigR...)
	sig = append(sig, bigS.Bytes()...)

	// A signature that does not verify must never leave the process: with a
	// faulty computation it could reveal the scalar.
	if !ed25519.Verify(s.pub, message, sig) {
		return nil, errors.New("wgSigner: internal error, the signature does not verify")
	}
	return sig, nil
}

// wipe overwrites b with zeros. It is best effort: the Go runtime may have
// copied the data elsewhere.
func wipe(b []byte) {
	clear(b)
}

// parseWGKey extracts the WireGuard private key from the content of a key
// file. Two layouts are accepted:
//
//   - the output of "wg genkey": the base64 key alone on one line;
//   - a whole WireGuard configuration: the value of its "PrivateKey =" line.
//
// Blank lines and comment lines (# or ;) are ignored. The returned slice
// holds the 32 raw bytes; the caller wipes it. Errors never quote the file.
func parseWGKey(data []byte) ([]byte, error) {
	var fromConf, bare []byte
	confLines, bareLines := 0, 0
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' || line[0] == ';' {
			continue
		}
		// Cut at the first '=' only: base64 padding is made of '=' too.
		if name, value, found := bytes.Cut(line, []byte{'='}); found &&
			bytes.EqualFold(bytes.TrimSpace(name), []byte("PrivateKey")) {
			fromConf = bytes.TrimSpace(value)
			confLines++
			continue
		}
		bare = line
		bareLines++
	}

	var encoded []byte
	switch {
	case confLines > 1:
		return nil, errors.New("more than one PrivateKey line found")
	case confLines == 1:
		encoded = fromConf
	case bareLines == 1:
		encoded = bare
	default:
		return nil, errors.New("no WireGuard private key found (expected one base64 line or a PrivateKey = line)")
	}
	if len(encoded) == 0 {
		return nil, errors.New("the PrivateKey line is empty")
	}

	buf := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	n, err := base64.StdEncoding.Strict().Decode(buf, encoded)
	if err != nil {
		wipe(buf)
		return nil, errors.New("the WireGuard private key is not valid base64")
	}
	if n != wgKeyLen {
		wipe(buf)
		return nil, fmt.Errorf("a WireGuard private key has %d bytes, this one has %d", wgKeyLen, n)
	}
	return buf[:n], nil
}

// loadWGSigner reads a -wg-key file and returns its signer. A file that
// group or others can read is reported on warn, without failing.
func loadWGSigner(path string, warn io.Writer) (*wgSigner, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("reading -wg-key: %w", err)
	}
	defer f.Close()

	if info, err := f.Stat(); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(warn, "pqproton: warning: %s is accessible by group or others (mode %04o); chmod 600 is recommended\n",
			path, info.Mode().Perm())
	}

	data, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	defer wipe(data)
	if err != nil {
		return nil, fmt.Errorf("reading -wg-key: %w", err)
	}
	if len(data) > maxKeyFile {
		return nil, fmt.Errorf("-wg-key: %s is larger than %d bytes", path, maxKeyFile)
	}

	key, err := parseWGKey(data)
	if err != nil {
		return nil, fmt.Errorf("-wg-key: %s: %w", path, err)
	}
	defer wipe(key)
	signer, err := newWGSigner(key)
	if err != nil {
		return nil, fmt.Errorf("-wg-key: %s: %w", path, err)
	}
	return signer, nil
}

// loadWGKeyPair pairs the certificate chain in certFile with the signer of a
// WireGuard key. It fails if the certificate was issued for another key:
// in TLS 1.3 the server would otherwise reject the client late and obscurely.
func loadWGKeyPair(certFile string, signer *wgSigner) (tls.Certificate, error) {
	var pair tls.Certificate
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return pair, fmt.Errorf("reading -cert: %w", err)
	}
	for {
		var block *pem.Block
		block, certPEM = pem.Decode(certPEM)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			pair.Certificate = append(pair.Certificate, block.Bytes)
		}
	}
	if len(pair.Certificate) == 0 {
		return pair, fmt.Errorf("no certificate found in %s", certFile)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return pair, fmt.Errorf("parsing the client certificate: %w", err)
	}
	certKey, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok {
		return pair, errors.New("the client certificate does not hold an Ed25519 key")
	}
	if !certKey.Equal(signer.pub) {
		return pair, errors.New("the client certificate was not issued for the key in -wg-key")
	}
	pair.Leaf = leaf
	pair.PrivateKey = signer
	return pair, nil
}

// printPublicKey writes the Ed25519 public key of signer: as a PEM
// SubjectPublicKeyInfo block, or, with format "raw", as the base64 of its 32
// bytes on one line.
func printPublicKey(w io.Writer, signer *wgSigner, format string) error {
	if format == pubkeyRaw {
		_, err := fmt.Fprintln(w, base64.StdEncoding.EncodeToString(signer.pub))
		return err
	}
	der, err := x509.MarshalPKIXPublicKey(signer.pub)
	if err != nil {
		return err
	}
	return pem.Encode(w, &pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// Values of -print-pubkey.
const (
	pubkeyOff = ""
	pubkeyPEM = "pem"
	pubkeyRaw = "raw"
)

// pubkeyFlag is the -print-pubkey flag: a boolean flag that also takes
// "=pem" (the default) or "=raw".
type pubkeyFlag string

func (f *pubkeyFlag) String() string { return string(*f) }

func (f *pubkeyFlag) IsBoolFlag() bool { return true }

func (f *pubkeyFlag) Set(v string) error {
	switch v {
	case "true", pubkeyPEM:
		*f = pubkeyPEM
	case pubkeyRaw:
		*f = pubkeyRaw
	case "false":
		*f = pubkeyOff
	default:
		return errors.New("must be pem or raw")
	}
	return nil
}
