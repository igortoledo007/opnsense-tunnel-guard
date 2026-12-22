// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Igor Toledo

// pqsurf negotiates a post-quantum pre-shared key with a Surfshark WireGuard
// server and prints it. It never touches the WireGuard interface.
//
// The exchange is HTTPS to the server's public address, outside the tunnel.
// Trust comes only from the ML-DSA-87 signature on each response, verified
// against the root given with -root; the classical TLS certificate proves nothing.
//
// Unofficial, not affiliated with Surfshark. NO WARRANTY.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/igortoledo007/opnsense-tunnel-guard/helpers/pqsurf/internal/wire"

	"github.com/cloudflare/circl/kem/kyber/kyber768"
)

const maxBody = 64 << 10

type client struct {
	http   *http.Client
	base   string
	host   string
	root   *x509.Certificate
	public []byte
	macKey []byte
	now    func() time.Time
}

func (c *client) post(ctx context.Context, path string, body []byte) ([]byte, error) {
	nonce := make([]byte, 32)
	rand.Read(nonce)
	stamp := binary.BigEndian.AppendUint64(nil, uint64(c.now().Unix()))
	mac := hmac.New(sha256.New, c.macKey)
	mac.Write(stamp)
	mac.Write(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Client-PubKey", base64.StdEncoding.EncodeToString(c.public))
	req.Header.Set("X-Request-Sig", base64.StdEncoding.EncodeToString(mac.Sum(stamp)))
	req.Header.Set("PQS-Hash", base64.URLEncoding.EncodeToString(nonce))
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBody {
		return nil, errors.New("response too large")
	}
	// The status line is not signed: verify first, then refuse anything but 200.
	verr := c.verify(resp, nonce, data)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server answered HTTP %d (authenticated: %t)", resp.StatusCode, verr == nil)
	}
	return data, verr
}

// verify authenticates a response: a pure ML-DSA-87 chain up to our root, for
// this host, and its signature over SHA-256(nonce || body).
func (c *client) verify(resp *http.Response, nonce, body []byte) error {
	if resp.TLS == nil {
		return errors.New("no TLS state")
	}
	sum := sha256.Sum256(append(append([]byte(nil), nonce...), body...))
	hash, err := base64.URLEncoding.DecodeString(resp.Header.Get("PQS-Hash"))
	if err != nil || !hmac.Equal(hash, sum[:]) {
		return errors.New("response hash missing or wrong")
	}
	sig, err := base64.URLEncoding.DecodeString(resp.Header.Get("PQS-Signature"))
	if err != nil || len(sig) == 0 {
		return errors.New("response signature missing")
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(c.root)
	var leaves []*x509.Certificate
	for _, cert := range resp.TLS.PeerCertificates {
		if !isMLDSA87(cert) {
			continue
		}
		if cert.IsCA {
			inter.AddCert(cert)
		} else if nameMatches(cert.Subject.CommonName, c.host) {
			leaves = append(leaves, cert)
		}
	}
	for _, leaf := range leaves {
		chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter,
			CurrentTime: c.now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		if err != nil || !anyPure(chains) {
			continue
		}
		if mldsa.Verify(leaf.PublicKey.(*mldsa.PublicKey), sum[:], sig, nil) == nil {
			return nil
		}
	}
	return errors.New("ML-DSA-87 authentication of the server failed")
}

func isMLDSA87(cert *x509.Certificate) bool {
	k, ok := cert.PublicKey.(*mldsa.PublicKey)
	return ok && k.Parameters() == mldsa.MLDSA87() && cert.SignatureAlgorithm == x509.MLDSA87
}

func anyPure(chains [][]*x509.Certificate) bool {
	for _, chain := range chains {
		pure := true
		for _, cert := range chain {
			pure = pure && isMLDSA87(cert)
		}
		if pure {
			return true
		}
	}
	return false
}

func nameMatches(cn, host string) bool {
	if cn == host {
		return true
	}
	_, parent, ok := strings.Cut(host, ".")
	return ok && strings.Contains(parent, ".") && cn == "*."+parent
}

// negotiate runs the exchange and returns a PSK the server has confirmed.
func (c *client) negotiate(ctx context.Context) ([]byte, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	kemPub, kemPriv, err := kyber768.GenerateKeyPair(rand.Reader)
	if err != nil {
		return nil, err
	}
	kemBytes, err := kemPub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	reply, err := c.post(ctx, "/handshake", wire.Seal(wire.Handshake, wire.PackFields(
		wire.Field{Type: wire.FieldECDH, Value: wire.Algo(eph.PublicKey().Bytes())},
		wire.Field{Type: wire.FieldKEM, Value: wire.Algo(kemBytes)},
		wire.Field{Type: wire.FieldClient, Value: c.public})))
	if err != nil {
		return nil, fmt.Errorf("handshake: %w", err)
	}
	payload, err := wire.Open(wire.HandshakeReply, reply)
	if err != nil {
		return nil, fmt.Errorf("handshake: %w", err)
	}
	fields, err := wire.UnpackFields(payload, wire.FieldECDH, wire.FieldCiphertext)
	if err != nil {
		return nil, fmt.Errorf("handshake: %w", err)
	}
	peerBytes, err := wire.StripAlgo(fields[wire.FieldECDH], 32)
	if err != nil {
		return nil, fmt.Errorf("handshake: %w", err)
	}
	if len(fields[wire.FieldCiphertext]) != kyber768.CiphertextSize {
		return nil, errors.New("handshake: unexpected ciphertext size")
	}
	peer, err := ecdh.X25519().NewPublicKey(peerBytes)
	if err != nil {
		return nil, err
	}
	dh, err := eph.ECDH(peer)
	if err != nil {
		return nil, err
	}
	shared := make([]byte, kyber768.SharedKeySize)
	kemPriv.DecapsulateTo(shared, fields[wire.FieldCiphertext])
	psk := wire.PSK(dh, shared)
	clear(dh)
	clear(shared)

	reply, err = c.post(ctx, "/check", wire.Seal(wire.Check, wire.CheckPayload(psk, c.public)))
	if err != nil {
		return nil, fmt.Errorf("check: %w", err)
	}
	payload, err = wire.Open(wire.CheckReply, reply)
	if err != nil {
		return nil, fmt.Errorf("check: %w", err)
	}
	if len(payload) != 1 || payload[0] != 1 {
		return nil, errors.New("check: the server does not confirm the key")
	}
	return psk, nil
}

// confKey reads one key of a section of a wg configuration file.
func confKey(r io.Reader, section, name string) ([]byte, error) {
	in := false
	s := bufio.NewScanner(r)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if strings.HasPrefix(line, "[") {
			in = strings.EqualFold(line, "["+section+"]")
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if in && ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return key32(strings.TrimSpace(v))
		}
	}
	return nil, fmt.Errorf("no %s in the configuration", name)
}

func key32(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, errors.New("invalid WireGuard key")
	}
	return b, nil
}

func newClient(conf []byte, rootPEM []byte, server, host, bind string, timeout time.Duration) (*client, error) {
	privBytes, err := confKey(bytes.NewReader(conf), "Interface", "PrivateKey")
	if err != nil {
		return nil, err
	}
	pubBytes, err := confKey(bytes.NewReader(conf), "Peer", "PublicKey")
	if err != nil {
		return nil, err
	}
	priv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(pubBytes)
	if err != nil {
		return nil, err
	}
	mac, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(rootPEM)
	if block == nil {
		return nil, errors.New("no certificate in the root file")
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	if !isMLDSA87(root) {
		return nil, errors.New("the root certificate is not ML-DSA-87")
	}
	dialer := &net.Dialer{Timeout: timeout}
	if bind != "" {
		ip := net.ParseIP(bind)
		if ip == nil {
			return nil, errors.New("invalid -bind address")
		}
		dialer.LocalAddr = &net.TCPAddr{IP: ip}
	}
	return &client{
		http: &http.Client{Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") },
			Transport: &http.Transport{DialContext: dialer.DialContext, TLSClientConfig: &tls.Config{ // NOSONAR: see verify
				ServerName: host, MinVersion: tls.VersionTLS13,
				InsecureSkipVerify: true, // authentication is client.verify, on every response
			}}},
		base: "https://" + server, host: host, root: root,
		public: priv.PublicKey().Bytes(), macKey: mac, now: time.Now,
	}, nil
}

func main() {
	confPath := flag.String("wg-conf", "", "WireGuard configuration `file` with the registered key and one peer")
	server := flag.String("server", "", "`ip:port` of the server's key exchange service")
	host := flag.String("server-name", "", "host `name` of the server")
	rootPath := flag.String("root", "", "PEM `file` with the ML-DSA-87 root certificate")
	bind := flag.String("bind", "", "source `address`, optional")
	timeout := flag.Duration("timeout", 10*time.Second, "limit for each request")
	flag.Parse()
	psk, err := func() ([]byte, error) {
		if *confPath == "" || *server == "" || *host == "" || *rootPath == "" {
			return nil, errors.New("-wg-conf, -server, -server-name and -root are required")
		}
		conf, err := os.ReadFile(*confPath)
		if err != nil {
			return nil, err
		}
		root, err := os.ReadFile(*rootPath)
		if err != nil {
			return nil, err
		}
		c, err := newClient(conf, root, *server, *host, *bind, *timeout)
		if err != nil {
			return nil, err
		}
		return c.negotiate(context.Background())
	}()
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqsurf:", err)
		os.Exit(1)
	}
	fmt.Println(base64.StdEncoding.EncodeToString(psk))
}
