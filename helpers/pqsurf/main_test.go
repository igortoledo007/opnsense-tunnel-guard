// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Igor Toledo

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/igortoledo007/opnsense-tunnel-guard/helpers/pqsurf/internal/wire"
)

const testName = "xx-lab.prod.surfshark.com"

func setup(t *testing.T, name string) (*wire.Fake, *client, *[]byte) {
	t.Helper()
	srv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	cli, _ := ecdh.X25519().GenerateKey(rand.Reader)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	f, err := wire.NewFake(name, srv, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k})
	if err != nil {
		t.Fatal(err)
	}
	last := new([]byte)
	f.OnPSK = func(_, psk []byte) { *last = psk }
	s := httptest.NewUnstartedServer(f)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{f.TLS}, MinVersion: tls.VersionTLS13}
	s.StartTLS()
	t.Cleanup(s.Close)
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\n[Peer]\nPublicKey = %s\n",
		base64.StdEncoding.EncodeToString(cli.Bytes()), base64.StdEncoding.EncodeToString(srv.PublicKey().Bytes()))
	c, err := newClient([]byte(conf), f.RootPEM, s.Listener.Addr().String(), testName, "", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return f, c, last
}

func TestNegotiate(t *testing.T) {
	for _, name := range []string{testName, "*.prod.surfshark.com"} {
		_, c, last := setup(t, name)
		a, err := c.negotiate(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(a) != 32 || !bytes.Equal(a, *last) {
			t.Fatal("client and server disagree")
		}
		b, err := c.negotiate(context.Background())
		if err != nil || bytes.Equal(a, b) {
			t.Fatal("second key must be new", err)
		}
	}
}

func refuse(t *testing.T, f func(*wire.Fake, *client), want string) {
	t.Helper()
	s, c, _ := setup(t, testName)
	f(s, c)
	psk, err := c.negotiate(context.Background())
	if err == nil || psk != nil {
		t.Fatal("must be refused")
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("got %q, want %q", err, want)
	}
}

func TestRefusals(t *testing.T) {
	cases := map[string]struct {
		f    func(*wire.Fake, *client)
		want string
	}{
		"body changed": {func(s *wire.Fake, _ *client) {
			s.Tamper = func(_ http.Header, b []byte) []byte { b[len(b)-1] ^= 1; return b }
		}, "hash"},
		"signature changed": {func(s *wire.Fake, _ *client) {
			s.Tamper = func(h http.Header, b []byte) []byte {
				h.Set("PQS-Signature", base64.URLEncoding.EncodeToString(make([]byte, 4627)))
				return b
			}
		}, "ML-DSA-87"},
		"no signature": {func(s *wire.Fake, _ *client) {
			s.Tamper = func(h http.Header, b []byte) []byte { h.Del("PQS-Signature"); return b }
		}, "signature missing"},
		"other root": {func(_ *wire.Fake, c *client) {
			_, d, _ := setup(t, testName)
			c.root = d.root
		}, "ML-DSA-87"},
		"other host":    {func(_ *wire.Fake, c *client) { c.host = "yy-lab.prod.surfshark.com" }, "ML-DSA-87"},
		"expired":       {func(_ *wire.Fake, c *client) { c.now = func() time.Time { return time.Now().Add(9000 * time.Hour) } }, "HTTP 403"},
		"not confirmed": {func(s *wire.Fake, _ *client) { s.Deny = true }, "does not confirm"},
		"signed error":  {func(s *wire.Fake, _ *client) { s.Status = 500 }, "HTTP 500 (authenticated: true)"},
		"wrong mac":     {func(_ *wire.Fake, c *client) { c.macKey = make([]byte, 32) }, "HTTP 403"},
	}
	for n, tc := range cases {
		t.Run(n, func(t *testing.T) { refuse(t, tc.f, tc.want) })
	}
}

func TestReplay(t *testing.T) {
	var old []byte
	var hdr http.Header
	refuse(t, func(s *wire.Fake, c *client) {
		s.Tamper = func(h http.Header, b []byte) []byte { hdr, old = h.Clone(), b; return b }
		if _, err := c.negotiate(context.Background()); err != nil {
			t.Fatal(err)
		}
		s.Tamper = func(h http.Header, _ []byte) []byte {
			h.Set("PQS-Hash", hdr.Get("PQS-Hash"))
			h.Set("PQS-Signature", hdr.Get("PQS-Signature"))
			return old
		}
	}, "hash")
}

func TestExpiredChain(t *testing.T) {
	_, c, _ := setup(t, testName)
	resp := &http.Response{TLS: &tls.ConnectionState{}, Header: http.Header{}}
	if c.verify(resp, nil, nil) == nil {
		t.Fatal("empty response accepted")
	}
}

func TestFrames(t *testing.T) {
	f := wire.Seal(2, []byte("abc"))
	for i := range f {
		g := append([]byte(nil), f...)
		g[i] ^= 1
		if _, err := wire.Open(2, g); err == nil {
			t.Fatalf("byte %d changed and accepted", i)
		}
	}
	for _, b := range [][]byte{nil, {0}, {0, 1, 1}, {0, 4, 1, 0, 9, 1}, wire.PackFields(wire.Field{Type: 9, Value: []byte{1}}),
		wire.PackFields(wire.Field{Type: 1, Value: []byte{1}}), wire.PackFields(wire.Field{Type: 1, Value: []byte{1}}, wire.Field{Type: 1, Value: []byte{1}})} {
		if _, err := wire.UnpackFields(b, 1, 4); err == nil {
			t.Fatalf("%v accepted", b)
		}
	}
}
