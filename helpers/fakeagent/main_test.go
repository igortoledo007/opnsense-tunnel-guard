// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Igor Toledo.

package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer lets the test read the server log while connections write it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func startServer(t *testing.T, mode string) (addr string, pki *testPKI, log *syncBuffer) {
	t.Helper()
	pki, err := newTestPKI("agent.test")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	log = &syncBuffer{}
	go serve(ln, pki, mode, &logger{w: log})
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), pki, log
}

func clientConfig(pki *testPKI, group tls.CurveID, withCert bool) *tls.Config {
	roots := x509.NewCertPool()
	roots.AddCert(pki.ca.cert)
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{group},
		RootCAs:          roots,
		ServerName:       "agent.test",
	}
	if withCert {
		cfg.Certificates = []tls.Certificate{{
			Certificate: [][]byte{pki.client.der},
			PrivateKey:  pki.client.key,
		}}
	}
	return cfg
}

// roundTrip sends raw bytes and returns what the server answers until it
// closes the connection or the deadline passes.
func roundTrip(t *testing.T, addr string, cfg *tls.Config, request string, lines int) ([]string, error) {
	t.Helper()
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		return nil, err
	}
	rd := bufio.NewReader(conn)
	var got []string
	for len(got) < lines {
		line, err := rd.ReadString('\n')
		if err != nil {
			return got, err
		}
		got = append(got, strings.TrimRight(line, "\r\n"))
	}
	return got, nil
}

func newPSK(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func hset(psk string) string {
	return "*4\r\n$4\r\nhset\r\n$16\r\nsession-settings\r\n$13\r\nwireguard_psk\r\n$44\r\n" + psk + "\r\n"
}

func TestAcceptsAndRecordsPSK(t *testing.T) {
	addr, pki, log := startServer(t, modeOK)
	psk := newPSK(t)
	got, err := roundTrip(t, addr, clientConfig(pki, tls.X25519MLKEM768, true), hset(psk), 1)
	if err != nil {
		t.Fatal(err)
	}
	if got[0] != ":1" {
		t.Fatalf("reply = %q, want :1", got[0])
	}
	if !strings.Contains(log.String(), "fakeagent: psk "+psk+"\n") {
		t.Fatalf("PSK not recorded; log:\n%s", log.String())
	}
	if !strings.Contains(log.String(), "fakeagent: groups 0x11ec\n") {
		t.Fatalf("offered groups not recorded; log:\n%s", log.String())
	}
}

func TestHelloReply(t *testing.T) {
	addr, pki, _ := startServer(t, modeOK)
	got, err := roundTrip(t, addr, clientConfig(pki, tls.X25519MLKEM768, true), "*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n", 1)
	if err != nil {
		t.Fatal(err)
	}
	if got[0] != "%3" {
		t.Fatalf("reply starts with %q, want a map", got[0])
	}
}

func TestRejectsMalformedPSK(t *testing.T) {
	addr, pki, log := startServer(t, modeOK)
	bad := strings.Repeat("A", 44) // 33 bytes once decoded
	got, err := roundTrip(t, addr, clientConfig(pki, tls.X25519MLKEM768, true), hset(bad), 1)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got[0], "-ERR") {
		t.Fatalf("reply = %q, want an error", got[0])
	}
	if strings.Contains(log.String(), "psk ") {
		t.Fatal("malformed PSK was recorded")
	}
}

func TestRefusalModes(t *testing.T) {
	for mode, want := range map[string]string{modeRefuse: "-ERR", modeRefuseEcho: "!", modeZero: ":0", modePush: ">2"} {
		t.Run(mode, func(t *testing.T) {
			addr, pki, _ := startServer(t, mode)
			got, err := roundTrip(t, addr, clientConfig(pki, tls.X25519MLKEM768, true), hset(newPSK(t)), 1)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(got[0], want) {
				t.Fatalf("reply = %q, want prefix %q", got[0], want)
			}
		})
	}
}

func TestRequiresClientCertificate(t *testing.T) {
	addr, pki, log := startServer(t, modeOK)
	// In TLS 1.3 the rejection may only surface on the first read.
	if _, err := roundTrip(t, addr, clientConfig(pki, tls.X25519MLKEM768, false), hset(newPSK(t)), 1); err == nil {
		t.Fatal("exchange without a client certificate succeeded")
	}
	if strings.Contains(log.String(), "psk ") {
		t.Fatal("PSK recorded without a client certificate")
	}
}

func TestRejectsClassicalGroup(t *testing.T) {
	addr, pki, _ := startServer(t, modeOK)
	if _, err := roundTrip(t, addr, clientConfig(pki, tls.X25519, true), hset(newPSK(t)), 1); err == nil {
		t.Fatal("handshake with a classical group succeeded")
	}
}

func TestClassicModeNegotiatesClassicalGroup(t *testing.T) {
	addr, pki, log := startServer(t, modeClassic)
	if _, err := roundTrip(t, addr, clientConfig(pki, tls.X25519, true), hset(newPSK(t)), 1); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "negotiated X25519\n") {
		t.Fatalf("log:\n%s", log.String())
	}
}

func TestWriteFiles(t *testing.T) {
	pki, err := newTestPKI("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(pki.server.cert.IPAddresses) != 1 {
		t.Fatal("IP name did not become an IP subject alternative name")
	}
	dir := filepath.Join(t.TempDir(), "pki")
	if err := pki.writeFiles(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(dir, "rogue-client.pem"), filepath.Join(dir, "rogue-client.key")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "client.key"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("client.key mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestIssueClientFor(t *testing.T) {
	pki, err := newTestPKI("agent.test")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := pki.issueClientFor(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("no certificate returned")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := cert.PublicKey.(ed25519.PublicKey); !ok || !got.Equal(pub) {
		t.Fatal("the certificate does not carry the requested public key")
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     pki.clientPool(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("the certificate does not chain to the test CA: %v", err)
	}

	for name, in := range map[string][]byte{
		"empty":       nil,
		"wrong block": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: spki}),
		"garbage":     pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("nope")}),
	} {
		if _, err := pki.issueClientFor(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestSourceLicenseHeader keeps every Go source of the module under the
// licence the repository declares.
func TestSourceLicenseHeader(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go sources found: %v", err)
	}
	const want = "// SPDX-License-Identifier: GPL-3.0-or-later"
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		first, _, _ := strings.Cut(string(data), "\n")
		if first != want {
			t.Errorf("%s: first line is %q, want %q", name, first, want)
		}
	}
}
