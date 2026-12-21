// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Igor Toledo.

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// The end-to-end tests run the real pqproton binary against the fakeagent
// binary from the sibling module, so that exit status and stdout are checked
// exactly as a caller sees them. Both are built once, in TestMain.
var (
	clientBin string
	agentBin  string
)

const testServerName = "agent.test"

func TestMain(m *testing.M) {
	os.Exit(testMain(m))
}

func testMain(m *testing.M) int {
	dir, err := os.MkdirTemp("", "pqproton-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(dir)

	clientBin = filepath.Join(dir, "pqproton")
	agentBin = filepath.Join(dir, "fakeagent")
	builds := [][]string{
		{"build", "-buildvcs=false", "-o", clientBin, "."},
		{"-C", filepath.Join("..", "fakeagent"), "build", "-buildvcs=false", "-o", agentBin, "."},
	}
	for _, args := range builds {
		cmd := exec.Command("go", args...)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "go %s: %v\n%s", strings.Join(args, " "), err, out)
			return 1
		}
	}
	return m.Run()
}

// syncBuffer collects the output of a running process.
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

// agent is a running fakeagent process.
type agent struct {
	addr string
	dir  string // CA and client files written by the agent
	log  *syncBuffer
}

func (a *agent) file(name string) string { return filepath.Join(a.dir, name) }

var pskLine = regexp.MustCompile(`(?m)^fakeagent: psk (\S+)$`)

// receivedPSKs returns every PSK the agent has logged so far.
func (a *agent) receivedPSKs() []string {
	var out []string
	for _, m := range pskLine.FindAllStringSubmatch(a.log.String(), -1) {
		out = append(out, m[1])
	}
	return out
}

// waitLog waits until the agent log contains want.
func (a *agent) waitLog(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(a.log.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("agent log never contained %q; log:\n%s", want, a.log.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func startAgent(t *testing.T, mode, certName string, extra ...string) *agent {
	t.Helper()
	a := &agent{dir: filepath.Join(t.TempDir(), "pki"), log: &syncBuffer{}}
	args := append([]string{"-mode", mode, "-cert-name", certName, "-out", a.dir}, extra...)
	cmd := exec.Command(agentBin, args...)
	cmd.Stderr = a.log
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	ready := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		ready <- line
	}()
	select {
	case line := <-ready:
		addr, ok := strings.CutPrefix(strings.TrimSpace(line), "listening ")
		if !ok {
			t.Fatalf("agent did not start: %q; log:\n%s", line, a.log.String())
		}
		a.addr = addr
	case <-time.After(10 * time.Second):
		t.Fatal("agent did not report its address")
	}
	return a
}

type result struct {
	stdout  string
	stderr  string
	code    int
	elapsed time.Duration
}

func runClient(t *testing.T, args ...string) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd := exec.Command(clientBin, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	err := cmd.Run()
	r := result{stdout: stdout.String(), stderr: stderr.String(), elapsed: time.Since(start)}
	if err != nil {
		exit, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("running pqproton: %v", err)
		}
		r.code = exit.ExitCode()
	}
	return r
}

// goodArgs is a complete, valid command line for the given agent.
func goodArgs(a *agent) []string {
	return []string{
		"-agent", a.addr,
		"-cert", a.file("client.pem"),
		"-key", a.file("client.key"),
		"-ca", a.file("ca.pem"),
		"-server-name", testServerName,
		"-timeout", "5s",
	}
}

// with returns args with the value of one flag replaced.
func with(args []string, flagName, value string) []string {
	out := append([]string(nil), args...)
	for i := 0; i+1 < len(out); i += 2 {
		if out[i] == flagName {
			out[i+1] = value
			return out
		}
	}
	return append(out, flagName, value)
}

// mustFail asserts the contract of every failure: non-zero exit status, an
// explanation on stderr and not a single byte on stdout.
func mustFail(t *testing.T, r result) {
	t.Helper()
	if r.code == 0 {
		t.Errorf("exit status 0, want failure")
	}
	if r.stdout != "" {
		t.Errorf("stdout is not empty on failure (%d bytes)", len(r.stdout))
	}
	if !strings.HasPrefix(r.stderr, "pqproton: ") && !strings.Contains(r.stderr, "usage: pqproton") {
		t.Errorf("stderr has no explanation: %q", r.stderr)
	}
}

// mustNotLeak asserts that no fragment of psk reached the client's stderr.
func mustNotLeak(t *testing.T, stderr, psk string) {
	t.Helper()
	for i := 0; i+8 <= len(psk); i++ {
		if strings.Contains(stderr, psk[i:i+8]) {
			t.Fatalf("stderr contains part of the PSK")
		}
	}
}

func TestExchangeDeliversPSK(t *testing.T) {
	a := startAgent(t, "ok", testServerName)
	r := runClient(t, goodArgs(a)...)
	if r.code != 0 {
		t.Fatalf("exit status %d; stderr: %s", r.code, r.stderr)
	}
	if r.stderr != "" {
		t.Errorf("stderr is not empty on success: %q", r.stderr)
	}
	if !strings.HasSuffix(r.stdout, "\n") || strings.Count(r.stdout, "\n") != 1 {
		t.Fatalf("stdout is not exactly one line: %q", r.stdout)
	}
	psk := strings.TrimSuffix(r.stdout, "\n")
	raw, err := base64.StdEncoding.DecodeString(psk)
	if err != nil || len(raw) != 32 {
		t.Fatalf("stdout is not base64 of 32 bytes (len %d, err %v)", len(raw), err)
	}
	if bytes.Equal(raw, make([]byte, 32)) {
		t.Fatal("PSK is all zeros")
	}

	a.waitLog(t, "fakeagent: psk ")
	got := a.receivedPSKs()
	if len(got) != 1 || got[0] != psk {
		t.Fatalf("agent received %d PSKs and the printed one does not match", len(got))
	}

	// The client must have offered the hybrid group (0x11ec) and nothing else.
	if !strings.Contains(a.log.String(), "fakeagent: groups 0x11ec\n") {
		t.Errorf("unexpected groups offered; agent log:\n%s", a.log.String())
	}
	if !strings.Contains(a.log.String(), "fakeagent: negotiated X25519MLKEM768\n") {
		t.Errorf("hybrid group not negotiated; agent log:\n%s", a.log.String())
	}

	// Every run sends a new key.
	r2 := runClient(t, goodArgs(a)...)
	if r2.code != 0 || r2.stdout == r.stdout {
		t.Fatalf("second run: exit %d, same PSK: %v", r2.code, r2.stdout == r.stdout)
	}
}

func TestBindSourceAddress(t *testing.T) {
	a := startAgent(t, "ok", testServerName)
	r := runClient(t, with(goodArgs(a), "-bind", "127.0.0.1")...)
	if r.code != 0 || r.stdout == "" {
		t.Fatalf("exit %d; stderr: %s", r.code, r.stderr)
	}
	// 192.0.2.1 (TEST-NET-1) is not an address of this host.
	mustFail(t, runClient(t, with(goodArgs(a), "-bind", "192.0.2.1")...))
}

func TestAcceptsZeroChangedFields(t *testing.T) {
	a := startAgent(t, "zero", testServerName)
	r := runClient(t, goodArgs(a)...)
	if r.code != 0 || strings.TrimSpace(r.stdout) == "" {
		t.Fatalf("exit %d, stdout %d bytes; stderr: %s", r.code, len(r.stdout), r.stderr)
	}
	// 0 is what HSET answers when the field already existed, which is every
	// renewal: it is not worth a line on stderr.
	if r.stderr != "" {
		t.Errorf("stderr is not empty for a reply of 0: %q", r.stderr)
	}
}

func TestAckNote(t *testing.T) {
	for _, n := range []int64{0, 1} {
		if got := ackNote(n); got != "" {
			t.Errorf("ackNote(%d) = %q, want no note", n, got)
		}
	}
	for n, want := range map[int64]string{
		2:  "agent reported 2 changed fields",
		-1: "agent reported -1 changed fields",
		7:  "agent reported 7 changed fields",
	} {
		if got := ackNote(n); !strings.HasPrefix(got, want) {
			t.Errorf("ackNote(%d) = %q, want it to start with %q", n, got, want)
		}
	}
}

func TestSkipsOutOfBandFrames(t *testing.T) {
	a := startAgent(t, "push", testServerName)
	r := runClient(t, goodArgs(a)...)
	if r.code != 0 || strings.TrimSpace(r.stdout) == "" {
		t.Fatalf("exit %d; stderr: %s", r.code, r.stderr)
	}
}

func TestFailsWithUntrustedClientCertificate(t *testing.T) {
	a := startAgent(t, "ok", testServerName)
	args := with(with(goodArgs(a), "-cert", a.file("rogue-client.pem")), "-key", a.file("rogue-client.key"))
	mustFail(t, runClient(t, args...))
	a.waitLog(t, "handshake failed")
	if len(a.receivedPSKs()) != 0 {
		t.Fatal("agent received a PSK from an untrusted client")
	}
}

// The command line refuses to run without -cert and -key, so the rejection by
// the server is exercised by calling exchange with a certificate-less config.
func TestFailsWithoutClientCertificate(t *testing.T) {
	a := startAgent(t, "ok", testServerName)

	for _, drop := range []string{"-cert", "-key"} {
		var args []string
		for i, g := 0, goodArgs(a); i < len(g); i += 2 {
			if g[i] != drop {
				args = append(args, g[i], g[i+1])
			}
		}
		r := runClient(t, args...)
		mustFail(t, r)
		if r.code != exitUsage {
			t.Errorf("without %s: exit %d, want %d", drop, r.code, exitUsage)
		}
	}

	cfg, err := buildTLSConfig(options{
		cert: a.file("client.pem"), key: a.file("client.key"), ca: a.file("ca.pem"), serverName: testServerName,
	}, os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Certificates = nil
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := exchange(ctx, a.addr, "", cfg, base64.StdEncoding.EncodeToString(make([]byte, 32))); err == nil {
		t.Fatal("exchange without a client certificate succeeded")
	}
	a.waitLog(t, "handshake failed")
	if len(a.receivedPSKs()) != 0 {
		t.Fatal("agent received a PSK without a client certificate")
	}
}

func TestFailsWhenServerOnlyOffersClassicalGroup(t *testing.T) {
	a := startAgent(t, "classic", testServerName)
	r := runClient(t, goodArgs(a)...)
	mustFail(t, r)
	if !strings.Contains(r.stderr, "TLS handshake") {
		t.Errorf("failure is not a handshake failure: %q", r.stderr)
	}
	a.waitLog(t, "handshake failed")
	// Even then only the hybrid group was offered.
	if !strings.Contains(a.log.String(), "fakeagent: groups 0x11ec\n") {
		t.Errorf("unexpected groups offered; agent log:\n%s", a.log.String())
	}
	if len(a.receivedPSKs()) != 0 {
		t.Fatal("agent received a PSK over a classical key exchange")
	}
}

func TestCheckState(t *testing.T) {
	cases := []struct {
		name string
		cs   tls.ConnectionState
		ok   bool
	}{
		{"hybrid on TLS 1.3", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}, true},
		{"classical X25519", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519}, false},
		{"classical P-256", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.CurveP256}, false},
		{"group unknown", tls.ConnectionState{Version: tls.VersionTLS13}, false},
		{"TLS 1.2", tls.ConnectionState{Version: tls.VersionTLS12, CurveID: tls.X25519MLKEM768}, false},
	}
	for _, c := range cases {
		if err := checkState(c.cs); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok = %v", c.name, err, c.ok)
		}
	}
}

func TestTLSConfigIsRestricted(t *testing.T) {
	a := startAgent(t, "ok", testServerName)
	cfg, err := buildTLSConfig(options{
		cert: a.file("client.pem"), key: a.file("client.key"), ca: a.file("ca.pem"), serverName: testServerName,
	}, os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 {
		t.Error("TLS version is not pinned to 1.3")
	}
	if len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Errorf("CurvePreferences = %v", cfg.CurvePreferences)
	}
	if cfg.InsecureSkipVerify || cfg.RootCAs == nil || cfg.ServerName != testServerName {
		t.Error("server verification is not fully enabled")
	}
}

func TestTimesOutWithSilentServer(t *testing.T) {
	a := startAgent(t, "silent", testServerName)
	r := runClient(t, with(goodArgs(a), "-timeout", "700ms")...)
	mustFail(t, r)
	if r.elapsed < 600*time.Millisecond || r.elapsed > 4*time.Second {
		t.Errorf("returned after %v with a 700ms timeout", r.elapsed)
	}
	if !strings.Contains(r.stderr, "timeout") {
		t.Errorf("stderr does not mention the timeout: %q", r.stderr)
	}
}

func TestTimesOutWhenHandshakeStalls(t *testing.T) {
	a := startAgent(t, "stall", testServerName)
	r := runClient(t, with(goodArgs(a), "-timeout", "700ms")...)
	mustFail(t, r)
	if r.elapsed < 600*time.Millisecond || r.elapsed > 4*time.Second {
		t.Errorf("returned after %v with a 700ms timeout", r.elapsed)
	}
}

func TestFailsOnServerError(t *testing.T) {
	a := startAgent(t, "refuse", testServerName)
	r := runClient(t, goodArgs(a)...)
	mustFail(t, r)
	if !strings.Contains(r.stderr, "agent refused the PSK: ERR test refusal of the PSK") {
		t.Errorf("stderr does not carry the server error: %q", r.stderr)
	}
	a.waitLog(t, "fakeagent: psk ")
	mustNotLeak(t, r.stderr, a.receivedPSKs()[0])
}

func TestServerErrorEchoingPSKIsRedacted(t *testing.T) {
	a := startAgent(t, "refuse-echo", testServerName)
	r := runClient(t, goodArgs(a)...)
	mustFail(t, r)
	a.waitLog(t, "fakeagent: psk ")
	mustNotLeak(t, r.stderr, a.receivedPSKs()[0])
	if !strings.Contains(r.stderr, "args beginning with: [redacted]") {
		t.Errorf("stderr: %q", r.stderr)
	}
}

func TestFailsOnHelloError(t *testing.T) {
	a := startAgent(t, "hello-error", testServerName)
	r := runClient(t, goodArgs(a)...)
	mustFail(t, r)
	if !strings.Contains(r.stderr, "agent refused HELLO") {
		t.Errorf("stderr: %q", r.stderr)
	}
	if len(a.receivedPSKs()) != 0 {
		t.Fatal("the PSK was sent after HELLO was refused")
	}
}

func TestFailsOnWrongServerName(t *testing.T) {
	a := startAgent(t, "ok", "other.test")
	r := runClient(t, goodArgs(a)...)
	mustFail(t, r)
	if !strings.Contains(r.stderr, "TLS handshake") {
		t.Errorf("stderr: %q", r.stderr)
	}
	if len(a.receivedPSKs()) != 0 {
		t.Fatal("the PSK was sent to a server with the wrong name")
	}

	// Without -server-name the host of -agent is the expected name.
	b := startAgent(t, "ok", "127.0.0.1")
	var args []string
	for i, g := 0, goodArgs(b); i < len(g); i += 2 {
		if g[i] != "-server-name" {
			args = append(args, g[i], g[i+1])
		}
	}
	if r := runClient(t, args...); r.code != 0 {
		t.Fatalf("default server name: exit %d; stderr: %s", r.code, r.stderr)
	}
	mustFail(t, runClient(t, with(goodArgs(b), "-server-name", testServerName)...))
}

func TestFailsOnWrongCA(t *testing.T) {
	a := startAgent(t, "ok", testServerName)
	r := runClient(t, with(goodArgs(a), "-ca", a.file("rogue-ca.pem"))...)
	mustFail(t, r)
	if !strings.Contains(r.stderr, "TLS handshake") {
		t.Errorf("stderr: %q", r.stderr)
	}
	if len(a.receivedPSKs()) != 0 {
		t.Fatal("the PSK was sent to a server signed by an unknown CA")
	}
}

func TestFailsWhenNothingListens(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	a := startAgent(t, "ok", testServerName)
	mustFail(t, runClient(t, with(goodArgs(a), "-agent", addr)...))
}

func TestFailsOnBadInput(t *testing.T) {
	a := startAgent(t, "ok", testServerName)
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.pem")
	good := goodArgs(a)

	var noCA []string
	for i := 0; i < len(good); i += 2 {
		if good[i] != "-ca" {
			noCA = append(noCA, good[i], good[i+1])
		}
	}

	cases := map[string][]string{
		"no arguments":         {},
		"help":                 {"-h"},
		"unknown flag":         append([]string{"-nope"}, good...),
		"positional argument":  append(append([]string(nil), good...), "extra"),
		"missing -ca":          noCA,
		"empty CA file":        with(good, "-ca", empty),
		"missing CA file":      with(good, "-ca", missing),
		"missing cert file":    with(good, "-cert", missing),
		"missing key file":     with(good, "-key", missing),
		"key of another cert":  with(good, "-key", a.file("rogue-client.key")),
		"agent without port":   with(good, "-agent", "127.0.0.1"),
		"agent without host":   with(good, "-agent", ":65433"),
		"bind is not an IP":    with(good, "-bind", "tunnel0"),
		"zero timeout":         with(good, "-timeout", "0s"),
		"negative timeout":     with(good, "-timeout", "-1s"),
		"unparseable timeout":  with(good, "-timeout", "soon"),
		"cert and key swapped": with(with(good, "-cert", a.file("client.key")), "-key", a.file("client.pem")),
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			mustFail(t, runClient(t, args...))
		})
	}
	if len(a.receivedPSKs()) != 0 {
		t.Fatal("a PSK was sent despite bad input")
	}
}

func TestRejectsNonEd25519Key(t *testing.T) {
	a := startAgent(t, "ok", testServerName)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ecdsa client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "ecdsa.pem"), filepath.Join(dir, "ecdsa.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runClient(t, with(with(goodArgs(a), "-cert", certFile), "-key", keyFile)...)
	mustFail(t, r)
	if !strings.Contains(r.stderr, "not an Ed25519 key") {
		t.Errorf("stderr: %q", r.stderr)
	}
}

func TestSanitize(t *testing.T) {
	secret := "q7Zk0vX1mB9sT4uW8yE3rA6dF2gH5jK+LpN/oQcVxYz="
	cases := []struct {
		name, text, want string
	}{
		{"plain", "ERR certificate expired", "ERR certificate expired"},
		{"whole secret", "bad value " + secret + " here", "bad value [redacted] here"},
		{"truncated secret", "args: " + secret[:20], "args: [redacted]"},
		{"middle of the secret", "x " + secret[10:30] + " y", "x [redacted] y"},
		{"secret twice", secret + "|" + secret, "[redacted]|[redacted]"},
		{"control bytes", "a\r\nb\x00c\x1b[31m\xff", "a??b?c?[31m?"},
		{"empty", "", ""},
	}
	for _, c := range cases {
		if got := sanitize(c.text, secret); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	if got := sanitize(strings.Repeat("e", 5000), secret); len(got) != maxTextLen {
		t.Errorf("long text kept %d bytes", len(got))
	}
	if got := sanitize("unchanged", ""); got != "unchanged" {
		t.Errorf("empty secret: got %q", got)
	}
}

func TestParseFlagsDefaults(t *testing.T) {
	var stderr bytes.Buffer
	o, err := parseFlags([]string{"-cert", "c", "-key", "k", "-ca", "a"}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if o.agent != "10.2.0.1:65433" || o.timeout != 5*time.Second || o.serverName != "10.2.0.1" || o.bind != "" {
		t.Fatalf("defaults: %+v", o)
	}
}

// TestSanitizeEncodedSecret covers a server that echoes the PSK in another
// encoding of the same 32 bytes.
func TestSanitizeEncodedSecret(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(251 + 19*i)
	}
	secret := base64.StdEncoding.EncodeToString(raw)
	if !strings.Contains(secret, "+") || !strings.Contains(secret, "/") {
		t.Fatalf("the test secret must contain both '+' and '/': %s", secret)
	}
	lower := hex.EncodeToString(raw)
	upper := strings.ToUpper(lower)
	escaped := strings.ReplaceAll(secret, "/", `\/`)
	urlSafe := base64.URLEncoding.EncodeToString(raw)
	urlRaw := base64.RawURLEncoding.EncodeToString(raw)
	if escaped == secret || urlSafe == secret {
		t.Fatal("the encoded forms do not differ from the plain one")
	}

	forms := map[string]string{
		"plain base64":       secret,
		"lowercase hex":      lower,
		"uppercase hex":      upper,
		"escaped slash":      escaped,
		"base64url":          urlSafe,
		"unpadded base64url": urlRaw,
	}
	for name, form := range forms {
		t.Run(name, func(t *testing.T) {
			for what, text := range map[string]string{
				"whole":     "ERR bad value '" + form + "' given",
				"truncated": "ERR args: " + form[:len(form)/2],
				"tail":      "ERR args: ..." + form[len(form)/2:],
				"twice":     form + " != " + form,
			} {
				got := sanitize(text, secret)
				if !strings.Contains(got, "[redacted]") {
					t.Errorf("%s: nothing was redacted: %q", what, got)
				}
				// No stretch of the echoed form may survive.
				for i := 0; i+8 <= len(form); i++ {
					if strings.Contains(got, form[i:i+8]) {
						t.Fatalf("%s: part of the secret survived: %q", what, got)
					}
				}
			}
			want := "ERR bad value '[redacted]' given"
			if got := sanitize("ERR bad value '"+form+"' given", secret); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}

	// Text that has nothing of the secret is left alone.
	const plain = "ERR certificate expired, code 0x1F"
	if got := sanitize(plain, secret); got != plain {
		t.Errorf("unrelated text was changed: %q", got)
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
