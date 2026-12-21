// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Igor Toledo.

// fakeagent is a TEST-ONLY stand-in for the Proton VPN "local agent v2". It
// speaks just enough of the protocol to exercise pqproton: TLS 1.3 with the
// X25519MLKEM768 group, mandatory client certificate, RESP3 HELLO and HSET.
//
// It creates its own throw-away certificate authority at start-up, writes the
// files a client needs to the -out directory, prints "listening <addr>" on
// stdout and then serves until killed. Every PSK it receives is printed on
// stderr: never point a real client at it.
//
// With -client-pubkey it also signs a client certificate for an Ed25519
// public key generated elsewhere and writes it as client-ext.pem.
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Behaviours selected with -mode.
const (
	modeOK         = "ok"          // accept the PSK, answer ":1"
	modeZero       = "zero"        // accept the PSK, answer ":0"
	modePush       = "push"        // accept, with push and attribute frames before the reply
	modeRefuse     = "refuse"      // answer the PSK with a simple error
	modeRefuseEcho = "refuse-echo" // answer with a blob error that repeats the PSK
	modeHelloError = "hello-error" // answer HELLO with an error
	modeSilent     = "silent"      // complete the handshake, never answer
	modeStall      = "stall"       // accept TCP, never start the handshake
	modeClassic    = "classic"     // offer only the classical X25519 group
)

var modes = []string{
	modeOK, modeZero, modePush, modeRefuse, modeRefuseEcho,
	modeHelloError, modeSilent, modeStall, modeClassic,
}

const (
	maxArgs   = 8
	maxArgLen = 4096
	ioTimeout = 30 * time.Second
)

// logger serialises the lines written by concurrent connections.
type logger struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *logger) printf(format string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(l.w, "fakeagent: "+format+"\n", a...)
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "`address` to listen on")
	out := flag.String("out", "", "`directory` that receives the generated CA and client files (required)")
	mode := flag.String("mode", modeOK, "behaviour: "+strings.Join(modes, ", "))
	certName := flag.String("cert-name", "agent.test", "`name` placed in the server certificate")
	clientPub := flag.String("client-pubkey", "", "Ed25519 public key, PEM `file`; a certificate for it is written to client-ext.pem in -out")
	flag.Parse()

	fail := func(format string, a ...any) {
		fmt.Fprintf(os.Stderr, "fakeagent: "+format+"\n", a...)
		os.Exit(1)
	}
	if *out == "" {
		fail("-out is required")
	}
	if !validMode(*mode) {
		fail("unknown mode %q", *mode)
	}

	pki, err := newTestPKI(*certName)
	if err != nil {
		fail("creating certificates: %v", err)
	}
	if err := pki.writeFiles(*out); err != nil {
		fail("%v", err)
	}
	if *clientPub != "" {
		pubPEM, err := os.ReadFile(*clientPub)
		if err != nil {
			fail("reading -client-pubkey: %v", err)
		}
		certPEM, err := pki.issueClientFor(pubPEM)
		if err != nil {
			fail("-client-pubkey: %v", err)
		}
		if err := os.WriteFile(filepath.Join(*out, "client-ext.pem"), certPEM, 0o600); err != nil {
			fail("%v", err)
		}
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fail("%v", err)
	}
	fmt.Printf("listening %s\n", ln.Addr())

	if err := serve(ln, pki, *mode, &logger{w: os.Stderr}); err != nil {
		fail("%v", err)
	}
}

func validMode(m string) bool {
	for _, known := range modes {
		if m == known {
			return true
		}
	}
	return false
}

// serverConfig is the TLS side of the fake agent. A client certificate signed
// by the test CA is always required. Except in classic mode, the hybrid group
// is the only one accepted.
func serverConfig(pki *testPKI, mode string, log *logger) *tls.Config {
	group := tls.X25519MLKEM768
	if mode == modeClassic {
		group = tls.X25519
	}
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{group},
		Certificates:     []tls.Certificate{pki.serverCertificate()},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        pki.clientPool(),
	}
	// Record what the client offered, so that tests can prove it offered the
	// hybrid group and nothing else. Returning nil keeps cfg in use.
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		offered := make([]string, 0, len(hello.SupportedCurves))
		for _, c := range hello.SupportedCurves {
			offered = append(offered, fmt.Sprintf("0x%04x", uint16(c)))
		}
		log.printf("groups %s", strings.Join(offered, ","))
		return nil, nil
	}
	return cfg
}

func serve(ln net.Listener, pki *testPKI, mode string, log *logger) error {
	cfg := serverConfig(pki, mode, log)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go handle(conn, cfg, mode, log)
	}
}

func handle(raw net.Conn, cfg *tls.Config, mode string, log *logger) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(ioTimeout))

	if mode == modeStall {
		_, _ = io.Copy(io.Discard, raw) // swallow the ClientHello, say nothing
		return
	}

	conn := tls.Server(raw, cfg)
	if err := conn.Handshake(); err != nil {
		log.printf("handshake failed: %v", err)
		return
	}
	state := conn.ConnectionState()
	log.printf("negotiated %s", state.CurveID)
	if mode != modeClassic && state.CurveID != tls.X25519MLKEM768 {
		log.printf("unexpected group, closing")
		return
	}

	rd := bufio.NewReader(conn)
	for {
		args, err := readCommand(rd)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				log.printf("read failed: %v", err)
			}
			return
		}
		if mode == modeSilent {
			continue
		}
		if _, err := conn.Write(answer(args, mode, log)); err != nil {
			log.printf("write failed: %v", err)
			return
		}
	}
}

// answer produces the RESP3 reply to one command.
func answer(args []string, mode string, log *logger) []byte {
	switch strings.ToUpper(args[0]) {
	case "HELLO":
		if len(args) != 2 || args[1] != "3" {
			return []byte("-NOPROTO unsupported protocol version\r\n")
		}
		if mode == modeHelloError {
			return []byte("-ERR test refusal of HELLO\r\n")
		}
		// Shaped like a Redis HELLO reply: a map with a nested aggregate.
		return []byte("%3\r\n$6\r\nserver\r\n$9\r\nfakeagent\r\n$5\r\nproto\r\n:3\r\n$7\r\nmodules\r\n*0\r\n")

	case "HSET":
		if len(args) != 4 || args[1] != "session-settings" || args[2] != "wireguard_psk" {
			return []byte("-ERR unsupported hset\r\n")
		}
		psk := args[3]
		if raw, err := base64.StdEncoding.DecodeString(psk); err != nil || len(raw) != 32 {
			return []byte("-ERR wireguard_psk must be base64 of 32 bytes\r\n")
		}
		log.printf("psk %s", psk)
		switch mode {
		case modeRefuse:
			return []byte("-ERR test refusal of the PSK\r\n")
		case modeRefuseEcho:
			msg := "ERR test refusal, args beginning with: " + psk
			return []byte("!" + strconv.Itoa(len(msg)) + "\r\n" + msg + "\r\n")
		case modeZero:
			return []byte(":0\r\n")
		case modePush:
			return []byte(">2\r\n+notice\r\n+ignored\r\n|1\r\n+ttl\r\n:60\r\n:1\r\n")
		}
		return []byte(":1\r\n")
	}
	return []byte("-ERR unknown command\r\n")
}

// readCommand reads one command: a RESP array of blob strings, with small
// fixed limits on the number and size of the arguments.
func readCommand(rd *bufio.Reader) ([]string, error) {
	n, err := readHeader(rd, '*', maxArgs)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, errors.New("empty command")
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		size, err := readHeader(rd, '$', maxArgLen)
		if err != nil {
			return nil, err
		}
		buf := make([]byte, size+2)
		if _, err := io.ReadFull(rd, buf); err != nil {
			return nil, err
		}
		if buf[size] != '\r' || buf[size+1] != '\n' {
			return nil, errors.New("argument without CRLF")
		}
		args = append(args, string(buf[:size]))
	}
	return args, nil
}

// readHeader reads a "<prefix><number>\r\n" line and returns the number,
// which must be between 0 and limit.
func readHeader(rd *bufio.Reader, prefix byte, limit int) (int, error) {
	line, err := rd.ReadSlice('\n')
	if err != nil {
		return 0, err
	}
	if len(line) < 4 || len(line) > 16 || line[0] != prefix || line[len(line)-2] != '\r' {
		return 0, errors.New("malformed command header")
	}
	n, err := strconv.Atoi(string(line[1 : len(line)-2]))
	if err != nil || n < 0 || n > limit {
		return 0, errors.New("command header out of range")
	}
	return n, nil
}
