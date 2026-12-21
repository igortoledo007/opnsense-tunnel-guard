// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Igor Toledo

// fakesurf is a TEST-ONLY stand-in for the Surfshark key exchange service. It
// prints every PSK it negotiates ("psk <client key> <psk>"): never point a real
// client at it.
package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/igortoledo007/opnsense-tunnel-guard/helpers/pqsurf/internal/wire"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:27000", "")
	name := flag.String("name", "xx-lab.prod.surfshark.com", "")
	keyFile := flag.String("wg-key", "", "file with the server's WireGuard private key")
	rootOut := flag.String("root-out", "", "file that receives the test root")
	flag.Parse()
	raw, err := os.ReadFile(*keyFile)
	if err != nil {
		log.Fatal(err)
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		log.Fatal(err)
	}
	priv, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		log.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	t := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{*name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(240 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, t, t, k.Public(), k)
	if err != nil {
		log.Fatal(err)
	}
	f, err := wire.NewFake(*name, priv, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k})
	if err != nil {
		log.Fatal(err)
	}
	f.OnPSK = func(c, psk []byte) {
		fmt.Println("psk", base64.StdEncoding.EncodeToString(c), base64.StdEncoding.EncodeToString(psk))
	}
	if err := os.WriteFile(*rootOut, f.RootPEM, 0600); err != nil {
		log.Fatal(err)
	}
	s := &http.Server{Addr: *listen, Handler: f, TLSConfig: &tls.Config{Certificates: []tls.Certificate{f.TLS}, MinVersion: tls.VersionTLS13}}
	fmt.Println("listening", *listen)
	log.Fatal(s.ListenAndServeTLS("", ""))
}
