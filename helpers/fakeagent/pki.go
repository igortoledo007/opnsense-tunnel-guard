// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Igor Toledo.

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// identity is a certificate with its private key.
type identity struct {
	cert *x509.Certificate
	der  []byte
	key  ed25519.PrivateKey
}

// testPKI is everything a test run needs, generated in memory at start-up so
// that no key material ever has to be stored in the repository.
type testPKI struct {
	ca          identity // signs the server and the trusted client
	server      identity
	client      identity
	rogueCA     identity // unrelated authority, trusted by nobody
	rogueClient identity // client certificate signed by rogueCA
}

func newSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
}

// newIdentity creates an Ed25519 key and a certificate for it. With a nil
// parent the certificate is a self-signed authority.
func newIdentity(tmpl *x509.Certificate, parent *identity) (identity, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return identity{}, err
	}
	serial, err := newSerial()
	if err != nil {
		return identity{}, err
	}
	tmpl.SerialNumber = serial
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(24 * time.Hour)
	tmpl.BasicConstraintsValid = true

	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, pub, signerKey)
	if err != nil {
		return identity{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return identity{}, err
	}
	return identity{cert: cert, der: der, key: key}, nil
}

func newCA(name string) (identity, error) {
	return newIdentity(&x509.Certificate{
		Subject:  pkix.Name{CommonName: name},
		IsCA:     true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil)
}

func newClient(name string, ca *identity) (identity, error) {
	return newIdentity(&x509.Certificate{
		Subject:     pkix.Name{CommonName: name},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca)
}

// newTestPKI builds the authorities and certificates. serverName goes into
// the server certificate, as an IP or as a DNS subject alternative name.
func newTestPKI(serverName string) (*testPKI, error) {
	var p testPKI
	var err error
	if p.ca, err = newCA("fakeagent test CA"); err != nil {
		return nil, err
	}
	if p.rogueCA, err = newCA("fakeagent rogue CA"); err != nil {
		return nil, err
	}

	srv := &x509.Certificate{
		Subject:     pkix.Name{CommonName: serverName},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(serverName); ip != nil {
		srv.IPAddresses = []net.IP{ip}
	} else {
		srv.DNSNames = []string{serverName}
	}
	if p.server, err = newIdentity(srv, &p.ca); err != nil {
		return nil, err
	}
	if p.client, err = newClient("fakeagent test client", &p.ca); err != nil {
		return nil, err
	}
	if p.rogueClient, err = newClient("fakeagent rogue client", &p.rogueCA); err != nil {
		return nil, err
	}
	return &p, nil
}

// serverCertificate is the server's identity in the form crypto/tls wants.
func (p *testPKI) serverCertificate() tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{p.server.der}, PrivateKey: p.server.key, Leaf: p.server.cert}
}

// clientPool is the set of authorities whose client certificates are accepted.
func (p *testPKI) clientPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(p.ca.cert)
	return pool
}

// issueClientFor signs a client certificate for a public key generated
// elsewhere (PEM, SubjectPublicKeyInfo), the way a certificate API would. The
// private key never reaches this program. Only Ed25519 keys are accepted.
func (p *testPKI) issueClientFor(pubPEM []byte) ([]byte, error) {
	block, _ := pem.Decode(pubPEM)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("no PUBLIC KEY block found")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("the public key is not an Ed25519 key")
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "fakeagent external client"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca.cert, pub, p.ca.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func certPEM(id identity) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.der})
}

func keyPEM(id identity) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(id.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// writeFiles stores what a client under test needs:
//
//	ca.pem            authority that signed the server certificate
//	client.pem/.key   client certificate the server accepts
//	rogue-ca.pem      authority that did not sign the server certificate
//	rogue-client.pem/.key  client certificate the server rejects
func (p *testPKI) writeFiles(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	clientKey, err := keyPEM(p.client)
	if err != nil {
		return err
	}
	rogueKey, err := keyPEM(p.rogueClient)
	if err != nil {
		return err
	}
	files := []struct {
		name string
		data []byte
	}{
		{"ca.pem", certPEM(p.ca)},
		{"client.pem", certPEM(p.client)},
		{"client.key", clientKey},
		{"rogue-ca.pem", certPEM(p.rogueCA)},
		{"rogue-client.pem", certPEM(p.rogueClient)},
		{"rogue-client.key", rogueKey},
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(dir, f.name), f.data, 0o600); err != nil {
			return fmt.Errorf("writing %s: %w", f.name, err)
		}
	}
	return nil
}
