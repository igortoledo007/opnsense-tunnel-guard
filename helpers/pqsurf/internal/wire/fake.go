// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Igor Toledo

package wire

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"

	"github.com/cloudflare/circl/kem/kyber/kyber768"
)

// Fake is a TEST-ONLY server for the exchange, with a throw-away ML-DSA-87 PKI.
type Fake struct {
	Private *ecdh.PrivateKey                     // WireGuard key of the server
	OnPSK   func(clientPub, psk []byte)          // called with every key negotiated
	Tamper  func(h http.Header, b []byte) []byte // changes a signed response
	Deny    bool                                 // answer "not confirmed" to /check
	Status  int                                  // status to answer with, 0 for 200

	RootPEM []byte
	TLS     tls.Certificate
	leaf    *mldsa.PrivateKey
	mu      sync.Mutex
	psks    map[string][]byte
}

func issue(cn string, ca bool, parent *x509.Certificate, parentKey *mldsa.PrivateKey) (*x509.Certificate, *mldsa.PrivateKey, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(240 * time.Hour),
		BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature}
	if ca {
		t.KeyUsage = x509.KeyUsageCertSign
	}
	if parent == nil {
		parent, parentKey = t, key
	}
	der, err := x509.CreateCertificate(rand.Reader, t, parent, key.Public(), parentKey)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

// NewFake builds the server; tlsCert is the classical certificate it presents first.
func NewFake(name string, private *ecdh.PrivateKey, tlsCert tls.Certificate) (*Fake, error) {
	root, rootKey, err := issue("test root", true, nil, nil)
	if err != nil {
		return nil, err
	}
	sub, subKey, err := issue("test sub", true, root, rootKey)
	if err != nil {
		return nil, err
	}
	leaf, leafKey, err := issue(name, false, sub, subKey)
	if err != nil {
		return nil, err
	}
	tlsCert.Certificate = append(append([][]byte(nil), tlsCert.Certificate...), leaf.Raw, sub.Raw)
	return &Fake{Private: private, TLS: tlsCert, leaf: leafKey, psks: map[string][]byte{},
		RootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})}, nil
}

func (f *Fake) authorised(r *http.Request, body []byte) ([]byte, error) {
	pubBytes, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Client-PubKey"))
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(pubBytes)
	if err != nil {
		return nil, err
	}
	key, err := f.Private.ECDH(pub)
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Request-Sig"))
	if err != nil || len(sig) != 40 {
		return nil, errors.New("bad signature header")
	}
	if d := time.Since(time.Unix(int64(binary.BigEndian.Uint64(sig[:8])), 0)); d > time.Minute || d < -time.Minute {
		return nil, errors.New("stale request")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(sig[:8])
	mac.Write(body)
	if !hmac.Equal(mac.Sum(nil), sig[8:]) {
		return nil, errors.New("bad request signature")
	}
	return pubBytes, nil
}

func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	client, err := f.authorised(r, body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	var out []byte
	switch r.URL.Path {
	case "/handshake":
		out, err = f.handshake(client, body)
	case "/check":
		out, err = f.check(client, body)
	default:
		err = errors.New("unknown path")
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	nonce, _ := base64.URLEncoding.DecodeString(r.Header.Get("PQS-Hash"))
	sum := sha256.Sum256(append(nonce, out...))
	sig, err := f.leaf.Sign(rand.Reader, sum[:], &mldsa.Options{})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("PQS-Hash", base64.URLEncoding.EncodeToString(sum[:]))
	w.Header().Set("PQS-Signature", base64.URLEncoding.EncodeToString(sig))
	if f.Tamper != nil {
		out = f.Tamper(w.Header(), out)
	}
	if f.Status != 0 {
		w.WriteHeader(f.Status)
	}
	w.Write(out)
}

func (f *Fake) handshake(client, body []byte) ([]byte, error) {
	p, err := Open(Handshake, body)
	if err != nil {
		return nil, err
	}
	fields, err := UnpackFields(p, FieldECDH, FieldKEM, FieldClient)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(fields[FieldClient], client) {
		return nil, errors.New("client key mismatch")
	}
	peerBytes, err := StripAlgo(fields[FieldECDH], 32)
	if err != nil {
		return nil, err
	}
	kemBytes, err := StripAlgo(fields[FieldKEM], kyber768.PublicKeySize)
	if err != nil {
		return nil, err
	}
	peer, err := ecdh.X25519().NewPublicKey(peerBytes)
	if err != nil {
		return nil, err
	}
	var kemPub kyber768.PublicKey
	kemPub.Unpack(kemBytes)
	ct, shared := make([]byte, kyber768.CiphertextSize), make([]byte, kyber768.SharedKeySize)
	kemPub.EncapsulateTo(ct, shared, nil)
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dh, err := eph.ECDH(peer)
	if err != nil {
		return nil, err
	}
	psk := PSK(dh, shared)
	f.mu.Lock()
	f.psks[string(client)] = psk
	f.mu.Unlock()
	if f.OnPSK != nil {
		f.OnPSK(client, psk)
	}
	return Seal(HandshakeReply, PackFields(Field{FieldECDH, Algo(eph.PublicKey().Bytes())}, Field{FieldCiphertext, ct})), nil
}

func (f *Fake) check(client, body []byte) ([]byte, error) {
	p, err := Open(Check, body)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	psk := f.psks[string(client)]
	f.mu.Unlock()
	ok := byte(0)
	if psk != nil && !f.Deny && hmac.Equal(p, CheckPayload(psk, client)) {
		ok = 1
	}
	return Seal(CheckReply, []byte{ok}), nil
}
