// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Igor Toledo

// Package wire holds the frames of Surfshark's WireGuard key exchange, shared
// by the client and the test server. Written from the protocol description in
// PROTOCOL.md of github.com/JeWe37/surfshark-upgrade-tunnel; no code copied.
package wire

import (
	"crypto/sha256"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

// Message types and key fields.
const (
	Handshake, HandshakeReply = 1, 2
	Check, CheckReply         = 5, 6

	FieldECDH, FieldKEM, FieldClient, FieldCiphertext = 1, 2, 3, 4

	headerLen = 37
	algorithm = 1
)

// Seal frames a payload: type, SHA-256 of the frame with a zeroed checksum, length, payload.
func Seal(kind byte, payload []byte) []byte {
	f := make([]byte, headerLen+len(payload))
	f[0] = kind
	binary.BigEndian.PutUint32(f[33:headerLen], uint32(len(payload)))
	copy(f[headerLen:], payload)
	sum := sha256.Sum256(f)
	copy(f[1:33], sum[:])
	return f
}

// Open checks a frame and returns its payload.
func Open(kind byte, frame []byte) ([]byte, error) {
	if len(frame) < headerLen {
		return nil, errors.New("short frame")
	}
	if frame[0] != kind {
		return nil, fmt.Errorf("frame type %d, expected %d", frame[0], kind)
	}
	if uint64(binary.BigEndian.Uint32(frame[33:headerLen])) != uint64(len(frame)-headerLen) {
		return nil, errors.New("frame length mismatch")
	}
	zeroed := append([]byte(nil), frame...)
	clear(zeroed[1:33])
	sum := sha256.Sum256(zeroed)
	if subtle.ConstantTimeCompare(sum[:], frame[1:33]) != 1 {
		return nil, errors.New("frame checksum mismatch")
	}
	return frame[headerLen:], nil
}

// Field is one key of a handshake payload. Public keys carry an algorithm byte.
type Field struct {
	Type  byte
	Value []byte
}

// Algo prefixes a public key with the only algorithm identifier in use.
func Algo(key []byte) []byte { return append([]byte{algorithm}, key...) }

// StripAlgo is the inverse of Algo and enforces the key size.
func StripAlgo(v []byte, size int) ([]byte, error) {
	if len(v) != size+1 || v[0] != algorithm {
		return nil, errors.New("unexpected key algorithm or size")
	}
	return v[1:], nil
}

// PackFields encodes the fields after their total length.
func PackFields(fields ...Field) []byte {
	out := []byte{0, 0}
	for _, f := range fields {
		out = append(out, f.Type)
		out = binary.BigEndian.AppendUint16(out, uint16(len(f.Value)))
		out = append(out, f.Value...)
	}
	binary.BigEndian.PutUint16(out, uint16(len(out)-2))
	return out
}

// UnpackFields decodes a payload; every field must be one of want, once each.
func UnpackFields(b []byte, want ...byte) (map[byte][]byte, error) {
	if len(b) < 2 || int(binary.BigEndian.Uint16(b)) != len(b)-2 {
		return nil, errors.New("key list length mismatch")
	}
	allowed := map[byte]bool{}
	for _, w := range want {
		allowed[w] = true
	}
	got := map[byte][]byte{}
	for b = b[2:]; len(b) > 0; {
		if len(b) < 3 {
			return nil, errors.New("truncated key field")
		}
		t, n := b[0], int(binary.BigEndian.Uint16(b[1:3]))
		if !allowed[t] || got[t] != nil || n == 0 || n > len(b)-3 {
			return nil, fmt.Errorf("invalid key field %d", t)
		}
		got[t], b = b[3:3+n], b[3+n:]
	}
	if len(got) != len(want) {
		return nil, errors.New("missing key field")
	}
	return got, nil
}

// PSK derives the WireGuard pre-shared key: SHAKE256(ecdh || kem), 32 bytes.
func PSK(ecdh, kem []byte) []byte {
	h := sha3.NewSHAKE256()
	h.Write(ecdh)
	h.Write(kem)
	out := make([]byte, 32)
	h.Read(out)
	return out
}

// CheckPayload asks the server whether it holds this PSK for this client.
func CheckPayload(psk, clientPub []byte) []byte {
	sum := sha256.Sum256(psk)
	out := append([]byte{32}, sum[:]...)
	out = append(out, 32)
	return append(out, clientPub...)
}
