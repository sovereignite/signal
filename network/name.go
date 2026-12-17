// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package network

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
)

// SPIFFEID returns the name of a P-256 key:
// spiffe://<IPNS name>/device/<peer ID>.
func SPIFFEID(key *ecdsa.PublicKey) (string, error) {
	hash, err := keyHash(key)
	if err != nil {
		return "", err
	}
	return "spiffe://" + ipnsName(hash) + "/device/" + encode(hash, base58), nil
}

// UnlockSPIFFEID returns the name in the certificate of the port's key while the
// key hardware is locked: spiffe://<IPNS name>/unlock. The key in the argument is
// the machine's identity key, which signs that certificate.
func UnlockSPIFFEID(identity *ecdsa.PublicKey) (string, error) {
	hash, err := keyHash(identity)
	if err != nil {
		return "", err
	}
	return "spiffe://" + ipnsName(hash) + "/unlock", nil
}

// SessionSPIFFEID returns the name in the certificate of the port's key while the
// key hardware is not locked, also before the machine is set up:
// spiffe://<IPNS name>/session. The key in the argument is the machine's identity
// key, which signs that certificate. armory keeps the port's key in memory.
func SessionSPIFFEID(identity *ecdsa.PublicKey) (string, error) {
	hash, err := keyHash(identity)
	if err != nil {
		return "", err
	}
	return "spiffe://" + ipnsName(hash) + "/session", nil
}

// keyHash returns the bytes of the key's peer ID: the multihash, with SHA-256, of
// the public key in the protobuf message of libp2p.
func keyHash(key *ecdsa.PublicKey) ([]byte, error) {
	if key == nil || key.Curve != elliptic.P256() {
		return nil, errors.New("the key is not a P-256 key")
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, err
	}
	// Field 1 is the key type, 3 for ECDSA. Field 2 is the key, whose length fits
	// into one byte for every P-256 key.
	message := append([]byte{0x08, 0x03, 0x12, byte(len(der))}, der...)
	sum := sha256.Sum256(message)
	// 0x12 is SHA-256 and 0x20 its length.
	return append([]byte{0x12, 0x20}, sum[:]...), nil
}

// ipnsName is the CID, version 1, of a libp2p key (0x72), written in base 36.
func ipnsName(hash []byte) string {
	return "k" + encode(append([]byte{0x01, 0x72}, hash...), base36)
}

const (
	base36 = "0123456789abcdefghijklmnopqrstuvwxyz"
	base58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

// encode writes data, whose first byte is not zero, as a number with these digits.
func encode(data []byte, digits string) string {
	var (
		number = new(big.Int).SetBytes(data)
		base   = big.NewInt(int64(len(digits)))
		digit  = new(big.Int)
		text   []byte
	)
	for number.Sign() > 0 {
		number.DivMod(number, base, digit)
		text = append([]byte{digits[digit.Int64()]}, text...)
	}
	return string(text)
}
