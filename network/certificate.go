// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package network

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/emptypb"

	pb "github.com/sovereignite/signal/v1"
)

// CheckApplication returns the SPIFFE ID of the application with this certificate.
// The certificate has to be signed with its own P-256 key, and its only name has to
// be the SPIFFE ID of that key. TLS has checked that the caller has the key.
//
// The certificate's dates are not looked at: who has the key can write any.
func CheckApplication(certificate *x509.Certificate) (string, error) {
	key, ok := certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return "", errors.New("the key of the application's certificate is not a P-256 key")
	}
	name, err := SPIFFEID(key)
	if err != nil {
		return "", fmt.Errorf("the application's certificate: %w", err)
	}
	if err := certificate.CheckSignature(
		certificate.SignatureAlgorithm,
		certificate.RawTBSCertificate,
		certificate.Signature,
	); err != nil {
		return "", fmt.Errorf("the application's certificate is not signed with its own key: %w", err)
	}
	if !certificate.BasicConstraintsValid || certificate.IsCA ||
		certificate.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
		return "", errors.New("the application's certificate is one of a CA")
	}
	if certificate.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return "", errors.New("the application's certificate is not for digital signatures")
	}
	if !slices.Contains(certificate.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return "", errors.New("the application's certificate is not for client authentication")
	}
	if len(certificate.URIs) != 1 || len(certificate.DNSNames) != 0 ||
		len(certificate.EmailAddresses) != 0 || len(certificate.IPAddresses) != 0 {
		return "", errors.New("the application's certificate does not have exactly one name, its SPIFFE ID")
	}
	if got := certificate.URIs[0].String(); got != name {
		return "", fmt.Errorf("the application's certificate has the name %s, but its key is %s", got, name)
	}
	return name, nil
}

// TemporaryCertificate makes a key that is only in memory and a certificate without
// a name for it. The port shows it while the machine has no identity key.
func TemporaryCertificate() (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Unix(0, 0),
		// The date for a certificate without an end (RFC 5280, section 4.1.2.5).
		NotAfter:              time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// PortCertificate returns a Config.Certificate with the certificates and the key
// that armory has for the port. While armory has none, it is a temporary
// certificate, the same one for every connection.
func PortCertificate(keys pb.KeysClient) func(context.Context) (*tls.Certificate, error) {
	temporary := sync.OnceValues(TemporaryCertificate)
	machine := MachineCertificate(
		func(ctx context.Context) ([][]byte, error) {
			answer, err := keys.GetPortCertificate(ctx, &emptypb.Empty{})
			if err != nil {
				return nil, fmt.Errorf("ask armory for the certificate of the port: %w", err)
			}
			return answer.GetCertificateChainDer(), nil
		},
		Sign(keys),
	)
	return func(ctx context.Context) (*tls.Certificate, error) {
		certificate, err := machine(ctx)
		if errors.Is(err, errNoCertificate) {
			return temporary()
		}
		return certificate, err
	}
}

var errNoCertificate = errors.New("the machine has no certificate")

// MachineCertificate returns a Config.Certificate for the machine's identity key.
// chain returns the certificates, first the one of the identity key. sign is
// armory's SignHandshake.
func MachineCertificate(
	chain func(context.Context) ([][]byte, error),
	sign func(ctx context.Context, transcriptHash []byte) ([]byte, error),
) func(context.Context) (*tls.Certificate, error) {
	turn := make(chan struct{}, 1)
	return func(ctx context.Context) (*tls.Certificate, error) {
		certificates, err := chain(ctx)
		if err != nil {
			return nil, err
		}
		if len(certificates) == 0 {
			return nil, errNoCertificate
		}
		machine, err := x509.ParseCertificate(certificates[0])
		if err != nil {
			return nil, fmt.Errorf("parse the machine's certificate: %w", err)
		}
		return &tls.Certificate{
			Certificate: certificates,
			PrivateKey:  handshakeSigner{ctx: ctx, sign: sign, public: machine.PublicKey, turn: turn},
			Leaf:        machine,
		}, nil
	}
}

// Chain asks admiralty for the machine's certificates, for MachineCertificate.
func Chain(trust pb.TrustClient) func(context.Context) ([][]byte, error) {
	return func(ctx context.Context) ([][]byte, error) {
		answer, err := trust.GetMachineCertificate(ctx, &emptypb.Empty{})
		if err != nil {
			return nil, fmt.Errorf("ask admiralty for the machine's certificate: %w", err)
		}
		return answer.GetCertificateChainDer(), nil
	}
}

// Sign asks armory for the signature of a handshake, for MachineCertificate.
func Sign(keys pb.KeysClient) func(context.Context, []byte) ([]byte, error) {
	return func(ctx context.Context, transcriptHash []byte) ([]byte, error) {
		answer, err := keys.SignHandshake(ctx, &pb.SignHandshakeRequest{TranscriptHash: transcriptHash})
		if err != nil {
			return nil, fmt.Errorf("ask armory for the signature of a handshake: %w", err)
		}
		return answer.GetSignature(), nil
	}
}

// serverHandshakeText is what a TLS 1.3 server signs in front of the transcript
// hash (RFC 8446, section 4.4.3).
var serverHandshakeText = []byte(
	strings.Repeat(" ", 64) + "TLS 1.3, server CertificateVerify\x00",
)

// handshakeSigner signs one TLS connection with the machine's identity key, which
// armory holds. A connection needs the signature before its client is known, so
// only one at a time asks armory: the calls of the machine's own services then wait
// for one signature and not for all of them.
type handshakeSigner struct {
	// ctx ends when the connection has taken too long.
	ctx    context.Context
	sign   func(context.Context, []byte) ([]byte, error)
	public crypto.PublicKey
	turn   chan struct{}
}

var _ crypto.MessageSigner = handshakeSigner{}

func (s handshakeSigner) Public() crypto.PublicKey { return s.public }

// Sign implements crypto.Signer. crypto/tls calls SignMessage instead.
func (s handshakeSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("the identity key signs no digest, only a TLS handshake")
}

// SignMessage implements crypto.MessageSigner.
func (s handshakeSigner) SignMessage(_ io.Reader, message []byte, _ crypto.SignerOpts) ([]byte, error) {
	transcriptHash, ok := bytes.CutPrefix(message, serverHandshakeText)
	if !ok {
		return nil, errors.New("the identity key signs only the handshake of a TLS 1.3 server")
	}
	select {
	case s.turn <- struct{}{}:
		defer func() { <-s.turn }()
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
	signature, err := s.sign(s.ctx, transcriptHash)
	if err != nil {
		// The application only sees that the connection ended.
		slog.Error("a network connection was not signed", "error", err)
	}
	return signature, err
}
