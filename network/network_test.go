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
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	pb "github.com/sovereignite/signal/v1"
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func nameOf(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	name, err := SPIFFEID(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

// template is the certificate of an application with the given name.
func template(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	uri, err := url.Parse(name)
	if err != nil {
		t.Fatal(err)
	}
	return &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Unix(0, 0),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{uri},
	}
}

func sign(t *testing.T, certificate, parent *x509.Certificate, key crypto.PublicKey, signer crypto.Signer) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, certificate, parent, key, signer)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// application returns the certificate of an application with this key.
func application(t *testing.T, key *ecdsa.PrivateKey) tls.Certificate {
	t.Helper()
	certificate := template(t, nameOf(t, key))
	return tls.Certificate{
		Certificate: [][]byte{sign(t, certificate, certificate, key.Public(), key)},
		PrivateKey:  key,
	}
}

// trust is admiralty. It counts the AdoptDevice calls that reach it.
type trust struct {
	pb.UnimplementedTrustServer

	adoptions atomic.Int32
}

func (s *trust) AdoptDevice(context.Context, *pb.AdoptDeviceRequest) (*pb.AdoptDeviceResponse, error) {
	s.adoptions.Add(1)
	return &pb.AdoptDeviceResponse{State: pb.AdoptionState_ADOPTION_STATE_ADOPTED}, nil
}

func (s *trust) RevokeTrust(context.Context, *pb.RevokeTrustRequest) (*emptypb.Empty, error) {
	return &emptypb.Empty{}, nil
}

// machine is the network port of admiralty.
type machine struct {
	*trust
	*Port

	key *ecdsa.PrivateKey

	mu       sync.Mutex
	owner    string
	ownerErr error
}

func (m *machine) setOwner(owner string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.owner, m.ownerErr = owner, err
}

func signWith(key *ecdsa.PrivateKey) func(context.Context, []byte) ([]byte, error) {
	return func(_ context.Context, transcriptHash []byte) ([]byte, error) {
		message := slices.Concat(serverHandshakeText, transcriptHash)
		digest := sha256.Sum256(message)
		return key.Sign(rand.Reader, digest[:], crypto.SHA256)
	}
}

// newMachine returns a machine without an owner. change may set the configuration
// and the limits before the port is open.
func newMachine(t *testing.T, change func(*machine)) *machine {
	t.Helper()
	m := &machine{trust: &trust{}, key: newKey(t)}
	certificate := application(t, m.key)
	port, err := NewPort(Config{
		Service:  "admiralty",
		Register: func(server *grpc.Server) { pb.RegisterTrustServer(server, m.trust) },
		Calls:    []string{pb.Trust_AdoptDevice_FullMethodName},
		Certificate: MachineCertificate(
			func(context.Context) ([][]byte, error) { return certificate.Certificate, nil },
			signWith(m.key),
		),
		Owner: func(context.Context) (string, error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			return m.owner, m.ownerErr
		},
		Listen: func() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") },
		Local:  func(net.Addr, net.Addr) (bool, error) { return true, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	m.Port = port
	if change != nil {
		change(m)
	}
	t.Cleanup(port.Close)
	return m
}

func (m *machine) address(t *testing.T) string {
	t.Helper()
	answer, err := m.OpenPort(t.Context(), &emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(int(answer.GetPort())))
}

func applicationTLS(certificate *tls.Certificate) *tls.Config {
	config := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // The tests look at the key themselves.
	}
	if certificate != nil {
		// Unlike Certificates, this sends it whatever the server asks for.
		config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return certificate, nil
		}
	}
	return config
}

func (m *machine) dial(t *testing.T, transport credentials.TransportCredentials) pb.TrustClient {
	t.Helper()
	connection, err := grpc.NewClient(
		"passthrough:///"+m.address(t),
		grpc.WithTransportCredentials(transport),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return pb.NewTrustClient(connection)
}

func (m *machine) dialAs(t *testing.T, key *ecdsa.PrivateKey) pb.TrustClient {
	t.Helper()
	certificate := application(t, key)
	return m.dial(t, credentials.NewTLS(applicationTLS(&certificate)))
}

func adopt(t *testing.T, client pb.TrustClient, options ...grpc.CallOption) error {
	t.Helper()
	_, err := client.AdoptDevice(t.Context(), &pb.AdoptDeviceRequest{PeerId: "a"}, options...)
	return err
}

func TestAnApplicationMayOnlyMakeTheListedCalls(t *testing.T) {
	m := newMachine(t, nil)
	client := m.dialAs(t, newKey(t))
	if err := adopt(t, client); err != nil {
		t.Errorf("AdoptDevice() = %v", err)
	}
	_, err := client.RevokeTrust(t.Context(), &pb.RevokeTrustRequest{RelationshipId: "a"})
	if status.Code(err) != codes.Unimplemented {
		t.Errorf("RevokeTrust() = %v, want Unimplemented", err)
	}
}

// download is a service with one streaming call.
var download = grpc.ServiceDesc{
	ServiceName: "test.Download",
	HandlerType: (*any)(nil),
	Streams: []grpc.StreamDesc{{
		StreamName:    "Get",
		ServerStreams: true,
		Handler:       func(_ any, stream grpc.ServerStream) error { return stream.SendMsg(&emptypb.Empty{}) },
	}},
}

func TestNoStreamIsAnswered(t *testing.T) {
	m := newMachine(t, func(m *machine) {
		m.config.Register = func(server *grpc.Server) { server.RegisterService(&download, nil) }
	})
	certificate := application(t, newKey(t))
	connection, err := grpc.NewClient(
		"passthrough:///"+m.address(t),
		grpc.WithTransportCredentials(credentials.NewTLS(applicationTLS(&certificate))),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	stream, err := connection.NewStream(t.Context(), &download.Streams[0], "/test.Download/Get")
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.CloseSend()
	if err := stream.RecvMsg(&emptypb.Empty{}); status.Code(err) != codes.Unimplemented {
		t.Errorf("the stream ended with %v, want Unimplemented", err)
	}
}

func TestAfterAdoptionOnlyTheOwnerMayCall(t *testing.T) {
	m := newMachine(t, nil)
	owner, other := newKey(t), newKey(t)
	ownerClient, otherClient := m.dialAs(t, owner), m.dialAs(t, other)
	for _, client := range []pb.TrustClient{ownerClient, otherClient} {
		if err := adopt(t, client); err != nil {
			t.Fatalf("a call before the adoption: %v", err)
		}
	}

	m.setOwner(nameOf(t, owner), nil)
	if err := adopt(t, ownerClient); err != nil {
		t.Errorf("the owner's call: %v", err)
	}
	// A new connection has a new certificate for the same key.
	if err := adopt(t, m.dialAs(t, owner)); err != nil {
		t.Errorf("the owner's call with a new certificate: %v", err)
	}
	before := m.adoptions.Load()
	if err := adopt(t, otherClient); status.Code(err) != codes.PermissionDenied {
		t.Errorf("a call on a connection from before the adoption = %v, want PermissionDenied", err)
	}
	if err := adopt(t, m.dialAs(t, other)); status.Code(err) != codes.PermissionDenied {
		t.Errorf("a call of somebody else = %v, want PermissionDenied", err)
	}
	if m.adoptions.Load() != before {
		t.Error("a refused call reached the service")
	}
}

func TestNobodyMayCallIfTheOwnerIsNotKnown(t *testing.T) {
	m := newMachine(t, nil)
	m.setOwner("", errors.New("admiralty does not answer"))
	if err := adopt(t, m.dialAs(t, newKey(t))); status.Code(err) != codes.Unavailable ||
		!strings.Contains(err.Error(), "admiralty does not answer") {
		t.Errorf("AdoptDevice() = %v", err)
	}
	if m.adoptions.Load() != 0 {
		t.Error("the call reached the service")
	}
}

// hang never returns, whatever the context says.
func hang(context.Context) (string, error) { select {} }

func TestACallDoesNotWaitForTheOwnerForever(t *testing.T) {
	m := newMachine(t, func(m *machine) {
		m.limit = 200 * time.Millisecond
		m.config.Owner = hang
	})
	result := make(chan error, 1)
	client := m.dialAs(t, newKey(t))
	go func() { _, err := client.AdoptDevice(t.Context(), &pb.AdoptDeviceRequest{}); result <- err }()
	select {
	case err := <-result:
		if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), "who the owner is") {
			t.Errorf("AdoptDevice() = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the call still waits")
	}
	if m.adoptions.Load() != 0 {
		t.Error("the call reached the service")
	}
}

func TestWithoutAnOwnerOnlyTheLocalNetworkMayCall(t *testing.T) {
	var localErr error
	m := newMachine(t, func(m *machine) {
		m.config.Local = func(own, caller net.Addr) (bool, error) {
			if own.String() != m.listener.Addr().String() || caller.String() == own.String() {
				t.Errorf("a connection from %v to %v, want one to %v", caller, own, m.listener.Addr())
			}
			return false, localErr
		}
	})
	key := newKey(t)
	client := m.dialAs(t, key)
	if err := adopt(t, client); status.Code(err) != codes.PermissionDenied {
		t.Errorf("AdoptDevice() from another network = %v, want PermissionDenied", err)
	}
	localErr = errors.New("no networks")
	if err := adopt(t, client); status.Code(err) != codes.Unavailable {
		t.Errorf("AdoptDevice() without the list of networks = %v, want Unavailable", err)
	}
	if m.adoptions.Load() != 0 {
		t.Error("a refused call reached the service")
	}
	m.setOwner(nameOf(t, key), nil)
	if err := adopt(t, client); err != nil {
		t.Errorf("the owner's call from another network: %v", err)
	}
}

// The loopback interface has no device, so nobody may call there.
func TestTheLocalNetworkIsAPhysicalOne(t *testing.T) {
	m := newMachine(t, func(m *machine) {
		config := m.config
		config.Local = nil
		port, err := NewPort(config)
		if err != nil {
			t.Fatal(err)
		}
		m.Port = port
	})
	t.Cleanup(m.Close)
	if err := adopt(t, m.dialAs(t, newKey(t))); status.Code(err) != codes.PermissionDenied {
		t.Errorf("AdoptDevice() over the loopback interface = %v, want PermissionDenied", err)
	}
}

func TestConnectionsThatAreRefused(t *testing.T) {
	m := newMachine(t, nil)
	key, other := newKey(t), newKey(t)
	good := application(t, key)
	connect := func(certificate *tls.Certificate) credentials.TransportCredentials {
		return credentials.NewTLS(applicationTLS(certificate))
	}
	for name, transport := range map[string]credentials.TransportCredentials{
		"no certificate":                        connect(nil),
		"a certificate without its private key": connect(&tls.Certificate{Certificate: good.Certificate, PrivateKey: other}),
		"a certificate with another name": connect(&tls.Certificate{
			Certificate: [][]byte{sign(t, template(t, nameOf(t, other)), template(t, nameOf(t, other)), key.Public(), key)},
			PrivateKey:  key,
		}),
		"no TLS": insecure.NewCredentials(),
	} {
		if err := adopt(t, m.dial(t, transport)); status.Code(err) != codes.Unavailable {
			t.Errorf("AdoptDevice() with %s = %v, want no connection", name, err)
		}
	}
	if err := adopt(t, m.dial(t, connect(&good))); err != nil {
		t.Errorf("AdoptDevice() with a good certificate = %v", err)
	}
	if got := m.adoptions.Load(); got != 1 {
		t.Errorf("%d calls reached the service, want 1", got)
	}
}

// The temporary key would also sign for TLS 1.2.
func TestTLS12IsRefused(t *testing.T) {
	m := newMachine(t, useTemporaryCertificate(t))
	certificate := application(t, newKey(t))
	config := applicationTLS(&certificate)
	config.MinVersion, config.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	if err := adopt(t, m.dial(t, credentials.NewTLS(config))); status.Code(err) != codes.Unavailable {
		t.Errorf("AdoptDevice() = %v, want no connection", err)
	}
}

func useTemporaryCertificate(t *testing.T) func(*machine) {
	t.Helper()
	temporary, err := TemporaryCertificate()
	if err != nil {
		t.Fatal(err)
	}
	return func(m *machine) {
		m.config.Certificate = func(context.Context) (*tls.Certificate, error) { return temporary, nil }
	}
}

func TestCheckApplication(t *testing.T) {
	t.Parallel()
	key, ca := newKey(t), newKey(t)
	name := nameOf(t, key)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for test, change := range map[string]struct {
		certificate func(*x509.Certificate)
		key, signer crypto.Signer
		want        string
	}{
		"good": {},
		"past its end": {
			certificate: func(c *x509.Certificate) { c.NotAfter = time.Unix(1, 0) },
		},
		"signed by another key": {signer: ca, want: "not signed with its own key"},
		"P-384":                 {key: p384, signer: p384, want: "not a P-256 key"},
		"RSA":                   {key: rsaKey, signer: rsaKey, want: "not a P-256 key"},
		"a CA": {
			certificate: func(c *x509.Certificate) { c.IsCA = true },
			want:        "one of a CA",
		},
		"a CA's key usage": {
			certificate: func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCertSign },
			want:        "one of a CA",
		},
		"no basic constraints": {
			certificate: func(c *x509.Certificate) { c.BasicConstraintsValid = false },
			want:        "one of a CA",
		},
		"not for signatures": {
			certificate: func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyAgreement },
			want:        "not for digital signatures",
		},
		"for servers": {
			certificate: func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} },
			want:        "not for client authentication",
		},
		"no name": {
			certificate: func(c *x509.Certificate) { c.URIs = nil },
			want:        "exactly one name",
		},
		"two names": {
			certificate: func(c *x509.Certificate) { c.URIs = append(c.URIs, c.URIs[0]) },
			want:        "exactly one name",
		},
		"a DNS name": {
			certificate: func(c *x509.Certificate) { c.DNSNames = []string{"example.org"} },
			want:        "exactly one name",
		},
		"another key's name": {
			certificate: func(c *x509.Certificate) { c.URIs = template(t, nameOf(t, ca)).URIs },
			want:        "but its key is " + name,
		},
	} {
		certificate := template(t, name)
		if change.certificate != nil {
			change.certificate(certificate)
		}
		var public, signer crypto.Signer = key, key
		if change.key != nil {
			public = change.key
		}
		if change.signer != nil {
			signer = change.signer
		}
		parsed, err := x509.ParseCertificate(sign(t, certificate, certificate, public.Public(), signer))
		if err != nil {
			t.Fatal(err)
		}
		got, err := CheckApplication(parsed)
		if change.want == "" {
			if err != nil || got != name {
				t.Errorf("%s: CheckApplication() = %q, %v", test, got, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), change.want) || got != "" {
			t.Errorf("%s: CheckApplication() = %q, %v, want %q", test, got, err, change.want)
		}
	}
}

// The names are those that hull made from the same keys with libp2p.
func TestSPIFFEID(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ key, ipnsName, peerID string }{
		{
			key: "3059301306072a8648ce3d020106082a8648ce3d030107034200040e9778f544dd9fb2b87df0f6eeb2f333" +
				"22db39809e0c25311b2ea1db5fce1281f8b063adc7de1059989954df8fdcf335351eb6bf11afc1a4a8058048cdc59a6d",
			ipnsName: "k2k4r8ps9njcl5d8c4r42rv0w1hea2an21gt9uys0k9k845fqbf7tnab",
			peerID:   "QmfY2ghcjU8vRyJdrbYxVJayuCTCw6PpwbC1PbqBq3783c",
		},
		{
			key: "3059301306072a8648ce3d020106082a8648ce3d0301070342000407f00aa1249deb9031b2af9833f19ee4" +
				"d80e7bd175c1b38a7a3467e74d0cf0f175a40c7d12dc29ef99d610a95f89962605a93bd3c211a773926aa8e238d5ca44",
			ipnsName: "k2k4r8ow4slxernyi8yaocr38xi0j2y3n5gdxzu9pyyutnxa64qyoirc",
			peerID:   "Qmd8E18yNPmRcg6T53ayDn7J6SLsQymfocseZa6ZxAWkXh",
		},
	} {
		der, err := hex.DecodeString(test.key)
		if err != nil {
			t.Fatal(err)
		}
		key, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			t.Fatal(err)
		}
		got, err := SPIFFEID(key.(*ecdsa.PublicKey))
		if want := "spiffe://" + test.ipnsName + "/device/" + test.peerID; err != nil || got != want {
			t.Errorf("SPIFFEID() = %s, %v, want %s", got, err, want)
		}
		got, err = UnlockSPIFFEID(key.(*ecdsa.PublicKey))
		if want := "spiffe://" + test.ipnsName + "/unlock"; err != nil || got != want {
			t.Errorf("UnlockSPIFFEID() = %s, %v, want %s", got, err, want)
		}
		got, err = SessionSPIFFEID(key.(*ecdsa.PublicKey))
		if want := "spiffe://" + test.ipnsName + "/session"; err != nil || got != want {
			t.Errorf("SessionSPIFFEID() = %s, %v, want %s", got, err, want)
		}
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []*ecdsa.PublicKey{nil, &p384.PublicKey} {
		if name, err := SPIFFEID(key); err == nil {
			t.Errorf("SPIFFEID(%v) = %s", key, name)
		}
		if name, err := UnlockSPIFFEID(key); err == nil {
			t.Errorf("UnlockSPIFFEID(%v) = %s", key, name)
		}
	}
}

// armory shows a temporary key first and the identity key later.
func TestEveryConnectionGetsTheCertificateOfItsTime(t *testing.T) {
	temporary, err := TemporaryCertificate()
	if err != nil {
		t.Fatal(err)
	}
	var hasIdentityKey atomic.Bool
	m := newMachine(t, func(m *machine) {
		identity := m.config.Certificate
		m.config.Certificate = func(ctx context.Context) (*tls.Certificate, error) {
			if hasIdentityKey.Load() {
				return identity(ctx)
			}
			return temporary, nil
		}
	})
	shown := func(client pb.TrustClient) *x509.Certificate {
		t.Helper()
		var server peer.Peer
		if err := adopt(t, client, grpc.Peer(&server)); err != nil {
			t.Fatal(err)
		}
		return server.AuthInfo.(credentials.TLSInfo).State.PeerCertificates[0]
	}
	old := m.dialAs(t, newKey(t))
	first := shown(old)
	if !bytes.Equal(first.Raw, temporary.Certificate[0]) {
		t.Error("the first connection did not get the temporary certificate")
	}
	if len(first.URIs)+len(first.DNSNames)+len(first.IPAddresses)+len(first.EmailAddresses) != 0 ||
		first.Subject.String() != "" || first.IsCA {
		t.Errorf("the temporary certificate has a name or is a CA: %v %v", first.Subject, first.URIs)
	}
	hasIdentityKey.Store(true)
	if second := shown(m.dialAs(t, newKey(t))); !m.key.PublicKey.Equal(second.PublicKey) {
		t.Error("the second connection did not get the machine's certificate")
	}
	if !bytes.Equal(shown(old).Raw, first.Raw) {
		t.Error("the first connection ended")
	}
}

func TestAConnectionEndsWithoutACertificate(t *testing.T) {
	for name, certificate := range map[string]func(context.Context) (*tls.Certificate, error){
		"an error": func(context.Context) (*tls.Certificate, error) { return nil, errors.New("none") },
		"an empty chain": MachineCertificate(
			func(context.Context) ([][]byte, error) { return nil, nil }, signWith(newKey(t)),
		),
		"a failed call": MachineCertificate(
			func(context.Context) ([][]byte, error) { return nil, errors.New("none") }, signWith(newKey(t)),
		),
		"no certificate at all": MachineCertificate(
			func(context.Context) ([][]byte, error) { return [][]byte{{1}}, nil }, signWith(newKey(t)),
		),
	} {
		m := newMachine(t, func(m *machine) { m.config.Certificate = certificate })
		if err := adopt(t, m.dialAs(t, newKey(t))); status.Code(err) != codes.Unavailable {
			t.Errorf("AdoptDevice() with %s = %v, want no connection", name, err)
		}
	}
}

func TestNoSessionIsResumed(t *testing.T) {
	m := newMachine(t, nil)
	certificate := application(t, newKey(t))
	config := applicationTLS(&certificate)
	config.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	config.NextProtos = []string{"h2"}
	config.ServerName = "machine"
	for range 2 {
		connection, err := tls.Dial("tcp", m.address(t), config)
		if err != nil {
			t.Fatal(err)
		}
		if connection.ConnectionState().DidResume {
			t.Error("the second connection skipped the certificates")
		}
		// A session ticket comes before the first data.
		if _, err := connection.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		_ = connection.Close()
	}
}

func TestOpenPortReturnsTheSamePort(t *testing.T) {
	failure := errors.New("no socket")
	m := newMachine(t, func(m *machine) {
		listen := m.config.Listen
		m.config.Listen = func() (net.Listener, error) {
			if failure != nil {
				return nil, failure
			}
			return listen()
		}
	})
	if answer, err := m.OpenPort(t.Context(), nil); status.Code(err) != codes.Internal ||
		!strings.Contains(err.Error(), "open the port of admiralty: no socket") || answer != nil {
		t.Fatalf("OpenPort() without a socket = %v, %v", answer, err)
	}
	failure = nil
	first, err := m.OpenPort(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.OpenPort(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.GetPort() == 0 || second.GetPort() != first.GetPort() || first.GetService() != "admiralty" {
		t.Errorf("OpenPort() = %v, then %v", first, second)
	}
	m.Close()
	if answer, err := m.OpenPort(t.Context(), nil); status.Code(err) != codes.Unavailable {
		t.Errorf("OpenPort() after Close() = %v, %v", answer, err)
	}
}

func TestOpenReturnsTheSameNumber(t *testing.T) {
	config := newMachine(t, nil).config
	config.Service = ""
	port, err := NewPort(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(port.Close)
	first, err := port.Open()
	if err != nil {
		t.Fatal(err)
	}
	second, err := port.Open()
	if err != nil {
		t.Fatal(err)
	}
	if open := port.listener.Addr().(*net.TCPAddr).Port; first != uint32(open) || second != first {
		t.Errorf("Open() = %d, then %d, want %d", first, second, open)
	}
	port.Close()
	if number, err := port.Open(); err == nil {
		t.Errorf("Open() after Close() = %d", number)
	}
}

// named is admiralty. It keeps the name of its caller.
type named struct {
	pb.UnimplementedTrustServer

	name string
	err  error
}

func (s *named) AdoptDevice(ctx context.Context, _ *pb.AdoptDeviceRequest) (*pb.AdoptDeviceResponse, error) {
	s.name, s.err = Application(ctx)
	return &pb.AdoptDeviceResponse{}, nil
}

func TestApplicationIsTheCaller(t *testing.T) {
	service := &named{}
	m := newMachine(t, func(m *machine) {
		m.config.Register = func(server *grpc.Server) { pb.RegisterTrustServer(server, service) }
	})
	for range 2 {
		key := newKey(t)
		if err := adopt(t, m.dialAs(t, key)); err != nil {
			t.Fatal(err)
		}
		if want := nameOf(t, key); service.err != nil || service.name != want {
			t.Errorf("Application() = %q, %v, want %q", service.name, service.err, want)
		}
	}
	for name, ctx := range map[string]context.Context{
		"a caller":      t.Context(),
		"TLS":           peer.NewContext(t.Context(), &peer.Peer{Addr: &net.UnixAddr{}}),
		"a certificate": peer.NewContext(t.Context(), &peer.Peer{AuthInfo: credentials.TLSInfo{}}),
	} {
		if got, err := Application(ctx); status.Code(err) != codes.Unauthenticated || got != "" {
			t.Errorf("Application() without %s = %q, %v, want Unauthenticated", name, got, err)
		}
	}
}

// portKeys is armory with these certificates for the port.
type portKeys struct {
	pb.KeysClient

	key   *ecdsa.PrivateKey
	chain [][]byte
	err   error
}

func (k *portKeys) GetPortCertificate(
	context.Context, *emptypb.Empty, ...grpc.CallOption,
) (*pb.GetPortCertificateResponse, error) {
	return &pb.GetPortCertificateResponse{CertificateChainDer: k.chain}, k.err
}

func (k *portKeys) SignHandshake(
	ctx context.Context, request *pb.SignHandshakeRequest, _ ...grpc.CallOption,
) (*pb.SignHandshakeResponse, error) {
	signature, err := signWith(k.key)(ctx, request.GetTranscriptHash())
	return &pb.SignHandshakeResponse{Signature: signature}, err
}

func TestPortCertificate(t *testing.T) {
	t.Parallel()
	armory := &portKeys{key: newKey(t)}
	certificate := PortCertificate(armory)

	first, err := certificate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	second, err := certificate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Certificate[0], second.Certificate[0]) {
		t.Error("two connections got different temporary certificates")
	}

	armory.chain = [][]byte{application(t, armory.key).Certificate[0], {1}}
	shown, err := certificate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(shown.Certificate, armory.chain, bytes.Equal) ||
		!armory.key.PublicKey.Equal(shown.Leaf.PublicKey) {
		t.Error("the port does not show armory's certificates")
	}
	message := slices.Concat(serverHandshakeText, make([]byte, 32))
	signature, err := crypto.SignMessage(shown.PrivateKey.(crypto.Signer), rand.Reader, message, crypto.SHA256)
	if digest := sha256.Sum256(message); err != nil || !ecdsa.VerifyASN1(&armory.key.PublicKey, digest[:], signature) {
		t.Errorf("the handshake is not signed with armory's key: %v", err)
	}

	armory.err = pb.NewError(codes.FailedPrecondition, "not prepared", &pb.ErrorDetail{
		Reason: pb.ErrorReason_ERROR_REASON_KEY_HARDWARE_NOT_PREPARED,
	})
	got, err := certificate(t.Context())
	if got != nil ||
		pb.ErrorDetailOf(err).GetReason() != pb.ErrorReason_ERROR_REASON_KEY_HARDWARE_NOT_PREPARED {
		t.Errorf("the certificate after an error of armory = %v, %v", got, err)
	}
}

func TestWithoutListenThePortTakesIPv4AndIPv6(t *testing.T) {
	m := newMachine(t, func(m *machine) {
		config := m.config
		config.Listen = nil
		port, err := NewPort(config)
		if err != nil {
			t.Fatal(err)
		}
		m.Port = port
	})
	t.Cleanup(m.Close)
	m.address(t)
	port := m.listener.Addr().(*net.TCPAddr).Port
	certificate := application(t, newKey(t))
	for _, host := range []string{"127.0.0.1", "::1"} {
		connection, err := grpc.NewClient(
			"passthrough:///"+net.JoinHostPort(host, strconv.Itoa(port)),
			grpc.WithTransportCredentials(credentials.NewTLS(applicationTLS(&certificate))),
		)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = connection.Close() }()
		if err := adopt(t, pb.NewTrustClient(connection)); err != nil {
			t.Errorf("AdoptDevice() over %s = %v", host, err)
		}
	}
}

func TestThePortIsATCPPort(t *testing.T) {
	m := newMachine(t, func(m *machine) {
		m.config.Listen = func() (net.Listener, error) { return otherListener{}, nil }
	})
	if answer, err := m.OpenPort(t.Context(), nil); err == nil {
		t.Errorf("OpenPort() = %v", answer)
	}
}

type otherListener struct{ net.Listener }

func (otherListener) Addr() net.Addr { return &net.UnixAddr{Name: "other", Net: "unix"} }
func (otherListener) Close() error   { return nil }

func TestNewPortNeedsEveryField(t *testing.T) {
	t.Parallel()
	complete := newMachine(t, nil).config
	port, err := NewPort(complete)
	if err != nil {
		t.Fatal(err)
	}
	if port.limit != 10*time.Second {
		t.Errorf("the time limit is %v, want 10 seconds", port.limit)
	}
	for name, remove := range map[string]func(*Config){
		"Register":    func(c *Config) { c.Register = nil },
		"Calls":       func(c *Config) { c.Calls = nil },
		"Certificate": func(c *Config) { c.Certificate = nil },
		"Owner":       func(c *Config) { c.Owner = nil },
	} {
		config := complete
		remove(&config)
		if _, err := NewPort(config); err == nil {
			t.Errorf("NewPort() without %s returned no error", name)
		}
	}
}

// silent opens a connection and sends nothing.
func (m *machine) silent(t *testing.T) net.Conn {
	t.Helper()
	connection, err := net.Dial("tcp", m.address(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return connection
}

// ended waits until the machine has closed the connection.
func ended(connection net.Conn, limit time.Duration) bool {
	_ = connection.SetReadDeadline(time.Now().Add(limit))
	_, err := io.Copy(io.Discard, connection)
	var timeout net.Error
	return !errors.As(err, &timeout) || !timeout.Timeout()
}

func TestASilentConnectionEndsAfterTheTimeLimit(t *testing.T) {
	m := newMachine(t, func(m *machine) { m.limit = 100 * time.Millisecond })
	if !ended(m.silent(t), 5*time.Second) {
		t.Error("the connection is still open")
	}
}

func TestCloseEndsEveryConnectionAtOnce(t *testing.T) {
	m := newMachine(t, nil)
	client := m.dialAs(t, newKey(t))
	if err := adopt(t, client); err != nil {
		t.Fatal(err)
	}
	silent := m.silent(t)
	// The machine has accepted it when it knows both connections.
	for {
		m.listener.mu.Lock()
		known := len(m.listener.connections)
		m.listener.mu.Unlock()
		if known == 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	m.Close()
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("Close() took %v", took)
	}
	if connection, err := net.Dial("tcp", m.listener.Addr().String()); err == nil {
		_ = connection.Close()
		t.Error("the port is still open")
	}
	if !ended(silent, time.Second) {
		t.Error("the silent connection is still open")
	}
	if err := adopt(t, client); status.Code(err) != codes.Unavailable {
		t.Errorf("AdoptDevice() after Close() = %v", err)
	}
}

func TestClosedConnectionsAreForgotten(t *testing.T) {
	m := newMachine(t, nil)
	_ = m.silent(t).Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		m.listener.mu.Lock()
		known := len(m.listener.connections)
		m.listener.mu.Unlock()
		if known == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d connections are still known", known)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCloseEndsASignatureThatDoesNotCome(t *testing.T) {
	started, finished := make(chan struct{}), make(chan error, 1)
	m := newMachine(t, func(m *machine) {
		certificate := application(t, m.key)
		m.config.Certificate = MachineCertificate(
			func(context.Context) ([][]byte, error) { return certificate.Certificate, nil },
			func(ctx context.Context, _ []byte) ([]byte, error) {
				close(started)
				select {
				case <-ctx.Done():
				case <-time.After(5 * time.Second):
				}
				finished <- ctx.Err()
				return nil, errors.New("no signature")
			},
		)
	})
	client := m.dialAs(t, newKey(t))
	go func() { _, _ = client.AdoptDevice(t.Context(), &pb.AdoptDeviceRequest{}) }()
	<-started
	m.Close()
	if err := <-finished; !errors.Is(err, context.Canceled) {
		t.Errorf("the signature ended with %v, want it to be cancelled", err)
	}
}

func TestASignatureHasATimeLimit(t *testing.T) {
	limits := make(chan error, 1)
	m := newMachine(t, func(m *machine) {
		m.limit = 100 * time.Millisecond
		certificate := application(t, m.key)
		m.config.Certificate = MachineCertificate(
			func(context.Context) ([][]byte, error) { return certificate.Certificate, nil },
			func(ctx context.Context, _ []byte) ([]byte, error) {
				select {
				case <-ctx.Done():
				case <-time.After(5 * time.Second):
				}
				select {
				case limits <- ctx.Err():
				default:
				}
				return nil, errors.New("no signature")
			},
		)
	})
	if err := adopt(t, m.dialAs(t, newKey(t))); status.Code(err) != codes.Unavailable {
		t.Errorf("AdoptDevice() = %v, want no connection", err)
	}
	if err := <-limits; !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the signature ended with %v, want the time limit", err)
	}
}

func TestOneHandshakeIsSignedAtATime(t *testing.T) {
	var running, most atomic.Int32
	var calls atomic.Int32
	m := newMachine(t, func(m *machine) {
		certificate := application(t, m.key)
		m.config.Certificate = MachineCertificate(
			func(context.Context) ([][]byte, error) { return certificate.Certificate, nil },
			func(ctx context.Context, transcriptHash []byte) ([]byte, error) {
				if now := running.Add(1); now > most.Load() {
					most.Store(now)
				}
				defer running.Add(-1)
				time.Sleep(5 * time.Millisecond)
				// The first one fails, and the others still get their turn.
				if calls.Add(1) == 1 {
					return nil, errors.New("armory does not answer")
				}
				return signWith(m.key)(ctx, transcriptHash)
			},
		)
	})
	if err := adopt(t, m.dialAs(t, newKey(t))); status.Code(err) != codes.Unavailable {
		t.Fatalf("AdoptDevice() without a signature = %v", err)
	}
	var clients []pb.TrustClient
	for range 8 {
		clients = append(clients, m.dialAs(t, newKey(t)))
	}
	results := make(chan error)
	for _, client := range clients {
		go func() {
			_, err := client.AdoptDevice(t.Context(), &pb.AdoptDeviceRequest{})
			results <- err
		}()
	}
	for range clients {
		if err := <-results; err != nil {
			t.Errorf("AdoptDevice() = %v", err)
		}
	}
	if got := most.Load(); got != 1 {
		t.Errorf("armory had %d signatures to make at one time", got)
	}
}

// The identity key signs the message of a TLS 1.3 server and nothing else.
func TestTheIdentityKeySignsOnlyHandshakes(t *testing.T) {
	t.Parallel()
	key := newKey(t)
	signer := handshakeSigner{
		ctx:    t.Context(),
		sign:   signWith(key),
		public: key.Public(),
		turn:   make(chan struct{}, 1),
	}
	server := strings.Repeat(" ", 64) + "TLS 1.3, server CertificateVerify\x00" + strings.Repeat("h", 32)
	for name, test := range map[string]struct {
		message string
		valid   bool
	}{
		"a server's handshake": {server, true},
		"a client's handshake": {strings.Replace(server, "server", "client", 1), false},
		"another text":         {"a certificate", false},
	} {
		signature, err := crypto.SignMessage(signer, rand.Reader, []byte(test.message), crypto.SHA256)
		if (err == nil) != test.valid {
			t.Errorf("signing %s: %v", name, err)
		}
		digest := sha256.Sum256([]byte(test.message))
		if test.valid && !ecdsa.VerifyASN1(&key.PublicKey, digest[:], signature) {
			t.Errorf("the signature of %s is wrong", name)
		}
	}
	if _, err := signer.Sign(rand.Reader, make([]byte, 32), crypto.SHA256); err == nil {
		t.Error("Sign() signed a digest")
	}
}

// answers are admiralty and armory on their Unix sockets.
type answers struct {
	pb.TrustClient
	pb.KeysClient

	err error
}

func (a answers) GetOwner(context.Context, *emptypb.Empty, ...grpc.CallOption) (*pb.GetOwnerResponse, error) {
	return &pb.GetOwnerResponse{OwnerSpiffeId: "owner"}, a.err
}

func (a answers) GetMachineCertificate(
	context.Context, *emptypb.Empty, ...grpc.CallOption,
) (*pb.GetMachineCertificateResponse, error) {
	return &pb.GetMachineCertificateResponse{CertificateChainDer: [][]byte{{1}, {2}}}, a.err
}

func (a answers) SignHandshake(
	_ context.Context, request *pb.SignHandshakeRequest, _ ...grpc.CallOption,
) (*pb.SignHandshakeResponse, error) {
	digest := sha512.Sum384(request.GetTranscriptHash())
	return &pb.SignHandshakeResponse{Signature: digest[:]}, a.err
}

func TestTheCallsToAdmiraltyAndArmory(t *testing.T) {
	t.Parallel()
	owner, err := Owner(answers{})(t.Context())
	if err != nil || owner != "owner" {
		t.Errorf("Owner() = %q, %v", owner, err)
	}
	chain, err := Chain(answers{})(t.Context())
	if err != nil || !slices.EqualFunc(chain, [][]byte{{1}, {2}}, bytes.Equal) {
		t.Errorf("Chain() = %v, %v", chain, err)
	}
	want := sha512.Sum384([]byte("hash"))
	signature, err := Sign(answers{})(t.Context(), []byte("hash"))
	if err != nil || !bytes.Equal(signature, want[:]) {
		t.Errorf("Sign() = %v, %v", signature, err)
	}

	locked := answers{err: pb.NewError(codes.FailedPrecondition, "locked", &pb.ErrorDetail{
		Reason: pb.ErrorReason_ERROR_REASON_KEY_HARDWARE_LOCKED,
	})}
	_, ownerErr := Owner(locked)(t.Context())
	_, chainErr := Chain(locked)(t.Context())
	_, signErr := Sign(locked)(t.Context(), nil)
	for name, err := range map[string]error{"Owner": ownerErr, "Chain": chainErr, "Sign": signErr} {
		if pb.ErrorDetailOf(err).GetReason() != pb.ErrorReason_ERROR_REASON_KEY_HARDWARE_LOCKED {
			t.Errorf("%s() lost the reason of the error: %v", name, err)
		}
	}
}
