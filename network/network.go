// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

// Package network answers the user's application on a TCP port. The
// comment at the top of v1/sovereignite.proto says who may call and how both sides
// prove their keys.
package network

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	pb "github.com/sovereignite/signal/v1"
)

// waitLimit is how long a connection may take until both sides have proven their
// keys, and how long a call waits for the machine's owner.
const waitLimit = 10 * time.Second

// Config says what a port answers, with which key, and to whom. Listen and Local
// are for tests, Service is only for OpenPort, and every other field is needed.
type Config struct {
	// Service is the name of the service, as in socket.Path. It is empty for a port
	// that Open opens.
	Service string
	// Register registers the service's calls, as for socket.Serve.
	Register func(*grpc.Server)
	// Calls are the full names of the calls that the application may make, for
	// example pb.Trust_AdoptDevice_FullMethodName, and of the streams it may open.
	// Every other call and stream is refused.
	Calls []string
	// Certificate returns the certificate and the key of the service. Every new
	// connection asks for it, so it can change while the port is open. ctx ends
	// when the connection has taken too long.
	Certificate func(ctx context.Context) (*tls.Certificate, error)
	// Owner returns the SPIFFE ID of the machine's owner, or "" if it has none.
	// Every call asks for it, and every message that a stream sends. A call is
	// refused if Owner returns an error or takes too long, and a stream ends.
	Owner func(ctx context.Context) (string, error)
	// Listen opens the port. Without it, the kernel picks one for all of the
	// machine's addresses.
	Listen func() (net.Listener, error)
	// Local says whether a caller is on the machine's local network, which matters
	// while it has no owner. own is the machine's address of the connection. Without
	// it, the local network is the one of the machine's wired network card.
	Local func(own, caller net.Addr) (bool, error)
}

// Owner asks admiralty for the machine's owner, for Config.Owner.
func Owner(trust pb.TrustClient) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		answer, err := trust.GetOwner(ctx, &emptypb.Empty{})
		if err != nil {
			return "", fmt.Errorf("ask admiralty for the owner: %w", err)
		}
		return answer.GetOwnerSpiffeId(), nil
	}
}

// Port is the TCP port on which a service answers the application. It implements
// the NetworkPort service.
type Port struct {
	pb.UnimplementedNetworkPortServer

	config Config
	// ctx ends with Close.
	ctx    context.Context
	cancel context.CancelFunc

	limit time.Duration

	mu       sync.Mutex
	server   *grpc.Server
	listener *listener
	number   uint32
}

// NewPort returns the port of a service. Open or OpenPort opens it.
func NewPort(config Config) (*Port, error) {
	if config.Register == nil || len(config.Calls) == 0 ||
		config.Certificate == nil || config.Owner == nil {
		return nil, errors.New("the configuration of the network port is incomplete")
	}
	if config.Listen == nil {
		// One IPv6 socket that also takes IPv4 connections.
		config.Listen = func() (net.Listener, error) { return net.Listen("tcp", ":0") }
	}
	if config.Local == nil {
		config.Local = fromWiredNetwork
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Port{config: config, ctx: ctx, cancel: cancel, limit: waitLimit}, nil
}

// Open opens the port and returns its number. If it is open already, the number
// stays the same.
func (p *Port) Open() (uint32, error) {
	answer, err := p.OpenPort(p.ctx, &emptypb.Empty{})
	return answer.GetPort(), err
}

// OpenPort implements the NetworkPort service. The first call opens the port.
func (p *Port) OpenPort(context.Context, *emptypb.Empty) (*pb.ServicePort, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil {
		return nil, status.Error(codes.Unavailable, p.config.Service+" is stopping")
	}
	if p.server == nil {
		if err := p.open(); err != nil {
			return nil, status.Errorf(codes.Internal, "open the port of %s: %v", p.config.Service, err)
		}
	}
	return &pb.ServicePort{Service: p.config.Service, Port: p.number}, nil
}

func (p *Port) open() error {
	tcp, err := p.config.Listen()
	if err != nil {
		return err
	}
	address, ok := tcp.Addr().(*net.TCPAddr)
	if !ok {
		_ = tcp.Close()
		return fmt.Errorf("%s is not a TCP address", tcp.Addr())
	}
	p.number = uint32(address.Port)
	p.listener = &listener{Listener: tcp, connections: map[*connection]struct{}{}}
	p.server = grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion:     tls.VersionTLS13,
			GetCertificate: p.certificate,
			// CheckApplication verifies the certificate: no CA signed it.
			ClientAuth: tls.RequireAnyClientCert,
			VerifyConnection: func(state tls.ConnectionState) error {
				_, err := CheckApplication(state.PeerCertificates[0])
				return err
			},
			// A resumed session would skip both certificates.
			SessionTicketsDisabled: true,
		})),
		grpc.ConnectionTimeout(p.limit),
		grpc.UnaryInterceptor(p.answer),
		grpc.StreamInterceptor(p.answerStream),
	)
	p.config.Register(p.server)
	go func() {
		err := p.server.Serve(p.listener)
		if err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			slog.Error("the network port ended", "service", p.config.Service, "error", err)
		}
	}()
	return nil
}

// Close ends the port and every connection at once.
func (p *Port) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cancel()
	if p.server == nil {
		return
	}
	// Stop waits for connections that have not proven their keys yet.
	p.listener.closeAll()
	p.server.Stop()
}

// certificate returns the certificate and the key for one new connection.
func (p *Port) certificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	// The key is used after this function has returned, so the time limit ends ctx
	// and not this function.
	ctx, cancel := context.WithTimeout(p.ctx, p.limit)
	context.AfterFunc(ctx, cancel)
	certificate, err := p.config.Certificate(ctx)
	if err != nil {
		// The application only sees that the connection ended.
		slog.Error("a network connection got no certificate", "service", p.config.Service, "error", err)
	}
	return certificate, err
}

// answer passes a call on if the application may make it.
func (p *Port) answer(
	ctx context.Context,
	request any,
	info *grpc.UnaryServerInfo,
	handler grpc.UnaryHandler,
) (any, error) {
	if !slices.Contains(p.config.Calls, info.FullMethod) {
		return nil, refuseCall(info.FullMethod)
	}
	if err := p.checkCaller(ctx); err != nil {
		return nil, err
	}
	return handler(ctx, request)
}

// answerStream passes a stream on if the application may open it. The stream ends
// before a message to a caller that may no longer have it, because the machine can
// get an owner while the stream is open.
func (p *Port) answerStream(
	server any,
	stream grpc.ServerStream,
	info *grpc.StreamServerInfo,
	handler grpc.StreamHandler,
) error {
	if !slices.Contains(p.config.Calls, info.FullMethod) {
		return refuseCall(info.FullMethod)
	}
	if err := p.checkCaller(stream.Context()); err != nil {
		return err
	}
	return handler(server, checkedStream{ServerStream: stream, port: p})
}

// checkedStream checks the caller before each message it sends.
type checkedStream struct {
	grpc.ServerStream

	port *Port
}

func (s checkedStream) SendMsg(message any) error {
	if err := s.port.checkCaller(s.Context()); err != nil {
		return err
	}
	return s.ServerStream.SendMsg(message)
}

func refuseCall(method string) error {
	return status.Errorf(codes.Unimplemented, "%s is not answered on the network", method)
}

// Application returns the SPIFFE ID of the application that makes a call. ctx is the
// one of the call.
func Application(ctx context.Context) (string, error) {
	caller, ok := peer.FromContext(ctx)
	if !ok {
		return "", status.Error(codes.Unauthenticated, "the caller is not known")
	}
	connection, ok := caller.AuthInfo.(credentials.TLSInfo)
	if !ok || len(connection.State.PeerCertificates) == 0 {
		return "", status.Error(codes.Unauthenticated, "the caller has no certificate")
	}
	name, err := CheckApplication(connection.State.PeerCertificates[0])
	if err != nil {
		return "", status.Error(codes.Unauthenticated, err.Error())
	}
	return name, nil
}

// checkCaller refuses everybody but the owner with PermissionDenied. Without an owner
// it refuses callers from outside the machine's wired local network with
// Unauthenticated, so that the application can tell the two apart by the code.
func (p *Port) checkCaller(ctx context.Context) error {
	name, err := Application(ctx)
	if err != nil {
		return err
	}
	owner, err := p.owner(ctx)
	if err != nil {
		return status.Errorf(codes.Unavailable, "who the owner is could not be found out: %v", err)
	}
	if owner != "" {
		if name != owner {
			return status.Error(codes.PermissionDenied, "this machine has another owner")
		}
		return nil
	}
	// Application has found the caller.
	caller, _ := peer.FromContext(ctx)
	local, err := p.config.Local(caller.LocalAddr, caller.Addr)
	if err != nil {
		return status.Errorf(codes.Unavailable, "read the machine's networks: %v", err)
	}
	if !local {
		return status.Error(
			codes.Unauthenticated,
			"this machine has no owner yet and only answers on its wired network",
		)
	}
	return nil
}

// owner asks for the machine's owner, and does not wait longer than the limit for
// the answer.
func (p *Port) owner(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, p.limit)
	defer cancel()
	type answer struct {
		owner string
		err   error
	}
	answers := make(chan answer, 1)
	go func() {
		owner, err := p.config.Owner(ctx)
		answers <- answer{owner, err}
	}()
	select {
	case got := <-answers:
		return got.owner, got.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// listener knows its open connections, so that they can be closed at any time.
type listener struct {
	net.Listener

	mu          sync.Mutex
	closed      bool
	connections map[*connection]struct{}
}

type connection struct {
	net.Conn

	listener *listener
}

func (l *listener) Accept() (net.Conn, error) {
	accepted, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		_ = accepted.Close()
		return nil, net.ErrClosed
	}
	c := &connection{Conn: accepted, listener: l}
	l.connections[c] = struct{}{}
	return c, nil
}

func (c *connection) Close() error {
	c.listener.mu.Lock()
	delete(c.listener.connections, c)
	c.listener.mu.Unlock()
	return c.Conn.Close()
}

func (l *listener) closeAll() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for c := range l.connections {
		_ = c.Conn.Close()
	}
}
