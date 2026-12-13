// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package socket

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const childVariable = "SOCKET_TEST_CHILD"

type addressServer struct {
	pb.UnimplementedAddressServer
}

func (addressServer) DeriveULA(_ context.Context, request *pb.DeriveULARequest) (*pb.DeriveULAResponse, error) {
	if request.GetIpnsName() == "" {
		return nil, status.Error(codes.InvalidArgument, "ipns_name is required")
	}
	return &pb.DeriveULAResponse{Ula: "fd00::/48"}, nil
}

func register(server *grpc.Server) {
	pb.RegisterAddressServer(server, addressServer{})
}

func TestMain(m *testing.M) {
	if os.Getenv(childVariable) == "" {
		os.Exit(m.Run())
	}
	// systemd sets LISTEN_PID between fork and exec; a Go parent cannot.
	if err := os.Setenv("LISTEN_PID", fmt.Sprint(os.Getpid())); err != nil {
		panic(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := Serve(ctx, register); err != nil {
		panic(err)
	}
}

func shortSocketPath(t *testing.T) string {
	t.Helper()
	// A socket path is limited to about 100 bytes, t.TempDir() can be longer.
	directory, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return filepath.Join(directory, "s.sock")
}

func TestServeUsesTheInheritedSocket(t *testing.T) {
	path := shortSocketPath(t)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	file, err := listener.File()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()

	// The call is made before the service runs, as with a .socket unit.
	connection, err := DialPath(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	type result struct {
		response *pb.DeriveULAResponse
		err      error
	}
	results := make(chan result, 1)
	go func() {
		response, err := pb.NewAddressClient(connection).DeriveULA(ctx, &pb.DeriveULARequest{IpnsName: "k"})
		results <- result{response, err}
	}()

	child := exec.Command(os.Args[0])
	child.Env = append(os.Environ(), childVariable+"=1", "LISTEN_FDS=1")
	child.ExtraFiles = []*os.File{file}
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	}()

	got := <-results
	if got.err != nil {
		t.Fatal(got.err)
	}
	if got.response.GetUla() != "fd00::/48" {
		t.Fatalf("ula = %q", got.response.GetUla())
	}
}

func TestServeSaysThatItGotTwoSockets(t *testing.T) {
	child := exec.Command(os.Args[0])
	child.Env = append(os.Environ(), childVariable+"=1", "LISTEN_FDS=2")
	for range 2 {
		listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: shortSocketPath(t), Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = listener.Close() }()
		file, err := listener.File()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = file.Close() }()
		child.ExtraFiles = append(child.ExtraFiles, file)
	}
	output, err := child.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "systemd passed 2 sockets, want 1") {
		t.Fatalf("Serve() with two sockets: %v: %s", err, output)
	}
}

func TestServeRefusesToStartWithoutASocket(t *testing.T) {
	if err := Serve(context.Background(), register); !errors.Is(err, ErrNotActivated) {
		t.Fatalf("Serve() = %v, want ErrNotActivated", err)
	}
}

func TestCallerGetsTheServiceErrorAndServeEndsWithContext(t *testing.T) {
	path := shortSocketPath(t)
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- ServeListener(ctx, listener, register) }()

	connection, err := DialPath(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pb.NewAddressClient(connection).DeriveULA(ctx, &pb.DeriveULARequest{})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("error = %v, want InvalidArgument", err)
	}
	_ = connection.Close()
	cancel()
	if err := <-served; err != nil {
		t.Fatalf("ServeListener() = %v", err)
	}
}
