// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

// Package socket connects the Sovereignite services to each other over the
// sockets systemd listens on for them.
package socket

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/coreos/go-systemd/v22/activation"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// ErrNotActivated means the process was not started by its systemd socket.
var ErrNotActivated = errors.New("systemd passed no listening socket; start the service through its .socket unit")

// Path returns the socket of the service with the given name. It matches
// ListenStream= in the service's .socket unit.
func Path(name string) string {
	return "/run/sovereignite/" + name + ".sock"
}

// Serve answers calls on the socket systemd passed to this process until ctx
// ends.
func Serve(ctx context.Context, register func(*grpc.Server)) error {
	listeners, err := activation.Listeners()
	if err != nil {
		return err
	}
	if len(listeners) > 1 {
		return fmt.Errorf("systemd passed %d sockets, want 1", len(listeners))
	}
	if len(listeners) == 0 || listeners[0] == nil {
		return ErrNotActivated
	}
	return ServeListener(ctx, listeners[0], register)
}

// ServeListener is Serve on a given listener.
func ServeListener(ctx context.Context, listener net.Listener, register func(*grpc.Server)) error {
	server := grpc.NewServer()
	register(server)
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopped)
		server.GracefulStop()
	})
	err := server.Serve(listener)
	if !stop() {
		<-stopped
	}
	return err
}

// Dial returns a client connection to the service with the given name. The
// first call on it makes systemd start the service.
func Dial(name string) (*grpc.ClientConn, error) {
	return DialPath(Path(name))
}

// DialPath is Dial for a socket at a given path.
func DialPath(path string) (*grpc.ClientConn, error) {
	return grpc.NewClient("unix://"+path, grpc.WithTransportCredentials(insecure.NewCredentials()))
}
