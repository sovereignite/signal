// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

// Package networktest lets a test call a service on its network port.
package networktest

import (
	"net"

	"github.com/sovereignite/signal/network"
)

// OnLoopback opens the port on 127.0.0.1 only, and lets that address call while the
// machine has no owner. On a real machine it may not: it is no physical network.
func OnLoopback(config *network.Config) {
	config.Listen = func() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	config.Local = func(_, caller net.Addr) (bool, error) {
		address, ok := caller.(*net.TCPAddr)
		return ok && address.IP.IsLoopback(), nil
	}
}
