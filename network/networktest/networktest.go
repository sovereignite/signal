// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

// Package networktest lets a test call a service on its network port.
package networktest

import (
	"net"

	"github.com/sovereignite/signal/network"
)

// OnLoopback opens the port on 127.0.0.1 only.
func OnLoopback(config *network.Config) {
	config.Listen = func() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
}
