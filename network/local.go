// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package network

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
)

// networkInterfaces is where Linux lists the machine's network interfaces.
const networkInterfaces = "/sys/class/net"

// networkInterface is an interface of the machine with its own addresses and their
// networks.
type networkInterface struct {
	name      string
	addresses []*net.IPNet
}

// fromWiredNetwork says whether a connection came from a network that the machine is
// attached to with a wired network card. own is the machine's address of the
// connection.
func fromWiredNetwork(own, caller net.Addr) (bool, error) {
	interfaces, err := wiredInterfaces(networkInterfaces)
	if err != nil {
		return false, err
	}
	return local(own, caller, interfaces), nil
}

func wiredInterfaces(folder string) ([]networkInterface, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var interfaces []networkInterface
	for _, one := range all {
		isWired, err := wired(folder, one.Name)
		if err != nil {
			return nil, err
		}
		if !isWired {
			continue
		}
		addresses, err := one.Addrs()
		if err != nil {
			return nil, err
		}
		found := networkInterface{name: one.Name}
		for _, address := range addresses {
			if address, ok := address.(*net.IPNet); ok {
				found.addresses = append(found.addresses, address)
			}
		}
		interfaces = append(interfaces, found)
	}
	return interfaces, nil
}

// wired tells a wired network card from a wireless one and from what is made in
// software. The loopback interface, VLANs, bridges, tunnels and the interfaces of
// containers have no device. A Wi-Fi card has one, and also "wireless" or
// "phy80211".
func wired(folder, name string) (bool, error) {
	device, err := exists(filepath.Join(folder, name, "device"))
	if err != nil || !device {
		return false, err
	}
	for _, wireless := range []string{"wireless", "phy80211"} {
		found, err := exists(filepath.Join(folder, name, wireless))
		if err != nil || found {
			return false, err
		}
	}
	return true, nil
}

func exists(path string) (bool, error) {
	_, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// local says whether the caller is in a network of the interface that has the
// machine's address of the connection. The machine itself is not such a caller: its
// own connections do not come in on an interface with a device.
func local(own, caller net.Addr, interfaces []networkInterface) bool {
	ownTCP, ok := own.(*net.TCPAddr)
	if !ok {
		return false
	}
	callerTCP, ok := caller.(*net.TCPAddr)
	if !ok {
		return false
	}
	if slices.ContainsFunc(interfaces, func(one networkInterface) bool { return one.has(callerTCP) }) {
		return false
	}
	return slices.ContainsFunc(interfaces, func(one networkInterface) bool {
		return one.has(ownTCP) && one.reaches(callerTCP)
	})
}

// has says whether the address is one of the interface's own.
func (i networkInterface) has(address *net.TCPAddr) bool {
	return i.inZone(address) && slices.ContainsFunc(i.addresses, func(own *net.IPNet) bool {
		return own.IP.Equal(address.IP)
	})
}

// reaches says whether the address is in one of the interface's networks.
func (i networkInterface) reaches(address *net.TCPAddr) bool {
	return i.inZone(address) && slices.ContainsFunc(i.addresses, func(own *net.IPNet) bool {
		return own.Contains(address.IP)
	})
}

// inZone is false for a link-local IPv6 address of another interface: every
// interface has the same link-local network, so only the zone tells them apart.
func (i networkInterface) inZone(address *net.TCPAddr) bool {
	if address.IP.To4() != nil || !address.IP.IsLinkLocalUnicast() {
		return true
	}
	return address.Zone == i.name
}
