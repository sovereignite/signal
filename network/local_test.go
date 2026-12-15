// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package network

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func interfaceWith(t *testing.T, name string, addresses ...string) networkInterface {
	t.Helper()
	result := networkInterface{name: name}
	for _, address := range addresses {
		ip, network, err := net.ParseCIDR(address)
		if err != nil {
			t.Fatal(err)
		}
		result.addresses = append(result.addresses, &net.IPNet{IP: ip, Mask: network.Mask})
	}
	return result
}

// sysfs is a folder like /sys/class/net, in which only some interfaces have a
// device, and of those the wireless ones have "wireless".
func sysfs(t *testing.T, interfaces []networkInterface, physical, wireless []string) string {
	t.Helper()
	folder := t.TempDir()
	for _, one := range interfaces {
		paths := []string{filepath.Join(folder, one.name)}
		if slices.Contains(physical, one.name) {
			paths = append(paths, filepath.Join(folder, one.name, "device"))
		}
		if slices.Contains(wireless, one.name) {
			paths = append(paths, filepath.Join(folder, one.name, "wireless"))
		}
		for _, path := range paths {
			if err := os.MkdirAll(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	return folder
}

func TestOnlyTheWiredNetworkIsLocal(t *testing.T) {
	t.Parallel()
	all := []networkInterface{
		interfaceWith(t, "lo", "127.0.0.1/8", "::1/128"),
		interfaceWith(t, "eno1", "192.0.2.7/24", "2001:db8:1::7/64", "fe80::7/64"),
		interfaceWith(t, "enp2s0", "198.51.100.7/24", "fe80::8/64"),
		// A VLAN has the link-local address of the card below it.
		interfaceWith(t, "eno1.1337", "10.13.37.7/24", "fe80::7/64"),
		interfaceWith(t, "cni0", "10.244.0.1/16", "fe80::9/64"),
		interfaceWith(t, "wg0", "10.99.0.1/24"),
		interfaceWith(t, "wlp3s0", "203.0.113.7/24", "fe80::a/64"),
	}
	folder := sysfs(t, all, []string{"eno1", "enp2s0", "wlp3s0"}, []string{"wlp3s0"})
	var interfaces []networkInterface
	for _, one := range all {
		isWired, err := wired(folder, one.name)
		if err != nil {
			t.Fatal(err)
		}
		if isWired {
			interfaces = append(interfaces, one)
		}
	}
	if len(interfaces) != 2 {
		t.Fatalf("the wired interfaces are %v", interfaces)
	}
	for _, test := range []struct {
		name, own, caller string
		want              bool
	}{
		{"the local network", "192.0.2.7", "192.0.2.200", true},
		{"IPv4 on the IPv6 socket", "::ffff:192.0.2.7", "::ffff:192.0.2.200", true},
		{"the local network, IPv6", "2001:db8:1::7", "2001:db8:1::99", true},
		{"one network over IPv6, another address", "2001:db8:1::7", "2001:db8:2::99", false},
		{"the internet", "192.0.2.7", "203.0.113.9", false},
		{"link-local", "fe80::7%eno1", "fe80::99%eno1", true},
		{"link-local of the second card", "fe80::8%enp2s0", "fe80::99%enp2s0", true},
		{"link-local without a zone", "fe80::7", "fe80::99", false},
		{"link-local from another card", "fe80::7%eno1", "fe80::99%enp2s0", false},
		{"link-local over the VLAN", "fe80::7%eno1.1337", "fe80::99%eno1.1337", false},
		{"link-local from the VLAN to the card", "fe80::7%eno1", "fe80::99%eno1.1337", false},
		{"VLAN 1337", "10.13.37.7", "10.13.37.99", false},
		{"VLAN 1337 to the card's address", "192.0.2.7", "10.13.37.99", false},
		{"a container", "10.244.0.1", "10.244.0.99", false},
		{"a container to the card's address", "192.0.2.7", "10.244.0.99", false},
		{"a tunnel", "10.99.0.1", "10.99.0.2", false},
		{"the second card", "198.51.100.7", "198.51.100.99", true},
		{"the second card's network to the first card's address", "192.0.2.7", "198.51.100.99", false},
		{"the machine itself", "192.0.2.7", "192.0.2.7", false},
		{"the machine itself, link-local", "fe80::7%eno1", "fe80::7%eno1", false},
		{"the machine itself over the loopback interface", "127.0.0.1", "127.0.0.1", false},
		{"Wi-Fi", "203.0.113.7", "203.0.113.99", false},
		{"link-local over Wi-Fi", "fe80::a%wlp3s0", "fe80::99%wlp3s0", false},
		{"Wi-Fi to the card's address", "192.0.2.7", "203.0.113.99", false},
	} {
		own, err := net.ResolveTCPAddr("tcp", net.JoinHostPort(test.own, "1"))
		if err != nil {
			t.Fatal(err)
		}
		caller, err := net.ResolveTCPAddr("tcp", net.JoinHostPort(test.caller, "2"))
		if err != nil {
			t.Fatal(err)
		}
		if got := local(own, caller, interfaces); got != test.want {
			t.Errorf("%s: local(%v, %v) = %v", test.name, own, caller, got)
		}
	}
	tcp, unix := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7)}, &net.UnixAddr{Net: "unix"}
	if local(unix, tcp, interfaces) || local(tcp, unix, interfaces) || local(nil, nil, interfaces) {
		t.Error("a connection without two TCP addresses is local")
	}
}

// The interfaces and addresses are those of the machine that runs the test.
func TestWiredInterfaces(t *testing.T) {
	t.Parallel()
	all, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	var loopback string
	for _, one := range all {
		path := filepath.Join(folder, one.Name)
		if one.Flags&net.FlagLoopback != 0 {
			loopback = one.Name
			path = filepath.Join(path, "device")
		}
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	interfaces, err := wiredInterfaces(folder)
	if err != nil {
		t.Fatal(err)
	}
	if len(interfaces) != 1 || interfaces[0].name != loopback ||
		!interfaces[0].has(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}) {
		t.Errorf("wiredInterfaces() = %+v", interfaces)
	}
	// A file where a folder has to be is an error, not an interface without a device.
	broken := filepath.Join(t.TempDir(), "net")
	if err := os.WriteFile(broken, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if interfaces, err := wiredInterfaces(broken); err == nil {
		t.Errorf("wiredInterfaces() of an unreadable list = %+v", interfaces)
	}
}
