# Sovereignite API

`github.com/sovereignite/signal` holds the Sovereignite gRPC/protobuf API
definitions — the wire contract shared by every Sovereignite service (identity,
discovery, trust, bootstrap, key validation). The protobuf schema lives in
`v1/sovereignite.proto`; the generated Go bindings (protobuf message types and
gRPC service stubs) are committed alongside it under `v1/`.

`socket/` holds what every service uses to reach the others: `Serve` answers
calls on the listening socket systemd passes to the process, and `Dial` connects
to `/run/sovereignite/<service>.sock`, which makes systemd start that service.

`network/` holds the TCP port on which armory, admiralty and drydock answer the
user's application. `NewPort` takes the calls that the application may make, the
certificate of the service and a function that returns the machine's owner. The
comment at the top of `v1/sovereignite.proto` says who may call and how both sides
prove their keys. The service's systemd unit has to allow the port:

    SocketBindAllow=ipv6:tcp
    RestrictAddressFamilies=AF_UNIX AF_INET6 AF_NETLINK

Without an owner, the machine answers only callers on the network of its network
card. `AF_NETLINK` is for the list of the interfaces, and `/sys/class/net` says which
of them are real devices.

`network/networktest` opens the port on 127.0.0.1 for the tests of the services.

## Build & test

Requires Go 1.26.5 (see `go.mod`). The test suite additionally needs `protoc`,
`protoc-gen-go`, and `protoc-gen-go-grpc` on `PATH` to verify that the committed
bindings are reproducible.

    go build ./...
    go test ./...
