# Sovereignite API

`github.com/sovereignite/signal` holds the Sovereignite gRPC/protobuf API
definitions — the wire contract shared by every Sovereignite service (identity,
discovery, trust, bootstrap, key validation). The protobuf schema lives in
`v1/sovereignite.proto`; the generated Go bindings (protobuf message types and
gRPC service stubs) are committed alongside it under `v1/`.

`socket/` holds what every service uses to reach the others: `Serve` answers
calls on the listening socket systemd passes to the process, and `Dial` connects
to `/run/sovereignite/<service>.sock`, which makes systemd start that service.

## Build & test

Requires Go 1.26.5 (see `go.mod`). The test suite additionally needs `protoc`,
`protoc-gen-go`, and `protoc-gen-go-grpc` on `PATH` to verify that the committed
bindings are reproducible.

    go build ./...
    go test ./...
