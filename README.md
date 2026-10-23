# Meshsage Go Runtime

This repository contains the Go peer-to-peer runtime for Meshsage. It provides libp2p networking, encrypted messaging and group protocols, local SQLite storage, relay/mailbox services, and the native API used by the Flutter client through Dart FFI.

## Runtime modes

- **Client:** connects to peers and can use AutoRelay and hole punching. Use `-client-only` to enforce the restricted client mode and its smaller resource limits.
- **Dedicated relay:** use `-dedicated` to enable dedicated relay behavior and resource limits. Add `-force-public` only when the host is intentionally reachable from the public network.
- **Terminal client:** add `-tui` to run the node with the interactive terminal interface.
- **Flutter native library:** `cmd/libmeshsage` exports the C ABI used by Dart FFI. Platform builds require the matching CGo compiler, platform SDK, and Dart API headers.

Node identities and the database are stored under `.data/` by default. Set explicit paths and preserve the identity together with its database when moving or restoring a node. See [runtime operations](docs/runtime-operations.md) for commands, TURN setup, verification, and migration procedures.

## Build and test

The module requires Go 1.25.7 or newer. Build and run the node from this directory; this Go runtime build does not require the Flutter application:

```sh
go build -o meshsage ./cmd/node
./meshsage -client-only -tui
```

The full repository suite is `go test ./...`; it also compiles the CGo Dart FFI package, which requires a C toolchain and the Dart API headers configured for `cmd/libmeshsage`. To run the core Go packages and integration test packages without that FFI package, use:

```sh
go test ./pkg/... ./tests/...
```

Native FFI builds are platform-specific and use CGo. The checked-in Android build script contains a machine-specific NDK path; review and configure it for the build host before using it. More detail is in [runtime operations](docs/runtime-operations.md).

## Security and compatibility

Message contents are encrypted between peers; relays provide transport and store-and-forward services. Protect each node's identity and database files. Only explicitly dedicated infrastructure nodes join the HMAC-authenticated relay metadata cluster. Each must load the same high-entropy cluster key from a protected `CLUSTER_SECRET_FILE`; ordinary, client-only, hybrid and FFI nodes do not need the server secret and cannot publish cluster events. This HMAC protects cluster metadata only and does not change end-to-end encryption. See [runtime operations](docs/runtime-operations.md) for provisioning and coordinated rotation. Blockchain v2 block-query protocols require the authenticated migration path for legacy ledgers. Review [security upgrade compatibility and migration](docs/security-upgrade.md) before upgrading an existing deployment.

## Protocol and implementation notes

- [Core protocol specification](docs/protocol.md)
- [System architecture and subsystem diagrams](architecture_diagrams.md). These diagrams provide subsystem context; use the protocol specification and upgrade guide for current compatibility details.
- [Runtime operations](docs/runtime-operations.md)
- [Security upgrade compatibility and migration](docs/security-upgrade.md)
- [Changelog](CHANGELOG.md)
- [Project status](PROJECT_STATUS.md)

## **💖 Support the Developer**

If you find **Meshsage** useful and would like to support its development, feel free to make a donation:

*   **☕ Ko-fi**: [ko-fi.com/nicabreon](https://ko-fi.com/nicabreon)
*   **🪙 Bitcoin (BTC)**: `bc1qmj23p2uye2nlp76wz2rncqhnv0zc3l48lsl32d`
*   **🪙 Ethereum (ETH / USDT)**: `0xd65f29994fa6b4dbaac5f8b96d0342e739fd71eb`
*   **🪙 Solana (SOL)**: `EptZbaSqaa3YLnCz3YAg57pdCdz5Smx3ERZvG83GjArU`

Your support is highly appreciated!

The project is licensed under the MIT License; see [LICENSE](LICENSE).
