# Runtime operations

Run these commands from the repository root. They document the commands and configuration currently exposed by the Go runtime.

## Build and run a node

The module requires Go 1.25.7 or newer. Build the terminal node and start a client-only node with its TUI:

```sh
go build -o meshsage ./cmd/node
./meshsage -client-only -tui \
  -identity ./.data/node.key \
  -db ./.data/node.db
```

The node creates its identity on first start. Keep that identity with its database: the identity also keys database encryption. The default identity and database paths are `./.data/node.key` and `./.data/node.db`.

Available `cmd/node` flags:

| Flag | Effect |
| --- | --- |
| `-port N` | Listen on the selected UDP port; `0` asks the operating system for a port. |
| `-peer MULTIADDR` | Connect using the supplied peer multiaddress instead of the built-in seed list. |
| `-client-only` | Force client-only behavior and reduced resource limits. |
| `-dedicated` | Enable dedicated relay behavior and relay resource limits. |
| `-force-public` | Force public reachability and enable the relay service; use only on a host configured for public service. |
| `-identity PATH` | Node identity key file. |
| `-db PATH` | SQLite database file. |
| `-debug` | Enable detailed debug logs. |
| `-tui` | Start the terminal user interface. |

For example, after provisioning the protected cluster key file described below, start a dedicated relay with persistent files in a chosen data directory:

```sh
CLUSTER_SECRET_FILE=/secure/path/cluster.secret \
  go run ./cmd/node -dedicated -force-public -port 4004 \
  -identity /var/lib/meshsage/node.key \
  -db /var/lib/meshsage/node.db
```

`-force-public` asserts a deployment condition; it does not configure DNS, firewall rules, coturn, or port forwarding. Confirm that the host and its network are prepared before advertising it as a public relay.

### Dedicated relay cluster key

Only a node started explicitly with `-dedicated` joins the HMAC-authenticated infrastructure cluster and can publish cluster events. Ordinary, client-only, hybrid and FFI nodes do not need the server key and cannot publish those events. Dedicated-node startup requires `CLUSTER_SECRET_FILE`; it fails before identity loading, network startup or database initialization when the file is missing, unsafe or invalid. Dedicated startup also rejects the legacy `CLUSTER_SECRET` environment variable. Do not combine `-dedicated` with `-client-only`.

Generate a unique key once for each independent cluster on the provisioning VPS, then deliver that same file securely to each of the three dedicated relays in that cluster. The file contains 64 hexadecimal characters representing 32 bytes, with an optional final newline. Generate those bytes with a cryptographically secure random source: the loader rejects all-zero keys and keys made by repeating a 1-, 2-, 4-, 8- or 16-byte pattern, but these checks do not establish the key's entropy. The file must be a process-owned regular file, not a symlink, readable only by its owner (`0600` or `0400`):

```sh
set -e
umask 077
( set -C; openssl rand -hex 32 > /secure/path/cluster.secret )
chmod 600 /secure/path/cluster.secret
```

The `set -C` redirection refuses to overwrite an existing file. Ensure the file is owned by the account that runs the relay process. Back up and distribute this file as a secret. Configure each dedicated relay to receive only the path in its process environment, for example:

```sh
CLUSTER_SECRET_FILE=/secure/path/cluster.secret \
  go run ./cmd/node -dedicated -force-public \
    -identity /var/lib/meshsage/node.key \
    -db /var/lib/meshsage/node.db
```

Configure PM2 or another process manager with the `CLUSTER_SECRET_FILE` path only; do not store the secret value in its process configuration, source control, command-line arguments, or logs. The key is separate from the TURN shared secret and from all end-to-end messaging keys.

The key authenticates cluster metadata events, not messages between users. It cannot replace or weaken end-to-end encryption. The old built-in fallback was public in the software, so anyone who knew the source could forge events authenticated with it; the dedicated-only file requirement removes that shared public trust key.

Rotate using a fresh cryptographically random 32-byte key. Unset the legacy `CLUSTER_SECRET` variable in every process-manager configuration; do not convert or reuse its value. Stop all three relays, provision the same new key file to all of them, then restart them. Do not run mixed keys; cluster HMAC events are not durably replayed through a mixed-key transition. Preserve the existing node identities and databases during rotation. Treat database, identity and key backups as private and keep old and new secret backups protected according to the recovery plan.

Include trusted cluster consumers, such as the separate FCM push daemon, in the same cutover. Those services must load the protected file with `protocol.LoadClusterSecretFile` and verify events with `protocol.VerifyClusterHMAC`; the exported mutable `ClusterSecretKey` has been removed. Upgrade their binaries before resuming notifications. An older consumer using the public fallback will reject the new relays' events and still accept forged events signed with the former public key. Give trusted consumers the file path through their process manager, while keeping the key out of ordinary messaging clients.

## TURN service and temporary credentials

The node exposes the TURN credential service only when it is started with `-dedicated` and both `MESH_TURN_SECRET_FILE` and `MESH_TURN_URLS` are set. Ordinary nodes and client-only nodes do not load the coturn shared secret. The secret file must contain at least 32 bytes and must not grant group write access or any world access; mode `0600` is suitable. Configure coturn separately in REST shared-secret mode with the same secret value. Coturn owns its realm configuration; pass that realm to `turn-check`. The ICE client receives URLs and temporary credentials and does not configure a realm.

Create a secret file without printing its value, then set the service configuration in the dedicated relay's environment:

```sh
set -e
umask 077
set -C  # Create once; do not replace an existing coturn shared secret.
openssl rand -base64 48 > /secure/path/turn-shared-secret
chmod 600 /secure/path/turn-shared-secret
export MESH_TURN_SECRET_FILE=/secure/path/turn-shared-secret
export MESH_TURN_URLS='turn:103.127.138.103:3478'
CLUSTER_SECRET_FILE=/secure/path/cluster.secret \
  go run ./cmd/node -dedicated -force-public \
  -identity /var/lib/meshsage/node.key \
  -db /var/lib/meshsage/node.db
```

This example uses the endpoint currently pinned by `pkg/turn` and is for an operator controlling that coturn deployment. For another deployment, update and distribute the client endpoint policy before changing this URL; clients reject other hosts or ports. `MESH_TURN_URLS` accepts one to four comma-separated `turn:` or `turns:` URLs without credentials, paths, query strings, or fragments. Keep the coturn realm consistent with the value passed to `turn-check`.

Credential requests use the authenticated libp2p peer identity. Returned TURN REST credentials are short-lived (one hour), bound to that peer, and rate-limited per peer and service-wide. The shared secret stays on the dedicated relay and coturn; do not place it in client configuration, source files, or command-line arguments.

## Tests and operational checks

Run core Go and integration test packages without compiling the CGo Dart FFI package:

```sh
go test ./pkg/... ./tests/...
```

The full repository command `go test ./...` also compiles `cmd/libmeshsage`, which requires a C toolchain and the Dart API headers configured for that package. The Go core and node command do not require a Flutter application checkout.

`live-client-test` is an opt-in network test. It creates temporary local identities and sends test messages through a relay, so run it only against a relay where such traffic is intended:

```sh
MESHSAGE_TEST_RELAY="$RELAY_MULTIADDR" go run ./cmd/live-client-test
```

Check a relay's v2 ledger query, committed tip, block body, and ping response with `verify-node`. Supply one or more full relay multiaddresses and the expected height for the deployment:

```sh
go run ./cmd/verify-node \
  -addr "$RELAY_MULTIADDR" \
  -expected-height "$EXPECTED_HEIGHT"
```

Test TURN credential issuance, two coturn allocations, permissions, and a packet echo with `turn-check`:

```sh
go run ./cmd/turn-check \
  -peer "$RELAY_MULTIADDR" \
  -realm "$COTURN_REALM"
```

Repeat `-peer` to provide relay failover targets. This check requires network access to both the libp2p relay and the configured TURN endpoint.

## Native FFI builds

`cmd/libmeshsage` exports a C ABI for Dart FFI and is built with CGo. On a configured macOS arm64 host, the repository's current build form is:

```sh
mkdir -p build/macos
CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 \
  go build -ldflags='-checklinkname=0' -buildmode=c-shared \
  -o build/macos/libmeshsage.dylib ./cmd/libmeshsage
```

The iOS archive and Android shared libraries require their respective Apple SDK or Android NDK cross-compilers and Dart API headers. `build_android.sh` currently hard-codes a host-specific NDK path. Review the platform script and CGo include path in `cmd/libmeshsage/main.go` before building on another machine. These scripts can also copy outputs into a sibling Flutter checkout when present.

## Generate a relay identity key

`gen-key` writes a new raw libp2p-marshaled private identity file and prints only its peer ID and output path. It creates the file with mode `0600` and refuses to overwrite an existing path. Create the parent directory first, then pass the resulting file to the node with `-identity`:

```sh
mkdir -p /secure/path
go run ./cmd/gen-key -out /secure/path/relay.key
CLUSTER_SECRET_FILE=/secure/path/cluster.secret \
  go run ./cmd/node -dedicated -identity /secure/path/relay.key \
  -db /var/lib/meshsage/node.db
```

## Ledger migration

Read [security upgrade compatibility and migration](security-upgrade.md) before upgrading a deployment with a legacy ledger. Stop the node and make a consistent backup, then use `migrate-ledger` on a separate staged copy. Its default mode audits read-only:

```sh
go build -o migrate-ledger ./cmd/migrate-ledger
./migrate-ledger \
  -db /staging/node-copy.db \
  -identity /secure/validator.key \
  -validator "$AUTHORIZED_VALIDATOR_PEER_ID"
```

Only an authorized validator identity is accepted. After reviewing the audit report and migration policy, apply to a disposable staged copy with distinct artifact paths:

```sh
./migrate-ledger \
  -db /staging/node-copy.db \
  -identity /secure/validator.key \
  -validator "$AUTHORIZED_VALIDATOR_PEER_ID" \
  -apply \
  -manifest /staging/migration-manifest.json \
  -legacy-export /staging/legacy-ledger-export.json
```

The optional `-deduplicate-same-owner` policy suppresses only later legacy alias registrations for the same alias and identical owner key; use it only when authorized validators have chosen that policy. Keep the original database, the staged result, and generated migration artifacts until the upgraded deployment is verified. The migration command does not replace the normal node's separate startup schema migrations.
