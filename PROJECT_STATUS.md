# Meshsage Go runtime status

Updated: 2026-10-23.

This status covers the Go node, SDK, native CGo FFI, protocol and storage tests,
and operator tools in this repository. Mobile UI releases and their version
codes are maintained separately.

## Current implementation

- Authenticated prekey exchange, Double Ratchet messaging, bounded receive
  session archives for concurrent initiation, replay protection and durable
  receive-state commits.
- Offline mailboxes with per-relay cursors, explicit acknowledgements, bounded
  pages, notification-driven fetches and configurable fallback polling.
- Signed group metadata, authorized membership controls, sender-key rotation,
  atomic joins/control application and persisted retry state.
- Ledger v2 validation, incremental/retry-aware synchronization and an explicit
  offline validator-authorized migration command.
- Client-only discovery suppression/backoff, stable runtime start/stop/reconnect
  handling and Bitswap startup connection backfill.
- Authenticated profile updates with coupled CID/key refresh, restart restoration,
  retryable avatar downloads and protection against stale download completion.
- Optional short-lived TURN credential issuance over pinned relay connections.
- Dedicated-only HMAC cluster metadata with a validated private key file; ordinary,
  client-only, hybrid and FFI nodes do not load the key or publish cluster events.
- Go CLI and SDK entry points, CGo FFI exports, migration and live verification
  tools, plus a private-file identity generator.

## Verification

Run the current checks from the repository root on a host with the full-suite
CGo/Dart-header prerequisites described in [README.md](README.md):

```sh
GOMAXPROCS=2 go test -p 2 -race ./...
GOMAXPROCS=2 go vet -p 2 ./...
```

Regression coverage includes malformed/forged envelopes, prekey identity binding,
concurrent session establishment, restart persistence, skipped-key/replay behavior,
group command authorization and transactions, mailbox pagination, alias/ledger
validation, profile refresh and broadcast lifetime, Bitswap preconnected transfer,
TURN expiry/authorization and runtime lifecycle handling. See the `_test.go` files
for executable assertions and [CHANGELOG.md](CHANGELOG.md) for the update summary.

Passing these checks is evidence for their tested scenarios. It does not establish
unlimited capacity, formal cryptographic correctness or a completed independent
security audit. Live network tools are opt-in and require their own operational
setup; see [runtime operations](docs/runtime-operations.md).

## Upgrade and operational requirements

- Preserve each node's stable identity and database encryption material together
  with its database and receipt/session tables.
- Follow [security upgrade and migration](docs/security-upgrade.md) before loading
  a legacy ledger or re-signing legacy group metadata. Startup does not silently
  rewrite an incompatible ledger or bypass a group signature failure.
- Provision one high-entropy cluster key file (`CLUSTER_SECRET_FILE`) to every
  dedicated member. Dedicated startup rejects a missing, unsafe or invalid file
  before identity, network or database initialization. The old `CLUSTER_SECRET`
  variable and public built-in fallback are not accepted. Rotate all cluster
  members together; ordinary/client/FFI nodes do not receive this server key.
- Keep coturn's REST shared secret on trusted servers. Deploy coturn separately;
  the Go credential issuer does not create users through coturn's admin interface.
- Relay availability, block retention and an authenticated key share determine
  whether an offline photo/message can be recovered. First-time avatar access
  cannot obtain a private key from public profile metadata.

Current source references: [protocol](docs/protocol.md),
[operations](docs/runtime-operations.md), [security](docs/security-upgrade.md).
Historical walkthroughs and stability reports remain point-in-time evidence.
Multi-device synchronization and an independent cryptographic audit remain
separate future work; this document does not mark the project production-certified.
