# Meshsage Go changelog

## 2026-10-23 — Runtime security and reliability updates

This entry records the Go changes since the previous committed runtime snapshot.
It is not a mobile APK version or a deployment record.

### Messaging and storage

- Validate prekey ownership, signatures, public-key encodings, payload sizes and
  bounded decompression before accepting protocol input.
- Preserve authenticated receive epochs when both peers initiate X3DH concurrently;
  select an active send epoch deterministically and retain bounded receive archives.
- Persist message receipts, ratchet changes, skipped-key consumption and delivery
  state atomically. Bind signed recovery requests to both peers and reject replay.
- Encrypt additional local secret columns and preserve compatible database history
  through transactional schema/secret migrations.
- Page mailbox fetches with durable per-relay cursors and explicit per-hash ACKs;
  retained failures do not block subsequent pages.

### Groups, aliases and ledger

- Bind group metadata/control signatures to canonical group and membership state.
  Authorize controls, retain command receipts, rotate keys and apply membership
  changes atomically; persist retryable outbox work.
- Build invitations from a consistent authorized membership/key snapshot and commit
  joins before subscription. Keep invalid legacy metadata rejected.
- Harden alias/cache identity checks and ledger v2 validation/synchronization.
  Provide an explicit validator-audited offline ledger migration command.

### Profiles, networking and native runtime

- Wait for bounded E2EE profile broadcasts rather than cancelling detached sends.
- Restore local profile runtime state after restart and return name, CID and key
  together through authenticated profile-update messages.
- Resolve fresh owner metadata during explicit refresh, reject unsigned relay cache
  records, preserve cached images on failure and recover through existing E2EE
  sessions when available.
- Make avatar download failures retryable; use versioned cache files and prevent a
  stale completion from replacing a newer CID/key pair.
- Backfill existing full connections when starting Bitswap; reduce broad discovery
  and fallback mailbox traffic for client-only nodes with healthy infrastructure.
- Stabilize FFI start/stop/reconnect and event-queue ownership, expose configurable
  mailbox fallback polling and synchronize tracked native interface declarations.

### TURN and operator tooling

- Add optional short-lived, identity-bound TURN credential issuance with bounded
  expiry/rate/authorization policy and pinned relay fetching. Keep shared secrets
  outside clients and document independent coturn deployment.
- Relocate coordinate/key utilities into separate `cmd` packages and add opt-in
  node, live-client, TURN and offline migration verification commands.
- Generate node identity files with mode 0600, exclusive creation, checked crypto
  errors and public-only command output.
- Restrict HMAC cluster membership to explicitly dedicated infrastructure nodes.
  Require a private, validated `CLUSTER_SECRET_FILE`, reject the legacy
  `CLUSTER_SECRET` environment variable and remove the public built-in fallback;
  ordinary, client-only, hybrid and FFI nodes cannot publish cluster events.
- Keep the cluster key separate from TURN and end-to-end messaging keys. Rotate
  it with all cluster members stopped and provisioned with the same replacement.
- Remove the exported mutable cluster key; downstream infrastructure consumers
  must load the protected file and use explicit HMAC verification during upgrade.

### Documentation and validation

- Refresh the Go README, protocol reference, project status and security guide;
  add runtime operations guidance and document compatibility/known limitations.
- Add regression tests across crypto, storage, protocol, network, native runtime,
  TURN and key-generation behavior. Use the commands in [README.md](README.md)
  to rerun the current suite; historical reports are not blanket security or
  scalability guarantees.
