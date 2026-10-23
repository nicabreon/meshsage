# Security upgrade compatibility and migration

The upgraded blockchain uses `/meshsage/block-sync-query/2.0.0`,
`/meshsage/block-header-query/2.0.0`, and `/meshsage/block-sync/2.0.0`.
Validators and clients must coordinate their upgrade before exchanging v2
blocks. A block header now contains `transactions_hash`, the SHA-256 hash of
the complete, ordered JSON transaction array, including transaction signatures.
The versioned validator signature and block hash include that commitment.
Removing, adding, reordering, replacing, or modifying transactions invalidates
the commitment; changing the commitment invalidates the validator signature.
Empty transaction arrays still require their signed commitment.

Database schema version 4 adds `blockchain_blocks.transactions_hash` without
rewriting or removing existing rows. Older blocks keep an empty commitment.
The old signatures authenticated only header metadata, so computing a hash
from an old stored body cannot authenticate that body. Updating the SQL column
alone is insufficient: signatures, block hashes, and subsequent links must
also be authenticated by authorized validators.

Missing commitments fail verification with `missing transaction commitment:
legacy blockchain requires an authenticated v2 migration`. A different body
fails with `transaction commitment mismatch`; malformed commitments, invalid
validator signatures, and unavailable validator public keys are rejected.
Replay verifies every stored header, link, hash, and available transaction body
before replacing confirmed alias state. Dedicated validators require full
bodies. Client-only nodes can restore signed headers with unavailable bodies
stored as JSON `null`. On replay failure, stored data and the existing alias
projection are preserved, and blockchain initialization stops before starting
sync or consensus. Local alias query caches remain separate from confirmed
ledger ownership.

Alias responses from other peers require a proof height, an already verified
local header, and an owner-signed alias transaction in the exact committed
body. Missing local headers, omitted heights, mismatched bodies, and forged
inclusion claims are rejected. Light clients must sync v2 headers before these
network alias proofs can succeed.
Reverse lookup responses are treated as hints and require a verified forward
mapping to the requested owner before they are returned or cached.

Before upgrading an existing deployment, stop the application cleanly and
back up its database, identity keys, encryption key, and associated data as a
consistent set. If backing up a running SQLite database, use a consistent
SQLite backup mechanism; copying only the main database file can omit WAL
changes. Keep original legacy ledger evidence for audit and rollback.

Operators must coordinate with authorized validators on an authenticated
migration. The offline `cmd/migrate-ledger` command supports a validator-audited
ledger whose bodies are re-signed and whose hashes and links are rebuilt. It
requires the private key of a configured authorized validator and complete
legacy bodies. It verifies the original header signatures, hashes and links,
every transaction's owner signature, identity binding, transaction ID and
production proof of work, then verifies the reconstructed chain under the
unchanged v2 rules. Startup never runs this migration automatically, and no
checkpoint acceptance path is provided.

Build the command with `go build -o migrate-ledger ./cmd/migrate-ledger`. First
audit a consistent database copy without `-apply`:

```sh
./migrate-ledger -db /staging/node.db -identity /secure/validator.key \
  -validator VALIDATOR_PEER_ID
```

Legacy v1 permitted repeated registrations by the same owner. The explicit
`-deduplicate-same-owner` option validates every original transaction, retains
the first registration, and suppresses only later registrations for the same
alias and identical owner/key. It preserves block heights and timestamps;
blocks with no retained transactions receive a signed empty-array commitment.
Conflicting owners, repeated transaction IDs and duplicates within a block
remain errors. This policy must be an intentional validator migration decision;
ordinary v2 registration and replay continue to reject redundant registrations.

Apply only to a staged copy after reviewing the audit. `-apply` also requires
distinct `-manifest` and `-legacy-export` output paths. The signed manifest binds
the policy, original and new ledger digests/tips, and the disposition and
coordinates of every original transaction. Preserve both artifacts and the
original database with the matching identity keys. Ledger rows and the alias
projection change in one SQL transaction; unrelated application tables remain
untouched by this command. Normal node startup subsequently performs the
separate schema and secret-column migrations described below.

Stop the existing relays and take a fresh complete backup before replacing
their databases and binary. Validate the migrated copies and matching tips,
then restart the coordinated v2 deployment. For rollback, stop the upgraded
processes and restore both the pre-upgrade database/data and binary. Do not
manufacture commitments locally or reset user data to bypass verification.

Group sender keys, local sender keys, their histories, and skipped message keys
now use authenticated column encryption with the node's stable database key.
Startup encrypts legacy plaintext rows transactionally without deleting keys or
changing history order. Updated readers still accept legacy plaintext; malformed
or unauthentic `enc:` values fail closed. Keep the matching node identity/key
with database backups. Older binaries cannot read the newly encrypted group and
skipped-key columns, so restoring a compatible pre-upgrade backup is required
for a downgrade.

Local prekeys now persist whether their public half has been issued. Issuance is
atomic and cannot repeat after restart; the private half remains available until
authenticated receive consumes it. Public uploads preserve those private rows.

Authenticated receives commit encrypted pending plaintext together with ratchet
progress and one-time-key consumption. A failed payload handler or interrupted
process can retry that pending plaintext without consuming a key again. Delivery
completion records the processed envelope and removes the pending row atomically;
message IDs prevent repeated inserts when delivery is retried.

Group metadata now uses versioned v2 signatures bound to the complete metadata,
including `GroupType`. Group membership signatures also bind the target group
ID. Updated clients reject older signatures that omitted those bindings.
Existing metadata and membership announcements must be re-signed by the
appropriate group creator/key holder before use with upgraded clients;
changing stored signatures without that authorization does not migrate them.
Coordinate the group/client upgrade with the blockchain upgrade.

Group control commands additionally require a unique signed `command_id` and a
signed `command_timestamp` in nanoseconds. Upgraded constructors sign these
fields with the group ID, sender and command under the v2 control domain;
ordinary v2 group chat signatures retain their existing signing format.
Commands without these fields are rejected. Timestamps must be no more than
one minute in the future or seven days old. Membership commands from each
sender must advance the durable timestamp for the same target member; an older
unseen ADD for another member can still arrive after a newer command. An older
ADD for the same target cannot override a newer REMOVE. DISBAND remains a
group-wide tombstone. Consistent clocks are therefore required.

Successful command receipts persist in `group_command_receipts`, including
after group disband or local exit. An exact successful replay is acknowledged
without reapplying membership changes or sharing keys. Reusing the same command
ID with different signed fields is rejected. Membership changes, local key
rotation and the command receipt commit atomically; failed writes preserve the
old membership/key and leave the same signed command retryable. A fresh
intentional re-add uses a new command ID and timestamp. Keep receipt rows in
backups and migrations; deleting them discards replay protection.

Local membership commands now commit a per-recipient delivery outbox in the
same transaction. Signed controls travel through encrypted direct messages or
offline mailboxes as well as GossipSub. Pending rows survive restart, local
exit and disband; retries preserve each recipient's command order. ADD queues
an invitation before its control, built from current authorized membership and
keys at delivery time. Revoked recipients receive no new invitation key.
The client receives a `group_updated` event after a durable membership change
and refreshes cached group details. Offline delivery still depends on a usable
peer/mailbox path and the seven-day signed-control validity window.

Application protocol streams explicitly allow established circuit-v2 limited
connections. They retain normal resource limits, authentication and deadlines;
this enables messaging and related protocol requests over relay reservations.

Group invitations are built from one group-state snapshot. The creator and
recipient must both be current members, and a secure invitation includes only
the current group key. Invitation construction is serialized with membership
changes and key rotation, so an invitation for a removed member cannot expose
the replacement key. Joining a group persists its metadata, membership and
initial local key in one transaction; subscribe to the group only after that
transaction succeeds. A failed join leaves no partial group state.

Session recovery now uses a fresh signed `REQUEST_X3DH:<timestamp>:<nonce>:<signature>`
control for each request. The signature binds the timestamp and nonce to both
the sender and intended recipient; timestamps must be within five minutes in
the past and one minute in the future, and the nonce is 16 bytes. The receiver
deduplicates signed requests by envelope hash and atomically records the
receipt with session and skipped-key deletion. Replaying an accepted request
does not reset a later session. The bare legacy `REQUEST_X3DH` form remains
accepted only over a live authenticated direct connection; mailbox-delivered
legacy requests are rejected. Old clients can therefore recover sessions only
when connected directly, and should be upgraded before relying on mailbox
recovery.

Mailbox `FETCH` requests from upgraded clients include a durable cursor scoped
to the relay and recipient. The relay returns up to 200 rows in ascending
mailbox ID order with a `DONE` cursor. Clients advance past each completed page
even when individual envelopes fail processing, so retained failures cannot
block later messages. An empty page resets the cursor to zero, allowing failed
rows to be retried on a later pass. Accepted messages are acknowledged by hash
and only acknowledged rows from that page are purged. Legacy clients may keep
using the unpaged `FETCH ... ACK` exchange.

Relays persist the public identity key associated with each authenticated
prekey owner so they can include it in offline prekey responses when a peer ID
does not embed the key. The owner ID is checked against the supplied public key
before it is stored; clients also verify that identity binding before trusting
the returned prekey signature.

## Dedicated relay cluster key boundary

Only explicitly dedicated infrastructure nodes join the HMAC-authenticated
cluster metadata topic and can publish cluster events. Ordinary, client-only,
hybrid and FFI nodes do not load the server key and cannot publish those events.
Dedicated startup requires `CLUSTER_SECRET_FILE` and fails before identity
loading, network startup or database initialization if the file is missing,
unsafe or invalid. The file must be a process-owned regular file, not a symlink,
with owner-only `0600` or `0400` permissions and 32 bytes encoded as 64
hexadecimal characters, optionally followed by one newline. The loader rejects
all-zero keys and keys made by repeating a 1-, 2-, 4-, 8- or 16-byte pattern;
those checks do not establish entropy, so generate the key with a
cryptographically secure random source. Dedicated startup rejects the legacy
`CLUSTER_SECRET` environment variable.

The earlier built-in cluster HMAC fallback was public in the software and could
not authenticate membership in a private relay cluster: anyone with the source
could produce an accepted MAC using that fallback. The updated dedicated-only
file requirement removes that public shared key. Cluster HMAC authenticates
cluster metadata only; it does not provide or replace end-to-end encryption.
TURN shared secrets and messaging keys are separate credentials.

For an existing three-relay cluster, generate one fresh, cluster-specific,
cryptographically random 32-byte key on the provisioning VPS and provision the
same protected file to all three dedicated members. Unset the legacy
`CLUSTER_SECRET` variable in every process-manager configuration; do not convert
or reuse its value.
Stop all three, replace the key file, and restart them as a coordinated
operation. Do not run mixed keys; cluster events do not have durable replay
across a mixed-key transition. Preserve each relay's existing identity and
database. Treat database, identity and key backups as private. See
[runtime operations](runtime-operations.md) for secure file creation and
process-manager configuration.

The mutable exported `protocol.ClusterSecretKey` is removed, and
`SetupClusterSync` now takes an explicit key and returns an error. Update
downstream cluster consumers, including a separately deployed FCM daemon, to
load the protected file with `LoadClusterSecretFile` and authenticate events
with `VerifyClusterHMAC`. Stop and upgrade those consumers as part of the same
rotation. Keeping an older consumer running with the public fallback would
leave that consumer's authentication insecure and prevent it from accepting
the new relays' events. Ordinary messaging clients do not receive this key.

## Profile metadata and avatar keys

Public profile publication contains the display name and avatar CID, signed by
the profile owner with a timestamp. The avatar decryption key is not part of
that DHT record. A node serving a cached profile cannot reproduce the owner's
signature, so it returns `FOUND_UNVERIFIED`; clients ignore that response when
resolving metadata and do not use it to replace cached profile fields. Network
resolution queries the profile owner as well as DHT peers and accepts a `FOUND`
response only when its peer ID matches the requested owner and the signature
verifies with that identity's public key. This means an offline owner with only
legacy relay cache records may not supply fresh signed metadata.

Avatar keys travel inside authenticated E2EE message envelopes. Profile updates
and refresh replies use the existing `profile_update` payload containing the
current display name, CID and key; the legacy `profile_key_share` receive path
remains available for compatibility. The key is never included in public DHT
publication. On startup, the FFI runtime restores the in-memory local profile
from the database row for the active local peer ID. A missing row clears the
in-memory values, preventing a key from a prior identity from being reused.

An explicit avatar refresh resolves network metadata even if an image is
already cached. If resolution fails, the runtime retains the cached profile
and can retry the known CID/key when its local file is missing. If a fresh CID
has no matching key, it does not try the old key against that CID; it requests
the current profile over an existing authenticated E2EE session. This request
can use the normal encrypted direct or mailbox delivery path and does not
establish a session or disclose the key publicly. The reply carries the latest
CID as well as the key, allowing recovery when a relay has only unsigned legacy
metadata. Profile broadcasts from the FFI return without waiting on network
sends; the owned send operation is bounded to 15 seconds and limits concurrent
per-peer sends to eight.

## Concurrent X3DH session epochs

The X3DH wire formats and cryptographic handshake are unchanged. The runtime
derives an internal session-epoch identifier from the authenticated handshake
transcript. When both peers initiate at once, they select the same primary
epoch using the lexicographically lower initiator peer ID; a transcript-derived
epoch ID breaks a tie without relying on arrival order or an application
timestamp. A replaced active session is retained in the encrypted local session
archive, with skipped message keys kept in that epoch's namespace. Up to three
archived epochs are retained per peer.

Incoming messages are tried against the active and bounded archived epochs.
Ratchet changes and skipped-key updates are made on detached candidate state
and committed only after payload authentication. Failed authentication does
not consume a skipped key, change persisted ratchet state, or promote another
epoch. A delayed message from a crossed handshake can therefore be decrypted
from its archived epoch without replacing the active session. Authenticated
session installation, prekey consumption, receive-pending state and ratchet
storage share a database transaction. Mixed-version peers still use the
existing wire messages, but older runtimes do not implement this local epoch
arbitration and archive behavior.

## Bitswap startup connections

Bitswap registers its connection notifications before it snapshots the host's
current full connections, then seeds its peer manager with those already-open
connections. This covers peers connected before Bitswap initialization, while
excluding limited circuit connections from the initial backfill. The runtime
uses a persistent block datastore under `<data-directory>/blocks` when it can
create that directory. If creation fails, it falls back to an in-memory
datastore, so blocks added during that run will not survive a restart in that
fallback mode. This startup backfill makes existing connections visible to
Bitswap; it does not itself guarantee that a requested block is available from
a peer or relay.

## Optional TURN credential service

The command-line node can serve TURN REST credentials only when started with
`--dedicated`. Configure both `MESH_TURN_SECRET_FILE` and `MESH_TURN_URLS`; with
neither set, the service stays disabled, and a partial configuration fails
startup. The secret file must contain at least 32 bytes after trimming and
must not permit group writes or any world access. `MESH_TURN_URLS` is a
comma-separated list of one to four `turn:` or `turns:` URLs without embedded
credentials, a path, query, or fragment.

The credential request runs over a libp2p stream whose authenticated remote
peer is the client identity; the request body cannot choose an identity. The
server derives one-hour coturn REST credentials for that peer, limits each peer
to one request per second and all clients to 600 requests per minute, and
bounds its credential and limiter caches. The FFI client requests credentials
only from already-connected configured seed identities and caches them per
local-identity/relay pair, refreshing within ten minutes of expiry. `GetIceServers`
continues to return the configured STUN server and adds a TURN entry only when
a connected seed supplies valid credentials. The client currently accepts
only `turn:` or `turns:` URLs at `103.127.138.103:3478`; changing the TURN
endpoint requires a coordinated client update. Nodes without the optional
credential service can still return STUN configuration, but do not provide
TURN credentials through this mechanism.

## Review limits

No formal independent cryptographic audit of the Meshsage runtime has been
performed. This compatibility and operations document describes current source
behavior and configuration constraints; it is not an audit report or a
security certification.
