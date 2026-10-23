# Meshsage Go protocol reference

This reference describes the implemented Go runtime and FFI wire behavior. It is
an implementation guide, not a formal cryptographic audit. For upgrade and
migration requirements, read [security-upgrade.md](security-upgrade.md); for
commands and environment configuration, read [runtime-operations.md](runtime-operations.md).

## Transport and protocol IDs

Application streams use authenticated libp2p peer identities. The application
explicitly permits established circuit-v2 limited connections for its streams;
connection gating, resource limits and deadlines still apply.

| Service | Protocol ID | Implementation |
| --- | --- | --- |
| Direct messages | `/p2p-core/msg/1.0.0` | `pkg/protocol/messaging_*.go` |
| Prekeys | `/p2p-core/prekey/1.0.0` | `pkg/protocol/prekey.go` |
| Mailbox | `/p2p-core/mailbox/1.0.0` | `pkg/protocol/mailbox_*.go` |
| Mailbox notifications | `/p2p-core/notify/1.0.0` | `pkg/protocol/mailbox_init.go` |
| Public profiles | `/p2p-core/profile/1.0.0` | `pkg/protocol/profile.go` |
| Temporary TURN credentials | `/meshsage/turn/1.0.0` | `pkg/turn/turn.go` |

Direct-message streams carry a four-byte **little-endian** unsigned payload
length followed by that many envelope bytes. Zero-length or over-1-MiB envelopes
are rejected. The receiver replies with `OK` only after secure-envelope
processing succeeds, otherwise an error response. A relay accepting mailbox
storage is a different event from recipient delivery or read acknowledgement.

## Prekeys and initial session establishment

The asynchronous prekey exchange is named X3DH in the code. Prekey owners upload
JSON `PreKeyBatch` records containing `owner_id`, `keys` and `signature`; each key
contains `key_id`, `public_key` and `signature`. The upload owner must match the
authenticated stream peer, and signatures are verified against that identity.
Compressed uploads have separate compressed and decompressed size limits.

A prekey `FETCH` response includes the selected public key, key ID, signature and
`owner_public_key`. Clients check the owner key against the requested peer ID
before trusting its signature. The latter field supports peer IDs whose public
key cannot be extracted directly from the ID. A non-relay serves only its own
prekeys. One-time prekey consumption is persisted; relays synchronize consumed
key deletion with their cluster.

The initial encrypted envelope is:

```text
X3DH:<prekey_id>:<ephemeral_public_key_b64>:<sender_ratchet_public_key_b64>:<encrypted_payload_b64>
```

The implementation derives keys using X25519 and HKDF and authenticates ciphertext
with AES-GCM. See `pkg/crypto/e2ee.go`, `pkg/protocol/messaging_transmit.go` and
`pkg/protocol/messaging_receive.go` for the exact derivation and receive checks.

If both peers initiate concurrently, both authenticated handshake epochs can be
retained. A deterministic election selects the active send epoch; delayed
messages can still be decrypted using bounded archived receive epochs. Epoch
selection does not replace signature verification or AEAD authentication and
does not add an epoch field to the existing wire format.

## Ratchet envelopes and receive persistence

Established-session traffic uses:

```text
DR:<base64_of_ratchet_payload>
```

The decoded ratchet payload is:

```text
<ratchet_public_key_b64>|<previous_chain_length>|<message_number>|<ciphertext_b64>
```

Counters, key encodings and message sizes are validated before processing. The
receiver tries detached copies of bounded session candidates. A failed decrypt
must not replace an active session, consume a skipped key or advance persisted
ratchet state. After authentication and message validation, the receive path
transactionally commits the envelope receipt, ratchet changes, skipped-key
changes and durable delivery state. Replayed envelopes do not produce another
user-visible delivery.

Skipped keys are scoped to the peer, authenticated session epoch, ratchet public
key and counter. Keep the receipt and session-epoch tables when backing up or
migrating a database. Session recovery controls are described in the
[upgrade guide](security-upgrade.md), including signed mailbox recovery requests
and the restricted legacy direct-connection form.

The decrypted `MessageEnvelope` uses compact JSON field names:

| JSON field | Meaning |
| --- | --- |
| `i`, `t`, `c`, `n` | Message ID, type, content, Unix timestamp in nanoseconds |
| `s`, `r` | Status and referenced message ID |
| `u`, `g` | Optional sender alias and content signature |
| `w`, `d` | Proof-of-work nonce and difficulty |

Types include `text`, `file`, `group`, `status`, silent `hshk_ack`,
`profile_update`, and the legacy `profile_key_share` receiver. The sender alias
is presentation data; authenticated peer identity determines the sender.

## Mailbox storage, pagination and acknowledgement

Mailbox commands are newline-delimited. Upgraded clients store messages using:

```text
STORE <message_hash> <recipient_coordinate> <sender_public_key_b64> <payload_b64>
```

`payload_b64` contains base64-encoded `SignedMailboxEnvelope` JSON with `payload`,
`signature`, `w` and `d` fields. Its payload is the encrypted X3DH/DR envelope.
The outer signature covers that payload and is checked using the supplied
sender key. Mailbox verification also enforces proof of work and bounded input.
The relay sees routing metadata and ciphertext, not the decrypted message.

A paged fetch is:

```text
FETCH <recipient_coordinate> ACK AFTER=<durable_cursor>
MSG <message_hash> <sender_public_key_b64> <payload_b64> <mailbox_row_id>
...
DONE <last_mailbox_row_id>
ACK <accepted_hash_1> <accepted_hash_2>
```

When nothing from the page was accepted, the client sends `ACK_NONE`. FETCH and
notification coordinates must match the authenticated requesting peer. The
relay returns at most 200 rows in ascending ID order. Acknowledgements can only
name hashes in that fetch snapshot; new arrivals are not purged by an earlier
fetch. The client acknowledges accepted envelopes after durable processing and
advances its cursor even past failed rows so one bad item cannot block newer
messages. An empty page resets the cursor to zero, permitting retained failures
to be retried on a later pass.

Legacy fetch forms omit the cursor and row IDs. Legacy non-ACK fetches retain
their historical purge semantics; upgraded clients use explicit per-hash ACKs.
A notification wakes fetching; it is not itself a decrypted message or delivery
receipt. Native fallback polling can be configured through the runtime/FFI
`SetMailboxPollingInterval` API.

## Groups, membership and sender keys

Groups combine signed metadata, membership-authorized control messages and
per-sender symmetric key state. Metadata signatures cover the canonical group
state. The receive path checks the group identity, sender identity, signature
and current membership before accepting a message. Legacy metadata that does
not authenticate the required membership state remains rejected; it needs an
authorized creator re-signing or a newly created group.

`GroupMessage` contains `group_id`, `sender_id`, `payload` and `signature`.
Control messages also bind `command_id` and `command_timestamp` into their
signature. IDs are canonical 16-byte hexadecimal values; controls are checked
against the accepted time window and stored durably for replay protection.
Membership changes, role changes, key rotation and local delivery effects are
applied transactionally. Persisted outbox work supports retries after an offline
period or restart.

Invitations (`GINVITE:<json>`), sender-key shares (`GKEY:...`) and direct key
requests (`GCMD:GREQ:...`) travel through authenticated direct-message sessions.
Invitations are built from one membership/key snapshot; sender and recipient
must be authorized members. A new invitation contains only the current key.
The join transaction completes before subscribing to the group topic. A
membership removal rotates local sender-key state and prevents an unauthorized
removed peer from receiving its replacement.

GossipSub publication or mailbox acceptance alone does not establish that every
group member received or read a message. The core status-message mechanism must
not be interpreted as an aggregate group read receipt.

## Profile metadata and encrypted avatar distribution

Public profile PUBLISH/FETCH records expose a display name and avatar manifest
CID, not the avatar decryption key. A fetched signed record must name the queried
owner and verify against that peer's identity key. `FOUND_UNVERIFIED` relay cache
records do not replace client metadata. Explicit fresh resolution includes the
owner in its query candidates.

`profile_update` carries the display name, current avatar CID and avatar key
inside the existing E2EE message envelope. Profile refresh responses reuse that
type so CID and key arrive together; receiving legacy key-only shares remains
supported. On restart the node restores its own saved profile for authenticated
responses. Broadcast work is bounded and completes under the caller's context;
the FFI entry point dispatches it asynchronously under the node runtime.

Refresh preserves known metadata and cached images on lookup failure. When
available, an existing authenticated session can request a fresh profile through
the mailbox. A changed public CID must not be decrypted using a stale key. An
already shared avatar may be fetched from relay block caches while its owner is
offline; a first-time recipient still needs an authenticated key share. Downloads
use versioned cache paths and only attach a completed image if CID and key still
match the stored profile.

Bitswap backfills full connections that existed before its startup, preventing
those peers from being missed by future-connection notifications. Completion
cooldowns and retry state distinguish a successful avatar download from a failed
or in-flight attempt.

## Dedicated relay cluster controls and compatibility

Only a node explicitly started in dedicated infrastructure mode joins the
cluster metadata topic and can publish cluster events. Cluster events use
HMAC-SHA256 with a secret loaded from `CLUSTER_SECRET_FILE`. Dedicated startup
fails before identity loading, network startup or database initialization if
the file is missing or fails validation. The loader requires a process-owned,
regular, non-symlink file with owner-only `0600` or `0400` permissions and 64
hexadecimal characters encoding 32 bytes, optionally followed by one newline.
It rejects all-zero keys and keys made by repeating a 1-, 2-, 4-, 8- or
16-byte pattern, but these checks do not establish the key's entropy. Generate
the key with a cryptographically secure random source and provision every
dedicated member of a cluster with the same high-entropy key file.

Ordinary, client-only, hybrid and FFI nodes do not load this server key and
cannot publish cluster events. The old source-bundled fallback was public and
therefore could not authenticate cluster membership; dedicated startup rejects
the legacy `CLUSTER_SECRET` environment variable. The cluster HMAC applies to
metadata replication only. It does not protect message contents and does not
replace or alter end-to-end encryption.

TURN uses a separate server-side shared secret to derive short-lived coturn
credentials; see the [operations guide](runtime-operations.md). For key file
creation, process-manager setup and coordinated key rotation, see
[runtime operations](runtime-operations.md) and the
[security upgrade guide](security-upgrade.md).

Ledger v2 validation and offline migration are separate from runtime database
schema migrations. Read the upgrade guide before changing ledger history,
validator identities, database files or node identity keys. Existing walkthroughs
and test reports in the repository describe earlier snapshots; use the current
source and these linked guides for current protocol behavior.
