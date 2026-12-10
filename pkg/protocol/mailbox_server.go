package protocol

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/nicabreon/meshsage/pkg/logger"
	corenet "github.com/nicabreon/meshsage/pkg/network"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

func handleMailboxStream(h host.Host, s network.Stream) {
	peerID := s.Conn().RemotePeer().String()
	senderID := s.Conn().RemotePeer()
	logger.Debug().Str("peerID", peerID).Msg("Incoming mailbox stream")

	if IsPeerBlocked(peerID) {
		logger.Warn().Str("peerID", peerID).Msg("Dropping stream from blacklisted peer")
		s.Reset()
		return
	}

	if !corenet.ShouldActAsRelay() {
		logger.Debug().Str("peerID", FormatPeerID(peerID)).Msg("Rejecting request: Node is not acting as relay")
		s.Reset()
		return
	}

	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(10 * time.Second))
	buf := bufio.NewReader(s)
	line, err := readBoundedLine(buf, MaxMessageSize+8192)
	if err != nil {
		_, _ = s.Write([]byte("ERROR_TOO_LARGE\n"))
		return
	}
	AddBytesRecv(len(line))

	line = strings.TrimSpace(line)
	parts := strings.SplitN(line, " ", 5)
	if len(parts) < 2 {
		return
	}

	isInfra := false
	protos, _ := h.Peerstore().GetProtocols(senderID)
	for _, p := range protos {
		if string(p) == InfrastructureProtocolID {
			isInfra = true
			break
		}
	}

	rateLimitMutex.Lock()
	lastTime, exists := rateLimitMap[string(senderID)]
	if !isInfra && exists && time.Since(lastTime) < 5*time.Millisecond {
		rateLimitMutex.Unlock()
		logger.Warn().Str("peer", FormatPeerID(string(senderID))).Msg("Rate limit triggered for mailbox request")
		s.Write([]byte("ERROR_RATE_LIMIT_EXCEEDED\n"))
		return
	}
	rateLimitMap[string(senderID)] = time.Now()
	rateLimitMutex.Unlock()

	cmd := parts[0]
	switch cmd {
	case "STORE":
		if len(parts) == 5 {
			msgHash := parts[1]
			coord := parts[2]
			senderPubkey := parts[3]
			payload := parts[4]

			if len(payload) > MaxMessageSize {
				logger.Warn().Int("size", len(payload)).Msg("REJECTED: Message too large")
				s.Write([]byte("ERROR_TOO_LARGE\n"))
				return
			}

			pubKeyBytes, errDecPub := base64.StdEncoding.DecodeString(senderPubkey)
			if errDecPub != nil {
				logger.Warn().Err(errDecPub).Msg("REJECTED: Invalid sender public key base64")
				s.Write([]byte("ERROR_INVALID_SENDER_PUBKEY\n"))
				return
			}
			senderPubKey, errUnmarshal := crypto.UnmarshalPublicKey(pubKeyBytes)
			if errUnmarshal != nil {
				logger.Warn().Err(errUnmarshal).Msg("REJECTED: Failed to unmarshal sender public key")
				s.Write([]byte("ERROR_INVALID_SENDER_PUBKEY\n"))
				return
			}
			senderPeerID, errID := peer.IDFromPublicKey(senderPubKey)
			if errID != nil {
				logger.Warn().Err(errID).Msg("REJECTED: Failed to derive sender Peer ID")
				s.Write([]byte("ERROR_INVALID_SENDER_PUBKEY\n"))
				return
			}

			// Verify signature to prevent spam on mailboxes
			envBytes, errDec := base64.StdEncoding.DecodeString(payload)
			if errDec != nil {
				logger.Warn().Err(errDec).Msg("REJECTED: Invalid base64 payload")
				s.Write([]byte("ERROR_INVALID_PAYLOAD\n"))
				return
			}

			_, errSig := VerifySignedEnvelope(string(envBytes), senderPubKey)
			if errSig != nil {
				logger.Warn().Err(errSig).Msg("REJECTED: Mailbox signature verification failed (invalid signature)")
				s.Write([]byte("ERROR_SIGNATURE_VERIFICATION_FAILED\n"))
				return
			}

			// Anti-Spam Check: Verify sender is registered by checking if they have active pre-keys
			if !corestore.HasPreKeysByOwner(senderPeerID.String()) {
				logger.Warn().Str("sender", senderPeerID.String()).Msg("REJECTED: Sender has no registered pre-keys on this relay")
				s.Write([]byte("ERROR_SENDER_UNREGISTERED\n"))
				return
			}

			err := corestore.SaveMailboxMessage(msgHash, coord, senderPubkey, payload)
			if err != nil {
				logger.Error().Err(err).Msg("Database error while saving mailbox message")
				s.Write([]byte("ERROR\n"))
			} else {
				// SaveMailboxMessage enforces the per-coordinate cap itself (so
				// every write path is bounded); surface any enforcement error.
				if err := corestore.EnforceMailboxCoordQuota(coord, corestore.MaxMailboxMessagesPerCoord); err != nil {
					logger.Warn().Err(err).Str("coord", FormatPeerID(coord)).Msg("Mailbox STORE: failed to enforce per-coordinate quota")
				}
				logger.Debug().Str("coord", coord).Msg("Message stored in mailbox")
				s.Write([]byte("OK\n"))
				NotifyRecipient(coord)
				BroadcastClusterEvent(context.Background(), ClusterEvent{
					Type: "MAILBOX_ADD", Hash: msgHash, OwnerID: coord, Sender: senderPubkey, Payload: payload,
				})
			}
		}
	case "REPLICATE":
		if len(parts) < 2 {
			return
		}
		manifestCIDStr := parts[1]
		go ReplicateFile(h, manifestCIDStr)
		s.Write([]byte("OK\n"))
	case "FETCH":
		coord := parts[1]
		if coord != GetMailboxCoordinate(senderID) {
			_, _ = s.Write([]byte("ERROR_UNAUTHORIZED\n"))
			return
		}
		useACK := len(parts) >= 3 && parts[2] == "ACK"
		paged := len(parts) == 4 && useACK && strings.HasPrefix(parts[3], "AFTER=")
		var afterID int64
		if paged {
			var err error
			afterID, err = strconv.ParseInt(strings.TrimPrefix(parts[3], "AFTER="), 10, 64)
			if err != nil || afterID < 0 {
				_, _ = s.Write([]byte("ERROR_INVALID_CURSOR\n"))
				return
			}
		} else if len(parts) > 3 || (len(parts) == 3 && !useACK) {
			_, _ = s.Write([]byte("ERROR_INVALID_FETCH\n"))
			return
		}
		messages, err := corestore.GetMailboxMessageBatchAfter(coord, afterID, 200)
		if err != nil {
			_, _ = s.Write([]byte("ERROR\n"))
			return
		}
		snapshot := make(map[string]bool, len(messages))
		for _, msg := range messages {
			response := fmt.Sprintf("MSG %s %s %s\n", msg.MsgHash, msg.SenderPubkey, msg.Payload)
			if paged {
				response = fmt.Sprintf("MSG %s %s %s %d\n", msg.MsgHash, msg.SenderPubkey, msg.Payload, msg.ID)
			}
			if _, err := s.Write([]byte(response)); err != nil {
				return
			}
			AddBytesSent(len(response))
			snapshot[msg.MsgHash] = true
		}
		done := "DONE\n"
		if paged {
			var lastID int64
			if len(messages) > 0 {
				lastID = messages[len(messages)-1].ID
			}
			done = fmt.Sprintf("DONE %d\n", lastID)
		}
		if _, err := s.Write([]byte(done)); err != nil {
			return
		}
		AddBytesSent(len(done))
		accepted := snapshot
		if useACK {
			_ = s.SetReadDeadline(time.Now().Add(30 * time.Second))
			ack, err := readBoundedLine(buf, 200*128+16)
			if err != nil {
				return
			}
			AddBytesRecv(len(ack))
			fields := strings.Fields(ack)
			if len(fields) == 0 {
				return
			}
			if fields[0] == "ACK_NONE" {
				return
			}
			if fields[0] != "ACK" {
				return
			}
			if len(fields) > 1 {
				accepted = make(map[string]bool)
				for _, hash := range fields[1:] {
					if !snapshot[hash] {
						return
					}
					accepted[hash] = true
				}
			}
		}
		// Purge only the acknowledged snapshot. New arrivals stay queued.
		for hash := range accepted {
			if err := corestore.DeleteMailboxMessageByHash(hash); err != nil {
				continue
			}
			BroadcastClusterEvent(context.Background(), ClusterEvent{Type: "MAILBOX_PURGE", Hash: hash})
		}
	}
}
