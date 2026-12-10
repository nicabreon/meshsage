package protocol

import (
	"context"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/nicabreon/meshsage/pkg/logger"
	corestore "github.com/nicabreon/meshsage/pkg/storage"
)

// recoveryBatchSize is how many pending rows one pagination page may contain.
// The worker pages through the entire table, so this only bounds memory.
const recoveryBatchSize = 64

// recoveryMaxRowsPerTick caps how many staged rows one janitor tick will
// process in total, bounding the tick's work on a very large backlog.
const recoveryMaxRowsPerTick = 1000

// RecoverPendingDeliveries re-dispatches staged plaintexts that were durably
// committed by CommitReceivedEnvelope but never delivered to the application
// (handler failure, transient store failure, or a process crash between the
// commit and CompleteReceivedEnvelope). Without this worker such rows sat
// stranded forever once the relay copy was acknowledged-and-purged, even
// though the pending table exists precisely to allow retrying delivery
// without reusing consumed message keys.
//
// Safety properties:
//   - delivery is idempotent (message inserts are INSERT OR IGNORE) and
//     CompleteReceivedEnvelope is safe to repeat;
//   - UI callbacks/effects run only AFTER the durable completion is stored, so
//     a failed completion retries the whole delivery next tick and the user
//     still observes exactly one callback (reproduced earlier as
//     "1 row delivered, 2 callbacks" when effects fired before completion);
//   - pagination walks the WHOLE pending table each tick, so a prefix of
//     permanently failing rows can no longer starve valid rows behind them.
func RecoverPendingDeliveries(ctx context.Context, h host.Host) error {
	processed := 0
	afterRowID := int64(0)
	for processed < recoveryMaxRowsPerTick {
		rows, err := corestore.ListPendingReceivedEnvelopes(afterRowID, recoveryBatchSize)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		for _, row := range rows {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			afterRowID = row.RowID
			processed++
			envHashLog := row.EnvelopeHash
			if len(envHashLog) > 8 {
				envHashLog = envHashLog[:8]
			}
			senderID, err := peer.Decode(row.PeerID)
			if err != nil {
				logger.Warn().Err(err).Str("envHash", envHashLog).Msg("Pending recovery: undecodable peer ID, leaving row for manual/relay retry")
				continue
			}
			env, err := validateDecryptedPayload(h, senderID, []byte(row.Plaintext))
			if err != nil {
				logger.Warn().Err(err).Str("envHash", envHashLog).Msg("Pending recovery: staged plaintext no longer validates, leaving row")
				continue
			}
			// Mirror ProcessSecureEnvelope's deliverReceived: effects (UI
			// callbacks, notifications) are captured and only executed after
			// the durable completion succeeds, so a completion failure can
			// never double-fire the callback on the next recovery round.
			effects := []func(){}
			deliveryCtx := context.WithValue(ctx, receivedEffectsKey{}, &effects)
			if !handleIncomingPayload(deliveryCtx, h, senderID, env, row.EnvelopeHash) {
				logger.Warn().Str("envHash", envHashLog).Msg("Pending recovery: delivery still failing, leaving row")
				continue
			}
			if err := corestore.CompleteReceivedEnvelope(row.EnvelopeHash); err != nil {
				logger.Warn().Err(err).Str("envHash", envHashLog).Msg("Pending recovery: delivered but completion failed, leaving row")
				continue
			}
			for _, effect := range effects {
				effect()
			}
			logger.Info().Str("envHash", envHashLog).Msg("Pending recovery: delivered stranded envelope")
		}
		if len(rows) < recoveryBatchSize {
			return nil
		}
	}
	return nil
}
