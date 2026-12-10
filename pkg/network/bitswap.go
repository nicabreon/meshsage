package network

import (
	"context"
	"encoding/base32"
	"os"
	"path/filepath"

	"github.com/ipfs/boxo/bitswap"
	bitswapnetwork "github.com/ipfs/boxo/bitswap/network"
	"github.com/ipfs/boxo/bitswap/network/bsnet"
	"github.com/ipfs/boxo/blockservice"
	"github.com/ipfs/boxo/blockstore"
	"github.com/ipfs/go-datastore"
	"github.com/ipfs/go-datastore/query"
	"github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/host"
	corenetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/routing"
	"github.com/nicabreon/meshsage/pkg/logger"
)

var (
	GlobalBlockStore   blockstore.Blockstore
	GlobalBlockService blockservice.BlockService
)

func SetupBitswap(ctx context.Context, h host.Host, dhtRouting *dht.IpfsDHT, dataDir string) error {
	var ds datastore.Batching
	var err error
	if dataDir != "" {
		blocksDir := filepath.Join(dataDir, "blocks")
		ds, err = NewFileDatastore(blocksDir)
		if err != nil {
			logger.Warn().Err(err).Msg("Failed to create FileDatastore, falling back to MapDatastore")
			ds = datastore.NewMapDatastore()
		} else {
			logger.Debug().Str("dir", blocksDir).Msg("Using persistent FileDatastore for Bitswap")
		}
	} else {
		ds = datastore.NewMapDatastore()
	}

	GlobalBlockStore = blockstore.NewBlockstore(ds)

	exchange := newBitswapWithPeerBackfill(ctx, h, dhtRouting, GlobalBlockStore)

	GlobalBlockService = blockservice.New(GlobalBlockStore, exchange)

	logger.Debug().Msg("Distributed Cluster Storage Engine (Bitswap) initialized")
	return nil
}

// newBitswapWithPeerBackfill registers Bitswap's network notifications before
// seeding its connection manager from the host's current full connections.
// Boxo's ConnectEventManager deduplicates concurrent Connected notifications,
// so this closes the registration/snapshot race without disrupting peers.
func newBitswapWithPeerBackfill(
	ctx context.Context,
	h host.Host,
	providerFinder routing.ContentDiscovery,
	store blockstore.Blockstore,
) *bitswap.Bitswap {
	connectEvents := bitswapnetwork.NewConnectEventManager()
	networkAdapter := bsnet.NewFromIpfsHost(h, bsnet.WithConnectEventManager(connectEvents))
	exchange := bitswap.New(ctx, networkAdapter, providerFinder, store)

	for _, p := range h.Network().Peers() {
		if hasFullConnection(h.Network(), p) {
			connectEvents.Connected(p)
			// Repair the narrow race where a disconnect notification arrived
			// before Connected was queued from this snapshot.
			if !hasFullConnection(h.Network(), p) {
				connectEvents.Disconnected(p)
			}
		}
	}
	return exchange
}

func hasFullConnection(n corenetwork.Network, p peer.ID) bool {
	for _, conn := range n.ConnsToPeer(p) {
		if !conn.Stat().Limited {
			return true
		}
	}
	return false
}

type FileDatastore struct {
	dir string
}

func NewFileDatastore(dir string) (*FileDatastore, error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	return &FileDatastore{dir: dir}, nil
}

func (fs *FileDatastore) Put(ctx context.Context, key datastore.Key, value []byte) error {
	path := filepath.Join(fs.dir, base32.StdEncoding.EncodeToString([]byte(key.String())))
	// Write to a temp file in the same directory and rename atomically so a
	// crash cannot leave a truncated block that Get serves with nil error.
	tmp, err := os.CreateTemp(fs.dir, ".put-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(value); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		os.Remove(tmpPath)
		return err
	}
	return nil
}

func (fs *FileDatastore) Get(ctx context.Context, key datastore.Key) ([]byte, error) {
	path := filepath.Join(fs.dir, base32.StdEncoding.EncodeToString([]byte(key.String())))
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, datastore.ErrNotFound
	}
	return data, err
}

func (fs *FileDatastore) Has(ctx context.Context, key datastore.Key) (bool, error) {
	path := filepath.Join(fs.dir, base32.StdEncoding.EncodeToString([]byte(key.String())))
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

func (fs *FileDatastore) GetSize(ctx context.Context, key datastore.Key) (int, error) {
	path := filepath.Join(fs.dir, base32.StdEncoding.EncodeToString([]byte(key.String())))
	info, err := os.Stat(path)
	if err == nil {
		return int(info.Size()), nil
	}
	if os.IsNotExist(err) {
		return -1, datastore.ErrNotFound
	}
	return -1, err
}

func (fs *FileDatastore) Delete(ctx context.Context, key datastore.Key) error {
	path := filepath.Join(fs.dir, base32.StdEncoding.EncodeToString([]byte(key.String())))
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (fs *FileDatastore) Sync(ctx context.Context, prefix datastore.Key) error {
	return nil
}

func (fs *FileDatastore) Close() error {
	return nil
}

func (fs *FileDatastore) Query(ctx context.Context, q query.Query) (query.Results, error) {
	entries, err := os.ReadDir(fs.dir)
	if err != nil {
		return nil, err
	}

	var results []query.Entry
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		decodedBytes, err := base32.StdEncoding.DecodeString(entry.Name())
		if err != nil {
			continue
		}
		keyStr := string(decodedBytes)
		key := datastore.NewKey(keyStr)

		qEntry := query.Entry{Key: key.String()}
		if !q.KeysOnly {
			val, err := fs.Get(ctx, key)
			if err == nil {
				qEntry.Value = val
			}
		}
		results = append(results, qEntry)
	}

	return query.ResultsWithEntries(q, results), nil
}

type basicBatch struct {
	ds *FileDatastore
}

func (fs *FileDatastore) Batch(ctx context.Context) (datastore.Batch, error) {
	return &basicBatch{ds: fs}, nil
}

func (b *basicBatch) Put(ctx context.Context, key datastore.Key, value []byte) error {
	return b.ds.Put(ctx, key, value)
}

func (b *basicBatch) Delete(ctx context.Context, key datastore.Key) error {
	return b.ds.Delete(ctx, key)
}

func (b *basicBatch) Commit(ctx context.Context) error {
	return nil
}
