package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "gen-key:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("gen-key", flag.ContinueOnError)
	flags.SetOutput(stderr)
	outPath := flags.String("out", "relay.key", "output path for the private identity file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}

	priv, _, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		return fmt.Errorf("generate identity: %w", err)
	}
	keyBytes, err := crypto.MarshalPrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal identity: %w", err)
	}
	peerID, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		return fmt.Errorf("derive peer ID: %w", err)
	}

	// Use the same raw libp2p-marshaled format consumed by storage.LoadPrivateKey.
	// O_EXCL ensures an existing identity can never be replaced accidentally.
	f, err := os.OpenFile(*outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create identity file: %w", err)
	}
	created := true
	defer func() {
		_ = f.Close()
		if created {
			_ = os.Remove(*outPath)
		}
	}()
	if err := f.Chmod(0600); err != nil {
		return fmt.Errorf("secure identity file permissions: %w", err)
	}

	n, err := f.Write(keyBytes)
	if err != nil {
		return fmt.Errorf("write identity file: %w", err)
	}
	if n != len(keyBytes) {
		return io.ErrShortWrite
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close identity file: %w", err)
	}
	created = false

	if _, err := fmt.Fprintf(stdout, "peer_id: %s\nidentity_file: %s\n", peerID, *outPath); err != nil {
		return fmt.Errorf("write command output: %w", err)
	}
	return nil
}
