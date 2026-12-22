// Command seed-publisher signs the Meshsage relay list and keeps it alive on
// the BitTorrent Mainline DHT (BEP-44), so apps can find relays even when
// every address they know is unreachable.
//
//	seed-publisher genkey  -key FILE
//	seed-publisher sign    -key FILE -seeds ADDR,ADDR,... [-valid 8760h] -out RECORD
//	seed-publisher publish -record RECORD [-every 45m]
//	seed-publisher get     -pub HEX
//
// Only `genkey` and `sign` use the private key. `publish` needs just the
// signed record, so relays can re-publish it without holding the key.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	corenet "github.com/nicabreon/meshsage/pkg/network"
)

// Record is a signed BEP-44 item as stored on disk.
type Record struct {
	PublicKey string `json:"pub"`
	Salt      string `json:"salt"`
	Seq       int64  `json:"seq"`
	Value     string `json:"value"` // base64
	Sig       string `json:"sig"`   // base64
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "genkey":
		err = cmdGenKey(os.Args[2:])
	case "sign":
		err = cmdSign(os.Args[2:])
	case "publish":
		err = cmdPublish(os.Args[2:])
	case "get":
		err = cmdGet(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: seed-publisher genkey|sign|publish|get [flags]")
	os.Exit(2)
}

func cmdGenKey(args []string) error {
	fs := flag.NewFlagSet("genkey", flag.ExitOnError)
	keyPath := fs.String("key", "", "file to create for the private key")
	_ = fs.Parse(args)
	if *keyPath == "" {
		return errors.New("-key is required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err // never overwrite an existing key
	}
	if _, err := f.WriteString(hex.EncodeToString(priv.Seed()) + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Println("public key:", hex.EncodeToString(pub))
	return nil
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("key file must hold a hex Ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "private key file")
	seeds := fs.String("seeds", "", "comma-separated relay multiaddrs (with /p2p/ID)")
	valid := fs.Duration("valid", 365*24*time.Hour, "how long apps accept this list")
	out := fs.String("out", "", "record file to write")
	_ = fs.Parse(args)
	if *keyPath == "" || *seeds == "" || *out == "" {
		return errors.New("-key, -seeds and -out are required")
	}
	priv, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	list := strings.Split(*seeds, ",")
	now := time.Now()
	// The version doubles as the BEP-44 sequence number; newer always wins.
	version := uint64(now.Unix())
	bundle, err := corenet.SignSeedBundle(priv, version, now.Add(*valid), list)
	if err != nil {
		return err
	}
	if len(bundle.Seeds) != len(list) {
		return fmt.Errorf("only %d of %d addresses are valid public QUIC/WebRTC relay addresses", len(bundle.Seeds), len(list))
	}
	value, err := corenet.EncodeCompactBEP44Payload(bundle)
	if err != nil {
		return err
	}
	salt := []byte(corenet.DefaultBEP44Salt)
	seq := int64(version)
	sig, err := corenet.SignBEP44Mutable(priv, salt, seq, value)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	rec := Record{
		PublicKey: hex.EncodeToString(pub),
		Salt:      string(salt),
		Seq:       seq,
		Value:     base64.StdEncoding.EncodeToString(value),
		Sig:       base64.StdEncoding.EncodeToString(sig),
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
		return err
	}
	txt, _ := corenet.EncodeDNSTXTSeedRecord(bundle)
	fmt.Printf("signed %d relays, version %d, %d bytes, valid until %s\n", len(bundle.Seeds), version, len(value), time.Unix(bundle.ExpiresAt, 0).UTC().Format(time.RFC3339))
	fmt.Println("public key:", rec.PublicKey)
	fmt.Println("optional DNS TXT for _meshsage-seeds.<domain>:", txt)
	return nil
}

func loadRecord(path string) (*corenet.BEP44Item, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rec Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	pub, err := hex.DecodeString(rec.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("bad public key in record")
	}
	value, err := base64.StdEncoding.DecodeString(rec.Value)
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(rec.Sig)
	if err != nil {
		return nil, err
	}
	item := &corenet.BEP44Item{PublicKey: pub, Salt: []byte(rec.Salt), Seq: rec.Seq, Value: value, Sig: sig}
	if !item.Verify() {
		return nil, errors.New("record signature is invalid")
	}
	bundle, err := corenet.DecodeCompactBEP44Payload(value)
	if err != nil {
		return nil, err
	}
	if err := corenet.VerifySeedBundle(pub, bundle, 0, time.Now()); err != nil {
		return nil, fmt.Errorf("relay list in record is not valid: %w", err)
	}
	return item, nil
}

func cmdPublish(args []string) error {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	recPath := fs.String("record", "", "signed record file")
	every := fs.Duration("every", 0, "re-publish at this interval (0 = once)")
	_ = fs.Parse(args)
	if *recPath == "" {
		return errors.New("-record is required")
	}
	for {
		// Re-read each time so an updated record is picked up without restart.
		item, err := loadRecord(*recPath)
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			var n int
			n, err = corenet.PutBEP44Item(ctx, nil, item)
			cancel()
			if err == nil {
				fmt.Printf("%s published seq %d to %d DHT nodes\n", time.Now().UTC().Format(time.RFC3339), item.Seq, n)
			}
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s publish failed: %v\n", time.Now().UTC().Format(time.RFC3339), err)
			if *every == 0 {
				return err
			}
		}
		if *every == 0 {
			return nil
		}
		time.Sleep(*every)
	}
}

func cmdGet(args []string) error {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	pubHex := fs.String("pub", "", "publisher public key (hex)")
	_ = fs.Parse(args)
	pub, err := hex.DecodeString(*pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("-pub must be a hex Ed25519 public key")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	item, err := corenet.GetBEP44Item(ctx, nil, pub, []byte(corenet.DefaultBEP44Salt))
	if err != nil {
		return err
	}
	bundle, err := corenet.DecodeCompactBEP44Payload(item.Value)
	if err != nil {
		return err
	}
	if err := corenet.VerifySeedBundle(pub, bundle, 0, time.Now()); err != nil {
		return err
	}
	fmt.Printf("seq %d, valid until %s\n", item.Seq, time.Unix(bundle.ExpiresAt, 0).UTC().Format(time.RFC3339))
	for _, s := range bundle.Seeds {
		fmt.Println(" ", s)
	}
	return nil
}
