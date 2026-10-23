package protocol

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
)

func FuzzReadBoundedLine(f *testing.F) {
	for _, seed := range [][]byte{[]byte("hello\n"), []byte("no terminator"), bytes.Repeat([]byte{'x'}, 8192), {0, 255, 10}} {
		f.Add(seed, uint16(64))
	}
	f.Fuzz(func(t *testing.T, input []byte, bound uint16) {
		limit := int(bound%4096) + 1
		line, err := readBoundedLine(bufio.NewReader(bytes.NewReader(input)), limit)
		if len(line) > limit {
			t.Fatal("reader exceeded limit")
		}
		if err == nil && (len(line) == 0 || line[len(line)-1] != '\n') {
			t.Fatal("successful line is unterminated")
		}
	})
}

func FuzzValidateDecryptedPayload(f *testing.F) {
	for _, seed := range []string{`{"i":"1","t":"text","c":"hello"}`, `null`, `{`, `{"i":"1","t":"text","g":"bad"}`, `{"i":"1","t":"text","d":2147483647}`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, input []byte) { _, _ = validateDecryptedPayload(nil, "", input) })
}

func FuzzVerifySignedEnvelope(f *testing.F) {
	_, pub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{`{}`, `null`, `{"payload":"DR:test","signature":"bad","d":16}`, `{"payload":"REQUEST_X3DH"}`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) { _, _ = VerifySignedEnvelope(input, pub) })
}
