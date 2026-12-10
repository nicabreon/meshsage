package protocol

import "testing"

func TestSafeMessageIDRejectsPathComponents(t *testing.T) {
	for _, id := range []string{"a1b2c3d4", "tmp_1700000000-3", "grp:abc-01"} {
		if !safeMessageID(id) {
			t.Errorf("legitimate id %q rejected", id)
		}
	}
	long := make([]byte, maxMessageIDLen+1)
	for i := range long {
		long[i] = 'a'
	}
	for _, id := range []string{"../chat", "..", "a/b", `a\b`, "a\x00b", string(long)} {
		if safeMessageID(id) {
			t.Errorf("unsafe id %q accepted", id)
		}
	}
}
