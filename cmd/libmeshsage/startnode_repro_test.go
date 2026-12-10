package main

// Regression test for the Android on-device StartNode panic
// ("ERROR: internal error in StartNode"). The original cause was a
// sync/atomic.Value inconsistency in the logger (storing *os.File and then
// *EventWriter), which made StartNode panic on the first SetOutput call and
// return the generic recover error on Android. This exercises the exact
// export path the Flutter app uses (client-only, no relay, port 0).

import (
	"path/filepath"
	"testing"
)

func TestStartNodeClientOnlySuccess(t *testing.T) {
	dir := t.TempDir()
	ret := startNodeGoRepro(filepath.Join(dir, "meshsage.db"), filepath.Join(dir, "node.key"))
	if ret != "" {
		t.Fatalf("StartNode failed: %s", ret)
	}
	defer StopNode()
}
