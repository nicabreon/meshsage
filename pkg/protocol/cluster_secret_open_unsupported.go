//go:build !linux && !darwin && !freebsd

package protocol

import (
	"errors"
	"os"
)

func openClusterSecretNoFollow(string) (*os.File, error) {
	return nil, errors.New("no-follow cluster secret file access is unsupported on this platform")
}

func effectiveUserID() (string, bool) { return "", false }
