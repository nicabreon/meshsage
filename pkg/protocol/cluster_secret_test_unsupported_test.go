//go:build !linux && !darwin && !freebsd

package protocol

import "errors"

func makeClusterSecretFIFO(string) error { return errors.New("FIFO creation unavailable") }

func chownClusterSecret(string, int) error { return errors.New("ownership change unavailable") }
