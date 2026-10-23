//go:build linux || darwin || freebsd

package protocol

import (
	"os"
	"syscall"
)

func makeClusterSecretFIFO(path string) error { return syscall.Mkfifo(path, 0600) }

func chownClusterSecret(path string, uid int) error { return os.Chown(path, uid, -1) }
