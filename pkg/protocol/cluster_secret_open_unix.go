//go:build linux || darwin || freebsd

package protocol

import (
	"fmt"
	"os"
	"syscall"
)

func openClusterSecretNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("invalid file descriptor")
	}
	return f, nil
}

func effectiveUserID() (string, bool) {
	return fmt.Sprint(os.Geteuid()), true
}
