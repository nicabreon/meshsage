package protocol

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
)

const clusterSecretSize = 32

// LoadClusterSecretFile reads a dedicated relay's 32-byte cluster key from a
// private hex file. The file may contain one trailing newline. Errors never
// include file contents.
func LoadClusterSecretFile(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("cluster secret file path is required")
	}

	lstat, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("cannot inspect cluster secret file")
	}
	if !lstat.Mode().IsRegular() {
		return nil, errors.New("cluster secret must be a regular file, not a symlink")
	}
	if !privateSecretMode(lstat.Mode().Perm()) {
		return nil, errors.New("cluster secret file permissions must be 0600 or 0400")
	}
	if err := verifySecretOwner(lstat); err != nil {
		return nil, err
	}

	f, err := openClusterSecretNoFollow(path)
	if err != nil {
		return nil, errors.New("cannot open cluster secret file")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(lstat, opened) {
		return nil, errors.New("cluster secret file changed during validation")
	}
	if !privateSecretMode(opened.Mode().Perm()) {
		return nil, errors.New("cluster secret file permissions must be 0600 or 0400")
	}
	if err := verifySecretOwner(opened); err != nil {
		return nil, err
	}

	content, err := io.ReadAll(io.LimitReader(f, 66))
	if err != nil {
		return nil, errors.New("cannot read cluster secret file")
	}
	defer zeroBytes(content)
	if len(content) == 65 && content[64] == '\n' {
		content = content[:64]
	}
	if len(content) != 64 {
		return nil, errors.New("cluster secret must contain exactly 64 hexadecimal characters and an optional newline")
	}
	key := make([]byte, clusterSecretSize)
	if _, err := hex.Decode(key, content); err != nil {
		return nil, errors.New("cluster secret must contain exactly 64 hexadecimal characters and an optional newline")
	}
	if !validClusterKey(key) {
		zeroBytes(key)
		return nil, errors.New("cluster secret is invalid or weak")
	}
	return key, nil
}

func privateSecretMode(mode os.FileMode) bool {
	return mode == 0600 || mode == 0400
}

func verifySecretOwner(info os.FileInfo) error {
	currentUID, ok := effectiveUserID()
	if !ok {
		return errors.New("cannot verify cluster secret file owner")
	}
	value := reflect.ValueOf(info.Sys())
	if value.Kind() == reflect.Pointer {
		value = value.Elem()
	}
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return errors.New("cannot verify cluster secret file owner")
	}
	uid := value.FieldByName("Uid")
	if !uid.IsValid() {
		return errors.New("cannot verify cluster secret file owner")
	}
	var fileUID string
	switch uid.Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		fileUID = fmt.Sprint(uid.Uint())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		fileUID = fmt.Sprint(uid.Int())
	default:
		return errors.New("cannot verify cluster secret file owner")
	}
	if fileUID != currentUID {
		return errors.New("cluster secret file must be owned by the process user")
	}
	return nil
}

func validClusterKey(key []byte) bool {
	if len(key) != clusterSecretSize {
		return false
	}
	allZero := true
	for _, b := range key {
		allZero = allZero && b == 0
	}
	if allZero {
		return false
	}
	// Reject keys whose bytes repeat with ANY period up to half the key
	// length, not just powers of two (a 3-byte pattern tiled across the key
	// is just as weak as a 4-byte one).
	for period := 1; period <= len(key)/2; period++ {
		repeated := true
		for i := period; i < len(key); i++ {
			if key[i] != key[i%period] {
				repeated = false
				break
			}
		}
		if repeated {
			return false
		}
	}
	return true
}

func zeroBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
