package main

/*
#include <stdint.h>
*/
import "C"

import (
	"fmt"

	"github.com/nicabreon/meshsage/pkg/logger"
)

// RecoverFFIPanic converts a panic escaping a CGo export into an error string
// (or a zero value) so a bug in Go code surfaces as a normal FFI error instead
// of aborting the host application. name identifies the export in logs; ret,
// when non-nil, is the named return pointer of the export.
//
// Return types currently used by the exports in this package:
//   - *C.char   (most exports: ""/nil means success, non-empty means error)
//   - C.int     (InitializeDartApi: 0 is the Dart API failure code, so 0 is
//     the correct zero value on panic)
//   - C.int64_t (GetVirtualTime; on darwin/arm64 C.int64_t is an alias of
//     C.longlong, so this single case covers both spellings)
func RecoverFFIPanic(name string, ret any) {
	if r := recover(); r != nil {
		logger.Error().Str("fn", name).Interface("panic", r).Msg("FFI export panic recovered")
		switch out := ret.(type) {
		case **C.char:
			*out = C.CString(fmt.Sprintf("ERROR: internal error in %s", name))
		case *C.int:
			*out = C.int(0)
		case *C.int64_t:
			*out = C.int64_t(0)
		default:
		}
	}
}
