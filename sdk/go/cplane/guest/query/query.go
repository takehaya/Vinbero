//go:build (wasip1 && wasm) || (tinygo && wasm_unknown)

// Package query adds the optional vinbero.query import to guest.Host.
package query

import (
	"runtime"
	"unsafe"

	"github.com/takehaya/vinbero/sdk/go/cplane/guest"
)

type Host struct{ guest.Host }

//go:wasmimport vinbero query
func query(ptr, n, out, capacity uint32) int64

func (Host) Query(req []byte) ([]byte, int64) {
	buf := make([]byte, 16384)
	for {
		n := query(uint32(uintptr(unsafe.Pointer(unsafe.SliceData(req)))), uint32(len(req)), uint32(uintptr(unsafe.Pointer(&buf[0]))), uint32(len(buf)))
		runtime.KeepAlive(req)
		if n < 0 {
			return nil, n
		}
		if n <= int64(len(buf)) {
			return buf[:n], 0
		}
		buf = make([]byte, n)
	}
}
