//go:build (wasip1 && wasm) || (tinygo && wasm_unknown)

package guest

import (
	"errors"
	"runtime"
	"unsafe"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

// Handlers run serially in the guest. Configure must copy any config bytes it
// retains. Events contain owned data, so they may be retained by a RouteView.
// Nil callbacks are no-ops; an empty Events result means all events were handled.
type Handlers struct {
	Configure func([]byte) error
	Events    func([]cplane.Event) []cplane.EventResult
	Tick      func(int64)
	// Observe opts in to separate batches of observations and their replay
	// markers. Events receives only the original input streams.
	Observe func([]cplane.Event)
}

var handlers Handlers
var registered bool
var allocations = map[uint32][]byte{}

func Register(h Handlers) {
	if registered {
		panic("cplane: handlers already registered")
	}
	handlers, registered = h, true
}

//go:wasmexport vinbero_abi_version
func abiVersion() uint32 { return 1 }

//go:wasmexport vinbero_guest_features
func guestFeatures() uint64 {
	if handlers.Observe == nil {
		return 0
	}
	return cplane.FeatureObservation
}

//go:wasmexport alloc
func alloc(size uint32) uint32 {
	if size == 0 {
		return 0
	}
	buf := make([]byte, size)
	ptr := uint32(uintptr(unsafe.Pointer(&buf[0])))
	allocations[ptr] = buf
	return ptr
}

//go:wasmexport free
func free(ptr, size uint32) { delete(allocations, ptr) }

func buffer(ptr, length uint32) []byte {
	if length == 0 {
		return nil
	}
	buf, ok := allocations[ptr]
	if !ok || uint64(length) > uint64(len(buf)) {
		panic("cplane: invalid host buffer")
	}
	return buf[:length]
}

// yield lets the Go runtime's other goroutines run before an export call
// returns to the host.
//
// They get the CPU only while the goroutine serving an export call blocks
// or yields: between calls no Go code runs at all. The garbage collector's
// background mark worker and sweeper are among them. A plugin that never
// blocks would leave a collection that started during a call with nothing
// to finish it, and the heap would then grow on every call until the
// memory limit is reached. Yielding once per call bounds that.
func yield() { runtime.Gosched() }

//go:wasmexport configure
func configure(ptr, length uint32) uint32 {
	defer yield()
	if handlers.Configure != nil {
		if err := handlers.Configure(buffer(ptr, length)); err != nil {
			Log(cplane.LogWarn, err.Error())
			return 1
		}
	}
	return 0
}

//go:wasmexport handle_events
func handleEvents(ptr, length uint32) uint64 {
	defer yield()
	events, err := cplane.DecodeEvents(buffer(ptr, length))
	if err != nil {
		panic("cplane: malformed event batch")
	}
	if len(events) > 0 && events[0].IsObservation() {
		if handlers.Observe != nil {
			handlers.Observe(events)
		}
		return 0
	}
	if handlers.Events == nil {
		return 0
	}
	status := cplane.EncodeResults(handlers.Events(events))
	if len(status) == 0 {
		return 0
	}
	out := alloc(uint32(len(status)))
	copy(allocations[out], status)
	return uint64(out)<<32 | uint64(len(status))
}

//go:wasmexport on_tick
func onTick(now int64) {
	defer yield()
	if handlers.Tick != nil {
		handlers.Tick(now)
	}
}

//go:wasmimport vinbero log
func hostLog(level int32, ptr, length uint32)

//go:wasmimport vinbero now_monotonic
func hostNow() int64

//go:wasmimport vinbero input_features
func hostInputFeatures() uint64

// InputFeatures reports supported input formats. Importing this function makes
// a guest fail admission on older hosts, before it can act on missing input.
// It does not change configure's opaque bytes or grant any write capability.
func InputFeatures() uint64 { return hostInputFeatures() }

//go:wasmimport vinbero grants
func hostGrants(ptr, capacity uint32) int32

// Grants returns what the registration granted this instance: capabilities,
// families, claimed behaviors and scope. Call it from Configure to take
// values the operator already gave at registration. The result is advisory;
// the host still checks every declaration. Importing this function makes a
// guest fail admission on hosts that do not provide it, before Configure runs.
func Grants() (cplane.Grants, error) {
	buf := make([]byte, 256)
	for {
		n := hostGrants(pointer(buf), uint32(len(buf)))
		runtime.KeepAlive(buf)
		if n < 0 {
			return cplane.Grants{}, errors.New("grants: host refused the buffer")
		}
		if int(n) <= len(buf) {
			return cplane.DecodeGrants(buf[:n])
		}
		buf = make([]byte, n)
	}
}

//go:wasmimport vinbero apply_begin
func hostBegin(kind uint32) uint64

//go:wasmimport vinbero apply_put
func hostPut(generation uint64, ptr, length uint32) int32

//go:wasmimport vinbero apply_commit
func hostCommit(generation uint64) int32

//go:wasmimport vinbero apply_abort
func hostAbort(generation uint64)

func pointer(buf []byte) uint32 {
	if len(buf) == 0 {
		return 0
	}
	return uint32(uintptr(unsafe.Pointer(&buf[0])))
}

func Log(level cplane.LogLevel, message string) {
	if len(message) == 0 {
		hostLog(int32(level), 0, 0)
		return
	}
	ptr := uint32(uintptr(unsafe.Pointer(unsafe.StringData(message))))
	hostLog(int32(level), ptr, uint32(len(message)))
	runtime.KeepAlive(message)
}
func NowMonotonic() int64 { return hostNow() }

// Host is the WASM declaration transport for cplane.Client. Plugins that only
// observe events need not reference Host; the linker removes its unused imports.
type Host struct{}

func (Host) Begin(kind cplane.Kind) uint64 { return hostBegin(uint32(kind)) }
func (Host) Put(gen uint64, chunk []byte) cplane.Status {
	status := cplane.Status(hostPut(gen, pointer(chunk), uint32(len(chunk))))
	runtime.KeepAlive(chunk)
	return status
}
func (Host) Commit(gen uint64) cplane.Status { return cplane.Status(hostCommit(gen)) }
func (Host) Abort(gen uint64)                { hostAbort(gen) }

// Features reports what the host implements (InputFeatures); the Client
// checks it before it sends a headend entry naming a VRF.
func (Host) Features() uint64 { return hostInputFeatures() }
