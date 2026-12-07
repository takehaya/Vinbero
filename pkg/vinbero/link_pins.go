package vinbero

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"go.uber.org/zap"
)

// The kinds of link a device attachment pins.
const (
	pinXDP = "xdp"
	pinTCX = "tcx"
)

// linkPins keeps the XDP and TCX links of the attached devices pinned in
// bpffs, for settings.graceful_restart: a pinned link stays attached when the
// process exits, planned or not, and its program keeps forwarding with the
// maps it was loaded with until the next process takes the link over and
// replaces the program.
type linkPins interface {
	// take opens the link of kind pinned for ifindex (and, for XDP, the
	// mode). ok is false when there is none. A pin that does not match --
	// its link no longer attaches to ifindex (the interface was deleted),
	// or it is an XDP link of another mode -- is detached and removed.
	take(kind string, ifindex int, mode string) (l link.Link, ok bool, err error)
	// pin pins l as the link of kind for ifindex and mode.
	pin(l link.Link, kind string, ifindex int, mode string) error
	// sweep detaches and removes every pinned link whose ifindex is not in
	// keep, and returns how many it removed.
	sweep(keep map[int]bool) (int, error)
}

// bpffsLinkPins pins the links as files in dir: "xdp_<ifindex>_<mode>" and
// "tcx_<ifindex>".
type bpffsLinkPins struct {
	dir    string
	logger *zap.Logger
}

func pinName(kind string, ifindex int, mode string) string {
	if kind == pinXDP {
		return fmt.Sprintf("%s_%d_%s", kind, ifindex, mode)
	}
	return fmt.Sprintf("%s_%d", kind, ifindex)
}

// parsePinName reads a pin file name back; ok is false for a name this
// package did not write.
func parsePinName(name string) (kind string, ifindex int, mode string, ok bool) {
	parts := strings.Split(name, "_")
	if len(parts) < 2 || (parts[0] != pinXDP && parts[0] != pinTCX) {
		return "", 0, "", false
	}
	i, err := strconv.Atoi(parts[1])
	if err != nil {
		return "", 0, "", false
	}
	switch {
	case parts[0] == pinXDP && len(parts) == 3:
		return pinXDP, i, parts[2], true
	case parts[0] == pinTCX && len(parts) == 2:
		return pinTCX, i, "", true
	}
	return "", 0, "", false
}

// attachedIfindex is the interface the link attaches to; 0 once the
// interface is gone.
func attachedIfindex(l link.Link, kind string) int {
	info, err := l.Info()
	if err != nil {
		return 0
	}
	switch kind {
	case pinXDP:
		if x := info.XDP(); x != nil {
			return int(x.Ifindex)
		}
	case pinTCX:
		if x := info.TCX(); x != nil {
			return int(x.Ifindex)
		}
	}
	return 0
}

// release detaches a pinned link: the pin goes, then the last fd.
func release(l link.Link) error {
	return errors.Join(l.Unpin(), l.Close())
}

func (p bpffsLinkPins) take(kind string, ifindex int, mode string) (link.Link, bool, error) {
	entries, err := os.ReadDir(p.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read link pins: %w", err)
	}
	var found link.Link
	var errs []error
	for _, e := range entries {
		k, i, m, ok := parsePinName(e.Name())
		if !ok || k != kind || i != ifindex {
			continue
		}
		l, err := link.LoadPinnedLink(filepath.Join(p.dir, e.Name()), nil)
		if err != nil {
			errs = append(errs, fmt.Errorf("load pinned link %s: %w", e.Name(), err))
			continue
		}
		if m != mode || attachedIfindex(l, kind) != ifindex || found != nil {
			p.logger.Info("Detaching a pinned link that does not match the device",
				zap.String("pin", e.Name()), zap.Int("ifindex", ifindex), zap.String("mode", mode))
			if err := release(l); err != nil {
				errs = append(errs, fmt.Errorf("detach pinned link %s: %w", e.Name(), err))
			}
			continue
		}
		found = l
	}
	return found, found != nil, errors.Join(errs...)
}

func (p bpffsLinkPins) pin(l link.Link, kind string, ifindex int, mode string) error {
	if err := os.MkdirAll(p.dir, 0o755); err != nil {
		return fmt.Errorf("create link pin directory: %w", err)
	}
	return l.Pin(filepath.Join(p.dir, pinName(kind, ifindex, mode)))
}

func (p bpffsLinkPins) sweep(keep map[int]bool) (int, error) {
	return sweepLinkPins(p.dir, keep, p.logger)
}

// sweepLinkPins detaches and removes the links pinned in dir whose ifindex
// is not in keep (nil keeps none).
func sweepLinkPins(dir string, keep map[int]bool, logger *zap.Logger) (int, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read link pins: %w", err)
	}
	n := 0
	var errs []error
	for _, e := range entries {
		_, i, _, ok := parsePinName(e.Name())
		if !ok || keep[i] {
			continue
		}
		l, err := link.LoadPinnedLink(filepath.Join(dir, e.Name()), nil)
		if err != nil {
			errs = append(errs, fmt.Errorf("load pinned link %s: %w", e.Name(), err))
			continue
		}
		if err := release(l); err != nil {
			errs = append(errs, fmt.Errorf("detach pinned link %s: %w", e.Name(), err))
			continue
		}
		logger.Info("Detached a pinned link of a device that is no longer attached", zap.String("pin", e.Name()))
		n++
	}
	return n, errors.Join(errs...)
}

// progArrayDir is where the tail-call tables of each loaded generation are
// pinned, under the link pin directory: progs/<id of the XDP entry program>.
const progArrayDir = "progs"

// progArrays are the collection's tail-call tables (PROG_ARRAY), by name.
func progArrays(maps any) map[string]*ebpf.Map {
	out := map[string]*ebpf.Map{}
	v := reflect.ValueOf(maps)
	for i := 0; i < v.NumField(); i++ {
		m, ok := v.Field(i).Interface().(*ebpf.Map)
		name := v.Type().Field(i).Tag.Get("ebpf")
		if ok && m != nil && name != "" && m.Type() == ebpf.ProgramArray {
			out[name] = m
		}
	}
	return out
}

// pinTailCalls pins this process's tail-call tables, so a program it
// attached keeps its tail calls once the process is gone: the kernel empties
// a PROG_ARRAY when its last user reference closes, and every tail call then
// fails. The pins are removed when a later process has put its own programs
// in place (dropEarlierTailCalls). It reports whether every table is pinned;
// what it pinned is removed again when one is not.
func (v *Vinbero) pinTailCalls() bool {
	gen, err := v.generation()
	if err != nil {
		v.logger.Warn("graceful restart: tail-call tables not pinned", zap.Error(err))
		return false
	}
	dir := filepath.Join(v.linkPinDir, progArrayDir, gen)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		v.logger.Warn("graceful restart: tail-call tables not pinned", zap.Error(err))
		return false
	}
	for name, m := range progArrays(v.obj.BpfMaps) {
		if err := m.Pin(filepath.Join(dir, name)); err != nil {
			v.logger.Warn("graceful restart: tail-call table not pinned", zap.String("map", name), zap.Error(err))
			_ = os.RemoveAll(dir)
			return false
		}
	}
	return true
}

// liveGenerations names the loads whose XDP program a pinned link runs. The
// tail-call tables of the others serve no attached program: a start that
// pinned its own and then failed before it took the links over left them.
// (The TC program makes no tail call.)
func liveGenerations(linkPinDir string) (map[string]bool, error) {
	entries, err := os.ReadDir(linkPinDir)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	live := map[string]bool{}
	for _, e := range entries {
		if kind, _, _, ok := parsePinName(e.Name()); !ok || kind != pinXDP {
			continue
		}
		l, err := link.LoadPinnedLink(filepath.Join(linkPinDir, e.Name()), nil)
		if err != nil {
			return nil, fmt.Errorf("load pinned link %s: %w", e.Name(), err)
		}
		info, err := l.Info()
		_ = l.Close()
		if err != nil {
			return nil, fmt.Errorf("read pinned link %s: %w", e.Name(), err)
		}
		live[strconv.FormatUint(uint64(info.Program), 10)] = true
	}
	return live, nil
}

// keepTailCalls is what a drop of the earlier tail-call tables keeps: those
// of gen ("" for none) and of every load a pinned XDP link still runs. After
// a take-over or a sweep no earlier link should be left, but one whose unpin
// failed would otherwise keep running with empty tables. When the links
// cannot be read, it keeps every load.
func (v *Vinbero) keepTailCalls(gen string) map[string]bool {
	keep, err := liveGenerations(v.linkPinDir)
	if err != nil {
		v.logger.Warn("reading the pinned links; keeping every tail-call set", zap.Error(err))
		return map[string]bool{"*": true, gen: true}
	}
	if gen != "" {
		keep[gen] = true
	}
	return keep
}

// dropUnusedTailCalls removes, at a graceful restart, the tail-call tables
// of earlier loads no pinned link runs. A load that cannot be read keeps
// everything: removing the tables a running program uses breaks its
// forwarding, keeping an unused set only costs memory until the next
// take-over removes it.
func (v *Vinbero) dropUnusedTailCalls() {
	live, err := liveGenerations(v.linkPinDir)
	if err == nil {
		err = dropEarlierTailCalls(v.linkPinDir, live)
	}
	if err != nil {
		v.logger.Warn("graceful restart: removing the tail-call tables no attached program uses", zap.Error(err))
	}
}

// generation names this process's load: the id of its XDP entry program.
func (v *Vinbero) generation() (string, error) {
	info, err := v.obj.VinberoMain.Info()
	if err != nil {
		return "", err
	}
	id, ok := info.ID()
	if !ok {
		return "", errors.New("the kernel reports no program id")
	}
	return strconv.FormatUint(uint64(id), 10), nil
}

// dropEarlierTailCalls removes the tail-call tables loads pinned, but the
// ones of the loads in keep, all of them when keep is empty, none when keep
// holds "*".
func dropEarlierTailCalls(linkPinDir string, keep map[string]bool) error {
	dir := filepath.Join(linkPinDir, progArrayDir)
	if keep["*"] {
		return nil
	}
	if len(keep) == 0 {
		return os.RemoveAll(dir)
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		if !keep[e.Name()] {
			errs = append(errs, os.RemoveAll(filepath.Join(dir, e.Name())))
		}
	}
	return errors.Join(errs...)
}
