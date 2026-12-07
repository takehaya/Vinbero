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

	"github.com/takehaya/vinbero/pkg/bpf"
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

// progArrayDir is where each loaded generation pins the objects that must
// outlive its process, under the link pin directory: progs/<id of the XDP
// entry program>/. They are its tail-call tables (under graceful restart)
// and its bum_flood_map (in xdp BUM mode, with pin_maps).
const progArrayDir = "progs"

// bumFloodPin is the name bum_flood_map is pinned under in a generation.
const bumFloodPin = "bum_flood_map"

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

// pinGeneration pins what this load needs pinned past its process:
//
//   - Under graceful restart (tailCalls), the tail-call tables. A program the
//     process attached keeps its tail calls once the process is gone only
//     so: the kernel empties a PROG_ARRAY when its last user reference
//     closes, and every tail call then fails.
//   - In xdp BUM mode with pin_maps (bumFlood), bum_flood_map. Its inner
//     devmaps hold bum_remote_egress, which uses bum_flood_map, a reference
//     cycle nothing in the kernel breaks (bpf.ReleaseBumFlood). Close breaks
//     it on a stop; the pin lets a later process break it for a process that
//     crashed, or whose programs it took over under graceful restart.
//
// A later process releases the generation once no program of it is attached
// (dropEarlierGenerations). It reports whether everything asked for is
// pinned; when something is not, it pins nothing.
func (v *Vinbero) pinGeneration(tailCalls, bumFlood bool) bool {
	pins := map[string]*ebpf.Map{}
	if tailCalls {
		pins = progArrays(v.obj.BpfMaps)
	}
	if bumFlood && v.bumSync != nil {
		pins[bumFloodPin] = v.obj.BumFloodMap
	}
	if len(pins) == 0 {
		return true
	}
	gen, err := v.generation()
	dir := filepath.Join(v.linkPinDir, progArrayDir, gen)
	if err == nil {
		err = os.MkdirAll(dir, 0o755)
	}
	for name, m := range pins {
		if err != nil {
			break
		}
		if err = m.Pin(filepath.Join(dir, name)); err != nil {
			err = fmt.Errorf("pin %s: %w", name, err)
		}
	}
	if err != nil {
		v.logger.Warn("the objects this load must leave pinned are not pinned", zap.Error(err))
		if gen != "" {
			_ = os.RemoveAll(dir)
		}
		return false
	}
	v.gen = gen
	return true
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

// keepGenerations is what a drop of the earlier generations keeps: this
// load's, and that of every load a pinned XDP link still runs. After a
// take-over or a sweep no earlier link should be left, but one whose unpin
// failed would otherwise keep running with its tail-call tables emptied and
// its flood devmaps gone. When the links cannot be read, it keeps every
// generation.
func (v *Vinbero) keepGenerations() map[string]bool {
	keep, err := liveGenerations(v.linkPinDir)
	if err != nil {
		v.logger.Warn("reading the pinned links; keeping every generation", zap.Error(err))
		return map[string]bool{keepAll: true}
	}
	if v.gen != "" {
		keep[v.gen] = true
	}
	return keep
}

// keepAll in a keep set keeps every generation.
const keepAll = "*"

// liveGenerations names the loads whose XDP program a pinned link runs. The
// generations of the others serve no attached program: a start that pinned
// its own and then failed before it took the links over left them. (The TC
// program makes no tail call.)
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

// dropUnusedGenerations releases, at a graceful restart, the generations of
// earlier loads no pinned link runs. A link that cannot be read keeps
// everything: releasing what a running program uses breaks its forwarding,
// keeping an unused set only costs memory until the next take-over.
func (v *Vinbero) dropUnusedGenerations() {
	live, err := liveGenerations(v.linkPinDir)
	if err == nil {
		err = dropEarlierGenerations(v.linkPinDir, live, v.logger)
	}
	if err != nil {
		v.logger.Warn("graceful restart: releasing the generations no attached program uses", zap.Error(err))
	}
}

// dropEarlierGenerations releases what loads left pinned, but the
// generations in keep, all of them when keep is empty, none when it holds
// keepAll. Each one's bum_flood_map is emptied first, which breaks its
// reference cycle, and then its pins go, which frees its tail-call tables
// and the rest.
func dropEarlierGenerations(linkPinDir string, keep map[string]bool, logger *zap.Logger) error {
	if linkPinDir == "" || keep[keepAll] {
		return nil
	}
	dir := filepath.Join(linkPinDir, progArrayDir)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		if keep[e.Name()] {
			continue
		}
		gen := filepath.Join(dir, e.Name())
		if err := releaseBumFloodPin(gen, logger); err != nil {
			// Removed now, its set would stay until reboot; kept, the next
			// start tries again.
			errs = append(errs, err)
			continue
		}
		if err := os.RemoveAll(gen); err != nil {
			errs = append(errs, err)
		}
	}
	if len(keep) == 0 && len(errs) == 0 {
		errs = append(errs, os.RemoveAll(dir))
	}
	return errors.Join(errs...)
}

// releaseBumFloodPin empties the bum_flood_map pinned in a generation, if it
// has one.
func releaseBumFloodPin(gen string, logger *zap.Logger) error {
	m, err := ebpf.LoadPinnedMap(filepath.Join(gen, bumFloodPin), nil)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open the bum_flood_map of %s: %w", gen, err)
	}
	defer func() { _ = m.Close() }()
	n, err := bpf.ReleaseBumFlood(m)
	if n > 0 {
		logger.Info("Released the xdp BUM flood devmaps of an earlier run", zap.String("generation", filepath.Base(gen)), zap.Int("bridge_domains", n))
	}
	return err
}
