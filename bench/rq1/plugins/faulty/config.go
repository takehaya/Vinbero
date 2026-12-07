// Package faulty is a control-plane plugin that injects one selected fault,
// so the isolation of a failing plugin can be measured against the limits
// the daemon enforces. The same source builds as a WASM module (./wasm) and
// as a native controller linked into a daemon built with -tags faultinject.
//
// Without a fault it behaves as the custom-behavior example: it steers the
// received VPNv4 routes that carry its behavior into headend entries.
package faulty

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/customcontroller"
	"github.com/takehaya/vinbero/sdk/go/cplane/jsonconfig"
)

// ID names the native implementation in a daemon built with -tags
// faultinject. Ordinary builds do not link it.
const ID = "faulty"

// DefaultBehavior is the IANA Private Use endpoint behavior this plugin uses
// when the registration claims none. It is distinct from the codepoints the
// examples use, so a faulty plugin and a victim can run side by side.
const DefaultBehavior = 0x80FA

// Kind selects a fault.
type Kind string

const (
	// None injects nothing.
	None Kind = "none"
	// Spin loops without returning: the WASM call budget stops it, a native
	// controller is not stopped. "busy" is an alias.
	Spin Kind = "spin"
	// Trap panics once: a WASM guest traps, a native controller's panic is
	// recovered by the host. "panic" is an alias.
	Trap Kind = "trap"
	// OOM allocates and keeps memory until the allocation fails: the WASM
	// linear-memory limit stops it, a native controller grows the daemon.
	// "allocbomb" is an alias.
	OOM Kind = "oom"
	// Quota declares more headend entries than the quota allows, on every
	// call, until disarmed.
	Quota Kind = "quota"
	// CrashLoop panics on every call, including in replay, so the plugin
	// keeps failing after each restart until the restart limit stops it.
	CrashLoop Kind = "crashloop"
	// LogFlood writes many log lines on every call until disarmed.
	LogFlood Kind = "logflood"
)

var aliases = map[string]Kind{"busy": Spin, "panic": Trap, "allocbomb": OOM}

// Defaults for the optional fault parameters.
const (
	// DefaultEntries is one more than the daemon's default headend quota.
	DefaultEntries    = 4097
	DefaultSegment    = "fd00:80fa::1"
	DefaultLines      = 1000
	DefaultStepBytes  = 1 << 20
	maxDuration       = 24 * time.Hour
	maxFloodLines     = 1 << 20
	maxDeclaredPrefix = 1 << 20
	maxStepBytes      = 1 << 30
)

// FaultConfig is the JSON "fault" object. Only kind is required. A parameter
// that does not apply to the kind is refused rather than ignored.
type FaultConfig struct {
	// Kind is one of none, spin (busy), trap (panic), oom (allocbomb),
	// quota, crashloop and logflood.
	Kind string `json:"kind"`
	// TriggerPrefix arms the fault when a route for it arrives: a VPNv4
	// route with the plugin's behavior and exactly this IPv4 prefix. Only a
	// live route counts, not one replayed to a restarted instance, so spin,
	// trap and oom fire once and the plugin then recovers; crashloop also
	// counts a replayed route. Withdrawing the route disarms quota and
	// logflood. Empty arms the fault from the first call of every instance.
	TriggerPrefix string `json:"trigger_prefix"`
	// DurationMs bounds spin. Zero spins until the call is stopped, which a
	// native controller never is.
	DurationMs uint32 `json:"duration_ms"`
	// Entries is how many headend entries quota declares, as /32 prefixes
	// from the start of the first IPv4 headend prefix. Zero means
	// DefaultEntries.
	Entries uint32 `json:"entries"`
	// Segment is the SID those entries point at. Empty means DefaultSegment.
	Segment string `json:"segment"`
	// Lines is how many lines logflood writes per call. Zero means
	// DefaultLines.
	Lines uint32 `json:"lines"`
	// StepBytes is the size of each allocation oom keeps. Zero means
	// DefaultStepBytes.
	StepBytes uint32 `json:"step_bytes"`
	// LimitBytes stops oom once it holds this much, and keeps holding it.
	// Zero allocates until an allocation fails.
	LimitBytes uint64 `json:"limit_bytes"`
}

type configuration struct {
	jsonconfig.Version
	Fault   *FaultConfig              `json:"fault"`
	Routing *customcontroller.Routing `json:"routing"`
}

// Fault is a validated fault.
type Fault struct {
	Kind Kind
	// Trigger is invalid when the fault is armed from the first call.
	Trigger    netip.Prefix
	Duration   time.Duration
	Entries    []cplane.HeadendEntry
	Lines      int
	StepBytes  int
	LimitBytes uint64
}

// parameters names the optional parameters each kind uses.
var parameters = map[Kind][]string{
	Spin:     {"duration_ms"},
	OOM:      {"step_bytes", "limit_bytes"},
	Quota:    {"entries", "segment"},
	LogFlood: {"lines"},
}

// DecodeConfig reads the configuration, schema version 1: an optional
// "fault" object and the custom-behavior "routing" object. Values absent
// from routing are completed from the registration's grants, as in the
// custom-behavior example, except that the behavior defaults to
// DefaultBehavior when the registration claims none.
func DecodeConfig(data []byte, grants cplane.Grants) (Fault, customcontroller.Config, error) {
	var input configuration
	if len(data) > 0 {
		if err := jsonconfig.Decode(data, 1, &input); err != nil {
			return Fault{}, customcontroller.Config{}, err
		}
	}
	routing := customcontroller.Routing{}
	if input.Routing != nil {
		routing = *input.Routing
	}
	if routing.Behavior == nil && len(grants.Behaviors) == 0 {
		behavior := uint32(DefaultBehavior)
		routing.Behavior = &behavior
	}
	config, err := routing.Resolve(grants)
	if err != nil {
		return Fault{}, customcontroller.Config{}, err
	}
	spec := FaultConfig{Kind: string(None)}
	if input.Fault != nil {
		spec = *input.Fault
	}
	fault, err := spec.resolve(config.HeadendPrefixes)
	if err != nil {
		return Fault{}, customcontroller.Config{}, err
	}
	return fault, config, nil
}

func (f FaultConfig) resolve(headend []netip.Prefix) (Fault, error) {
	kind, err := parseKind(f.Kind)
	if err != nil {
		return Fault{}, err
	}
	if name := f.extraneous(kind); name != "" {
		return Fault{}, fmt.Errorf("fault.%s does not apply to fault kind %s", name, kind)
	}
	fault := Fault{Kind: kind}
	if f.TriggerPrefix != "" {
		trigger, err := netip.ParsePrefix(f.TriggerPrefix)
		if err != nil || !trigger.Addr().Is4() {
			return Fault{}, fmt.Errorf("fault.trigger_prefix: invalid IPv4 prefix %q", f.TriggerPrefix)
		}
		fault.Trigger = trigger.Masked()
	}
	fault.Duration = time.Duration(f.DurationMs) * time.Millisecond
	if fault.Duration > maxDuration {
		return Fault{}, fmt.Errorf("fault.duration_ms must not exceed %d", maxDuration.Milliseconds())
	}
	// Bounds are checked before narrowing to int, which is 32 bits wide
	// under TinyGo.
	if f.Lines > maxFloodLines {
		return Fault{}, fmt.Errorf("fault.lines must not exceed %d", maxFloodLines)
	}
	fault.Lines = int(withDefault(f.Lines, DefaultLines))
	if f.StepBytes > maxStepBytes {
		return Fault{}, fmt.Errorf("fault.step_bytes must not exceed %d", maxStepBytes)
	}
	fault.StepBytes = int(withDefault(f.StepBytes, DefaultStepBytes))
	fault.LimitBytes = f.LimitBytes
	if kind == Quota {
		if f.Entries > maxDeclaredPrefix {
			return Fault{}, fmt.Errorf("fault.entries must not exceed %d", maxDeclaredPrefix)
		}
		fault.Entries, err = quotaEntries(int(withDefault(f.Entries, DefaultEntries)), f.Segment, headend)
		if err != nil {
			return Fault{}, err
		}
	}
	return fault, nil
}

func parseKind(name string) (Kind, error) {
	if kind, ok := aliases[name]; ok {
		return kind, nil
	}
	kind := Kind(name)
	switch kind {
	case None, Spin, Trap, OOM, Quota, CrashLoop, LogFlood:
		return kind, nil
	}
	return "", fmt.Errorf("fault.kind %q is not one of none, spin (busy), trap (panic), oom (allocbomb), quota, crashloop, logflood", name)
}

// extraneous returns a parameter that is set but unused by kind.
func (f FaultConfig) extraneous(kind Kind) string {
	set := map[string]bool{
		"duration_ms": f.DurationMs != 0,
		"entries":     f.Entries != 0,
		"segment":     f.Segment != "",
		"lines":       f.Lines != 0,
		"step_bytes":  f.StepBytes != 0,
		"limit_bytes": f.LimitBytes != 0,
	}
	names := make([]string, 0, len(set))
	for name := range set {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if set[name] && !slices.Contains(parameters[kind], name) {
			return name
		}
	}
	return ""
}

func withDefault(v, def uint32) uint32 {
	if v == 0 {
		return def
	}
	return v
}

// quotaEntries builds count /32 entries from the start of the first IPv4
// headend prefix, so every entry is inside the scope and only the quota can
// refuse the set.
func quotaEntries(count int, segment string, headend []netip.Prefix) ([]cplane.HeadendEntry, error) {
	if segment == "" {
		segment = DefaultSegment
	}
	sid, err := netip.ParseAddr(segment)
	if err != nil || !sid.Is6() || sid.Is4In6() || sid.Zone() != "" {
		return nil, fmt.Errorf("fault.segment: invalid IPv6 SID %q", segment)
	}
	if len(headend) == 0 {
		return nil, fmt.Errorf("fault kind quota needs an IPv4 headend prefix to declare entries in")
	}
	base := headend[0]
	if hostBits := 32 - base.Bits(); hostBits < 31 && count > 1<<hostBits {
		return nil, fmt.Errorf("fault.entries %d does not fit in %s; use a larger headend prefix", count, base)
	}
	entries := make([]cplane.HeadendEntry, count)
	addr := base.Addr()
	for i := range entries {
		entries[i] = cplane.HeadendEntry{TriggerPrefix: netip.PrefixFrom(addr, 32).String(), Segments: []string{sid.String()}}
		addr = addr.Next()
	}
	return entries, nil
}

// describe is the line logged when the fault is armed.
func (f Fault) describe() string {
	var b strings.Builder
	b.WriteString("faulty: fault " + string(f.Kind))
	if f.Trigger.IsValid() {
		b.WriteString(" armed by " + f.Trigger.String())
	} else {
		b.WriteString(" armed from the first call")
	}
	return b.String()
}
