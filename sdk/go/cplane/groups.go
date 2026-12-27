package cplane

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
)

// GroupReplace is one group's whole content in a groups declaration.
//
// A group is a set of headend entries under a key the plugin chooses, such
// as a prefix. The key is text: valid UTF-8, not starting with NUL. A BGP
// route key (Route.OpaqueRouteKey, an IP or VPN family's BGPPath.RouteKey)
// is raw bytes (a VPN family's starts with the RD), so format it, as RD
// and prefix or in hex, before using it as a key. A declaration names only
// the groups that changed; the host applies the difference to what each
// one held and leaves the groups it does not name as they are. A group
// with no headends is deleted.
//
// A replay of the plugin's input restates its state. During one, declare
// every group the plugin wants (as each one's routes arrive, or all at the
// end), then say so once with CompleteGroups. The host then removes the
// groups the plugin did not declare since the replay began. Until it does,
// nothing is removed for not having been declared: a plugin that could not
// build or send a group simply does not call CompleteGroups, and keeps what
// it had.
type GroupReplace struct {
	// Key names the group: valid UTF-8, not starting with NUL. The empty
	// key is reserved.
	Key string
	// Context is the input context the group's entries are checked in.
	Context string
	// Sources are the SourceHandle of each path the entries were built from.
	Sources []uint64
	// Headends are the group's entries; none deletes the group.
	Headends []HeadendEntry
}

// Bounds the host sets on one group.
const (
	MaxGroupKeyBytes = 512
	MaxGroupSources  = 1024
)

// GroupError is a group the client refuses before sending anything:
// declaring it again unchanged cannot succeed.
type GroupError struct {
	Key    string
	Reason string
}

func (e *GroupError) Error() string { return fmt.Sprintf("cplane: group %q: %s", e.Key, e.Reason) }

// ApplyGroups replaces the given groups in one transaction. It needs an
// input policy and the headend capability.
//
// A plugin never has to declare a group again because of what this
// returns. The host keeps a group it accepted but cannot apply yet (another
// owner's entry, a scope or VRF it does not grant yet) and retries it
// before each batch; the commit still succeeds, the other groups are
// applied, and the plugin's output state names the kept group. When the
// host takes nothing of a transaction (its pending groups would exceed its
// limits, or it failed), the call fails, the host replays the plugin's
// input after a delay, and what the plugin declares in that replay stands
// in for the transaction. A group the client can tell the host would not
// take as it is (no key, a key starting with NUL, text that is not
// valid UTF-8, a key or a source list over the bounds, larger than one
// chunk, a VRF the host does not support) fails with a GroupError
// before anything is sent: leave that group out and declare the others.
func (c *Client) ApplyGroups(groups []GroupReplace) error {
	return c.applyGroups(groups, false)
}

// CompleteGroups is ApplyGroups that also states that, with these groups,
// the plugin has declared every group it wants since its last replay
// began. Call it once per replay, after every other declaration of the
// replay succeeded, and with no groups if there is nothing left to
// declare. When the host took it and every groups declaration since the
// replay began, it removes the groups the replay did not declare. If any
// group could not be declared, do not call it: the host then keeps the
// groups the plugin held.
func (c *Client) CompleteGroups(groups []GroupReplace) error {
	return c.applyGroups(groups, true)
}

func (c *Client) applyGroups(groups []GroupReplace, complete bool) error {
	if c.Host == nil {
		return ErrNoHost
	}
	seen := make(map[string]bool, len(groups))
	chunks := make([][]byte, 0, len(groups)+1)
	for _, g := range groups {
		if err := checkGroup(g, seen); err != nil {
			return err
		}
		if err := c.checkHeadendVRFs(g.Headends); err != nil {
			return &GroupError{Key: g.Key, Reason: err.Error()}
		}
		encoded := encodeGroup(g)
		chunk := make(wire.Encoder, 0, len(encoded)+8)
		chunk.Message(9, encoded)
		if len(chunk) > c.chunkLimit() {
			return &GroupError{Key: g.Key, Reason: "larger than one chunk"}
		}
		chunks = append(chunks, chunk)
	}
	if complete {
		var statement wire.Encoder
		statement.Uint(10, 1)
		chunks = append(chunks, statement)
	}
	return c.apply(Groups, len(chunks), func(i int) []byte { return chunks[i] })
}

func checkGroup(g GroupReplace, seen map[string]bool) error {
	switch {
	case g.Key == "":
		return &GroupError{Reason: "a group needs a key"}
	case strings.HasPrefix(g.Key, "\x00"):
		return &GroupError{Key: g.Key, Reason: "key starting with NUL: those are the host's"}
	case len(g.Key) > MaxGroupKeyBytes:
		return &GroupError{Key: g.Key, Reason: fmt.Sprintf("key longer than %d bytes", MaxGroupKeyBytes)}
	case len(g.Sources) > MaxGroupSources:
		return &GroupError{Key: g.Key, Reason: fmt.Sprintf("more than %d sources", MaxGroupSources)}
	case seen[g.Key]:
		return &GroupError{Key: g.Key, Reason: "declared twice"}
	}
	if field := nonUTF8Field(g); field != "" {
		return &GroupError{Key: g.Key, Reason: field + " is not valid UTF-8"}
	}
	seen[g.Key] = true
	return nil
}

// nonUTF8Field names the first text of g that is not valid UTF-8, or
// returns "". The host decodes a group's text as protobuf strings, and one it
// cannot decode fails the chunk and with it the whole declaration, the
// other groups too.
func nonUTF8Field(g GroupReplace) string {
	if !utf8.ValidString(g.Key) {
		return "key"
	}
	if !utf8.ValidString(g.Context) {
		return "context"
	}
	for _, h := range g.Headends {
		switch {
		case !utf8.ValidString(h.TriggerPrefix):
			return "a headend's trigger prefix"
		case !utf8.ValidString(h.SrcAddr):
			return "a headend's source address"
		case !utf8.ValidString(h.VRF):
			return "a headend's VRF"
		}
		for _, p := range h.Paths {
			if !utf8.ValidString(p.SrcAddr) || !validPathStrings(p.Segments) || (p.Probe != nil && (!utf8.ValidString(p.Probe.Dst) || !validPathStrings(p.Probe.Transit))) {
				return "a headend path"
			}
		}
		for _, segment := range h.Segments {
			if !utf8.ValidString(segment) {
				return "a headend's segment"
			}
		}
	}
	return ""
}

func validPathStrings(values []string) bool {
	for _, v := range values {
		if !utf8.ValidString(v) {
			return false
		}
	}
	return true
}

func encodeGroup(g GroupReplace) []byte {
	body := make(wire.Encoder, 0, 128)
	body.String(1, g.Key)
	body.String(2, g.Context)
	if len(g.Sources) > 0 {
		packed := make(wire.Encoder, 0, len(g.Sources)*10)
		for _, s := range g.Sources {
			packed.Varint(s)
		}
		body.Message(3, packed)
	}
	for _, h := range g.Headends {
		body.Message(4, encodeHeadendBody(h))
	}
	return body
}
