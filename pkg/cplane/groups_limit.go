package cplane

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"google.golang.org/protobuf/encoding/protowire"
)

// An oversized group cannot be applied even in a transaction of its own.
// Keep just its key and the reason, so its siblings can be applied without
// asking the plugin to send the same declaration again.
type oversizedGroup struct {
	key          string
	count, limit int
	unit         string
	// Used only until commit, to ignore a stale declaration just as for
	// a group that fits. No source data is retained for diagnostics.
	context string
	sources []uint64
}

// Limit diagnostics separately from the entries that fit. Allow 1 KiB
// for a key of up to 512 bytes and its metadata. Even a smaller custom
// budget must be able to name one group.
func oversizedLimit(entries, bytes int) int {
	return min(entries, max(1, bytes/1024))
}

type checkedChunk struct {
	raw         []byte
	size        int
	oversized   []oversizedGroup
	sourceBytes int
}

// splitGroups runs after chunkCost validated the wire records, before
// decoding allocates any entries. Only a record that alone exceeds a
// transaction limit can be left out. The rest still have to fit together.
func (c *checkedChunk) splitGroups(entries, bytes int) error {
	// Even an empty headend takes a tag and a length.
	if len(c.raw)/2 <= entries && c.size <= bytes {
		return nil
	}
	var kept []byte
	start := 0
	for pos := 0; pos < len(c.raw); {
		num, typ, n := protowire.ConsumeField(c.raw[pos:])
		record := c.raw[pos : pos+n]
		pos += n
		if num != 9 || typ != protowire.BytesType { // PluginApplyChunk.group_replaces
			continue
		}
		g, err := oversizedRecord(record, entries, bytes, c.size)
		if err != nil {
			return err
		}
		if g.key == "" {
			continue
		}
		if limit := oversizedLimit(entries, bytes); len(c.oversized) >= limit {
			return fmt.Errorf("too many oversized groups, limit %d", limit)
		}
		c.sourceBytes += len(g.context) + 8*cap(g.sources)
		if c.sourceBytes > bytes {
			return fmt.Errorf("oversized group sources exceed %d bytes", bytes)
		}
		c.oversized = append(c.oversized, g)
		kept = append(kept, c.raw[start:pos-n]...)
		start = pos
	}
	if len(c.oversized) == 0 {
		return nil
	}
	c.raw = append(kept, c.raw[start:]...)
	c.size = 0
	if len(c.raw) == 0 {
		return nil
	}
	var err error
	c.size, err = chunkCost(c.raw)
	return err
}

// oversizedRecord measures one group as a chunk by itself, including
// framing. The last key on the wire wins, as in proto.Unmarshal.
func oversizedRecord(record []byte, entries, bytes, total int) (oversizedGroup, error) {
	var g oversizedGroup
	if len(record)/2 <= entries && total <= bytes {
		return g, nil
	}
	_, _, tag := protowire.ConsumeTag(record)
	raw, _ := protowire.ConsumeBytes(record[tag:])
	payload := raw
	var key []byte
	count := 0
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeField(raw)
		if typ == protowire.BytesType {
			switch num {
			case 1: // PluginGroupReplace.key
				_, _, tag := protowire.ConsumeTag(raw)
				key, _ = protowire.ConsumeBytes(raw[tag:])
			case 4: // PluginGroupReplace.headends
				count++
			}
		}
		raw = raw[n:]
	}
	if count > entries {
		g.count, g.limit, g.unit = count, entries, "entries"
	} else if total > bytes {
		size, err := chunkCost(record)
		if err != nil {
			return g, err
		}
		if size > bytes {
			g.count, g.limit, g.unit = size, bytes, "bytes"
		}
	}
	if g.unit == "" {
		return g, nil
	}
	if err := g.checkSkippedGroup(payload); err != nil {
		return g, err
	}
	if len(key) > maxGroupKeyBytes {
		return g, fmt.Errorf("invalid oversized group key of %d bytes, limit %d", len(key), maxGroupKeyBytes)
	}
	if count == 0 || len(g.sources) == 0 {
		g.context, g.sources = "", nil
	}
	g.key = string(key)
	return g, checkGroup(&v1.PluginGroupReplace{Key: g.key})
}

// An oversized record bypasses Unmarshal. Check the strings and packed
// sources here so a malformed declaration still fails as a whole. The
// cost walk already checked the boundaries of the fields and messages.
func (g *oversizedGroup) checkSkippedGroup(raw []byte) error {
	var context []byte
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		raw = raw[n:]
		size := protowire.ConsumeFieldValue(num, typ, raw)
		field := raw[:size]
		raw = raw[size:]
		if num == 3 && typ == protowire.VarintType {
			if err := g.addSources(field); err != nil {
				return err
			}
		}
		if typ != protowire.BytesType {
			continue
		}
		value, _ := protowire.ConsumeBytes(field)
		switch num {
		case 1, 2:
			if !utf8.Valid(value) {
				return fmt.Errorf("invalid UTF-8 in group")
			}
			if num == 2 {
				context = value
			}
		case 3:
			if err := g.addSources(value); err != nil {
				return err
			}
		case 4:
			if err := checkSkippedHeadend(value); err != nil {
				return err
			}
		}
	}
	g.context = string(context)
	return nil
}

func (g *oversizedGroup) addSources(raw []byte) error {
	for len(raw) > 0 {
		if len(g.sources) >= maxGroupSources {
			return fmt.Errorf("group names more than %d sources", maxGroupSources)
		}
		h, n := protowire.ConsumeVarint(raw)
		if n < 0 {
			return protowire.ParseError(n)
		}
		g.sources = append(g.sources, h)
		raw = raw[n:]
	}
	return nil
}

func checkSkippedHeadend(raw []byte) error {
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		raw = raw[n:]
		if typ == protowire.BytesType && (num == 1 || num == 2 || num == 3 || num == 5) {
			value, _ := protowire.ConsumeBytes(raw)
			if !utf8.Valid(value) {
				return fmt.Errorf("invalid UTF-8 in group headend")
			}
		}
		raw = raw[protowire.ConsumeFieldValue(num, typ, raw):]
	}
	return nil
}

func (g oversizedGroup) declarable(t *sourceTracker) bool {
	if t == nil || len(g.sources) == 0 {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.liveLocked(g.sources, g.context)
}

// checkOversizedLocked also bounds the diagnostic records independently
// of the entries the host actually takes. The caller holds p.mu.
func (p *PluginOps) checkOversizedLocked(txn *applyTxn, seen map[string]bool, kept []*v1.PluginGroupReplace) error {
	n := len(p.oversized)
	for _, g := range kept {
		if _, ok := p.oversized[g.Key]; ok {
			n--
		}
	}
	valid := txn.oversized[:0]
	for _, g := range txn.oversized {
		if seen[g.key] {
			return fmt.Errorf("group %q declared twice", g.key)
		}
		seen[g.key] = true
		if !g.declarable(p.groups.sources) {
			continue
		}
		g.context, g.sources = "", nil
		valid = append(valid, g)
		if _, ok := p.oversized[g.key]; !ok {
			n++
		}
	}
	txn.oversized = valid
	kind := v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS
	if limit := oversizedLimit(p.entryLimit(kind), p.byteLimit(kind)); n > limit {
		return &pendingLimitError{fmt.Sprintf("too many oversized groups, limit %d", limit)}
	}
	return nil
}

// oversizedFailuresLocked reports failures until the key is replaced or
// the next replay restates the groups. The caller holds p.mu.
func (p *PluginOps) oversizedFailuresLocked() string {
	var reasons []string
	for _, key := range slices.Sorted(maps.Keys(p.oversized)) {
		g := p.oversized[key]
		reasons = append(reasons, fmt.Sprintf("group %q alone holds %d %s, limit %d", key, g.count, g.unit, g.limit))
	}
	return strings.Join(reasons, "\n")
}

// recordOversizedLocked supersedes pending declarations whose new
// headends cannot fit. The caller holds p.mu.
func (p *PluginOps) recordOversizedLocked(oversized []oversizedGroup) {
	for _, g := range oversized {
		if p.groupDecl[g.key] != nil {
			p.dropPendingGroupLocked(g.key)
			if len(p.groupDecl) == 0 && !p.groupSweepDueLocked() {
				// There will be no retry to replace the old failure.
				p.groupFailure = ""
			}
		}
		if p.oversized == nil {
			p.oversized = map[string]oversizedGroup{}
		}
		p.oversized[g.key] = g
	}
}
