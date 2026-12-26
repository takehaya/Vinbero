package headend

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// rfcPacket models an SRH in wire order. The first DA is omitted from a
// reduced SRH. No knowledge of the packer's runs or boundaries is needed.
type rfcPacket struct {
	da               [16]byte
	list             [][16]byte
	sl               int
	popped, decapped bool
	vinbero          bool // accept the all-zero REPLACE terminator
}

func packetFor(entries []netip.Addr, reduced bool) rfcPacket {
	p := rfcPacket{da: entries[0].As16(), sl: len(entries) - 1}
	for i := p.sl; i >= 0; i-- {
		if i == 0 && reduced {
			break
		}
		p.list = append(p.list, entries[i].As16())
	}
	return p
}

func (p *rfcPacket) emptySlot(width, index int) bool {
	return zeroField(p.list[p.sl][index*width : (index+1)*width])
}

// advance implements RFC 9800 Sections 4.1.1, 4.2.1 and 4.2.8 and the
// End flavors of RFC 8986. Return false at upper-layer processing.
func (p *rfcPacket) advance(s SegmentSpec) bool {
	b := int(s.Structure.LocatorBlockLen) / 8
	w := (int(s.Structure.LocatorNodeLen) + int(s.Structure.FunctionLen)) / 8
	psp := false
	switch s.Behavior {
	case 43, 44, 45, 47: // NEXT N01-N08, even without an SRH
		if !zeroField(p.da[b+w:]) {
			copy(p.da[b:], p.da[b+w:])
			clear(p.da[16-w:])
			return true
		}
		psp = s.Behavior == 44
	case 101, 102, 103, 128: // REPLACE S02, R01-R21
		psp = s.Behavior == 102
		mask := byte(16/w - 1)
		idx := int(p.da[15] & mask)
		if len(p.list) == 0 || (p.sl == 0 && (idx == 0 || p.emptySlot(w, idx-1))) {
			return p.finish(s.Behavior)
		}
		if idx == 0 {
			p.sl--
			idx = int(mask)
			if p.vinbero && p.sl > 0 && p.list[p.sl] == [16]byte{} {
				return p.loadFull(psp)
			}
		} else {
			idx--
			if p.emptySlot(w, idx) {
				return p.loadFull(psp)
			}
		}
		copy(p.da[b:b+w], p.list[p.sl][idx*w:(idx+1)*w])
		p.da[15] = p.da[15]&^mask | byte(idx)
		if psp && p.sl == 0 && (idx == 0 || p.emptySlot(w, idx-1)) {
			p.pop()
		}
		return true
	default: // plain End
		psp = s.Behavior == 2
	}
	if p.sl == 0 {
		return p.finish(s.Behavior)
	}
	return p.loadFull(psp)
}

func zeroField(field []byte) bool {
	for _, v := range field {
		if v != 0 {
			return false
		}
	}
	return true
}

func (p *rfcPacket) pop() { p.list = nil; p.popped = true }
func (p *rfcPacket) loadFull(psp bool) bool {
	p.sl--
	p.da = p.list[p.sl]
	if psp && p.sl == 0 {
		p.pop()
	}
	return true
}
func (p *rfcPacket) finish(code uint16) bool {
	switch code {
	case 3, 45, 103:
		if len(p.list) > 0 {
			p.pop()
		}
	case 0x1c, 47, 128:
		p.decapped = true
	}
	return false
}

func checkWalk(t *testing.T, specs []SegmentSpec, entries []netip.Addr, reduced bool) {
	t.Helper()
	checkServiceWalk(t, specs, entries, reduced, false)
}

func checkServiceWalk(t *testing.T, specs []SegmentSpec, entries []netip.Addr, reduced, vinbero bool) {
	t.Helper()
	p := packetFor(entries, reduced)
	p.vinbero = vinbero
	for i, s := range specs {
		visited := p.da
		switch s.Behavior {
		case 43, 44, 45, 47:
			clear(visited[(int(s.Structure.LocatorBlockLen)+int(s.Structure.LocatorNodeLen)+int(s.Structure.FunctionLen))/8:])
		case 101, 102, 103, 128, 0x13: // REPLACE or an End.DT4 in its last slot
			width := (int(s.Structure.LocatorNodeLen) + int(s.Structure.FunctionLen)) / 8
			if width > 0 {
				visited[15] &^= byte(16/width - 1)
			}
		}
		if netip.AddrFrom16(visited) != s.SID {
			t.Fatalf("hop %d: DA %s, want %s, list %v", i, netip.AddrFrom16(p.da), s.SID, entries)
		}
		if more := p.advance(s); more != (i+1 < len(specs)) {
			t.Fatalf("hop %d: advance=%t, list %v, input %v", i, more, entries, specs)
		}
	}
	switch specs[len(specs)-1].Behavior {
	case 3, 45, 103:
		if len(p.list) != 0 {
			t.Fatal("USP left the SRH")
		}
	case 0x1c, 47, 128:
		if !p.decapped {
			t.Fatal("USD did not decapsulate")
		}
	}
}

// Build independent runs with distinct locator blocks. Count the entries
// of the old format as each run is generated. A full REPLACE run followed
// by another SID needs one extra entry to restart, so provide a matching
// NEXT tail that previously occupied an entry of its own.
func TestPackSegmentsRFCWalk(t *testing.T) {
	r := rand.New(rand.NewPCG(9800, 8986))
	for trial := range 5000 {
		var specs []SegmentSpec
		old := 0
		transport := r.IntN(2) == 0
		groups := 1 + r.IntN(4)
		for g := range groups {
			block := [6]byte{0xfd, byte(g + 1), 0, 1, 0, 2}
			switch r.IntN(3) {
			case 0:
				specs = append(specs, SegmentSpec{SID: tailSID(block, 1, 0), Behavior: []uint16{1, 2, 3, 0x1c}[r.IntN(4)]})
				old++
			case 1:
				n := 1 + r.IntN(10)
				layout := []bgp.SIDStructure{{LocatorBlockLen: 32, LocatorNodeLen: 16}, {LocatorBlockLen: 48, LocatorNodeLen: 16}, {LocatorBlockLen: 32, LocatorNodeLen: 32}}[r.IntN(3)]
				b, w := int(layout.LocatorBlockLen)/8, int(layout.LocatorNodeLen)/8
				for j := range n {
					var raw [16]byte
					copy(raw[:b], block[:b])
					raw[b+w-1] = byte(j + 1)
					specs = append(specs, SegmentSpec{SID: netip.AddrFrom16(raw), Behavior: []uint16{43, 44, 45, 47}[r.IntN(4)], Structure: layout})
				}
				k := (16 - b) / w
				old += (n + k - 1) / k
			case 2:
				width := 2 + 2*r.IntN(2)
				k := 16 / width
				n := 2 + r.IntN(2*k)
				for j := range n {
					spec := replaceSpec32(block, 0x11110001+uint32(j), 0)
					if width == 2 {
						spec = replaceSpec16(block, uint16(j+1), 0)
						spec.Structure = bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, ArgumentLen: 64}
					}
					spec.Behavior = []uint16{101, 102, 103, 128}[r.IntN(4)]
					specs = append(specs, spec)
				}
				old += 1 + (n-1+k-1)/k
				if (n-1)%k == 0 && (g+1 < groups || transport) {
					old += 3 // terminator, NEXT, plain End with argument
					specs = append(specs, SegmentSpec{SID: netip.MustParseAddr("fc00:0:1::"), Structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16}, Behavior: 44},
						SegmentSpec{SID: netip.MustParseAddr("fc00:0:2:abcd::"), Structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, ArgumentLen: 16}, Behavior: 1})
				}
			}
		}
		if old > bpf.MaxSegments-1 {
			continue
		}
		got, err := PackSegments(specs, PackOptions{ForSRPolicyTransport: transport, MaxSegments: old})
		if err != nil || len(got.Segments) > old || slices.Contains(got.Segments, netip.IPv6Unspecified()) {
			t.Fatalf("trial %d old=%d input=%v: %v %v", trial, old, specs, got, err)
		}
		if transport {
			if got.Fold.Offset != 0 {
				checkFoldedService(t, specs, got)
			}
			service := netip.MustParseAddr("2001:db8::1")
			specs = append(specs, SegmentSpec{SID: service, Behavior: 0x1c})
			got.Segments = append(got.Segments, service)
		}
		checkWalk(t, specs, got.Segments, false)
		checkWalk(t, specs, got.Segments, true)
	}
}

// Put a compatible End.DT4 in the advertised slot. Build its SID from
// the original transport, independently of the packed bytes. A REPLACE
// endpoint writes the index into the otherwise unused argument.
func checkFoldedService(t *testing.T, specs []SegmentSpec, packed PackedSegments) {
	t.Helper()
	f := packed.Fold
	last := specs[len(specs)-1]
	block := int(last.Structure.LocatorBlockLen) / 8
	width := int(f.KindCSID &^ bpf.FoldReplace)
	start := int(f.Offset)
	replace := f.KindCSID&bpf.FoldReplace != 0
	if replace {
		start -= width
		if int(f.BlockIndex) >= len(packed.Segments)-1 {
			t.Fatalf("missing full SID before %v: %+v", packed.Segments, f)
		}
		base := packed.Segments[f.BlockIndex].As16()
		raw := last.SID.As16()
		if !slices.Equal(base[:block], raw[:block]) || !zeroField(base[block+width:]) {
			t.Fatalf("wrong REPLACE run start in %v: %+v", packed.Segments, f)
		}
	}
	if block != int(f.BlockLen) || width == 0 || start < 0 || start+width > 16 {
		t.Fatalf("invalid fold %+v after %+v", f, last)
	}
	entries := slices.Clone(packed.Segments)
	tail := entries[len(entries)-1].As16()
	if !zeroField(tail[start : start+width]) {
		t.Fatalf("fold %+v overwrites a used slot in %v", f, entries)
	}
	raw := last.SID.As16()
	clear(raw[block:])
	raw[block], raw[block+width-1] = 0x7e, 0x10
	service := SegmentSpec{SID: netip.AddrFrom16(raw), Behavior: 0x13}
	if replace {
		service.Structure = last.Structure
	}
	copy(tail[start:start+width], raw[block:block+width])
	entries[len(entries)-1] = netip.AddrFrom16(tail)
	want := append(slices.Clone(specs), service)
	for _, reduced := range []bool{false, true} {
		checkWalk(t, want, entries, reduced)
	}
}

// A singleton or a run of 1+mK SIDs ends at index zero. Walk the
// original list with Vinbero's :: extension, then fill the free slot
// and require the same hops on an RFC-only endpoint.
func TestReplaceTerminatorAndFoldWalk(t *testing.T) {
	block := [6]byte{0x20, 1, 0xd, 0xb8, 0, 1}
	service := SegmentSpec{SID: netip.MustParseAddr("2001:db8:2::1"), Behavior: 0x13}
	for _, k := range []int{4, 8} {
		for m := range 4 {
			var specs []SegmentSpec
			for j := range 1 + m*k {
				spec := replaceSpec32(block, 0x11110001+uint32(j), 0)
				if k == 8 {
					spec = replaceSpec16(block, uint16(j+1), 0)
					spec.Structure = bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, ArgumentLen: 64}
				}
				specs = append(specs, spec)
			}
			packed, err := PackSegments(specs, PackOptions{ForSRPolicyTransport: true})
			if err != nil || packed.Fold.Offset != 16 || packed.Fold.KindCSID != bpf.FoldReplace|uint8(16/k) {
				t.Fatalf("K=%d m=%d: %+v, %v", k, m, packed, err)
			}
			for _, reduced := range []bool{false, true} {
				checkServiceWalk(t, append(specs, service), append(packed.Segments, service.SID), reduced, true)
			}
			checkFoldedService(t, specs, packed)
		}
	}
}

func TestReplaceSpillRequiresFullRestart(t *testing.T) {
	// With slot zero cleared, R09 loads the whole following container.
	// R20 never gets to copy its last word into the existing block.
	entries := []netip.Addr{tailReplace(1).SID, container32(0, 4, 3, 2), container32(0, 0, 0, 5), netip.MustParseAddr("2001:db8::1")}
	p := packetFor(entries, true)
	for i := 1; i <= 4; i++ {
		p.advance(tailReplace(uint32(i)))
	}
	if got := netip.AddrFrom16(p.da); got != entries[2] || got == tailReplace(5).SID {
		t.Fatalf("unexpected DA %v", got)
	}
}

func TestLinuxNextCSIDAndFRRF3216(t *testing.T) {
	for _, tc := range []struct {
		node, tail, wire string
		fn               uint8
	}{
		// examples/end-un/setup.sh, End next-csid lblen 32 nflen 16
		{"fd00:aaaa:b002::", "fd00:aaaa:b003::", "fd00:aaaa:b002:b003::", 0},
		// examples/interop-clab/scenarios/usid-l3vpn-2site/test.sh, FRR_FULL_SID
		{"fd00:200:1::", "fd00:200:2:1::", "fd00:200:1:2:1::", 16},
	} {
		specs := []SegmentSpec{
			{SID: netip.MustParseAddr(tc.node), Behavior: 43, Structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, ArgumentLen: 80}},
			{SID: netip.MustParseAddr(tc.tail), Behavior: 0xffff, Structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: tc.fn}},
		}
		got, err := PackSegments(specs, PackOptions{})
		if err != nil || !slices.Equal(got.Segments, addrs(tc.wire)) {
			t.Fatalf("%s: %v %v", tc.node, got, err)
		}
		checkWalk(t, specs, got.Segments, true)
	}
}
