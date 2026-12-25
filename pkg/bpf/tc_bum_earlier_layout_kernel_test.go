package bpf

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
)

// A copy a program of the layout before the copy device made comes back on
// its source AC with the old marker (TC_CB_ENCAP_MAGIC), as one in flight
// while a graceful restart replaces that program, and shares its frame's
// BUM metadata (a clone shares the frame's head). The test makes such a
// copy from the CE's frame: a TCX program ahead of vinbero_tc_ingress on the
// port writes the old request into every frame, after XDP wrote the BUM
// metadata. It is encapsulated once, for its slot, not flooded again to
// every peer. A request for another BD than the AC's is not taken and not
// flooded either: it is dropped and counted.
func TestTCBumCopyOfTheEarlierLayoutIsTakenLive(t *testing.T) {
	for _, c := range []struct {
		name string
		bd   uint16
		want int
	}{{"the AC's BD", tqBD, 1}, {"another BD", tqBD + 1, 0}} {
		t.Run(c.name, func(t *testing.T) { testTCBumCopyOfTheEarlierLayout(t, c.bd, c.want) })
	}
}

func testTCBumCopyOfTheEarlierLayout(t *testing.T, bd uint16, want int) {
	l := newTCBumVlanLive(t, link.XDPDriverMode, true)
	l.addPeer(tqBD, 1)
	insns := asm.Instructions{}
	for i, v := range []int32{int32(vnbuMarker), int32(bd), 0, 0} {
		insns = append(insns, asm.Mov.Imm(asm.R2, v), asm.StoreMem(asm.R1, int16(48+4*i), asm.R2, asm.Word))
	}
	insns = append(insns, asm.Mov.Imm(asm.R0, -1), asm.Return()) // TCX_NEXT
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SchedCLS, Instructions: insns, License: "GPL"})
	must(t, "load the earlier layout's request", err)
	t.Cleanup(func() { _ = prog.Close() })
	tc, err := link.AttachTCX(link.TCXOptions{
		Program: prog, Attach: ebpf.AttachTCXIngress, Interface: l.ac.Attrs().Index, Anchor: link.Head(),
	})
	must(t, "attach it ahead of vinbero_tc_ingress", err)
	t.Cleanup(func() { _ = tc.Close() })

	src := net.HardwareAddr{0x02, 0xce, 0, 0, 0xcf, 0x02}
	frame := tqFrame(src)
	l.send(t, frame)
	got := l.copies(t, src, 3*time.Second)
	got = append(got, l.copies(t, nil, 300*time.Millisecond)...)
	n := 0
	for _, c := range got {
		if bytes.Equal(c.inner[6:12], src) {
			n++
		}
	}
	if n != want {
		t.Errorf("%d copies of the frame reached the uplink, want %d\n%s", n, want, l.stats())
	}
	// Every BUM frame the CE's stack sends gets the request (ND and the
	// like as well), so the frame is one of them.
	if want == 0 && l.e.stat("BUM_TC_COPY_DROP") < 1 {
		t.Errorf("BUM_TC_COPY_DROP = %d, want the frame counted\n%s", l.e.stat("BUM_TC_COPY_DROP"), l.stats())
	}
}
