package bpf

import (
	"errors"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Fail the forwarding write itself. Looking at just the final state after
// rollback would miss a writer that publishes the entry before its owner.
func TestOwnerBeforeLPMWrite(t *testing.T) {
	h := newXDPTestHelper(t)
	m := h.mapOps
	for _, f := range headendKeyFamilies(h) {
		t.Run(f.name, func(t *testing.T) {
			const vrf = 7
			owner := OwnerBGPVPN(65000, "")
			write := func(mode uint8) error {
				return f.createIn(vrf, f.longer, &HeadendEntry{Mode: mode}, owner)
			}
			m.lpmPutFault = func(*ebpf.Map) error {
				if got, ok, err := f.getOwnerIn(vrf, f.longer); err != nil || !ok || got != owner {
					t.Errorf("owner at forwarding write = %q, %v, %v", got, ok, err)
				}
				return unix.ENOMEM
			}
			if err := write(1); !errors.Is(err, unix.ENOMEM) {
				t.Fatalf("insert error = %v", err)
			}
			if _, ok, err := f.getOwnerIn(vrf, f.longer); err != nil || ok {
				t.Fatalf("reservation after rollback = %v, %v", ok, err)
			}
			fail := m.lpmPutFault
			m.lpmPutFault = nil
			if err := write(2); err != nil {
				t.Fatal(err)
			}
			m.lpmPutFault = fail
			if err := write(3); !errors.Is(err, unix.ENOMEM) {
				t.Fatalf("replace error = %v", err)
			}
			m.lpmPutFault = nil
			if got, ok, err := f.getOwnerIn(vrf, f.longer); err != nil || !ok || got != owner {
				t.Fatalf("lost previous owner %q, %v, %v", got, ok, err)
			}
			if e, err := f.getIn(vrf, f.longer); err != nil || e.Mode != 2 {
				t.Fatalf("lost previous entry %v, %v", e, err)
			}
		})
	}
}
