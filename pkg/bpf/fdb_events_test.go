package bpf

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestParseFdbEvent(t *testing.T) {
	raw := make([]byte, 16)
	binary.NativeEndian.PutUint16(raw, 1234)
	binary.NativeEndian.PutUint32(raw[8:], 56789)
	raw[2] = 2
	for _, kind := range []uint8{FdbEventAdd, FdbEventMove, FdbEventRemoteHeld, FdbEventTCHeld} {
		raw[12] = kind
		if kind == FdbEventTCHeld {
			raw[13] = 127
			binary.NativeEndian.PutUint16(raw[14:], 4094)
		}
		ev, err := ParseFdbEvent(raw)
		if err != nil || ev.BdID != 1234 || ev.MAC.String() != "02:00:00:00:00:00" || ev.Oif != 56789 || ev.Kind != kind || ev.PeerIndex != raw[13] || ev.VLAN != binary.NativeEndian.Uint16(raw[14:]) {
			t.Fatalf("got %+v, %v", ev, err)
		}
	}
	raw[12] = 255
	for _, invalid := range [][]byte{raw[:15], append(raw, 0), raw} {
		if _, err := ParseFdbEvent(invalid); !errors.Is(err, ErrInvalidFdbEvent) {
			t.Fatalf("record %x: got %v, want ErrInvalidFdbEvent", invalid, err)
		}
	}
}
