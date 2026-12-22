package bpf

import (
	"fmt"
	"net"
	"testing"

	"github.com/cilium/ebpf"
)

func newUsidBenchRewind(tb testing.TB, frame []byte, next *ebpf.Program) *ebpf.Program {
	tb.Helper()
	padded := make([]byte, (len(frame)+7)&^7)
	copy(padded, frame)
	tmpl, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: uint32(len(padded)), MaxEntries: 1})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = tmpl.Close() })
	if err := tmpl.Put(uint32(0), padded); err != nil {
		tb.Fatal(err)
	}
	progs, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.ProgramArray, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = progs.Close() })
	if err := progs.Put(uint32(0), next); err != nil {
		tb.Fatal(err)
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:         "usid_bench_rewind",
		Type:         ebpf.XDP,
		License:      "GPL",
		Instructions: slotRewindInstructions(len(frame), tmpl, progs),
	})
	if err != nil {
		tb.Fatalf("load rewind program: %v", err)
	}
	tb.Cleanup(func() { _ = prog.Close() })
	return prog
}

func BenchmarkXDPProgEndUnF3216(b *testing.B) {
	h := newXDPTestHelper(b)
	h.createSidFunctionUsid("fd00:aaaa:bbbb::/48", actionEndUn, 0, [16]byte{}, usidBlockLenBytes)

	pkt, err := buildUsidIPv6Packet(
		net.ParseIP("fd00:1:1::1"),
		net.ParseIP("fd00:aaaa:bbbb:cccc:dddd::"),
		64,
	)
	if err != nil {
		b.Fatalf("buildUsidIPv6Packet: %v", err)
	}
	rewind := newUsidBenchRewind(b, pkt, h.objs.VinberoMain)

	// Verify shift runs on every repetition before timing.
	opts := ebpf.RunOptions{
		Data:    pkt,
		DataOut: make([]byte, 1500),
		Repeat:  2,
	}
	ret, err := rewind.Run(&opts)
	if err != nil {
		b.Fatalf("warmup run: %v", err)
	}
	if ret != XDP_DROP {
		b.Fatalf("expected fail-closed XDP_DROP, got %d", ret)
	}
	wantDA := net.ParseIP("fd00:aaaa:cccc:dddd::")
	if got := net.IP(opts.DataOut[ethHeaderLen+24 : ethHeaderLen+40]); !got.Equal(wantDA) {
		b.Fatalf("DA = %v, want %v", got, wantDA)
	}
	if hl := opts.DataOut[ethHeaderLen+7]; hl != 63 {
		b.Fatalf("hop limit = %d, want 63", hl)
	}

	opts = ebpf.RunOptions{
		Data:    pkt,
		DataOut: make([]byte, 1500),
		Repeat:  uint32(b.N),
	}
	b.ResetTimer()
	ret, err = rewind.Run(&opts)
	b.StopTimer()
	if err != nil {
		b.Fatalf("rewind.Run: %v", err)
	}
	if ret != XDP_DROP {
		b.Fatalf("expected XDP_DROP on timed run, got %d", ret)
	}
	if got := net.IP(opts.DataOut[ethHeaderLen+24 : ethHeaderLen+40]); !got.Equal(wantDA) {
		b.Fatalf("post-run DA = %v, want %v", got, wantDA)
	}
	if hl := opts.DataOut[ethHeaderLen+7]; hl != 63 {
		b.Fatalf("post-run hop limit = %d, want 63", hl)
	}
}

func outPktDAAt(t *testing.T, pkt []byte, l3Off int) net.IP {
	t.Helper()
	if len(pkt) < l3Off+ipv6HeaderLen {
		t.Fatalf("output packet too short (%d) for l3_off=%d", len(pkt), l3Off)
	}
	return net.IP(pkt[l3Off+24 : l3Off+40])
}

func outPktHopLimitAt(t *testing.T, pkt []byte, l3Off int) uint8 {
	t.Helper()
	if len(pkt) < l3Off+ipv6HeaderLen {
		t.Fatalf("output packet too short (%d) for l3_off=%d", len(pkt), l3Off)
	}
	return pkt[l3Off+7]
}

func wrapForL3Off(pkt []byte, l3Off int) []byte {
	switch l3Off {
	case 14:
		return pkt
	case 18:
		return withVlanTag(pkt, 100)
	case 22:
		return withVlanTag(withVlanTag(pkt, 200), 100)
	default:
		panic(fmt.Sprintf("unsupported l3Off %d", l3Off))
	}
}

func TestUsidFormatsKernel(t *testing.T) {
	src := net.ParseIP("fd00:1:1::1")
	l3Offsets := []int{14, 18, 22}

	type formatSpec struct {
		name       string
		blockBytes uint8
		csidBytes  uint8
		unPrefix   string
		unIn       string
		unWant     string
		// All-own-node container exercising max_shifts down to bare uN SID.
		unMaxOwnIn   string
		unMaxOwnWant string
		unMaxOwnHL   uint8
		unBare       string
		uaPrefix     string
		uaIn         string
		uaWant       string
		uaBare       string
		utPrefix     string
		utIn         string
		utWant       string
		lbsPrefix    string
		lbsTarget    string
		lbsTargetLen uint8
		lbsIn        string
		lbsWant      string
		xlbsPrefix   string
		xlbsTarget   string
		xlbsTargetLn uint8
		xlbsIn       string
		xlbsWant     string
	}

	formats := []formatSpec{
		{
			name:         "F3216",
			blockBytes:   4,
			csidBytes:    2,
			unPrefix:     "fc00:0000:0100::/48",
			unIn:         "fc00:0000:0100:0200:0300::",
			unWant:       "fc00:0000:0200:0300::",
			unMaxOwnIn:   "fc00:0000:0100:0100:0100:0100:0100:0100",
			unMaxOwnWant: "fc00:0000:0100::",
			unMaxOwnHL:   59, // 5 shifts
			unBare:       "fc00:0000:0100::",
			uaPrefix:     "fc00:0000:0100:a001::/64",
			uaIn:         "fc00:0000:0100:a001:0200:0300::",
			uaWant:       "fc00:0000:0200:0300::",
			uaBare:       "fc00:0000:0100:a001::",
			utPrefix:     "fc00:0000:0101::/48",
			utIn:         "fc00:0000:0101:0200::",
			utWant:       "fc00:0000:0200::",
			lbsPrefix:    "fc00:0000:0102::/48",
			lbsTarget:    "fd77:7777:7777::",
			lbsTargetLen: 6,
			lbsIn:        "fc00:0000:0102:0200:0300::",
			lbsWant:      "fd77:7777:7777:0200:0300::",
			xlbsPrefix:   "fc00:0000:0103:a002::/64",
			xlbsTarget:   "fd77:7777:7777:7777::",
			xlbsTargetLn: 8,
			xlbsIn:       "fc00:0000:0103:a002:0200:0300::",
			xlbsWant:     "fd77:7777:7777:7777:0200:0300::",
		},
		{
			name:         "F4816",
			blockBytes:   6,
			csidBytes:    2,
			unPrefix:     "fc00:0001:0002:0100::/64",
			unIn:         "fc00:0001:0002:0100:0200:0300::",
			unWant:       "fc00:0001:0002:0200:0300::",
			unMaxOwnIn:   "fc00:0001:0002:0100:0100:0100:0100:0100",
			unMaxOwnWant: "fc00:0001:0002:0100::",
			unMaxOwnHL:   60, // 4 shifts
			unBare:       "fc00:0001:0002:0100::",
			uaPrefix:     "fc00:0001:0002:0100:a001::/80",
			uaIn:         "fc00:0001:0002:0100:a001:0200:0300::",
			uaWant:       "fc00:0001:0002:0200:0300::",
			uaBare:       "fc00:0001:0002:0100:a001::",
			utPrefix:     "fc00:0001:0002:0101::/64",
			utIn:         "fc00:0001:0002:0101:0200::",
			utWant:       "fc00:0001:0002:0200::",
			lbsPrefix:    "fc00:0001:0002:0102::/64",
			lbsTarget:    "fd77:7777:7777:7777::",
			lbsTargetLen: 8,
			lbsIn:        "fc00:0001:0002:0102:0200:0300::",
			lbsWant:      "fd77:7777:7777:7777:0200:0300::",
			xlbsPrefix:   "fc00:0001:0002:0103:a002::/80",
			xlbsTarget:   "fd77:7777:7777:7777:7777::",
			xlbsTargetLn: 10,
			xlbsIn:       "fc00:0001:0002:0103:a002:0200:0300::",
			xlbsWant:     "fd77:7777:7777:7777:7777:0200:0300::",
		},
		{
			name:         "F3232",
			blockBytes:   4,
			csidBytes:    4,
			unPrefix:     "fc00:0000:0001:0001::/64",
			unIn:         "fc00:0000:0001:0001:0002:0002::",
			unWant:       "fc00:0000:0002:0002::",
			unMaxOwnIn:   "fc00:0000:0001:0001:0001:0001:0001:0001",
			unMaxOwnWant: "fc00:0000:0001:0001::",
			unMaxOwnHL:   62, // 2 shifts
			unBare:       "fc00:0000:0001:0001::",
			uaPrefix:     "fc00:0000:0001:0001:aaaa:bbbb::/96",
			uaIn:         "fc00:0000:0001:0001:aaaa:bbbb:0002:0002",
			uaWant:       "fc00:0000:0002:0002::",
			uaBare:       "fc00:0000:0001:0001:aaaa:bbbb::",
			utPrefix:     "fc00:0000:0001:0002::/64",
			utIn:         "fc00:0000:0001:0002:0003:0004::",
			utWant:       "fc00:0000:0003:0004::",
			lbsPrefix:    "fc00:0000:0001:0003::/64",
			lbsTarget:    "fd77:7777:7777:7777::",
			lbsTargetLen: 8,
			lbsIn:        "fc00:0000:0001:0003:0002:0002::",
			lbsWant:      "fd77:7777:7777:7777:0002:0002::",
			xlbsPrefix:   "fc00:0000:0001:0004:aaaa:bbbb::/96",
			xlbsTarget:   "fd77:7777:7777:7777:7777:7777::",
			xlbsTargetLn: 12,
			xlbsIn:       "fc00:0000:0001:0004:aaaa:bbbb:0002:0002",
			xlbsWant:     "fd77:7777:7777:7777:7777:7777:0002:0002",
		},
	}

	var adjNH [16]byte
	copy(adjNH[:], net.ParseIP("fe80::1").To16())

	for _, f := range formats {
		t.Run(f.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			install := func(prefix string, action uint8, aux *SidAuxEntry) {
				if err := h.mapOps.CreateSidFunction(prefix, &SidFunctionEntry{Action: action}, aux, OwnerRPC); err != nil {
					t.Fatalf("CreateSidFunction(%s): %v", prefix, err)
				}
			}

			install(f.unPrefix, actionEndUn, NewSidAuxUsidWithCSID([16]byte{}, f.blockBytes, f.csidBytes))
			install(f.uaPrefix, actionEndUa, NewSidAuxUsidWithCSID(adjNH, f.blockBytes, f.csidBytes))
			install(f.utPrefix, actionEndUt, NewSidAuxUsidVrfWithCSID(1, f.blockBytes, f.csidBytes))

			var lbsTgt [16]uint8
			copy(lbsTgt[:], net.ParseIP(f.lbsTarget).To16())
			install(f.lbsPrefix, actionEndUn, NewSidAuxUsidTarget(
				NewSidAuxUsidWithCSID([16]byte{}, f.blockBytes, f.csidBytes), lbsTgt, f.lbsTargetLen,
			))

			var xlbsTgt [16]uint8
			copy(xlbsTgt[:], net.ParseIP(f.xlbsTarget).To16())
			install(f.xlbsPrefix, actionEndUa, NewSidAuxUsidTarget(
				NewSidAuxUsidWithCSID(adjNH, f.blockBytes, f.csidBytes), xlbsTgt, f.xlbsTargetLn,
			))

			for _, l3Off := range l3Offsets {
				t.Run(fmt.Sprintf("l3_off=%d", l3Off), func(t *testing.T) {
					checkShift := func(label, inDA, wantDA string, wantHL uint8) {
						t.Helper()
						raw, err := buildUsidIPv6Packet(src, net.ParseIP(inDA), 64)
						if err != nil {
							t.Fatal(err)
						}
						ret, out := h.run(wrapForL3Off(raw, l3Off))
						if ret != XDP_DROP {
							t.Errorf("%s: ret = %d, want XDP_DROP (fail-closed FIB miss)", label, ret)
						}
						if got, want := outPktDAAt(t, out, l3Off), net.ParseIP(wantDA); !got.Equal(want) {
							t.Errorf("%s: DA = %v, want %v", label, got, want)
						}
						if hl := outPktHopLimitAt(t, out, l3Off); hl != wantHL {
							t.Errorf("%s: hop limit = %d, want %d", label, hl, wantHL)
						}
					}

					checkShift("uN", f.unIn, f.unWant, 63)
					checkShift("uA", f.uaIn, f.uaWant, 63)
					checkShift("uT", f.utIn, f.utWant, 63)
					checkShift("End.LBS", f.lbsIn, f.lbsWant, 63)
					checkShift("End.XLBS", f.xlbsIn, f.xlbsWant, 63)
				})
			}

			t.Run("uN max_shifts own-node reaches bare terminal", func(t *testing.T) {
				raw, err := buildUsidIPv6Packet(src, net.ParseIP(f.unMaxOwnIn), 64)
				if err != nil {
					t.Fatal(err)
				}
				ret, out := h.run(raw)
				if ret != XDP_PASS {
					t.Errorf("ret = %d, want XDP_PASS", ret)
				}
				if got, want := outPktDAAt(t, out, 14), net.ParseIP(f.unMaxOwnWant); !got.Equal(want) {
					t.Errorf("DA = %v, want %v", got, want)
				}
				if hl := outPktHopLimitAt(t, out, 14); hl != f.unMaxOwnHL {
					t.Errorf("hop limit = %d, want %d", hl, f.unMaxOwnHL)
				}
			})

			t.Run("uN and uA terminal with SRH fall through to End/End.X", func(t *testing.T) {
				segs := []net.IP{net.ParseIP("fd00:9:9::1"), net.ParseIP(f.unBare)}
				raw, err := buildSRv6Packet(src, net.ParseIP(f.unBare), segs, 1)
				if err != nil {
					t.Fatal(err)
				}
				ret, out := h.run(raw)
				if ret != XDP_PASS {
					t.Errorf("uN terminal SRH: ret = %d, want XDP_PASS", ret)
				}
				verifyDAAndSL(t, out, "fd00:9:9::1", 1)

				segsUA := []net.IP{net.ParseIP("fd00:9:9::1"), net.ParseIP(f.uaBare)}
				rawUA, err := buildSRv6Packet(src, net.ParseIP(f.uaBare), segsUA, 1)
				if err != nil {
					t.Fatal(err)
				}
				retUA, outUA := h.run(rawUA)
				if retUA != XDP_PASS {
					t.Errorf("uA terminal SRH: ret = %d, want XDP_PASS (classic End.X fall-through)", retUA)
				}
				verifyDAAndSL(t, outUA, "fd00:9:9::1", 1)
			})
		})
	}

	t.Run("cross-format End.LBS F4816 into local F3232 uN re-dispatches", func(t *testing.T) {
		h := newXDPTestHelper(t)
		var tgt [16]uint8
		copy(tgt[:], net.ParseIP("fc00:0000::").To16())
		// F4816 LBS at fc00:0001:0002:0100::/64 swaps onto /32 block fc00:0000::
		lbsAux := NewSidAuxUsidTarget(NewSidAuxUsidWithCSID([16]byte{}, 6, 2), tgt, 4)
		if err := h.mapOps.CreateSidFunction("fc00:0001:0002:0100::/64", &SidFunctionEntry{Action: actionEndUn}, lbsAux, OwnerRPC); err != nil {
			t.Fatal(err)
		}
		// Target F3232 uN at fc00:0000:0001:0001::/64 consumes its node and shifts 0002:0002 up.
		unAux := NewSidAuxUsidWithCSID([16]byte{}, 4, 4)
		if err := h.mapOps.CreateSidFunction("fc00:0000:0001:0001::/64", &SidFunctionEntry{Action: actionEndUn}, unAux, OwnerRPC); err != nil {
			t.Fatal(err)
		}
		pkt, err := buildUsidIPv6Packet(src, net.ParseIP("fc00:0001:0002:0100:0001:0001:0002:0002"), 64)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(pkt)
		if ret != XDP_DROP {
			t.Errorf("ret = %d, want XDP_DROP", ret)
		}
		if got, want := outPktDAAt(t, out, 14), net.ParseIP("fc00:0000:0002:0002::"); !got.Equal(want) {
			t.Errorf("DA = %v, want %v", got, want)
		}
		if hl := outPktHopLimitAt(t, out, 14); hl != 62 {
			t.Errorf("hop limit = %d, want 62 (2 logical hops)", hl)
		}
	})

	t.Run("legacy pinned csid_len_bytes==0 compat behaves as F3216", func(t *testing.T) {
		h := newXDPTestHelper(t)
		// NewSidAuxUsid / NewSidAuxUsidVrf leave csid_len_bytes == 0.
		if err := h.mapOps.CreateSidFunction("fc00:0000:0500::/48", &SidFunctionEntry{Action: actionEndUn}, NewSidAuxUsid([16]byte{}, 4), OwnerRPC); err != nil {
			t.Fatal(err)
		}
		if err := h.mapOps.CreateSidFunction("fc00:0000:0501::/48", &SidFunctionEntry{Action: actionEndUt}, NewSidAuxUsidVrf(1, 4), OwnerRPC); err != nil {
			t.Fatal(err)
		}
		if err := h.mapOps.CreateSidFunction("fc00:0000:0500:b001::/64", &SidFunctionEntry{Action: actionEndUa}, NewSidAuxUsid(adjNH, 4), OwnerRPC); err != nil {
			t.Fatal(err)
		}

		for _, l3Off := range l3Offsets {
			for _, tc := range []struct {
				name, in, want string
			}{
				{"uN", "fc00:0000:0500:0600::", "fc00:0000:0600::"},
				{"uT", "fc00:0000:0501:0600::", "fc00:0000:0600::"},
				{"uA", "fc00:0000:0500:b001:0600::", "fc00:0000:0600::"},
			} {
				raw, err := buildUsidIPv6Packet(src, net.ParseIP(tc.in), 64)
				if err != nil {
					t.Fatal(err)
				}
				ret, out := h.run(wrapForL3Off(raw, l3Off))
				if ret != XDP_DROP {
					t.Errorf("%s l3_off=%d: ret = %d, want XDP_DROP", tc.name, l3Off, ret)
				}
				if got, want := outPktDAAt(t, out, l3Off), net.ParseIP(tc.want); !got.Equal(want) {
					t.Errorf("%s l3_off=%d: DA = %v, want %v", tc.name, l3Off, got, want)
				}
			}
		}
	})

	t.Run("unsupported geometry fails closed without shifting", func(t *testing.T) {
		h := newXDPTestHelper(t)
		badGeoms := []struct {
			prefix string
			block  uint8
			csid   uint8
			in     string
		}{
			{"fc00:0001:0002:0900::/64", 6, 4, "fc00:0001:0002:0900:0200::"},
			{"fc00:0001:0002:0904::/64", 6, 0, "fc00:0001:0002:0904:0200::"},
			{"fc00:0000:0901::/48", 8, 2, "fc00:0000:0901:0200::"},
			{"fc00:0000:0902::/48", 4, 3, "fc00:0000:0902:0200::"},
			{"fc00:0000:0903::/48", 0, 2, "fc00:0000:0903:0200::"},
		}
		for _, g := range badGeoms {
			aux := NewSidAuxUsidWithCSID([16]byte{}, g.block, g.csid)
			if err := h.mapOps.CreateSidFunction(g.prefix, &SidFunctionEntry{Action: actionEndUn}, aux, OwnerRPC); err != nil {
				t.Fatal(err)
			}
			raw, err := buildUsidIPv6Packet(src, net.ParseIP(g.in), 64)
			if err != nil {
				t.Fatal(err)
			}
			ret, out := h.run(raw)
			if ret != XDP_DROP {
				t.Errorf("geom(%d,%d): ret = %d, want XDP_DROP", g.block, g.csid, ret)
			}
			if got, want := outPktDAAt(t, out, 14), net.ParseIP(g.in); !got.Equal(want) {
				t.Errorf("geom(%d,%d): DA = %v, want unshifted %v", g.block, g.csid, got, want)
			}
		}
	})
}

func TestSidAuxUsidData_LegacyFallbackF3216Only(t *testing.T) {
	_, bl, cl := SidAuxUsidData(NewSidAuxUsid([16]byte{}, 4))
	if bl != 4 || cl != 2 {
		t.Fatalf("legacy (4,0): got (%d,%d), want (4,2)", bl, cl)
	}
	_, bl, cl = SidAuxUsidData(NewSidAuxUsid([16]byte{}, 6))
	if bl != 6 || cl != 0 {
		t.Fatalf("non-F3216 (6,0): got (%d,%d), want (6,0) without fallback", bl, cl)
	}
	_, bl, cl = SidAuxUsidData(NewSidAuxUsidWithCSID([16]byte{}, 6, 2))
	if bl != 6 || cl != 2 {
		t.Fatalf("explicit F4816 (6,2): got (%d,%d), want (6,2)", bl, cl)
	}
	_, bl, cl = SidAuxUsidData(NewSidAuxUsidWithCSID([16]byte{}, 4, 4))
	if bl != 4 || cl != 4 {
		t.Fatalf("explicit F3232 (4,4): got (%d,%d), want (4,4)", bl, cl)
	}
}
