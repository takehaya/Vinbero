package bpf

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

// Compile both public and built-in readers of the same two maps. The
// sender shares no segment, so only the DF part of es_rx_verdict applies.
const dfProbe = `
#include <vinbero/headend_l2_helpers.h>
#include "l2vpn/es_filter.h"

SEC("xdp") int df_sdk(struct xdp_md *ctx)
{
    return vinbero_l2_is_df(100) ? XDP_PASS : XDP_DROP;
}
SEC("xdp") int df_rx(struct xdp_md *ctx)
{
    __u8 sender[IPV6_ADDR_LEN] = {};
    __u32 bd = 100;
    struct bd_local_esi_val *lv = bpf_map_lookup_elem(&bd_local_esi_map, &bd);
    if (!lv)
        return XDP_ABORTED;
    return es_rx_verdict(lv->esi, 0, bd, lv->df_id, sender) == ES_RX_FORWARD ? XDP_PASS : XDP_DROP;
}
char _license[] SEC("license") = "GPL";
`

func TestDFVerdicts(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs BPF privileges")
	}
	clang, err := exec.LookPath("clang-18")
	if err != nil {
		clang, err = exec.LookPath("clang")
		if err != nil {
			t.Skip("needs clang with the BPF target")
		}
	}
	file := filepath.Join(t.TempDir(), "df.o")
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	cmd := exec.CommandContext(t.Context(), clang, "-target", "bpf", "-O2", "-g", "-I../../sdk/c/include", "-I../../src", "-I/usr/include/"+arch+"-linux-gnu", "-x", "c", "-c", "-", "-o", file)
	cmd.Stdin = strings.NewReader(dfProbe)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile DF readers: %v\n%s", err, out)
	}
	spec, err := ebpf.LoadCollectionSpec(file)
	must(t, "load DF readers", err)
	var o struct {
		RX  *ebpf.Program `ebpf:"df_rx"`
		SDK *ebpf.Program `ebpf:"df_sdk"`
		ES  *ebpf.Map     `ebpf:"esi_map"`
		BD  *ebpf.Map     `ebpf:"bd_local_esi_map"`
	}
	must(t, "load DF programs", spec.LoadAndAssign(&o, nil))
	defer o.RX.Close()
	defer o.SDK.Close()
	defer o.ES.Close()
	defer o.BD.Close()
	key := EsiKey{Esi: [ESILen]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}
	check := func(n, rank, ready uint8, v uint32, want bool) {
		t.Helper()
		e := EsiEntry{DfMode: DFRFC7432, LocalAttached: 1, DfReady: ready, DfCount: n, DfRank: rank}
		must(t, "write segment", o.ES.Put(&key, &e))
		must(t, "write domain", o.BD.Put(uint32(100), &BpfBdLocalEsiVal{Esi: key.Esi, DfId: v}))
		rx, _, err := o.RX.Test(make([]byte, 64))
		must(t, "DF verdict", err)
		sdk, _, err := o.SDK.Test(make([]byte, 64))
		must(t, "SDK verdict", err)
		action := uint32(XDP_DROP)
		if want {
			action = XDP_PASS
		}
		if rx != action || sdk != action || e.IsDF(v) != want {
			t.Fatalf("N=%d rank=%d ready=%d V=%d: C=%d SDK=%d Go=%v, want DF=%v", n, rank, ready, v, rx, sdk, e.IsDF(v), want)
		}
	}
	for n := uint8(1); n <= 33; n++ {
		for rank := uint8(0); rank < n; rank++ {
			v := uint32(n) + uint32(rank)
			check(n, rank, 1, v, true)
			check(n, rank, 1, v+1, n == 1)
			check(n, rank, 0, v, false)
		}
		check(n, 0, 1, 0, false)
		check(n, n, 1, uint32(n), false)
	}
	for _, n := range []uint8{0, 34, 255} {
		check(n, 0, 1, 255*34, false)
	}
	check(3, 2, 1, 70001, true)
}
