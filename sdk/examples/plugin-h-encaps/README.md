# plugin-h-encaps

SRv6 H.Encaps (RFC 8986 Section 5.1) of an IPv4 packet, written as a
headend_v4 plugin. It takes the built-in H.Encaps's per-packet steps in the
same order: make room in front of the packet, write the outer IPv6 header
(flow label from the dispatcher's flow hash) and an SRH that holds the
segment list last segment first, put the Ethernet header back, and look the
first segment up in the FIB. Like the built-in, it encapsulates in a
subprogram.

It exists to compare a plugin slot with the built-in program on the same
work: `pkg/bpf/plugin_slot_bench_test.go` checks that its output matches
the built-in H.Encaps byte for byte when the FIB does not resolve, and times
both. `pkg/bpf/plugin_slot_forward_test.go` checks the packet it hands the
kernel when the FIB does resolve.

Where it differs from the built-in H.Encaps:

- No SR Policy steering. A headend entry with a policy (color) is dropped,
  unless the packet comes from a tenant AC; as described in the tenant VRF
  item below, tenant AC packets go to the built-in H.Encaps.
- No redirect. A plugin cannot call `bpf_redirect`, so when the FIB resolves
  the first segment the packet goes to the kernel, which forwards it. The
  built-in redirects it from XDP with the next hop's MAC addresses. The
  plugin leaves the frame's own, because the kernel drops a frame
  addressed to another host.
- No tenant VRF. A packet from a tenant AC (an ingress VRF other than 0)
  goes to the built-in H.Encaps through `bpf_tail_call`, with or without
  a policy, and gets what the built-in gives a tenant packet: an outer
  lookup in the main table and, normally, a redirect from XDP.
  Handed to the kernel, its outer header would be routed in the VRF table
  of the ingress port when that port is enslaved to the VRF device, a
  table that ends in an unreachable default and may hold a tenant route
  that covers the SID.
- An expiring packet (TTL 1 or less) goes to the kernel unchanged, whatever
  the kernel's route for it. The built-in first makes the kernel's lookup
  and drops a packet the kernel would not forward, because the kernel's ICMP
  unreachable would end a traceroute at this node. Otherwise both spend one
  hop of the TTL, as a router does.

## Build and register

```sh
make -C sdk/examples/plugin-h-encaps BPF_CLANG=clang-18
out/bin/vinbero plugin validate \
  --prog sdk/examples/plugin-h-encaps/plugin.o --program plugin_h_encaps
vinbero plugin register --type headend_v4 --index 16 \
  --prog sdk/examples/plugin-h-encaps/plugin.o --program plugin_h_encaps
vinbero hv4 create --trigger-prefix 192.0.2.0/24 --src-addr fc00::1 \
  --segments fc00::200 --mode 16
```
