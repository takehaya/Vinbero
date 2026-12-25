# plugin-end

SRv6 End (RFC 8986 Section 4.1) written as an endpoint plugin. It takes the
built-in End's per-packet steps in the same order: check Segments Left,
spend a hop limit, copy the next segment into the destination address, look
the new destination up in the FIB, and give the hop limit back when the
packet goes to the kernel.

It exists to compare a plugin slot with the built-in program on the same
work: `pkg/bpf/plugin_slot_bench_test.go` checks that its output matches
the built-in End byte for byte when the FIB does not resolve, and times
both. `pkg/bpf/plugin_slot_forward_test.go` checks the packet it hands the
kernel when the FIB does resolve.

Where it differs from the built-in End:

- No flavors. A SID with PSP, USP or USD is dropped.
- No redirect. A plugin cannot call `bpf_redirect`, so when the FIB resolves
  the next segment the packet goes to the kernel, which forwards it. The
  built-in redirects it from XDP with the next hop's MAC addresses. The
  plugin leaves the frame's own, because the kernel drops a frame
  addressed to another host.
- No re-dispatch. The built-in runs the next segment's behavior when that
  segment is another SID of the node; the plugin looks it up in the FIB.
- The packet is rewritten in a subprogram (`plugin_end_process`). The plugin
  validator refuses a store in the entry body whose target it cannot resolve
  to a map, and a store into the packet is one. The built-in End is inlined
  into its entry, so the plugin makes one BPF-to-BPF call more.

## Build and register

```sh
make -C sdk/examples/plugin-end BPF_CLANG=clang-18
out/bin/vinbero plugin validate \
  --prog sdk/examples/plugin-end/plugin.o --program plugin_end
vinbero plugin register --type endpoint --index 32 \
  --prog sdk/examples/plugin-end/plugin.o --program plugin_end
vinbero sid create --trigger-prefix fc00:1::1/128 --action 32
```
