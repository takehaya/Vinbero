# Packet counter plugin example

This demo of Vinbero's plugin extension compiles a custom BPF program and registers it in a tail call slot from the CLI, adding functionality dynamically.

## Overview

This example:
1. Compiles the packet counter plugin (`plugin.c`) against the SDK header (`<vinbero/plugin.h>`).
2. Registers it with Vinbero dynamically through the `vinbero plugin register` CLI.
3. Sets the action of a SID entry to plugin slot 32.
4. Verifies that packets addressed to that SID are dispatched to the plugin.

See the [Plugin SDK documentation](../../../docs/design/en/plugin-sdk.md) for how to use the SDK headers and for the contract details, including the `VINBERO_PLUGIN` macro.

## Topology

```mermaid
graph LR
    host1[host1<br/>fc00:101::1] -->|IPv6| router1[router1<br/>H.Encaps]
    router1 -->|SRv6| router2[router2 / Vinbero XDP<br/>SID: fc00:2::32<br/>Plugin Counter + End]
    router2 -->|SRv6| router3[router3<br/>fc00:3::3, decap]
```

Packets flow in this order:
1. host1 sends a ping6 to fc00:3::3.
2. router1 encapsulates it with Linux's native H.Encaps, using the Segment List [fc00:2::32, fc00:3::3].
3. router2 (Vinbero XDP) tail-calls into the plugin at fc00:2::32.
   - `plugin_counter` counts the packet and tail-calls vinbero's built-in End in `sid_endpoint_progs`.
   - End advances the segment list to fc00:3::3 and forwards the packet to router3.
4. router3 owns fc00:3::3 and the segment list has ended, so its kernel decapsulates the packet and answers the ping.

The plugin does not return `XDP_PASS`: that would hand the packet to router2's kernel with fc00:2::32 still its destination, and the kernel, which does not own the SID, would not process it.

## Plugin implementation

```c
// plugin.c (excerpt)
#include <vinbero/plugin.h>
#include <vinbero/maps.h>

VINBERO_PLUGIN(plugin_counter)
{
    if (tctx->l3_offset > 22)
        return XDP_DROP;

    __u32 key = 0;
    __u64 *counter = bpf_map_lookup_elem(&plugin_counter_map, &key);
    if (counter)
        __sync_fetch_and_add(counter, 1);

    // Hand the packet to the built-in End.
    bpf_tail_call(ctx, &sid_endpoint_progs, SRV6_LOCAL_ACTION_END);
    return XDP_DROP;
}
```

The `VINBERO_PLUGIN` macro generates the `SEC("xdp")` wrapper and forces every `return` through `tailcall_epilogue`.
The body only has to return a plain int, and statistics recording is guaranteed.
The excerpt omits the aux lookup: `plugin.c` also reads `plugin_counter_aux.increment` and defaults the step to 1 when the SID has no aux (`test.sh` passes `--plugin-aux-json '{"increment": 10}'`).

## Quick start

```bash
sudo ./setup.sh    # set up the environment
sudo ./test.sh     # compile the plugin → register → test
sudo ./teardown.sh # clean up
```

`test.sh` reads `plugin_counter_map` with bpftool, so it needs a bpftool that runs on the current kernel.
On Ubuntu, install `linux-tools-generic`.
Ubuntu's `/usr/sbin/bpftool` looks only for the tools package that matches the running kernel, so when it finds none, the test uses `/usr/lib/linux-tools/*/bpftool`.
If bpftool is somewhere else, set its path in `BPFTOOL_BIN`.

## Manual run

### 1. Compile the plugin

```bash
make                        # builds plugin.o
```

Internally, the Makefile includes `sdk/c/Makefile.plugin` and runs clang with the SDK header include path set to `../../c/include` and the core header path set to `../../../src`.

### 2. Start Vinbero and register the plugin

```bash
# Start Vinbero
sudo ip netns exec plgcnt-router2 ../../../out/bin/vinberod -c vinbero_config.yaml &

# Register the plugin in slot 32
sudo ip netns exec plgcnt-router2 ../../../out/bin/vinbero -s http://127.0.0.1:8082 \
  plugin register --type endpoint --index 32 --prog plugin.o --program plugin_counter

# Point the SID at the plugin
sudo ip netns exec plgcnt-router2 ../../../out/bin/vinbero -s http://127.0.0.1:8082 \
  sid create --trigger-prefix fc00:2::32/128 --action 32

# Point router1's encap route at the plugin SID
sudo ip netns exec plgcnt-router1 ip -6 route replace fc00:3::/64 \
  encap seg6 mode encap segs fc00:2::32,fc00:3::3 dev plgcnt-rt1rt2
```

### 3. Test

```bash
sudo ip netns exec plgcnt-host1 ping6 -c 3 fc00:3::3
```

### 4. Check how many times the plugin was invoked

With `enable_stats: true` set, `vinbero stats slot show` shows the per-slot invocation counters.

```bash
sudo ip netns exec plgcnt-router2 ../../../out/bin/vinbero -s http://127.0.0.1:8082 \
  stats slot show --type endpoint --plugin-only
# MAP       SLOT  NAME                   PACKETS  BYTES
# endpoint  32    plugin:plugin_counter  3        594
```

When the plugin ELF has its own map, here `plugin_counter_map`, you can also read that map directly with bpftool.

```bash
MAP_ID=$(sudo ip netns exec plgcnt-router2 bpftool map show \
    | awk '/name plugin_counter/ { sub(":","",$1); print $1; exit }')
sudo ip netns exec plgcnt-router2 bpftool map dump id "$MAP_ID"
```

## Plugin development

See the [Plugin SDK documentation](../../../docs/design/en/plugin-sdk.md) for how to develop your own plugin.

### Plugin slot ranges

| PROG_ARRAY | Built-in and reserved | Plugin |
|---|---|---|
| `sid_endpoint_progs` | 0-31 | 32-63 |
| `headend_v4_progs` | 0-15 | 16-31 |
| `headend_v6_progs` | 0-15 | 16-31 |
| `headend_l2_progs` | 0-15 | 16-31 |
