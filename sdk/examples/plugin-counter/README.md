# Packet counter plugin example

On router2, [plugin.c](plugin.c) counts packets addressed to SID `fc00:2::32` and hands them to the built-in `End` behavior for forwarding.
When three requests arrive in the automated test, endpoint slot 32 records three calls and the plugin counter reaches 30.
To register the plugin manually and change the increment, follow the [XDP plugin replacement lab](../../../docs/design/en/plugin_xdp_lab.md).

## Prerequisites for the automated test

Use a dedicated Linux VM with SRv6 support.
In addition to the [build prerequisites](../../../docs/design/en/getting_started.md), install Bash, Clang 18, BPF development headers, `iproute2`, `ping -6`, `curl`, `flock` and `bpftool`.
Ubuntu packages include `clang-18`, `libbpf-dev`, `libelf-dev`, `iputils-ping` and `linux-tools-generic`.
Run `make build` as an ordinary user at the repository root, then check the script versions.

```bash
cd sdk/examples/plugin-counter
test -r counter_lab.sh &&
  grep -Fq 'state_path: /run/vinbero-plugin-counter-plgcnt-/state.json' vinbero_config.yaml &&
  grep -Fl counter_lab.sh setup.sh test.sh teardown.sh
```

**Proceed only if all three script names appear.**
Older scripts can delete existing namespaces with matching names or stop other daemons.
If any file is missing, get the full source tree for this version of the page and build both the CLI and daemon from that tree.

## Run the test and clean up

[setup.sh](setup.sh) creates five network namespaces with the prefix `plgcnt-`.
If setup fails because a name is in use, skip both the test and teardown and check who owns the existing lab.
If setup fails partway through and prints `Setup failed` with cleanup instructions, run `sudo ./teardown.sh`.

```bash
sudo ./setup.sh && sudo env BPF_CLANG=clang-18 ./test.sh
```

[test.sh](test.sh) builds the plugin in a separate directory, starts the daemon and registers the plugin in slot 32.
The test checks connectivity through the built-in `End` before switching the route to the plugin.
It requires all three replies and a `PACKETS` count of 3 for slot 32.
It uses `bpftool` to verify that the total across all CPUs equals ten times the `PACKETS` count from `stats slot show`.
It also allocates a standalone aux, binds it to a SID, updates it and frees it.
Check for `Failed: 0` and exit status 0.
If the test cannot find `bpftool`, add `BPFTOOL_BIN=` followed by the absolute path to the executable after `BPF_CLANG=clang-18`.

On exit the test restores the route, removes its SIDs and registration, and stops its daemon.
On failure, check the `vinberod.log` path printed at startup before cleaning up.
After a successful setup, run the following as the same user in the same checkout once the test exits, even if the test failed.
[teardown.sh](teardown.sh) removes the lab namespaces and the lab directory under `/run`.
If a namespace still contains a process, teardown stops.
Check that the process belongs to this run and stop it in its original terminal before retrying.

```bash
sudo ./teardown.sh && ip netns list
```

## Packet path

```mermaid
graph LR
    host1[host1<br/>fc00:101::1] -->|IPv6| router1[router1<br/>H.Encaps]
    router1 -->|SRv6| router2[router2 / Vinbero XDP<br/>SID: fc00:2::32<br/>Plugin Counter + End]
    router2 -->|SRv6| router3[router3<br/>fc00:3::3, decap]
```

When host1 pings `fc00:3::3`, router1 uses Linux H.Encaps to send the packet through `fc00:2::32` and then `fc00:3::3`.
On router2, action 32 on the first SID dispatches the packet to `plugin_counter`.
After counting the packet, the plugin tail-calls `End` in `sid_endpoint_progs`, which advances the destination to `fc00:3::3`.
Router3 decapsulates the packet and replies over plain IPv6.

## Increment per packet

The test sets `--plugin-aux-json '{"increment": 10}'` on the SID.
This excerpt from [plugin.c](plugin.c) reads the configuration data (aux) and adds the increment to the per-CPU map.
Omitting the aux or setting `increment` to zero leaves the increment at 1.

```c
    __u32 step = 1;
    TAILCALL_AUX_LOOKUP(tctx, aux);
    if (aux) {
        struct plugin_counter_aux *cfg =
            VINBERO_PLUGIN_AUX_CAST(struct plugin_counter_aux, aux);
        if (cfg->increment)
            step = cfg->increment;
    }

    __u32 key = 0;
    __u64 *counter = bpf_map_lookup_elem(&plugin_counter_map, &key);
    if (counter)
        __sync_fetch_and_add(counter, (__u64)step);
```

See the [Plugin SDK documentation](../../../docs/design/en/plugin-sdk.md) for how to develop your own plugin.

## Plugin slot ranges

| PROG_ARRAY | Built-in and reserved | Plugin |
|---|---|---|
| `sid_endpoint_progs` | 0-31 | 32-63 |
| `headend_v4_progs` | 0-15 | 16-31 |
| `headend_v6_progs` | 0-15 | 16-31 |
| `headend_l2_progs` | 0-15 | 16-31 |
