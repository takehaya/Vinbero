# Find a plugin example by task

Open a task to see the commands to run at the repository root.
Prepare the [build environment](getting_started.md). For XDP examples, run `make build` to build the CLI.
These commands work without sudo or a running daemon.

<div class="plugin-catalog">

## Process packets in C

Build `plugin.o` with Clang 18 and use `plugin validate` to locate the function in the ELF and check rules such as the permitted tail calls for that slot type.
After `passes plugin contract` appears, see the [counter lab](plugin_xdp_lab.md) for registration and forwarding.

<details class="recipe" data-kind="xdp">
<summary><span>Count packets sent to a SID</span><code>plugin-counter</code><small>endpoint</small></summary>

```sh
make -C sdk/examples/plugin-counter BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-counter/plugin.o --program plugin_counter
```

[Usage](../../../sdk/examples/plugin-counter/README.md) | [plugin.c](../../../sdk/examples/plugin-counter/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>Count frames before L2 encapsulation</span><code>plugin-counter-l2</code><small>headend_l2</small></summary>

```sh
make -C sdk/examples/plugin-counter-l2 BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type headend_l2 \
  --prog sdk/examples/plugin-counter-l2/plugin.o --program plugin_counter_l2
```

[Usage](../../../sdk/examples/plugin-counter-l2/README.md) | [plugin.c](../../../sdk/examples/plugin-counter-l2/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>Match source prefixes per SID</span><code>plugin-acl-prefix</code><small>endpoint</small></summary>

```sh
make -C sdk/examples/plugin-acl-prefix BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-acl-prefix/plugin.o --program plugin_acl_prefix
```

[Usage](../../../sdk/examples/plugin-acl-prefix/README.md) | [plugin.c](../../../sdk/examples/plugin-acl-prefix/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>Check IPv6 sources against a deny list</span><code>simple-acl</code><small>endpoint</small></summary>

```sh
make -C sdk/examples/simple-acl BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/simple-acl/plugin.o --program simple_acl
```

[Usage](../../../sdk/examples/simple-acl/README.md) | [plugin.c](../../../sdk/examples/simple-acl/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>Implement End in C</span><code>plugin-end</code><small>endpoint</small></summary>

```sh
make -C sdk/examples/plugin-end BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-end/plugin.o --program plugin_end
```

[Usage](../../../sdk/examples/plugin-end/README.md) | [plugin.c](../../../sdk/examples/plugin-end/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>Encapsulate IPv4 in SRv6</span><code>plugin-h-encaps</code><small>headend_v4</small></summary>

```sh
make -C sdk/examples/plugin-h-encaps BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type headend_v4 \
  --prog sdk/examples/plugin-h-encaps/plugin.o --program plugin_h_encaps
```

[Usage](../../../sdk/examples/plugin-h-encaps/README.md) | [plugin.c](../../../sdk/examples/plugin-h-encaps/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>Compare EVPN source and destination ESIs</span><code>plugin-custom-sh</code><small>headend_l2</small></summary>

```sh
make -C sdk/examples/plugin-custom-sh BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type headend_l2 \
  --prog sdk/examples/plugin-custom-sh/plugin.o --program plugin_custom_sh
```

[Usage](../../../sdk/examples/plugin-custom-sh/README.md) | [plugin.c](../../../sdk/examples/plugin-custom-sh/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>Call End.DT4 from a custom SID</span><code>plugin-custom-behavior</code><small>endpoint</small></summary>

```sh
make -C sdk/examples/plugin-custom-behavior BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-custom-behavior/plugin.o --program plugin_custom_behavior
```

[Usage](../../../sdk/examples/plugin-custom-behavior/README.md) | [plugin.c](../../../sdk/examples/plugin-custom-behavior/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>Filter the outer IPv6 source before VRF delivery</span><code>plugin-custom-cdplane-behavior</code><small>endpoint</small></summary>

```sh
make -C sdk/examples/plugin-custom-cdplane-behavior BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-custom-cdplane-behavior/plugin.o --program plugin_custom_cdplane_behavior
```

[Usage](../../../sdk/examples/plugin-custom-cdplane-behavior/README.md) | [plugin.c](../../../sdk/examples/plugin-custom-cdplane-behavior/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>Check a SID argument against session state</span><code>plugin-opaque-session</code><small>endpoint</small></summary>

```sh
make -C sdk/examples/plugin-opaque-session BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-opaque-session/plugin.o --program plugin_opaque_session
```

[Usage](../../../sdk/examples/plugin-opaque-session/README.md) | [plugin.c](../../../sdk/examples/plugin-opaque-session/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>Pick a backend for L4 load balancing</span><code>plugin-l4lb</code><small>headend_v4</small></summary>

```sh
make -C sdk/examples/plugin-l4lb BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type headend_v4 \
  --prog sdk/examples/plugin-l4lb/plugin.o --program plugin_l4lb
```

[Usage](../../../sdk/examples/plugin-l4lb/README.md) | [plugin.c](../../../sdk/examples/plugin-l4lb/plugin.c)

</details>

## Handle routes in Go

Build the WASM module with `make` and confirm that the file exists and contains data with `test -s`.
The test is silent on success. To exercise a controller, [replay a BGP route](plugin_wasm_lab.md).

`make cplane-example` regenerates a tracked `plugin.wasm` file.
For a build-only check of the L4 controller use `make cplane-l4lb`.
`make l4lb` registers both plugins and creates an IPv4 headend entry. [BGP supplies the backends separately](../../../sdk/examples/cplane-l4lb/README.md).

<details class="recipe" data-kind="wasm">
<summary><span>Log BGP routes</span><code>cplane-bgp-observer</code><small>WASM</small></summary>

```sh
make cplane-bgp-observer
test -s out/cplane-bgp-observer.wasm
```

[Usage](../../../sdk/examples/cplane-bgp-observer/README.md) | [main.go](../../../sdk/examples/cplane-bgp-observer/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>Announce an anycast service while a link is up</span><code>cplane-anycast</code><small>WASM</small></summary>

```sh
make cplane-anycast
test -s out/cplane-anycast.wasm
```

[Usage](../../../sdk/examples/cplane-anycast/README.md) | [main.go](../../../sdk/examples/cplane-anycast/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>Steer color 128 routes with an SR Policy</span><code>cplane-color-steer</code><small>WASM</small></summary>

```sh
make cplane-color-steer
test -s out/cplane-color-steer.wasm
```

[Usage](../../../sdk/examples/cplane-color-steer/README.md) | [main.go](../../../sdk/examples/cplane-color-steer/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>Associate a custom endpoint behavior with a route</span><code>cplane-custom-behavior</code><small>WASM</small></summary>

```sh
make cplane-example
test -s sdk/examples/cplane-custom-behavior/plugin.wasm
```

[Usage](../../../sdk/examples/cplane-custom-behavior/README.md) | [main.go](../../../sdk/examples/cplane-custom-behavior/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>Configure a service SID with a source policy</span><code>cplane-custom-cdplane-behavior</code><small>WASM</small></summary>

```sh
make cplane-custom-cdplane-behavior
test -s out/cplane-custom-cdplane-behavior.wasm
```

[Usage](../../../sdk/examples/cplane-custom-cdplane-behavior/README.md) | [main.go](../../../sdk/examples/cplane-custom-cdplane-behavior/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>Match EVPN routes against IMET before installing remote MACs in the FDB</span><code>cplane-evpn-imet</code><small>WASM</small></summary>

```sh
make cplane-evpn-imet
test -s out/cplane-evpn-imet.wasm
```

[Usage](../../../sdk/examples/cplane-evpn-imet/README.md) | [main.go](../../../sdk/examples/cplane-evpn-imet/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>Build an L4 load balancing table from BGP</span><code>cplane-l4lb</code><small>WASM</small></summary>

```sh
make cplane-l4lb
test -s out/cplane-l4lb.wasm
```

[Usage](../../../sdk/examples/cplane-l4lb/README.md) | [main.go](../../../sdk/examples/cplane-l4lb/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>Coordinate sessions using opaque BGP data</span><code>cplane-opaque-session</code><small>WASM</small></summary>

```sh
make cplane-opaque-session
test -s out/cplane-opaque-session.wasm
```

[Usage](../../../sdk/examples/cplane-opaque-session/README.md) | [main.go](../../../sdk/examples/cplane-opaque-session/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>Compose MUP routes</span><code>cplane-route-composition</code><small>WASM</small></summary>

```sh
make cplane-route-composition
test -s out/cplane-route-composition.wasm
make cplane-route-composition-observer
test -s out/cplane-route-composition-observer.wasm
```

[Usage](../../../sdk/examples/cplane-route-composition/README.md) | [main.go](../../../sdk/examples/cplane-route-composition/main.go)

Use `cplane-route-composition-observer.wasm` for the observation exercise. Writing forwarding state requires `cplane-route-composition.wasm` with write grants.

</details>

<details class="recipe" data-kind="wasm">
<summary><span>Fail over a service chain to its backup path</span><code>cplane-service-chain</code><small>WASM</small></summary>

```sh
make cplane-service-chain
test -s out/cplane-service-chain.wasm
```

[Usage](../../../sdk/examples/cplane-service-chain/README.md) | [main.go](../../../sdk/examples/cplane-service-chain/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>Compute shortest paths from BGP-LS</span><code>cplane-srpce</code><small>WASM</small></summary>

```sh
make cplane-srpce
test -s out/cplane-srpce.wasm
test -s out/cplane-srpce-policies.wasm
```

[Usage](../../../sdk/examples/cplane-srpce/README.md) | [main.go](../../../sdk/examples/cplane-srpce/main.go)

</details>

</div>

## When to pair XDP with a control-plane plugin

| Task | XDP | Control plane |
|---|---|---|
| [Decapsulate at a custom SID](../../../sdk/examples/plugin-custom-behavior/README.md) | `plugin-custom-behavior` | `cplane-custom-behavior` |
| [Check the source before decapsulation](plugin_pair.md) | `plugin-custom-cdplane-behavior` | `cplane-custom-cdplane-behavior` |
| [Check a session argument](../../../examples/custom-bgp-opaque/README.md) | `plugin-opaque-session` | `cplane-opaque-session` |
| [L4 load balancing](../../../sdk/examples/cplane-l4lb/README.md) | `plugin-l4lb` | `cplane-l4lb` |

For the first three pairs, register the XDP program at the site that calls `End.DT4`.
The control plane requests a local SID with the same endpoint slot and `decap_vrf`.
A manual `sid create` alone omits the [VRF grant](../../../src/endpoint/srv6_endpoint_decap.h), so the built-in `End.DT4` drops the packet.
A site that only receives the route and installs a headend entry does not need these endpoint plugins.

For L4 load balancing, the Go controller writes backends into the XDP program's `maglev` map.
Grant write access with `--map` and add `--observe` to adjust weights from counters.
To remove the pair, delete the headend entry, unregister the controller to release its map, then unregister the XDP program.
