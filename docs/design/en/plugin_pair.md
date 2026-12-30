# Change the source policy while keeping the route

<nav class="lab-nav" aria-label="Plugin tutorials">

[Choose](plugin_walk.md) [Try it](plugin_start.md) [C / XDP](plugin_xdp_lab.md) [Go / WASM](plugin_wasm_lab.md) **Combine** [Diagnose](plugin_debug.md) [Status](plugin_status.md)

</nav>

Suppose the two sites are Tokyo and Osaka. Send one ping from host1 in Tokyo to host2 in Osaka (`10.2.0.10`).
PE2 in Osaka keeps advertising `10.2.0.0/24`.
Compare the reply and the XDP counters for the three policies below.

<div data-lab="policy">Enable JavaScript to try the policies. The table below compares all three.</div>

The simulation compares addresses using the [two-site example](../../../examples/custom-cdplane-behavior/README.md).
It assumes valid headers, a service SID, an authorized VRF and a working route to host2.
Each `+1` shows the change for this one request.

## Which address is checked?

PE1 encapsulates the IPv4 packet from host1 in IPv6 with `fd00:100::` as its outer source.
The [XDP plugin](../../../sdk/examples/plugin-custom-cdplane-behavior/plugin.c) on PE2 checks that source against `endpoint.allowed_underlay_prefix` in [pe2.json](../../../examples/custom-cdplane-behavior/pe2.json).
Neither the host address `10.1.0.10` nor the BGP next hop participates in that comparison.

| Allowed prefix on PE2 | Decision | Reason |
|---|---|---|
| `fd00:100::/128` | Allow | All 128 bits of the outer source match. |
| `fd00:100::bad/128` | Reject | The final word is `0bad` instead of `0000`. |
| `fd00:100::bad/64` | Allow | Only the first 64 bits must match. |

The third policy allows `fd00:100::/64`.
That includes other addresses in the same prefix. Use the first `/128` if you want just PE1's address.

## What Go passes to C

The [Go controller](../../../sdk/go/cplane/cdplanecontroller/controller.go) clears the host bits and encodes 32 bytes of aux data.
The first byte holds format version 1, byte 8 holds the prefix length and bytes 16–31 hold the address.
Changing `/128` to `/64` changes the hex value at offset 8 from `80` to `40`.

On a match, the [C program](../../../sdk/examples/plugin-custom-cdplane-behavior/plugin.c) increments key 0 of `cdplane_policy` and calls the built-in `End.DT4`.
On a mismatch, it increments key 1 and drops the packet.
`End.DT4` forwards in `vrf-cust` using a separate grant from the daemon.
The 32 bytes do not select the VRF.

## Try the policies on two routers

Use a dedicated VM with no other Vinbero instance.
Follow the [example lab](../../../examples/custom-cdplane-behavior/README.md) through `sudo ./test.sh --interactive`.
In another terminal, change to `examples/custom-cdplane-behavior`. Allow the route to settle before each ping.

Check the source address on the `10.2.0.0/24` entry in `vrf-cust` on PE1.
Load PE2's original policy with the WASM backend.

```sh
sudo ip netns exec cpdp-pe1 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  headend-v4 list --vrf vrf-cust
sudo ./apply.sh pe2 pe2.json wasm
sudo ip netns exec cpdp-host1 ping -c 1 -W 2 10.2.0.10
```

Change the accepted source on PE2.
Use `mktemp` to create a separate file, keeping the original `pe2.json` intact.
Expect no reply to this ping.

```sh
policy=$(mktemp ./pe2-lab.XXXXXXXX)
jq '.endpoint.allowed_underlay_prefix = "fd00:100::bad/128"' pe2.json > "$policy"
sudo ./apply.sh pe2 "$policy" wasm
sudo ip netns exec cpdp-host1 ping -c 1 -W 2 10.2.0.10
```

Try the `/64` prefix in the same terminal, confirm the reply and restore the original `/128`.
You can delete the file at `"$policy"` after the exercise.

```sh
jq '.endpoint.allowed_underlay_prefix = "fd00:100::bad/64"' pe2.json > "$policy"
sudo ./apply.sh pe2 "$policy" wasm
sudo ip netns exec cpdp-host1 ping -c 1 -W 2 10.2.0.10
sudo ./apply.sh pe2 pe2.json wasm
sudo ip netns exec cpdp-host1 ping -c 1 -W 2 10.2.0.10
```

[apply.sh](../../../examples/custom-cdplane-behavior/apply.sh) selects the native backend when you omit the third argument.
Specify `wasm` every time to keep the backend constant.
For aux data owned by a control-plane plugin, submit the policy with all the original grants.
The independent `plugin aux update` command cannot change this configuration.

## When the source matches but the reply never arrives

Select the first policy and clear the return route checkbox.
The allow counter rises by one but the reply never arrives.
On a real router, the allow counter only shows that processing reached the call to `End.DT4`.
[Check the forward and return paths separately](diagnose_walk.md) to locate the next failure.

Press Ctrl+C in the original terminal when you finish.
Wait for the two daemons to stop, then run `sudo ./teardown.sh` from the same directory.
[This lab's teardown script](../../../examples/custom-cdplane-behavior/teardown.sh) refuses to remove namespaces that still contain processes.
