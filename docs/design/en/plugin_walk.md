# Choosing between XDP and control-plane plugins

<nav class="lab-nav" aria-label="Plugin tutorials">

**Choose** [Try it](plugin_start.md) [C / XDP](plugin_xdp_lab.md) [Go / WASM](plugin_wasm_lab.md) [Combine](plugin_pair.md) [Diagnose](plugin_debug.md) [Status](plugin_status.md)

</nav>

A **control-plane plugin** in Go can respond to route or link changes.
An **XDP plugin** in C runs for each matching packet.
Try these examples in your browser.

<div class="guide-index">

- [Log routes in Go](plugin_wasm_lab.md) <span>Compare the log for one MAC address before and after replacing a WASM plugin</span>
- [Count packets in C](plugin_start.md) <span>Send three packets to a SID and check the XDP counters</span>
- [Combine Go and C](plugin_pair.md) <span>Keep the route advertised, change the allowed source and try a ping</span>

</div>

To edit the code locally, [label log messages in Go](plugin_wasm_lab.md#label-your-own-log-messages) or [change the counter increment in C](plugin_xdp_lab.md).
For other tasks, [browse the 22 examples](plugin_examples.md).

## When can the plugin make the decision?

The [XDP packet counter](../../../sdk/examples/plugin-counter/README.md) runs in the kernel and increments when a packet’s destination matches the specified SID.

A control-plane plugin can respond to configuration or route changes by telling `vinberod` which routes to advertise and which forwarding entries to install.
The [anycast plugin](../../../sdk/examples/cplane-anycast/README.md), for example, advertises a service address only while the monitored link is up.
If the service process stops but the monitored link stays up, the anycast example keeps advertising.
If the system installs and removes a route as the service becomes available or unavailable, the plugin can monitor that route instead.

## From PE2 configuration to a packet decision

In the [combined example](../../../examples/custom-cdplane-behavior/README.md), one router, PE2, advertises the customer network `10.2.0.0/24` over BGP.
It should accept packets for that network only when the peer router, PE1, sets the outer IPv6 source to `fd00:100::`.
The information needed to advertise the route and the information needed to check a packet become available at different times.

In the [PE2 configuration](../../../examples/custom-cdplane-behavior/pe2.json), `routing.prefix` selects the customer destination to advertise and `endpoint.allowed_underlay_prefix` selects the outer source PE2 accepts.
The latter setting stays on PE2 and never enters the BGP advertisement.

1. Prepare the advertisement. The [Go control plane](../../../sdk/examples/cplane-custom-cdplane-behavior/README.md) encodes the allowed source in 32 bytes of auxiliary data (aux) and requests a service SID.
   Once it receives the SID, it advertises the customer route with that SID.
2. Send from PE1. PE1 installs the received route in the `vrf-cust` headend table.
   For a packet to `10.2.0.10`, it sets the outer destination to PE2's SID and the outer source to `fd00:100::`.
3. Check the source at PE2. The [XDP implementation](../../../sdk/examples/plugin-custom-cdplane-behavior/plugin.c) compares the outer source with the prefix in the aux data.
   On a match it hands the packet to the built-in `End.DT4` action.
   A separate grant from `vinberod` selects `vrf-cust` for forwarding the recovered IPv4 packet.

In this example, the same XDP program handles each packet at PE2 whether the Go control plane runs natively or as WASM.

## Checking the plugin before registration and testing delivery

Follow the [build instructions](getting_started.md) to obtain the CLI.
With Clang 18 and the BPF development headers installed, run these commands from the repository root.

```sh
make -C sdk/examples/plugin-custom-cdplane-behavior BPF_CLANG=clang-18
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-custom-cdplane-behavior/plugin.o \
  --program plugin_custom_cdplane_behavior
```

`plugin validate` checks the compiled file against the endpoint contract locally without contacting the daemon.
Use the [two-site test](../../../examples/custom-cdplane-behavior/test.sh) in a dedicated lab to check kernel loading and forwarding.

For an allowed source the test checks both the increase in the allow counter and the replies to `ping`.
The counter increments before the handoff to `End.DT4`, so if replies are missing, check the egress VRF routes and the return path as well.
After changing the allowed source, the test checks that the reject counter increases while the route and SID remain in place.

## What to try next

In the [two-site lab](plugin_pair.md), switch between `/128` and `/64`. Inspect the 32 bytes produced by Go and see how the C program interprets them.
Use [registration diagnostics](plugin_debug.md) to check CLI errors, counters and restart state.

In the [status exercise](plugin_status.md), see how a plugin can stay registered after event delivery stops.
