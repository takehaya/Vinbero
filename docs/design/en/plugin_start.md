# Register and replace an XDP plugin in the browser

<nav class="lab-nav" aria-label="Plugin tutorials">

[Choose](plugin_walk.md) **Try it** [C / XDP](plugin_xdp_lab.md) [Go / WASM](plugin_wasm_lab.md) [Combine](plugin_pair.md) [Diagnose](plugin_debug.md) [Status](plugin_status.md)

</nav>

Count three packets on a transit router.
Select Next until you reach step 4.
One counter reads 3 and the other reads 30 for the same three packets.

<div data-lab="counter">Enable JavaScript to interact with the example. The table below shows the same sequence.</div>

This simulation starts both counters at zero and sends every request through the selected SID exactly once.
Changing a setting recalculates the entire run with that setting.
It does not contact a daemon or send real packets.

## How a SID calls a registered program

A slot is a numbered position for a packet processing program.
`plugin register` installs the program in `endpoint` slot 32. The `--action 32` argument to `sid create` points the SID to that program.
The example uses `fc00:2::32`. A different address with the same action would invoke the same slot.

Aux is configuration passed to the program for an individual SID.
The [C counter](../../../sdk/examples/plugin-counter/plugin.c) adds 10 per packet when `increment` is 10.
If the value is zero or the SID has no aux, it adds 1.
It then calls the built-in `End` to advance the destination to the next SID.

| Operation | Packets through slot 32 | Current private map |
|---|---:|---:|
| Register `plugin.o` and configure the SID | 0 | 0 |
| Send three packets | 3 | 30 |
| Replace it with `capped.o`, which adds at most 4 | 3 | 0 |
| Send three more packets | 6 | 12 |

## What survives replacement

Replacing a program in place preserves the slot number referenced by the SID and its aux.
With `enable_stats` on, Vinbero also retains the cumulative packet count for the slot.
The map that stores the custom counter belongs to this plugin alone.
The new program gets a fresh map initialized to zero.

Change `increment` to 0 at step 6.
Both versions now add 1, so the slot reads 6 and the replacement's map reads 3.
Both count the same packets, starting at different points.

## Try it on your own system

- [Change the increment in C](plugin_xdp_lab.md), build `capped.o` and read both counters in a dedicated VM.
- [Observe routes with Go](plugin_wasm_lab.md) and log BGP events without changing packet processing.
- [Troubleshoot registration](plugin_debug.md) if validation succeeds but the counters stay at zero.
