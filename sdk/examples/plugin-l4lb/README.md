# Direct server return for an IPv4 service

Run this XDP program with [the L4 controller](../cplane-l4lb/README.md).
The dispatcher's flow hash selects one of 257 buckets.
Each holds a six-byte destination MAC address, two padding bytes and a 64-bit packet count.
The program increments the count for each frame it sends. The warning when the controller binds `maglev` is expected.
A bucket keeps its count across identical declarations. Assigning it to another backend resets its count.
A read-back after daemon restart or a failed write can also reset counts.

The [XDP program](plugin.c) drops the packet if the first byte of the destination MAC is zero. The bundled controller uses addresses starting with `02`. Even `00:11:22:33:44:55` would trigger a drop. Otherwise it returns the frame on the ingress link with the original IP addresses.
<!-- Keep this directory while building the paired example or its registration tests. -->
