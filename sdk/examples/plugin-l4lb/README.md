# Direct server return for an IPv4 service

Run this XDP program with [the L4 controller](../cplane-l4lb/README.md).
It reads a 257-element array of six-byte destination MAC addresses using the dispatcher's flow hash.
The zero address drops the packet. Otherwise it returns the frame on the ingress link with the original IP addresses.
Keep this directory while building the paired example or its registration tests.
