# simple-acl (IPv6 source ACL plugin)

Drops packets whose outer IPv6 source address appears in a userspace
populated deny-list stored in the BPF hash map `acl_deny_map`. Any other packet
goes on to vinbero's built-in End through `bpf_tail_call`, so the SID
acts as an End with an ACL in front. Returning `XDP_PASS` instead would
hand the packet to the kernel with the SID still its destination, and
the kernel, which does not own the SID, would not process it.

Demonstrates:

- Reading the outer IPv6 header with `CALL_WITH_CONST_L3` to keep the
  verifier happy with variable VLAN depth
- Defining a plugin-owned `BPF_MAP_TYPE_HASH` that vinbero creates on
  registration and tears down on unregistration
- Composing with vinbero's SRv6 pipeline: registering against
  `sid_endpoint_progs[32]`, pointing a SID at it, and tail-calling the
  built-in End in `sid_endpoint_progs` for the packets it allows

## Build

```
make
```

## Validate

```
../../../out/bin/vinbero plugin validate --prog plugin.o --program simple_acl
```

## Register

```
../../../out/bin/vinbero -s http://127.0.0.1:8080 \
    plugin register --type endpoint --index 32 \
    --prog plugin.o --program simple_acl

../../../out/bin/vinbero -s http://127.0.0.1:8080 \
    sid create --trigger-prefix fc00:2::32/128 --action 32
```

Populating `acl_deny_map` currently requires an external loader or a
privileged `bpftool map update`. The goal of this example is the
plugin itself, not the management tooling.
