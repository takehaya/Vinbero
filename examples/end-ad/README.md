# End.AD (Dynamic Proxy)

*(日本語: [README.ja.md](./README.ja.md))*

This netns example exercises End.AD from draft-ietf-spring-srv6-service-programming. It uses the same topology as End.AS, learning the SR encapsulation dynamically from forward packets instead of reading a static CACHE.

## Topology

```mermaid
graph LR
    host1 --- router1
    router1 --- router2
    router2 --- router3
    router3 --- host2
    router2 --- svc[svc<br/>SR-unaware IPv4 forwarder]
```

- In the forward direction, router1 pushes `fc00:2::100, fc00:3::3` with H.Encaps.
- `fc00:2::100` is handled by Vinbero on router2 as End.AD. The first forward packet seeds a per-IFACE-IN-circuit cache of the outer IPv6 header and SRH; the decapsulated inner packet goes to svc, and whatever comes back gets that cached encapsulation prepended.
- Unlike End.AS, the SID carries no segment list, so a changed chain needs no configuration change. Hop limit jitter within `--hop-limit-margin` does not rewrite the cache.
- End.AD accepts only an SRH with `SL > 0` and segments only. Reduced encapsulation without an SRH and SRHs carrying TLVs or padding, such as HMAC, are dropped without modifying the cache. See [service_programming.md](../../docs/design/en/service_programming.md#endad-dynamic-proxy) for details.
- The return direction (host2 to host1) is plain Linux forwarding and does not traverse the proxy.

## Usage

```bash
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

## What is verified

- Phase 1 establishes an underlay baseline with Linux native End. Because Linux has no End.AD, the proxy is bypassed at this stage.
- Phase 2 exercises the chain through svc with Vinbero's End.AD. The first forward packet seeds the cache, and the rx counter on the svc-side veth confirms the service was traversed.
- Creating a second proxy SID on the same IFACE-IN is rejected because the return circuit is 1:1.
