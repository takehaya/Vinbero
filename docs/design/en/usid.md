# uSID uN / uA / uT and REPLACE-C-SID

## Overview

This document describes the data plane and control plane design of uSID with the NEXT-C-SID flavor of RFC 9800. uSID is a compression scheme that packs several SIDs into one 128-bit IPv6 address. It can shorten or omit the SRH, which reduces the MTU overhead of encapsulation.

Vinbero supports NEXT-C-SID on uN, uA, uT and the binding SID uB6. uN is the NEXT-C-SID version of End, uA that of End.X, and uT that of End.T. Three SID structures are supported, F3216, F4816 and F3232, and the block length and C-SID length in the aux select one. Unless stated otherwise, the bit widths, byte offsets and prefix lengths on this page are those of F3216. Terminal behaviors such as uDT4 have no implementation of their own: an existing End.* registered at a zero-padded /128 becomes the last uSID of a container (described later).

| behavior | Corresponding classic behavior | Trigger prefix | Width consumed per execution | Forwarded to |
|---|---|---|---|---|
| uN | End | /48 (block + node) | 16 bits (node) | The DA after the shift, resolved in the FIB |
| uA | End.X | /64 (block + node + function) | 32 bits (node + function) | The configured adjacency |
| uT | End.T | /48 (block + node) | 16 bits (node) | The DA after the shift, resolved in the VRF table bound to the SID |
| uB6 | End.B6.Encaps(.Red) | /64 (block + node + function) | 32 bits (node + function) | First SID of the bound policy |

## SID structure and terminology

In RFC 9800 terms, a SID is divided into LBL (locator block), LNL (locator node), FL (function) and AL (argument). F3216 means a 32-bit LBL and 16-bit uSIDs. Vinbero's NEXT-C-SID implementation also accepts F4816 (48-bit LBL, 16-bit uSIDs) and F3232 (32-bit LBL, 32-bit uSIDs). The figure below shows F3216.

```
             0        32       48       64                          128
             +--------+--------+--------+---------------------------+
uN SID       |  LBL   |  LNL   |            Argument                |
             |fd00:aaaa| b002  |  next uSID list (rest of container)|
             +--------+--------+--------+---------------------------+
             |<-- trigger prefix /48 -->|

             0        32       48       64                          128
             +--------+--------+--------+---------------------------+
uA SID       |  LBL   |  LNL   |   FL   |          Argument         |
             |fd00:aaaa| b002  |  a003  | next uSID list            |
             +--------+--------+--------+---------------------------+
             |<------ trigger prefix /64 -------->|
```

A container is a list of SIDs laid out in one address, and the Argument holds the rest of the uSID list that has not been consumed yet. If the Argument is all zeros, the container ends at this node.

CSID 0x0000 is a reserved value that marks the end of a container, so neither a node CSID nor a function CSID may be 0. The reservation also matters for forwarding. The uN shift zero-fills the last 2 bytes, so if function CSID 0 were allowed, the result of a shift could happen to match the /128 entry of an existing service SID. Because the allocator never hands out 0, this alias is closed by construction.

## Dispatch paths

uN / uA / uT work whether or not the packet has an SRH. The shift does not read the SRH, so both entry points lead into the same core function.

- A packet with an SRH goes through `process_srv6_localsid`, which looks up `sid_function_map` and tail-calls the endpoint slot as `DISPATCH_LOCALSID`
- A packet without an SRH enters at `process_srv6_decap_nosrh`. This path used to have a gate that decapsulated only when the inner protocol was IPIP / IPv6 / Ethernet. uSID carries any upper-layer protocol, so the lookup now comes first, and the gate lets the packet through when the hit entry is uN / uA / uT / uB6 / REPLACE-C-SID. Reachability of the other actions does not change
- Either entry point admits only packets that the ingress front door classified into vrf_id 0. A packet from an AC of a tenant VRF goes on to the headend lookup without looking up the SID table ("Local SIDs and ACs" in [vrf.md](vrf.md)). The built-in endpoint programs also drop a packet when the context they receive by tail call has a vrf_id other than 0, as a guard against tail calls from plugins

`sid_function_map` is an LPM trie, so /48 and /64 locator prefix entries can live alongside /128 service SID entries for the ends of containers. At the terminal DA, the /128 wins by longest match, so terminal behaviors such as uDT4 work with their existing implementation.

The figure below shows where tables are looked up and which branch each result decides. Boxes with round brackets are BPF maps.

The tail call target is not fixed to uN / uA / uT; it is the slot of the hit entry's action. The two checks on the no-SRH path decide whether to tail-call at all, not which slot to jump to. uN / uA / uT / uB6 / REPLACE-C-SID go through whatever the upper-layer protocol is, and other actions go through only for tunnel payloads, as before. Packets that enter a slot other than uN / uA / uT are outside this figure, and the existing behaviors handle them unchanged.

```mermaid
flowchart TD
    RX["ingress packet (XDP)"] --> S1{"nexthdr = 43 and<br/>SRH type = 4?"}
    S1 -->|yes| L1[("sid_function_map (LPM)<br/>key = DA /128")]
    S1 -->|no| L2[("sid_function_map (LPM)<br/>key = DA /128")]
    L1 -->|miss| PASS0["XDP_PASS"]
    L2 -->|miss| PASS0
    L1 -->|hit| TC
    L2 -->|hit| G{"action is uN / uA / uT / uB6 /<br/>REPLACE-C-SID?"}
    G -->|yes| TC
    G -->|no| GATE{"inner proto is<br/>IPIP / IPv6 / Ethernet?"}
    GATE -->|yes| TC
    GATE -->|no| PASS0
    TC["tail call sid_endpoint_progs[entry->action]<br/>slot empty: drop what the kernel would forward"] -->|"slot 26 / 27 / 28"| AUX[("sid_aux_map[aux_index]<br/>usid variant")]
    TC -->|"other slots"| OTHER["existing End-family behaviors<br/>(outside this figure)"]
    AUX -->|"block_len_bytes / csid_len_bytes<br/>none of F3216 / F4816 / F3232"| DROP["XDP_DROP"]
    AUX --> ARG{"Argument = 0?"}
    ARG -->|yes| TERM["fall through to classic End / End.X / End.T<br/>no SRH: decap with USD and an IPv4 / IPv6 payload,<br/>otherwise XDP_PASS (a tunnel payload the kernel would forward: DECAP_PROTO_DROP)"]
    ARG -->|no| ADV["shift the Argument past the locator block"]
    ADV --> HL{"hop limit ≤ 1?"}
    HL -->|yes| EXP{"untagged, nonlocal DA, ingress route,<br/>no VRF binding and token available?"}
    EXP -->|yes| KERNEL["XDP_PASS with hop limit unchanged"]
    EXP -->|no| DROP
    HL -->|no| SHIFT["decrement hop limit by 1"]
    SHIFT -->|uN / uT| RE[("sid_function_map lookup again<br/>key = DA after the shift")]
    SHIFT -->|uA| FWD
    RE -->|same entry| ARG
    RE -->|another local entry| RD["re-dispatch by tail call to that slot<br/>XDP_PASS if not eligible without an SRH"]
    RE -->|not local| FWD["bpf_fib_lookup<br/>uN and uT: DA / uA: nexthop in aux"]
    FWD -->|REDIRECT| OUT["bpf_redirect"]
    FWD -->|NO_NEIGH| NN["uN: restore hop limit, XDP_PASS<br/>uA: hand to tc with the lookup result<br/>uT: XDP_DROP"]
    FWD -->|blackhole / unreachable / prohibit| DROP
```

## The shift algorithm

`src/endpoint/srv6_endpoint_usid.h` implements it. The steps are:

1. Check whether the whole Argument is zero. uN looks at 10 bytes from byte 6, and uA at 8 bytes from byte 8.
   1. An implementation that looks only at the next 16 bits is wrong: it takes the container for ended even when uSIDs remain after those bits
2. Move the Argument left to byte 4, right after the locator block, and zero-fill the freed tail: 2 bytes for uN, 4 bytes for uA
3. If the hop limit is 0 or 1, leave it unchanged and apply the traceroute rules below
4. Otherwise, decrement the hop limit by 1 per logical hop
5. Forward with the updated DA. uN uses the DA itself as the FIB lookup key, and uA uses the nexthop in the aux

For traceroute, Linux can send ICMPv6 Time Exceeded with the updated DA in the quoted packet after a NEXT shift or a REPLACE advance.
Enable IPv6 forwarding and check the ingress route with `ip -6 route get <updated-DA> from <source> iif <ingress>`.
The reply needs a route back to the probe source and bypasses the `FORWARD` chain.
XDP drops expired packets if the next SID is local, the behavior is bound to a VRF, the lookup finds no forwarding route or the per-CPU bucket is empty (50 packets/s, burst of 8).
XDP also drops expired probes with a visible VLAN tag because the VLAN device may use a different routing table.
Classic transit SIDs and uB6 still drop expired packets silently, so traceroute shows `*` there.

All offsets are compile-time constants, with one set per SID structure. At the start of the tail call, `usid_resolve_format` picks the structure from `aux->usid.block_len_bytes` and `csid_len_bytes` (a `csid_len_bytes` of 0, which older F3216 entries hold, counts as 2 bytes), and an entry that is none of F3216 / F4816 / F3232 is dropped there.

A [plugin that declares NEXT](cplane-plugin.md) consumes the same fields as uA and uses the [XDP SDK](plugin-sdk.md) to shift the destination before handing it to the kernel FIB.

### Why uN and uA shift by different widths

uN shifts by 16 bits and uA by 32 bits. These are not two special cases; both follow from one rule. N05 and N06 of RFC 9800 Sec.4.1.1 say:

```
N05.   Copy DA.Argument into the bits [LBL..(LBL+AL-1)] of the
          Destination Address.
N06.   Set the bits [(LBL+AL)..127] of the Destination Address to
          zero.
```

DA.Argument is bits [LBL+LNFL..127], and the Terminology section defines LNFL as the sum of the LNL and the FL of the SID. Sec.4.1.2 only replaces N08 with forwarding to the adjacency and leaves N05 and N06 as they are. The shift width is therefore the SID's LNL + FL.

- uN has no Function, so it consumes LNL = 16 bits
- uA has a Function that identifies the adjacency, so it consumes LNL + FL = 32 bits

If uA shifted by 16 bits, it would forward without consuming the Function, and its own Function would be read again as the next CSID of the container. Linux kernel seg6local also consumes 32 bits with `End.X flavors next-csid lblen 32 nflen 32`, which agrees with this derivation.

### Consecutive uSIDs of the same node

A container may list several uSIDs of this node in a row. The DA after the shift then matches this node's prefix again, but handing the packet to the FIB does not bring it back into XDP, because it is addressed to the node itself, and it falls to the kernel. So after the shift the code looks up `sid_function_map` again and takes one of three courses.

- If the lookup hits the same entry again, it keeps shifting in a loop. The limit is 5 iterations, which follows from an F3216 container holding at most 6 uSIDs (4 iterations for F4816, 2 for F3232)
- If it hits another local entry, it rewrites the tailcall context with that entry's action and aux and tail-calls the corresponding slot. Another uN and a terminal behavior are handled alike. If the slot is empty or writing the context fails, the packet is dropped (fail-closed)
- Packets without an SRH are an exception. If the hit entry is none of uN / uA / uT / uB6 / REPLACE-C-SID, the inner protocol is none of IPIP / IPv6 / Ethernet, and the packet is not GTP-U for an End.M.GTP6.D with `segments`, the packet goes to the kernel instead of being tail-called. This is the same condition the no-SRH dispatcher uses. The built-in slots reached by the tail call also never read the upper-layer header of a packet without an SRH as an SRH. End, End.AN and End.T decapsulate with the USD flavor when the inner is IPIP / IPv6, and hand anything else to the kernel, a tunnel payload only when the kernel would not forward it (`DECAP_PROTO_DROP` otherwise). The other built-in slots either branch on whether there is an SRH, or drop the packet unless the IPv6 Next Header is a type 4 Routing header (SRH). Packets without an SRH reach plugin slots too, so a plugin has to tell them apart by the dispatch type (`DISPATCH_NOSRH`) or check both the Next Header and the Routing Type. The SDK's `TAILCALL_PARSE_SRH` drops anything that is not an SRH
- If the DA is none of this node's SIDs, the packet is forwarded

uA has no such loop. uA forwards to an adjacency, so, as RFC 9800 Sec.4.1.2 says, when the same uA appears twice in a container, passing through the adjacency twice is the correct behavior.

### Handling FIB results

By this point the DA has been rewritten, so if a packet that could not be forwarded went to the kernel, a half-processed container would leak out. Blackhole, unreachable and prohibit are therefore dropped (fail-closed).

Only `BPF_FIB_LKUP_RET_NO_NEIGH`, which means the neighbour is not resolved, is handled differently. In that state the route exists, and NDP has not resolved the neighbour yet. XDP cannot send a Neighbor Solicitation, so dropping here would leave the traffic down until some other traffic happened to resolve the neighbour.

- uN hands the packet to the kernel. uN's FIB lookup key is the shifted DA itself, so the kernel makes the same forwarding decision again, as for classic End. Just before handing the packet over, uN adds back the 1 it took off the hop limit in this run, because `ip6_forward` decrements it again; otherwise a packet with hop limit 2 would get Time Exceeded after one logical hop. The net consumption stays at 1 per logical hop
- uA hands the packet to tc. uA forwards to a configured adjacency, so handing the packet to the kernel would forward it along the route for the DA instead. uA writes the egress device and next hop from the lookup into the metadata and returns XDP_PASS, and `vinbero_tc_ingress` sends the packet to the adjacency with `bpf_redirect_neigh`. The kernel resolves the adjacency's neighbour, and later packets go out through the XDP redirect. The hop limit uA decremented is not restored, because a packet sent from tc does not go through the kernel forwarding path and its hop limit is not decremented again. Details are in [Forwarding to an adjacency](forwarding_model.md#forwarding-to-an-adjacency). A packet whose lookup fails for a reason other than an unresolved neighbour, such as no route to the adjacency, is dropped
- uT drops as well. For a packet that arrived on an interface that is not in a VRF, the kernel looks up the route according to the ingress interface's VRF membership, so it cannot reproduce a lookup in the table bound to the SID. The uT path needs NDP resolved in advance. This rule covers the fall-through at SRH termination as well as the shift path: `endpoint_fib_redirect_core` drops an unresolved lookup whose fib ifindex differs from the ingress instead of passing it to the kernel, and the inner lookup after USD decap at SL=0 also uses the bound VRF table. Classic End.T goes through the same path, so behavior with a VRF binding is the same in both

### When the container ends at this node

When the Argument becomes zero, processing falls through to the classic behavior. With an SRH, it calls `process_end` or `process_end_x`. Without an SRH, it is a classic End with no segment list, so per RFC 8986 Sec.4.1 the packet goes to the upper layer, that is, the kernel. A tunnel payload (IPIP, IPv6 or Ethernet) that the SID does not decapsulate, because it has no USD flavor or because the payload is an Ethernet frame, goes to the kernel only when the kernel would not forward it, for an address of this node, say. The kernel would send it unchanged towards the route covering the SID, so then it is dropped as `DECAP_PROTO_DROP`. Classic End, End.T and End.X, the REPLACE-C-SID SIDs, End.B6, End.B6.Encaps, End.M.GTP6.D, End.M.GTP6.D.Di and a uB6 with no C-SID left to advance do the same without an SRH.

This path comes in two forms. In one, no shift happened at all and the DA is the uN SID itself. In the other, the container held only this node's uSIDs, and the DA has been shifted down to the uN SID. Either way the DA the kernel sees is this node's SID, so this is the only place where a rewritten packet may be handed over. This assumes the uN SID is configured as a local address of the node. Without that, the kernel tries to route the packet by the route for the locator prefix.

The USD flavor is the exception. At a container end without an SRH, if the entry's flavor is USD and the inner is an IPIP / IPv6 tunnel payload, the outer IPv6 header is stripped and the inner packet is forwarded through the FIB instead of going to the kernel. H.Encaps.Red emits no SRH for a single container, and the existing USD handling (`endpoint_handle_usd`) assumes an SRH with SL=0, so it cannot handle this form; this is the only addition. The decap helper lives on the tailcall side (`tailcall_endpoint.c`), so the core returns a sentinel (`USID_RET_USD_NOSRH`) that passes on the decision alone. For uT, the FIB lookup after decap uses the VRF table too. PSP and USP do nothing on this path, because there is no SRH to pop; at a termination with an SRH, the fall-through to classic End applies all three flavors as before. uA's USD decapsulates and forwards to the adjacency. In RFC 8986 Sec.4.16.3, USD for the End.X family forwards to adjacency J, not through a FIB lookup of the inner packet. So uA looks up the nexthop while the outer packet is still there, writes the MAC into eth (it survives the save and restore of eth around decap), and redirects after decap. If the adjacency's neighbour is unresolved, the decapsulated inner packet goes to tc along with the lookup result. If the adjacency cannot be looked up for any other reason, the packet is dropped without decap.

## uT

uT (RFC 9800 Sec.4.1.3) uses the same /48, the same 16-bit shift and the same loop as uN. The only difference is that the FIB lookup after the shift uses the VRF table bound to the SID. The implementation shares `process_end_un_core` with an `is_ut` literal argument, and the calling tailcall body (`tailcall_endpoint_end_ut`, slot 28) passes 1. Constant folding in `__always_inline` removes the dead branch, so no End.T code ends up in the uN slot.

No new aux variant was added. uT has no nexthop, so the VRF ifindex is written into the first 4 bytes of the usid variant (the start of the nexthop for uA), and the data plane reads them through the l3vrf view. For uN those bytes are all zero, which fits the ingress fallback of `aux_vrf_or_ingress_ifindex`. This is the same kind of view aliasing as uA sharing its layout with the nexthop variant.

When the Argument becomes zero, uT falls through to `process_end_t`. If the SRH still has Segments Left, it moves on to the next segment as classic End.T and looks up the VRF table. If the next segment is a local SID of this node, it hands the packet to that SID's behavior without looking up the table, as classic End.T does.

RFC 9800 Sec.4.1.3 says the lookup after the shift is done in table T. Only when the shifted DA matches a local SID of this node does uT, like uN, consume it or re-dispatch it within the loop without looking up table T. This is intended. XDP cannot re-enter its own program by forwarding to itself through the FIB, so consuming within the loop is the only form that works. Besides, when the destination is a local SID of this node, the sender could hit that /128 directly without going through uT, so this shortcut is no way around VRF separation.

## Terminal uSIDs (uDT4 / uDT6 / uDT46 / uDX4 / uDX6)

Every `sid_function_map` lookup uses prefixlen 128, so an existing End.DT4 or similar registered at /128 for a zero-padded terminal uSID wins over the /48 of uN / uT by longest match. When the shift loop lands on another entry of this node, it hands the packet by tail call to the slot of that entry's action, so a container such as `[uN, this node's uDT4]` also completes within one node. No dedicated action or code is needed, and `examples/end-udt4/` demonstrates this by comparison with a Linux oracle. Linux seg6local cannot forward a shifted DA to a local SID of its own node (that becomes a self-forward through the FIB), so this handover within one node is verified on the Vinbero side only.

## Maps and entries

No new maps were added. uN / uA / uT use the existing `sid_function_map` and `sid_aux_map`.

The aux is a union, and a variant for uSID was added to it.

```c
struct {
    __u8 nexthop[16];             // uA adjacency (unused for uN)
    __u8 block_len_bytes;         // 4 for F3216 / F3232, 6 for F4816
    __u8 csid_len_bytes;          // C-SID length in bytes (2 or 4; 0 in an older F3216 entry means 2)
    __u8 _pad[2];
    __u8 target_block[16];        // End.LBS / End.XLBS target block
    __u8 target_block_len_bytes;  // target block length in bytes (0: no swap)
    __u8 _pad2[3];
} usid;
```

The nexthop sits at offset 0, so uA's fall-through can pass the aux to `process_end_x` unchanged. The variant has the same view as the existing nexthop variant, so no conversion code or extra branch is needed.

`sid_aux_entry` is fixed at 256 bytes as part of the plugin ABI. Adding a variant to the union moves neither the sizeof nor the offset of any existing member, but this kind of constraint breaks silently, so `_Static_assert(sizeof(struct sid_aux_entry) == SID_AUX_PLUGIN_RAW_MAX)` pins it at compile time.

## Control plane

Solid lines show writes and dashed lines show reads. The userspace allocator in `locator.Manager` tracks reservations and checks the index of `sid_function_map` keys before issuing a function.

```mermaid
flowchart LR
    OP["operator (vinbero CLI)"] --> RPC1["SidFunctionService<br/>SidFunctionCreate"]
    OP --> RPCD["SidFunctionService<br/>SidFunctionDelete"]
    OP --> RPC2["LocatorService<br/>LocatorCreate"]

    RPC1 --> VAL["protoToEntry<br/>validates prefix length / node CSID / function CSID<br/>nexthop / usid_block_len"]
    VAL --> CLAIM["claimLocatorFunction<br/>reserves the function the entry's address names"]
    VAL --> PUT["MapOperations.CreateSidFunction"]

    RPCD --> DEL["removeOneSidFunction"]
    MGR -.->|"check prefixes at the address"| SFM
    DEL --> DPUT["MapOperations.RemoveSidFunction"]
    DPUT --> SFM

    RPC2 --> ADD["AddLocatorAndClaim<br/>publish the locator after saving"]

    CLAIM --> MGR["locator.Manager<br/>allocator and reservations"]
    ADD --> MGR
    ADD -.->|"scan existing SIDs"| SFM

    PUT --> SFM[("sid_function_map (LPM)<br/>prefix → action + aux_index")]
    PUT --> SAM[("sid_aux_map<br/>usid variant: nexthop + block_len_bytes + csid_len_bytes")]
    PUT --> OWN[("sid_function_owner_map<br/>aux_owner_map")]

    SFM -.->|"lookup"| DP["data plane (XDP)"]
    SAM -.->|"lookup"| DP
```

Routes from BGP go into the headend maps through the applier in `pkg/bgp/apply`. See the "BGP integration" section for details.

### Locators

`BehaviorUSID` in `pkg/locator` represents a uSID locator. `Validate` checks that the block, node, function and argument lengths are one of F3216 (32/16/16/0), F4816 (48/16/16/0) and F3232 (32/32/32/0), and that the node CSID of the prefix is non-zero. It does not impose the condition used for classic locators that the bit lengths add up to 128. These lengths describe the structure of the service SIDs the locator allocates, and those service SIDs do not use the Argument. The uN / uA SIDs in transit do have an Argument in the RFC 9800 sense, 128 - LBL - LNFL bits long: 80 bits for uN and 64 bits for uA.

`BuildSID` and `ParseSID` handle the service uSID form, in which block + node + function come first and the rest is zero. CSID 0 is rejected on every path: `BuildSID`, `ParseSID`, and both manual and automatic allocation in the allocator.

`BehaviorReplaceCSID` (`replace_csid` / `LOCATOR_BEHAVIOR_MODE_REPLACE_CSID`) represents a REPLACE-C-SID locator. `Validate` checks that `block_len` is byte-aligned and at least 8 bits, `function_len > 0`, `node_len + function_len` is 16 or 32 bits, `block_len + node_len + function_len <= 120` (keeping byte 15 for the container index), and `argument_len` is either 0 or fills the rest to 128 bits (with at least 2 index bits for a 32-bit C-SID, or 3 for a 16-bit C-SID). Function 0 is reserved and rejected whenever `node_len` is 0 or the prefix's node bits are zero, so an allocated C-SID is never all zeros.

The SID Structure sub-sub-TLV passed to BGP carries the locator's lengths: LBL/LNL/FL/AL = 32/16/16/0 for F3216. This is the structure of the service SIDs the locator allocates, not that of uN / uA themselves. AL in RFC 9252 is the argument width the behavior actually uses, and the total does not need to be 128.

### Automatic function range (GIB / LIB)

RFC 9800 Section 5 lets a domain divide the C-SID values of a block into the GIB, whose values mean the same on every node (the node C-SIDs of uN and uT), and the LIB, whose values mean something only on one node. Section 9.2 recommends the LIB for the NEXT-C-SID End.X, End.T, End.DT* and End.DX*. A function equal to the node C-SID of another node shadows it. On node b002, a uA with function 0x0011 is installed at blk:b002:0011::/64, a longer match than the uN blk:b002::/48, so a container [b002, 0011, ...] on its way to node 0011 goes to the uA instead of being shifted on. A uDT4 at blk:b002:0011::/128 takes such a container when 0x0011 is its last C-SID.

A uSID locator whose config or create request sets neither `function_auto_start` nor `function_auto_end` therefore hands out functions from the LIB band 0xE000–0xFDFF (0xE0000000–0xFDFFFFFF for F3232). The values from 0xFE00 up are left for functions pinned by hand, as in the `usid-f3216` format of other implementations (explicit LIB from 0xFE00, W-LIB from 0xFFF0). Number the nodes of the block below 0xE000. Classic and REPLACE-C-SID locators keep 16–65534; with a function narrower than 16 bits, the range ends below the function's largest value (16–254 for 8 bits), and it starts at 1 when 16 does not fit. For the settings, see [bgp.locators[] in configuration.md](configuration.md#bgplocators).

Vinbero warns about an overlap in the log and never refuses it, because a range written for an earlier version has to keep working:

- At registration, when the automatic range of a uSID locator holds the node C-SID of a uSID locator of the same block, its own included
- Once per locator, when a function below 0xE000 (0xE0000000 for F3232) is in use in a uSID locator: the first one handed out, taken back after a restart, pinned by hand or reserved by a plugin

Vinbero does not check received routes. Telling whether the node C-SID of a remote SID equals a function in use here would take a look into the allocator and a record of the warnings already given for each received route.

The band holds 7,680 functions. A node that needs more writes both bounds, for example `function_auto_start: 0xe000` with `function_auto_end: 0xfffe`, or a range below 0xE000 if the domain numbers its nodes elsewhere. A bound left out while the other is written reads as 16 or 65534, on a uSID locator too, so `function_auto_end: 0xfffe` alone gives back 16–65534, whose functions can equal node C-SIDs. When the range is full, an automatic allocation fails with an error that names the locator, its range and the two settings, and asks for both.

#### Upgrade from an earlier version

Earlier versions gave 16–65534 to a locator of `bgp.locators[]` without a range and to one made by `vinbero locator create` without the range flags. After the upgrade:

- A uSID locator in `bgp.locators[]` without `function_auto_start` and `function_auto_end` hands out new functions from 0xE000. The service SIDs the earlier version allocated keep their values at the first start: those a graceful restart takes back from the pinned maps, and those `service_sids` in the state file records for a VRF or bridge domain ([persistence.md](persistence.md#auto-advertise-service-sids)). So their routes are not withdrawn and advertised again. The locator then has functions in both bands, and the log warns once for it. To keep the earlier range, write `function_auto_start: 16` and `function_auto_end: 65534`; the log then warns at each start that a function below the LIB band is in use, and also when the range holds the node C-SID of a uSID locator of the block
- A locator with an explicit range, and one created over the API and saved in the state file, keep their range. Only `0` and `0` written together in `bgp.locators[]` change meaning: earlier versions read a written 0 as unwritten, so they gave 16–65534, and they now mean no automatic allocation. A 0 written for one bound still reads as 16 or 65534
- On a uSID locator without a range, a function of 0xE000–0xFDFF pinned by hand can now meet one handed out automatically. The automatic SIDs, such as the service SIDs made at start, take 0xE000 and up first, where earlier they started at 16, so a pinned function registered after them fails as already in use. Pin functions from 0xFE00 up, which the default band leaves free
- A locator whose range is 0 and 0 hands out nothing automatically. Earlier, a classic locator, and a REPLACE-C-SID one whose node bits are not zero, still handed out function 0 once
- A create request (`LocatorCreate`, `vinbero locator create`) that sets neither bound gets the default of the behavior. Earlier, a `LocatorCreate` request without them gave 0–0, which left the locator no automatic allocation beyond function 0 of a classic one, or of a REPLACE-C-SID one whose node bits are not zero, while `vinbero locator create` without the two flags sent 0x10–0xFFFE; a uSID locator created that way now takes the LIB band. With only one of the two flags, the other one is still 0x10 or 0xFFFE. An earlier vinberod gives a create without the two flags 0–0, so give both flags when the daemon is not upgraded yet. A client built from the earlier proto does not send a field that is 0, so its 0 and 0 now read as unset. To create a locator without automatic allocation, send 0 and 0 from a client built from this proto, where the fields are `optional`, for example `vinbero locator create --function-auto-start 0 --function-auto-end 0`

### Registering SID functions

uN / uA / uT / uB6, the LBS family and the REPLACE family can be registered from a `locator_ref` as well as with an explicit `trigger_prefix`. How `locator_ref` materializes the SID depends on the action and the locator's behavior.

| Action | Accepted locator behavior | Materialized `trigger_prefix` | Function minted? | `usid_block_len` / `csid_len` |
|---|---|---|---|---|
| `uN` / `uT` / `End.LBS` | `usid` | The locator's own prefix (`block + node`, `/48` for F3216) | No (`locator_ref.function` is rejected) | Derived from the locator (`block_len` / `node_len`); conflicting explicit values are rejected |
| `uA` / `End.XLBS` / `END_B6_ENCAPS_NEXT` | `usid` | `block + node + function` (`/64` for F3216) | Yes (doubles as the uSID claim) | Derived from the locator (`block_len` / `node_len`); conflicting explicit values are rejected |
| `REPLACE` family (including `END_LBS_REPLACE` / `END_XLBS_REPLACE` / `END_B6_ENCAPS_REPLACE`) | `replace_csid`, or `usid` with `node_len + function_len == 32` | `block + node + function` | Yes | With a `replace_csid` locator, `usid_block_len` and `csid_len` (16 or 32) come from the locator; with a `usid` locator, `usid_block_len` comes from `block_len` and only 32-bit `csid_len` is minted (`csid_len` 16 is rejected). Conflicting explicit values are rejected |
| Other actions that accept a `/128` (classic actions such as terminal `End.DT4`, endpoint plugins) | `classic`, `usid` or `replace_csid` | `/128` service SID | Yes | Not applicable (rejected if set) |

`End.M.GTP4.E` and `End.M.GTP6.E` accept only an explicit `trigger_prefix` of at most `args_offset × 8` bits: a `locator_ref` would allocate a `/128`, which their DA check rejects at every permitted offset, and the create rolls back.

Automatic allocation selects a new function on each call. Pin `locator_ref.function` to update the same prefix (`uN`, `uT` and `End.LBS` take no function). For `uA`, `End.XLBS` and REPLACE, the operator can update an existing operator entry at that exact prefix. For a `/128`, a retry must also match the request identity recorded for that entry. A hold marker cannot establish a live entry. A SID triggered by the exact prefix of a `usid` locator prevents deletion of that locator without `force`, regardless of action.

Registration checks the following.

- For uN / uA / uT, the pair of `usid_block_len` and `csid_len` must be 32/16 (F3216, the default), 48/16 (F4816) or 32/32 (F3232). Both are rejected on actions outside the NEXT-C-SID and REPLACE-C-SID families (the LBS behaviors included), so that the fields cannot vanish silently in a round trip from Get to Create
- The prefix length is block + node for uN (/48 for F3216) and block + node + function for uA (/64 for F3216)
- A prefix whose node CSID is 0 is rejected. For uA, function CSID 0 is rejected too
- A uN with a nexthop is rejected
- uA's nexthop must be an IPv6 address. It is parsed with `netip.ParseAddr`, and IPv4 literals, IPv4-mapped notation and the unspecified address are rejected
- A link-local uA nexthop names its interface (`fe80::1%eth0`, or `oif`), and a zone on any other nexthop is rejected. One the data plane cannot forward to (link-local without an interface, multicast, loopback) is accepted with a warning in the log, as for End.X ([Forwarding to an adjacency](forwarding_model.md#forwarding-to-an-adjacency))

For example, a service SID allocated at the address of an F3216 uA would win the longest prefix match with its `/128` over the uA’s `/64`. Terminal packets would miss the uA. An entry at an address the locator builds therefore occupies that function regardless of action. Creating a new uA or REPLACE prefix while another SID uses that address is refused. An existing operator prefix can still be updated before and after restart, even when another length shares the address.

### CLI

```bash
# uN
vinbero sid create --trigger-prefix fd00:aaaa:b002::/48 --action END_UN

# uA
vinbero sid create --trigger-prefix fd00:aaaa:b002:a003::/64 --action END_UA --nexthop fc00:23::1

# uT (vrf_name is required and is checked to be an existing VRF device)
vinbero sid create --trigger-prefix fd00:aaaa:b002::/48 --action END_UT --vrf-name vrf100

# terminal uDT4 (zero-padded /128, no dedicated action)
vinbero sid create --trigger-prefix fd00:aaaa:b002:d004::/128 --action END_DT4 --vrf-name vrf100

# uN + USD flavor
vinbero sid create --trigger-prefix fd00:aaaa:b002::/48 --action END_UN --flavor USD
```

Use `--usid-block-len` to state the SID structure explicitly. For the NEXT-C-SID family (uN/uA/uT, END_B6_ENCAPS_NEXT) the default is 32, and together with `--csid-len` (16 by default) it must form F3216 (32/16), F4816 (48/16) or F3232 (32/32). For the REPLACE-C-SID family (END_REPLACE / END_X_REPLACE / END_T_REPLACE / END_B6_ENCAPS_REPLACE) it is required and takes any non-zero byte-aligned length, with the block and C-SID lengths adding up to at most 120 bits (`--csid-len` is 32 by default, or 16). With `--locator-ref`, both lengths come from the locator, and an explicit value that contradicts it is rejected.

## Binding SIDs in a compressed list (uB6)

Use uB6 to steer a packet through a bound SR Policy and then resume the original list (RFC 9800 Sections 4.1.4–5 and 4.2.4–5). The node advances the inner DA and spends one inner hop before encapsulating. A local inner DA stays inside the packet. If the first SID of the bound policy is local, that SID runs immediately.

```bash
vinbero sid create --action END_B6_ENCAPS_NEXT --trigger-prefix fd00:aaaa:b002:d006::/64 \
  --src-addr fc00:2::1 --segments fc00:3::1,fc00:4::1 --headend-mode H_ENCAPS_RED
vinbero sid create --action END_B6_ENCAPS_REPLACE --trigger-prefix fd00:aaaa:b002:d007::/64 \
  --usid-block-len 32 --csid-len 32 --src-addr fc00:2::1 --segments fc00:4::1
```

- `END_B6_ENCAPS_NEXT` (105) consumes the node and function just like uA. Use /64 for F3216, /80 for F4816 or /96 for F3232. In the first example, `fd00:aaaa:b002:d006:b003:d004::` becomes `fd00:aaaa:b003:d004::` even without an SRH or with Segments Left zero. An all-zero Argument falls back to classic End.B6.Encaps. Without another segment, the packet goes to the kernel unchanged. Without an SRH, a tunnel payload (IPv4, IPv6 or Ethernet) the kernel would forward is dropped as `DECAP_PROTO_DROP` instead, as at classic End.
- `END_B6_ENCAPS_REPLACE` (106) uses a prefix of block length plus C-SID length. The index selects the next C-SID in the SRH. At a terminator followed by a full SID, the full SID becomes the inner DA. With no SRH or at the end of the list, the packet goes to the kernel unchanged. Without an SRH, a tunnel payload the kernel would forward is dropped as `DECAP_PROTO_DROP` instead.

Both actions use the End.B6.Encaps policy fields. Supply an IPv6 source and 1 to 10 segments. The default mode is `H_ENCAPS`. With `H_ENCAPS_RED`, a one-segment policy has no outer SRH. Omit `--flavor`, `--nexthop`, `--oif` and `--vrf-name`.

Slot 11 counts classic and compressed invocations together. The high bit of the stored flavor marks a compressed binding for dispatch and locator reservations. The 256-byte aux holds the policy in bytes 0–207 and the kind, block length and C-SID length in bytes 208–210. Lengths here are in bytes. Old entries have kind zero and keep classic behavior.

Before downgrading to a version without uB6 support, delete all `END_B6_ENCAPS_NEXT` and `END_B6_ENCAPS_REPLACE` SIDs while the current daemon is still running.
With `pin_maps` enabled, the older program treats any remaining entries as classic End.B6.Encaps.
It can advance to the next segment in the SRH and silently skip C-SIDs left in the current container.

## REPLACE-C-SID (End / End.X / End.T)

The REPLACE-CSID flavor of RFC 9800 Sec.4.2 is implemented as `SRV6_LOCAL_ACTION_END_REPLACE` (29) and `END_X_REPLACE` (30). Where NEXT-C-SID shifts within the DA, REPLACE puts packed containers in the SRH segment list, and the low bits of the DA's Argument (2 bits for LNFL=32, 3 bits for 16) carry the index within the container. While walking a container, and also when crossing into the next one, the endpoint rewrites only the C-SID part of the DA (bits [LBL..LBL+LNFL-1]); crossing only resets the index to K-1. It loads the whole next 128-bit SID when a container ends early with a zero C-SID (R06-R10), and then the next entry in the segment list is a full SID, not a packed container (R01-R21 in the RFC). It does the same when, crossing into the next entry, it finds that entry all zero with another entry behind it. That all-zero container is the terminator the headend packer appends where a full restart would exceed the old entry count or the run has only one SID (see Headend side below); it is a Vinbero extension, and a REPLACE-CSID endpoint of another implementation does not read it.

- The SID structure is variable. The locator block may be any byte-aligned length. The C-SID length is 32 bits (required by the RFC) or 16 bits (optional), implemented as two compile-time constant variants and selected by `csid_len_bytes` in the aux. The block length is in the aux as well (`block_len_bytes`), and block + C-SID is at most 120 bits, to keep byte 15, the index, outside the prefix
- The trigger prefix is block + C-SID. C-SID 0 is the reserved value for a container end, so it is rejected at registration
- The terminal condition (S02) is "SL==0 and (Index==0 or SegList[0][Index-1]==0)", and SL==0 alone does not end processing. The last C-SID of the list may be any behavior. Because the DA's argument bits vary, that SID is registered and matched with a block + C-SID prefix rather than a /128
- The flavor is taken from entry.Flavor as is. PSP has the two insertion points of RFC 9800 Sec.4.2.8 (a plain SL==0 after R09, and the compound condition of R20.1 after R20), and USP/USD call the existing SL=0 handlers at the S02 terminal. A bare SID without an SRH (reduced encap) is also decapsulated with USD: End(REP) forwards the inner packet through the FIB, and End.X(REP) forwards it to the adjacency as uA does
- Forwarding uses `usid_forward`, as uN does. End(REP) uses the FIB for the replaced DA (NO_NEIGH goes to the kernel), and End.X(REP) uses the aux nexthop (as with uA, NO_NEIGH goes to tc and other failures are dropped; a link-local nexthop, which names its interface, goes to tc with every packet, see [Forwarding to an adjacency](forwarding_model.md#forwarding-to-an-adjacency))
- USD for the End.X family (End.X / uA / End.X(REP)) forwards to adjacency J whether or not there is an SRH (RFC 8986 Sec.4.16.3). `endpoint_handle_usd_nexthop` handles the SRH case and `nosrh_decap_and_adj` the case without one, and both look up the adjacency while the outer packet is still there. If the neighbour is unresolved, the packet is decapsulated and then handed to tc; if the lookup fails for another reason, such as no route, the packet is dropped without decap. The Hop Limit / TTL of the exposed inner packet is decremented by 1 here, before the redirect, because the redirect does not go through the kernel forwarding path. The FIB-based decap paths (End.DT4 and so on) decrement it too when they redirect the inner packet or hand it to tc ([forwarding_model.md](forwarding_model.md#forwarding-after-decap))
- REPLACE has nothing like uN's in-loop consumption of consecutive C-SIDs of the same node. Instead, when the replaced DA matches a local SID of this node, End(REP) and End.T(REP) re-dispatch the packet by tail call to that entry's slot (`endpoint_local_redispatch`). A held SID drops the packet, and a packet without an SRH that the SID's action cannot take goes to the kernel (XDP_PASS). End.X(REP) forwards to the adjacency, so it does not re-dispatch
- End.T(REP) is the virtual API action `END_T_REPLACE` (104). The VRF binding covers this entry's own advance and the lookup at USD decap. It is not carried over when the advance lands on another local SID of this node and the packet is re-dispatched; the behavior of the entry it lands on is decided by that entry's own registration (to keep going through the VRF, register the next C-SID as END_T_REPLACE as well). This is the same intended design as uT's in-loop re-dispatch: an attacker can hit that local SID directly at /128, so it is no way around the VRF. As with uT, the VRF binding is in practice a bpf_fib_lookup with the VRF device as the ifindex, and `BPF_FIB_LOOKUP_DIRECT` makes it look up only that VRF's table without following ip rules ([vrf.md](vrf.md#ip-rule-and-the-cost-of-fib-lookups)). It uses the same property approach as uT and LBS: it is stored as END_REPLACE with the VRF ifindex aliased into the first 4 bytes of the aux, and takes no new tail-call slot. The data plane only replaces the FIB context at the two forwarding points of End(REP) and at USD decap with `aux_vrf_or_ingress_ifindex`. A plain End(REP) has a zero first word, so it falls back to the ingress; the first 16 bytes of End.X(REP) are a real nexthop, so End.X(REP) is not subject to this aliasing. vrf_name is required and is checked to be an existing VRF device, and List maps an END_REPLACE entry whose first word is non-zero back to END_T_REPLACE with the VRF name. `examples/end-t-replace/` proves the VRF lookup structurally with a blackhole in the main table

REPLACE still drops malformed packets at R03/R14 silently and limits the segment list to `MAX_SEGMENTS`.

Two lessons from the verifier are built into the helpers. When clang rewrites a range check into subtract-and-mask form, the original register is not narrowed, so the block length is masked right before use and then compared. And a packet pointer at a variable offset does not inherit a data_end check made at a fixed offset, so the derived pointer itself is compared with data_end.

## End.LBS / End.XLBS (Locator-Block Swap)

The Locator-Block Swap of RFC 9800 Sec.7 is implemented for both the NEXT-C-SID (Sec.7.1.1 / 7.2.1) and the REPLACE-CSID (Sec.7.1.2 / 7.2.2) flavors. At a routing domain boundary, this behavior moves the remaining C-SID list onto the target block B2/m.

- No new tail call slot is used. The target block is a local property added to the aux usid variant (`target_block[16]` plus its length in bytes). When it is non-zero, the advance of uN / uA / End(REP) / End.X(REP) builds the new DA on the target block instead of in place. The 4 API actions (`END_LBS` / `END_XLBS` / `END_LBS_REPLACE` / `END_XLBS_REPLACE`, with enum values in the 100s to stay clear of the plugin action range) are mapped to their base actions at registration, and List maps them back from the aux
- The NEXT family replaces N05-N06. With A = B2, it copies the DA's Argument into bits [m..m+AL-1] of A and makes the result the DA. A terminal (zero Argument) is left unchanged, and after a swap the DA does not match the same entry again, so a local SID on the new block is picked up by the existing re-dispatch
- The REPLACE family replaces R20. With A = B2, it writes the C-SID into [m..m+LNFL-1] and the index into the low bits, and does not carry the old Argument over. The DA is built on the stack and written with one 16-byte copy at a fixed offset, so there is no packet write at a variable offset
- m is byte-aligned. Registration checks that m <= the block+node(+function) width of the base SID for NEXT, and that m + LNFL/8 <= 15, which leaves room for the index byte, for REPLACE. It also checks that the target's bits after m are zero

## Headend side

H.Encaps.Red emits an encap without an SRH when there is a single segment, so passing a pre-packed container as the segment list produces a uSID packet as it is.

An SR Policy's transport list is packed into C-SID containers (`pkg/headend/csid_pack.go`, after RFC 9800 Sec.6.2) when its segments carry segment metadata: an endpoint behavior and a SID structure, given with `--segment-meta` or received in the SRv6 Endpoint Behavior and SID Structure of a BGP Type B segment. A segment starts or joins a run by its behavior: a NEXT-CSID or REPLACE-CSID codepoint, or behavior 0 with a NEXT-C-SID structure. The shape of the structure alone is not enough, because a classic End SID with a 32/16/16 structure looks like a uSID but does not shift. uN nodes listed with a classic behavior such as `0x0001` are therefore sent uncompressed, except that the first one right after a NEXT run is folded into it as the table says; give them a NEXT-CSID codepoint (or behavior 0 with AL 0), or a list longer than the segment limit is refused. A classic SID is packed only at the end of a run, as the table says.

| Segment | Packed as |
|---|---|
| NEXT-CSID codepoint, F3216 / F4816 / F3232 layout, AL 0 or 128-LBL-LNL-FL | uSIDs; consecutive ones with the same block and node length share containers, up to and including an End.LBS or End.XLBS |
| Behavior 0 (unset), F3216 / F4816 / F3232 layout, AL 0 | the same |
| NEXT-C-SID segment that cannot be split (a zero node or function, bits beyond the function such as a container packed already) | as it is |
| A classic SID following a NEXT run in the same block, with a known structure and room for its node, function and argument | Copy all three into the remaining space (RFC 9800 §6.2 S10–S15). A shift restores the exact address, including any argument. The next segment starts a new entry. |
| REPLACE-CSID codepoint | the first SID in full, the following ones with the same block and C-SID length into packed containers from position K-1 down, up to and including an End.LBS or End.XLBS; a structure the endpoint cannot use (block not byte-aligned, LNL+FL not 16 or 32, LBL+LNL+FL over 120, index bits set) refuses the list |
| Segment right after a REPLACE run whose behavior ignores the argument (End, End.X, End.T and their PSP / USP / USD flavors, End.B6.Encaps(.Red), End.DX6 / DX4 / DT6 / DT4 / DT46 / DX2 / DX2V / DT2U), with the first SID's block and structure, a structure valid for compression (Sec.6.1, so AL = 128-LBL-LNL-FL for both) and a zero argument, unless the run ended at an End.LBS or End.XLBS | the last C-SID of the run (Sec.4.2) |
| Anything else (no metadata, a classic behavior, another layout) | as it is |

After an upgrade, a NEXT container may include a SID with a different node length or a nonzero argument.
Bits beyond the advertised structure must be zero, and the suffix after the block must contain at least one set bit for the preceding endpoint to shift.
End.LBS and End.XLBS close the container.
For compatibility, the packer can still omit an all-zero argument for a behavior listed in the REPLACE tail row when the node length matches, the node is nonzero and the byte-aligned node and function fit.
If the final entry at SRH index 0 represents several segments, a PSP endpoint immediately before that container pops the SRH when it loads the container ([RFC 9800 §6.3, rule 2](https://www.rfc-editor.org/rfc/rfc9800.html#section-6.3)).
The remaining NEXT shifts can proceed without the SRH.

For a VPN route with one service SID, the headend checks each packet for room in the SR Policy's last container.
For example, appending the F3216 service SID `fd00:1:3:4::` to two uN hops packed as `fd00:1:1:2::` gives the destination `fd00:1:1:2:3:4::`.
The whole path fits in one container, so H.Encaps.Red omits the SRH.
H.Encaps keeps it.
With several containers, the PSP rule above also applies to a final NEXT container that includes the service SID.

The block length, block bytes and C-SID width must match, and the free area in the copied container must be all zero.
NEXT appends the advertised node, function and argument together if they fit in a whole number of slots and all bits beyond them are zero.
REPLACE checks the block against the full SID at the start of the run and puts the node and function in the next free slot, position K-1 for a trailing `::`.
This requires an End.DT4, End.DT6 or End.DT46 that accepts the index, advertises the entire remaining space as AL and has a zero argument.
Otherwise the service SID follows as a full 128-bit entry.

A REPLACE sequence of 1+mK SIDs ends at index 0.
To follow it with a full SID, the packer can restart the sequence at the penultimate SID and put the last C-SID at K-1 in a fresh container.
For K=4 and five SIDs A through E, the result in forwarding order is A, [0,0,C,B], D, [0,0,0,E].
On reading a zero slot, the endpoint loads the next entry as a full address ([RFC 9800 §4.2.1, R06–R10](https://www.rfc-editor.org/rfc/rfc9800.html#section-4.2.1)).
That is why D has to appear in full.

The restart costs one more entry than the older encoding.
Vinbero uses it when a newly packed NEXT tail saves that entry in the same list and the original and restart SIDs both have zero arguments.
Otherwise, including for just one REPLACE SID, Vinbero still sends the all-zero terminator (`::`) and continues to accept it from older headends.
Only Vinbero interprets that extension as a request to load the next full address.
For interoperability, end a run that would require it with a compatible plain SID as described in the table, or choose a different run length.

A SID packed as the last C-SID of a REPLACE run arrives with the container index in the low bits of its argument (0 only when it sits at position 0). Its node must therefore install it for its locator and function (prefix length LBL+LNL+FL), as RFC 9800 Sec.5.3 recommends; an entry at /128 matches only at position 0. Metadata with AL = 128-LBL-LNL-FL states that the SID takes an argument, so give it only to a SID installed that way. Vinbero installs a classic SID made with `--locator-ref` or a /128 `--trigger-prefix` at /128 and advertises its classic service SIDs with AL 0, and a segment whose metadata states AL 0 is never packed as the last C-SID of a REPLACE run; such a SID stays a full entry, reached as before.

## BGP integration

On the advertising side of L3VPN, the SID Structure Sub-Sub-TLV of RFC 9252 is attached to VPNv4 / VPNv6 routes. The structure comes from the locator that allocated the SID, so routes from an F3216 uSID locator carry 32/16/16/0. Auto-advertise (`pkg/bgp/export`) takes the structure from the binding's default locator, and the operator-explicit `BgpAdvertiseVpn` gets it by finding the locator that contains the SID. Routes without a structure go out without the Sub-Sub-TLV as before, so wire compatibility is kept.

For a `replace_csid` locator, auto-advertise installs End.DT4, End.DT6, End.DT46, End.DT2U and End.DT2M at the prefix that ends after the function. The SID Structure carries the remaining bits as the argument, even when the locator configuration leaves `argument_len` at 0. For example, a 48/16/16 locator gives a /80 entry and a 48/16/16/48 advertisement. A packet with a nonzero container index in the low bits matches the same entry. A longer operator or plugin entry still wins by longest match. If the new entry covers a container index, `vinberod` logs one warning naming the service SID and its VRF or bridge domain because a peer using compression can reach the new entry with that index. New allocations skip functions containing another owner's SID.

RFC 9800 [Section 4.2.7](https://www.rfc-editor.org/rfc/rfc9800.html#section-4.2.7) specifies a separate use of the argument for End.DT2M. Vinbero uses Local Bias for split horizon. Advertising the argument length does not implement Arg.FE2 filtering.

The receiving side decodes the peer's SID Structure into the route, and the applier installs uSID-shaped routes as H.Encaps.Red (the `reduced` argument of `buildHeadendEntryFrom`). A route is uSID-shaped when `SIDStructure.Classification` returns `SIDClassNextCSID`, which requires four conditions: the endpoint behavior is not a REPLACE-C-SID codepoint, there is no Argument, the function length is 0 or equal to the node length, and the block and node lengths are 32/16, 48/16 or 32/32. The flag is part of the ECMP member fingerprint too, so a change of flavor makes the group reconcile.

The check does not exclude transposition. FRR transposes the function uSID into the VPN label even with `format usid-f3216`, so transposition cannot serve as a mark of uSID. The decoder folds the label back before the applier runs, so the installed SID is always the full micro-SID. With this relaxation, classic transposed 32/16/16/0 routes (FRR's classic locators have the same shape) also become H.Encaps.Red. RFC 8986, however, allows omitting the SRH for a single segment whatever the SID's origin, and the interop lab has confirmed that FRR's End.DT4 decapsulates an encap without an SRH.

Interop with a third-party implementation is verified in `examples/interop-clab/scenarios/usid-l3vpn-2site/`. An FRR 10.2.1 usid-f3216 locator and a Vinbero uSID locator peer over iBGP, and the scenario checks label folding, the installation of H.Encaps.Red, ping in both directions, and, with tcpdump, that the wire carries no SRH in the Vinbero → FRR direction.

[usid-te-3node](../../../examples/interop-clab/scenarios/usid-te-3node/README.md) adds a Linux uN as an SR Policy waypoint.
It checks the IPv6 destination and packet length on both sides of the uN when the headend folds the service SID and when it carries the SID in an SRH.

## C-SID packet counters

With `settings.enable_stats: true`, run `vinbero stats show`. Each counter counts a packet at most once, even across tail calls or if forwarding later fails.

To estimate shifts, check the uN, uT, uA and REPLACE slots in `vinbero stats slot show`, keeping in mind that each invocation can perform zero or more shifts.

| Counter | When it increases |
|---|---|
| `CSID_END` | The NEXT argument was zero. The endpoint applied the base behavior, including upper-layer processing without an SRH. A zero REPLACE index can advance to another container and does not count. |
| `CSID_FOLD` | The L3 headend packed the service SID into the last transport container of the SR Policy. |
| `CSID_FOLD_FALLBACK` | The service SID passed the initial checks, but the headend could not verify the policy version or the copied container. It appended the service SID as a separate segment. |
| `HOP_LIMIT_PASS` | XDP passed an expired packet to Linux after a NEXT shift or REPLACE advance. |

A missing policy, incompatible blocks or too little room detected in the initial check raise neither fold counter. The byte count uses the frame length at the first occurrence of each event, before encapsulation for the two fold counters.

## Operational constraints

- Dedicate trigger prefixes to uSID. The /48 of uN and the /64 of uA are wildcards, so every address within the prefix except the SID itself is treated as a container, and is shifted and forwarded whatever its upper-layer protocol. If you number the node's loopback out of the locator, a common setup in classic SRv6, BGP and SSH traffic to that address gets rewritten in the data path and never arrives
- Configure the uN / uA / uT SIDs themselves as local addresses of the node
- uA's nexthop must be reachable by a route from the ingress interface. Packets are dropped when the nexthop has no route, is the node's own address, and so on. The neighbour does not need to be resolved in advance
- Only a single flavor value is supported. Specifying several flavors at once, such as PSP with USP, is not supported, as in the existing classic implementation
- NEXT-C-SID processing across IPv6 extension headers is not supported. The dispatcher recognizes only an SRH directly after the IPv6 header, so a packet with Hop-by-Hop or Destination Options in between takes the no-SRH path. uN / uA / uT shift and forward it as a container and do not process the Hop-by-Hop options. RFC 9800 asks for NEXT-C-SID processing after the SRH, Hop-by-Hop and Destination Options have been walked as well, so this is a deviation from the specification
- The shift path does not validate the SRH, so it relays packets with a broken routing header unchanged. The RFC 9800 pseudocode does not look at the SRH when the Argument is non-zero, so this matches the specification. Before this change, the kernel took such packets and dropped them
- For upper-layer checksums, RFC 9800 Sec.6.5 says to use the final destination as the DA of the pseudo-header. Packets from a sender that ignores this and computes the checksum with the address of an intermediate container fail the check at the final destination. This applies to ICMPv6 as well as to TCP and UDP. uSID in real deployments is encap traffic through H.Encaps, so this does not cause problems

## Verification

The data plane unit tests are `pkg/bpf/xdp_b6_csid_test.go` (uB6), `pkg/bpf/xdp_usid_test.go` (NEXT-C-SID), `pkg/bpf/xdp_replace_test.go` (REPLACE-C-SID) and `pkg/bpf/xdp_lbs_test.go` (End.LBS / End.XLBS). In a bare `BPF_PROG_TEST_RUN` environment the FIB lookup returns no forwarding target, so the return value alone cannot distinguish a correct shift from a drop by a guard. The tests therefore assert the DA and hop limit of the output packet directly. Only the test that actually observes decap with adjacency forwarding creates a veth pair and a permanent neighbour entry so that the lookup succeeds, and it asserts the redirect and the destination MAC as well. For the handoff to tc when the adjacency's neighbour is unresolved, `pkg/bpf/adjacency_handoff_test.go` checks the metadata, and `pkg/bpf/adjacency_handoff_kernel_test.go` checks that packets sent through veth and a netns arrive.

There are 7 E2E netns examples. end-un / end-ua / end-udt4 run in 2 phases with Linux kernel seg6local as the oracle. end-ut, end-un-usd, end-replace and end-lbs verify on the Vinbero side alone, because the kernel has no matching native implementation (uT: the next-csid flavor exists only for End / End.X. USD: seg6local End rejects `flavors usd`. REPLACE-CSID: seg6local does not implement it).

| example | Target | Linux side setup | Kernel requirement |
|---|---|---|---|
| `examples/end-un/` | uN | `action End flavors next-csid lblen 32 nflen 16` | 6.1 or later |
| `examples/end-ua/` | uA | `action End.X flavors next-csid lblen 32 nflen 32` | 6.6 or later |
| `examples/end-udt4/` | terminal uDT4 | `action End.DT4 vrftable 100` (/128) + next-csid uN | 6.1 or later |
| `examples/end-ut/` | uT | No oracle (a blackhole in the main table proves the VRF lookup) | VRF support |
| `examples/end-un-usd/` | uN + USD | No oracle (arrival itself proves the decap) | - |
| `examples/end-replace/` | End(REP) | No oracle (a walk of 4 hops back and forth between 2 Vinbero nodes) | - |
| `examples/end-lbs/` | End.LBS | No oracle (blackholing block A proves the swap structurally) | - |

In Linux seg6local, the width one execution consumes is `nflen`. `lblen` is the length of the locator block that stays in place without shifting, and the SID's prefix length is `lblen + nflen`. uA consumes the node and the function together, so `nflen 32`, which gives a /64 prefix, is correct; `nflen 16` would be the uN form, which leaves the function CSID in the DA.

In end-ua, router2 has no route to the terminal SID, so if uA ignored the configured nexthop and looked up the shifted DA in the FIB, the packet could not be forwarded. Connectivity in phase 2 is itself the check of adjacency forwarding. Phase 2 of end-un flushes the neighbour table before sending traffic, so it fails if the implementation goes back to dropping NO_NEIGH.

## Not supported

- uSID service SIDs for EVPN are handled (`pkg/bgp/export/evpn.go` attaches the SID Structure, and `pkg/bgp/apply/evpn.go` installs NEXT-C-SID-shaped routes as H.Encaps.L2.Red). However, `remoteSrcOf` in `pkg/bgp/gobgp/decode.go` assumes that the remote PE's encap source equals the SID's locator base (the locator length from the SID Structure, or /48 without one)
- End.BM is the binding SID of SR-MPLS, and Vinbero has no MPLS data plane at all, so it is out of scope (classic End.BM is not implemented either)
- NEXT-C-SID does not support SID structures other than F3216, F4816 and F3232. The shift offsets are compile-time constants for each structure, so adding another structure needs new constants in `src/endpoint/srv6_endpoint_usid.h` as well as an entry in the list in `pkg/locator/csid_format.go` (REPLACE-C-SID already supports a variable block and 32/16-bit C-SIDs)
- A REPLACE sequence that still needs the Vinbero terminator described above requires a Vinbero endpoint at the boundary.
- Only a single flavor value is supported, and combinations such as PSP+USP are not supported, as in classic
- For USP, both the End.X family and the classic implementation hand the packet to the kernel after popping the SRH and leave the next header to it (RFC 8986 Sec.4.16.2 S03.4). The DA is still this node's SID, so XDP does not look up the FIB. The kernel processes the next header when the SID is configured as an address of the node. If it is not, the kernel forwards the packet along its route or drops it
- USD at a termination without an SRH decapsulates only when nexthdr is IPIP / IPv6 directly. Packets with Hop-by-Hop or Destination Options in between fall through to local delivery to the kernel, following the dispatcher-wide policy of not supporting extension headers. The DA is this node's SID, so nothing leaks
