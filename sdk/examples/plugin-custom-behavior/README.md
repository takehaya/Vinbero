# plugin-custom-behavior

The data-plane half of the custom-behavior example. Its control-plane half
is [`../cplane-custom-behavior`](../cplane-custom-behavior), and neither is
much use without the other.

Together they are one operator-defined SRv6 endpoint behavior, end to end:

1. the control-plane plugin claims an endpoint behavior codepoint from
   IANA Private Use (0x8001), so routes carrying it are withheld from
   vinbero's own appliers;
2. it asks the daemon for a local SID from a locator, pointing at the
   eBPF slot this program occupies;
3. it advertises that SID over BGP with the codepoint in the SID TLV;
4. the far end's control-plane plugin reads the codepoint, understands
   what it means, and installs the forwarding state that steers traffic
   into the SID;
5. packets arriving for the SID land here.

## What it does

The plugin counts each packet addressed to its SID.
With `next_csid_format` set, the control-plane half requests NEXT and writes the format code to `plugin_raw[0]`: 1 for F3216, 2 for F4816, and 3 for F3232.
When the argument is nonzero, the plugin consumes the node and function and returns `XDP_PASS` for Linux to forward the shifted packet.
The next destination needs a kernel route, even if it is local.

With a zero argument or no format, the plugin hands the packet to End.DT4 for decapsulation.
The control-plane half must request `decap_vrf` when allocating the local SID, using a VRF in its granted scope.
The host records the VRF in a grant referenced by the SID's aux, and End.DT4 reads that grant from the shared tail-call context.
Without the grant, End.DT4 drops the packet instead of falling back to the ingress interface's table.

## Build and register

```sh
make
vinbero plugin register --type endpoint --index 32 \
    --prog plugin.o --program plugin_custom_behavior
```

The index has to be one of the endpoint plugin slots (32-63), and it has to
be the same one the control-plane half names in its config, because that is
what the SID it allocates will dispatch to.

## Where it is exercised

`examples/interop-clab/scenarios/cplane-plugin-2site` runs both halves
against a second vinbero, and pings a customer address through the SID the
control-plane plugin allocated.
