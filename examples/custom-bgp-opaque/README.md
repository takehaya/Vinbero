# Bidirectional Custom BGP Opaque-Family and Parameterized SID Example

Two Vinbero PEs (`PE1` and `PE2`) exchange a custom MP-BGP `(AFI=1, SAFI=220)` opaque family (`slice_session`) using the same WASM control-plane plugin ([cplane-opaque-session](../../sdk/examples/cplane-opaque-session)) and validate the negotiated 32-bit SRv6 SID argument (`LOC:FUNC:ARG::`) in XDP ([plugin-opaque-session](../../sdk/examples/plugin-opaque-session)) before decapsulating into `vrf-cust`.

```text
host1 (10.1.0.10) --- PE1 ===(MP-BGP AFI=1, SAFI=220)=== PE2 --- host2 (10.2.0.10)
                     WASM + XDP slot 32                 WASM + XDP slot 32
                     LOC1:FUNC:ARG::                    LOC2:FUNC:ARG::
```

## What it demonstrates

1. Bidirectional cooperative negotiation over a custom BGP family (L4 + L1): each PE advertises its local prefix, supported policy version range `[min_ver, max_ver]`, and 32-bit `session_arg` in a fixed 12-byte opaque NLRI with a 5-byte prefix primary key. Both peers independently compute `agreed_ver = min(local.max_ver, peer.max_ver)` in one BGP exchange with zero oscillation.
2. Data-plane enforcement: each PE embeds the peer's `session_arg` into the peer's parameterized `/64` SID via `cplane.WithSIDArgument` and programs its own Local SID `AuxRaw` with `agreed_ver` and the `session_arg` of each of its local sessions. The XDP endpoint plugin checks the outer IPv6 destination argument before tail-calling `End.DT4`.
3. Live renegotiation and fail-closed mismatch: updating `session_arg` live updates the remote headend and local XDP `AuxRaw`; advertising an incompatible version range withdraws headends on both sides and blocks traffic until restored.

## Configuration notes

- A headend-only registration needs no local SID. To originate sessions, grant both `local_sid` and `advertise` and set `locator` and `slot`. The controller warns about invalid IPv4 prefixes and skips them if other sessions or receive prefixes can still run.
- A PE installs a headend entry only for a peer session inside `receive_prefixes`, configured in `pe1.json` and `pe2.json`. They default to the IPv4 prefixes granted with `--headend-prefix`, and a configured prefix is clipped to those grants with a warning in the log: the host refuses a whole headend set when one entry falls outside the grants, so one peer session outside them would otherwise stop every headend update.
- One parameterized SID serves every local session, so the sessions may carry different `session_arg` values: the endpoint accepts each of them, and `prev_session_arg` too while a peer still uses it. `AuxRaw` holds at most 63 distinct arguments; the controller logs a warning that names the first eight left out and counts the rest.
- A declaration the host refuses (the local SID with its `AuxRaw`, the advertisements, and without `input_context` the headend set) is declared again at every tick until the host applies it, so register the plugin with `--tick-ms`, as `test.sh` does. With `input_context`, when the host refuses a whole GROUPS (`ApplyGroups`) commit (it took nothing), it replays the input, up to five times in a row. A group it accepted but could not apply is kept and retried by the host. The headend set and the advertisements are not declared again at a tick when the host refuses to open them, which it does when the registration does not grant their capability, and for the advertisements when the daemon cannot originate routes. With `input_context`, the host refuses to open every declaration while an input is incomplete; a refused local SID is still declared again at every tick until the recovery replay, whose end declares the local SID and the advertisements again.
- The endpoint checks bits 64 through 95 of the IPv6 destination against the arguments in `AuxRaw`. With `LOC1` (32/16/16), the peer writes `session_arg` at exactly that position. On a different layout the controller computes the destination for each session and omits only sessions whose word the endpoint rejects. For example, a zero argument on a /56 SID still gives a zero word and passes if `AuxRaw` contains zero.
- The controller checks reception and advertisement separately at registration. If one direction cannot run, the controller warns once and keeps the other running. It refuses the configuration if these checks rule out every configured direction.
  - For reception, set `headend_vrf` to the global VRF or a granted VRF. A supplied `headend_src` must be a global unicast IPv6 address. An input policy requires both `headend_src` and an `input_context` named by the policy. Omit `input_context` without a policy.
  - To advertise local sessions, supply an IP address for `next_hop` and claim any nonzero `behavior` with `--behavior`.
- The controller warns about local sessions that share a prefix and submits them all to the host. In this example, `key_bytes: 5` covers just the IPv4 prefix and its length, so the host sees one route and rejects the duplicate advertisement set. A family whose key includes `session_arg` can distinguish sessions with different arguments.
- The controller warns about unknown keys such as `headend_vfr` and ignores them.

## Build and run

```sh
make build cplane-opaque-session
make -C sdk/examples/plugin-opaque-session BPF_CLANG=clang-18
cd examples/custom-bgp-opaque
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

The XDP plugin and the controller share the layout of the aux payload (`struct plugin_opaque_session_aux` in `sdk/examples/plugin-opaque-session/plugin.c`, `EncodeAux` in `sdk/examples/cplane-opaque-session/controller.go`), and both carry schema version 2. A change to one needs the other built again with the same version: the endpoint accepts only that version.
