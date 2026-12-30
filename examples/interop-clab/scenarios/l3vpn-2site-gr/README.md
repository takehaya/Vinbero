# l3vpn-2site-gr (graceful restart interop, Vinbero ⇄ FRR)

*(日本語: [README.ja.md](./README.ja.md))*

The [l3vpn-2site-auto](../l3vpn-2site-auto/) lab with
`settings.graceful_restart` enabled on the Vinbero PE, `pe-tokyo`. The topology,
addressing, and FRR PE (`pe-osaka`) are the same.

`test.sh` runs `l3vpn-2site-auto`'s checks, then restarts `pe-tokyo`'s `vinberod`
three times with SIGTERM and three times with SIGKILL while `ce-tokyo` pings
`ce-osaka` every 2 ms using `iputils` `ping` fetched with `apk` at boot. After each
restart it checks that:

- while vinberod is down, FRR keeps pe-tokyo's route and marks it stale (a
  peer that is not a graceful restart helper removes it);
- no ping was lost, excluding the last 25 requests (50 ms) that may still be
  in flight when the probe is stopped (the `RESULT` line also gives the
  longest gap between replies and the seconds from the new daemon's start to
  its sweep of the state the earlier run left);
- the new vinberod swept that state on FRR's End-of-RIB (a sweep because
  `restart_time_sec` (60) ran out fails the check);
- FRR holds pe-tokyo's route again and no longer marks it stale;
- the ping was still answered after the sweep: it runs until FRR's route is
  fresh again, so it covers the whole restart.

Graceful restart keeps both directions forwarding while vinberod is down.
FRR is the helper: it keeps pe-tokyo's routes, stale, for the Restart Time
pe-tokyo advertised. pe-tokyo keeps its XDP and TC programs attached with
their maps (pinned links), keeps FRR's route, and takes back its End.DT4
SID when it starts again.

## What differs from l3vpn-2site-auto

- `vinbero/vinbero.yml`: sets `settings.pin_maps` and `settings.graceful_restart`.
  The VRF (`vrfs.entries`, with `eth2` as its access circuit) and the
  `vrf_bindings` entry are defined in the config instead of `vbctl` calls in
  `start.sh`, so they are in place at every start before BGP.
- `vinbero/vinberod.sh`: starts `vinberod` and restarts it with a given
  signal; `start.sh` and `test.sh` call it.
- `clab.yml`: installs `iputils` on `ce-tokyo`.
