# Graceful restart

*(日本語: [README.ja.md](./README.ja.md))*

Restarts `vinberod` while traffic flows through it, with
`settings.graceful_restart` on, and counts what is lost. Two PE namespaces
run `vinberod` with an iBGP VPNv4 session between their loopbacks and
auto-advertise on; a pod namespace on each is wired into `tenant-a` with the
`vinbero` CNI plugin, using the reference `host-local` plugin for IPAM. Both
PEs pin their maps and links on a bpffs that the test mounts under `/run`.

While pod1 (on PE1) pings pod2 (on PE2) every 2 ms, the test restarts PE2's
vinberod three times with SIGTERM and three times with SIGKILL, and checks
after each restart that:

- no ping was lost
- the new daemon took over both of its devices (`eth1` and pod2's veth)
  instead of attaching them anew
- it swept the forwarding state it kept within 10 s of starting, once PE1's
  End-of-RIB arrived
- PE1 still encapsulates to the same End.DT4 SID of PE2, which the new
  exporter took back

It prints one `RESULT` line per restart, with the pings sent and lost and
the time from the daemon's start to its sweep. Last, both PEs start without
graceful restart (which detaches the links left pinned) and PE2 is
restarted once more with SIGTERM: the probe must lose pings then, which
shows it can see an outage.

`GRST_TERM_RESTARTS` and `GRST_KILL_RESTARTS` change the number of graceful
restarts, defaulting to 3 each. `GRST_UPGRADE_FROM=/path/to/older/vinberod`
runs the same test as an upgrade: both PEs start on the older build and every
restart of PE2 starts this one. Maps the older build pinned without
`BPF_F_RDONLY_PROG` are recreated with it at the first restart, which must
lose no ping and log
`recreated maps an earlier build pinned with BPF_F_RDONLY_PROG`.

The test looks for `host-local` in `$CNI_PLUGIN_DIR`, `/opt/cni/bin`, and
`/usr/lib/cni`. On Debian and Ubuntu, install it with
`apt install containernetworking-plugins`.

```bash
make build
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

See [docs/design/en/persistence.md](../../docs/design/en/persistence.md#graceful-restart)
and [docs/design/en/srv6_bgp.md](../../docs/design/en/srv6_bgp.md#graceful-restart)
for the design.
