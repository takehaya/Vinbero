# Troubleshooting plugin registration

<nav class="lab-nav" aria-label="Plugin tutorials">

[Choose](plugin_walk.md) [Try it](plugin_start.md) [C / XDP](plugin_xdp_lab.md) [Go / WASM](plugin_wasm_lab.md) [Combine](plugin_pair.md) **Diagnose** [Status](plugin_status.md)

</nav>

`plugin register` installs an XDP program in a numbered **slot**.
`plugin cplane register` registers a control-plane plugin by name.
The CLI reads files passed to `--prog`, `--wasm` or `--config` on the machine running the command. `vinberod` checks the registration. Native implementations are linked into the daemon.

Run these commands from the root of the repository where you [built the CLI](getting_started.md).
These checks leave registrations unchanged. `make build` does not build the example plugins.
Build the counter ELF with `make -C sdk/examples/plugin-counter BPF_CLANG=clang-18`. Prepare the Anycast WASM file and config with the first two commands in the [Anycast example](../../../sdk/examples/cplane-anycast/README.md).

## The CLI cannot find the XDP object or function

In the [packet counter example](../../../sdk/examples/plugin-counter/README.md), `--prog` names the compiled object and `--program` names the function passed to `VINBERO_PLUGIN` in the [C source](../../../sdk/examples/plugin-counter/plugin.c).
The following check runs without contacting the daemon.

```bash
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-counter/plugin.o --program plugin_counter
```

| Message fragment | What to check next |
|---|---|
| `failed to read BPF ELF file` | Check the working directory of the CLI. The automated test builds in a separate directory. For manual registration, run the `make` command above. |
| `failed to parse BPF ELF` | Check that `--prog` points to an object compiled for BPF. |
| `program "counter" not found in ELF` | Look for the function name after `available:`. The name in this example is `plugin_counter`. |

`passes plugin contract` means the program passed the [SDK checks](plugin-sdk.md) for the specified slot type.
The daemon checks the slot number and loads the program into the kernel during registration.

## XDP validation passes but registration fails or the counter stays flat

If `cannot register plugin in reserved slot` is followed by `index 16 < base 32 for endpoint`, the number is reserved for built-in behavior.
The [valid ranges](../../../pkg/bpf/maps.go) are 32–63 for endpoint slots and 16–31 for headend slots.
If `failed to load BPF program` includes `rebuild with the current SDK headers`, a shared map definition is incompatible.
Rebuild with the SDK headers for the version of `vinberod` on the target router.

To check how the counter is registered, read both tables while `vinberod` is running on router2 in the example.
The commands require permission to enter the network namespace.
The daemon [listens on router2](../../../sdk/examples/plugin-counter/vinbero_config.yaml) at `127.0.0.1`.

```bash
ip netns exec plgcnt-router2 out/bin/vinbero -s http://127.0.0.1:8082 \
  plugin list --type endpoint --verbose
ip netns exec plgcnt-router2 out/bin/vinbero -s http://127.0.0.1:8082 sid list
```

1. In `plugin list`, find `SLOT` number `32` and check that `PROGRAM` is `plugin_counter`.
   If another program already occupies the slot, registering the counter there would replace it.
2. In `sid list`, check that the `ACTION` for `fc00:2::32/128` matches the slot number, `32`.
   [`END_BPF` has the value 16](../../../proto/vinbero/v1/enums.proto). There is no data-plane program for that value, so [SID creation fails](../../../pkg/server/sid_function.go). Use `--action 32` to invoke slot 32.

If both match, [follow the packet](packet_walk.md) and check that router1 sends it with `fc00:2::32` as its outer IPv6 destination.

## The control-plane plugin fails to load a WASM module

In the [Anycast example](../../../sdk/examples/cplane-anycast/README.md), `--wasm` specifies the module to run and `--config` specifies a file containing the next hop.
For `read module:` or `read config:`, check both paths on the machine running the [CLI](../../../pkg/cli/cmd_cplane_plugin.go).

```bash
wc -c out/cplane-anycast.wasm out/anycast-next-hop
```

| Message fragment | What to check next |
|---|---|
| `--wasm cannot be combined with --native or --native-version` | Select the WASM implementation with `--wasm` alone. The CLI selects the native backend when you omit this flag. |
| `module exports no "vinbero_abi_version"` | A function required by the host is missing. Check the [Go SDK build instructions](../../../sdk/go/cplane/README.md) against the artifact selected by `--wasm`. |
| `module is` followed by `bytes, limit` | Compare the byte count for the module alone with [the setting](configuration.md) `settings.cplane_plugins.limits.max_module_bytes`. The default is 16 MiB. |
| `control-plane plugins are not enabled on this daemon` | Check the daemon address. Start `vinberod` with `--bgp-enabled` for control-plane plugins. The setting `settings.cplane_plugins.enabled` controls persistence across restarts. |
| `control-plane plugins are off:` | Check [the daemon's startup log](../../../cmd/vinberod/main.go) for the reason it could not create the store. The default for `settings.cplane_plugins.path` is `/var/lib/vinbero/cplane-plugins`. |

## A control-plane plugin is missing after a restart

Use the same daemon address as for registration.
These commands use the default CLI address and the Anycast registration name `edge-service`.

```bash
out/bin/vinbero -s http://localhost:8080 plugin cplane list
out/bin/vinbero -s http://localhost:8080 plugin cplane stats --name edge-service
```

`list` includes registered plugins that have stopped. Check `BACKEND` in `stats` for native or WASM and `STATE` for `running` or `stopped`. Registrations that could not be restored do not appear in `list`.
If `stats` lists the name under `Plugins that could not be restored`, the daemon still has the registration but could not restore it.
Check the `REASON` column.
Avoid `forget` during diagnosis because it deletes the stored registration.

For `plugin "edge-service" is not registered`, check the address, the registered name and `settings.cplane_plugins.enabled`.
When this setting is `false`, registrations do not survive a restart.
If the plugin is running, check the [control-plane statistics](cplane-plugin.md) for a rising `RESTARTS` count.
In the Anycast example, the first number under `ADVERTISED` falls to zero in normal operation once the watched link `svc0` goes down and the plugin withdraws the route.

Compare stopped registrations and restore failures in the [plugin status exercise](plugin_status.md).
