# Check whether a registered plugin is running

<nav class="lab-nav" aria-label="Plugin tutorials">

[Choose](plugin_walk.md) [Try it](plugin_start.md) [C / XDP](plugin_xdp_lab.md) [Go / WASM](plugin_wasm_lab.md) [Combine](plugin_pair.md) [Diagnose](plugin_debug.md) **Status**

</nav>

A plugin can still appear in `plugin cplane list` after event delivery has stopped.
Switch between **Stopped** and **Normal** and compare the name in `list` with the `STATE` column in `stats`.
Then select **Restore failure** to see where to look when the name disappears.

<div data-lab="status">This exercise uses JavaScript. The table below also shows the order of the checks.</div>

The six examples use a fictional registration named `edge-demo` and show the fields used for diagnosis.
A present `input` means the plugin has a policy that selects the routes it receives.

## Check a registration

Connect to the [BGP-enabled daemon](plugin_wasm_lab.md) you used for registration.
These commands use the default address. Replace `edge-demo` with the registered name.

```bash
vinbero plugin cplane list
vinbero plugin cplane stats --name edge-demo
```

If you built the CLI with `make build`, run `out/bin/vinbero` from the repository root.
In the [Go / WASM lab](plugin_wasm_lab.md), run these commands in the shell where you set `pe` before unregistering the plugin.

```bash
docker exec "$pe" vinbero plugin cplane list
docker exec "$pe" vinbero plugin cplane stats --name lab-evpn
```

Read the `STATE` column in `stats`.
The [CLI](../../../pkg/cli/cmd_cplane_plugin.go) shows the first matching row in this table.
For example, if both `dead` and `cleanup_pending` are `true`, the CLI shows `stopped`.

| STATE | Condition | What to check next |
|---|---|---|
| `stopped` | `dead` is true | Check `RESTARTS` and logs just before the stop. The registration remains and event delivery has stopped. |
| `cleanup-pending` | `cleanup_pending` is true | Check whether output removal completes. If it takes longer than expected, check the daemon logs. |
| `input-incomplete` | `input_fault` is nonempty | Read the input fault. If the plugin exceeded `max_paths`, compare the route count with the limit. |
| `replaying` | `input` is present and `input_ready` is false | Check whether `input_ready` becomes true when replay finishes. |
| `running` | No earlier row matches | Check the forwarding table or the receiving router for the expected route. |

Registrations that failed to restore appear under `Plugins that could not be restored`.
Read `REASON` and the startup log.
If the CLI reports `plugin "edge-demo" is not registered`, check [the address and persistence settings](plugin_debug.md).

## Read status from JSON

Use a CLI built from the same revision as this page and put `--json` before `plugin`.
If an older version such as `v0.2.1` prints a table, use the steps above.

```bash
vinbero --json plugin cplane stats
```

In the Go / WASM lab, use `docker exec "$pe" vinbero --json plugin cplane stats`.
Select **Paste JSON** and paste the full output.
If the response has several entries, select one by name.
This page processes the input locally in your browser without sending it anywhere.
For large responses, use `stats --name edge-demo` to select a single registration.

The [stats response](../../../proto/vinbero/v1/plugin.proto) contains two arrays, `plugins` for registrations and `unrestored` for restore failures.
The CLI calculates `STATE` for the table, so the JSON has no `state` field.
Use `jq` to extract stopped plugins and reasons for restore failures together.

```bash
vinbero --json plugin cplane stats | jq '{
  stopped: [.plugins[] | select(.dead) | .name],
  unrestored: [.unrestored[] | {name, reason}]
}'
```

## Match names and slots

Both `list` commands return arrays, with `[]` for an empty list.
The first command shows control-plane registration names.
The second looks up the program in `endpoint` slot 32 from the [XDP lab](plugin_xdp_lab.md).

```bash
vinbero --json plugin cplane list | jq -r '.[].name'
vinbero --json plugin list --type endpoint |
  jq '.[] | select(.slot == 32) | {map_type, slot, program}'
```

In terminal B of the counter lab, replace `vinbero` with `router2_cli` in the **second command**.
The counter lab runs without BGP. Its daemon returns `control-plane plugins are not enabled on this daemon` for `plugin cplane` commands.
