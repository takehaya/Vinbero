# Steer color 128 through an algorithm 128 locator

Use this plugin to select a transport SID for VPN routes while Vinbero continues to install the VPN routes and append the service SID.
Reserve color 128 across all VRFs on this node.
Run the following commands from the repository root with BGP enabled on vinberod.

```sh
make cplane-color-steer
vinbero plugin cplane register --name color-steer \
  --wasm out/cplane-color-steer.wasm --family ipv6_unicast \
  --capability sr_policy --sr-policy-color 128 \
  --sr-policy-endpoint 2001:db8:ffff::/64
vinbero sr-policy list
```

For the native controller, omit `--wasm out/cplane-color-steer.wasm` and use the same registration name with native execution enabled.

Suppose the PE at `2001:db8:ffff::2` advertises `2001:db8:80::/64` with that next hop and Large Community `65000:128:1`.
The example treats this community as algorithm 128 and assumes the PE assigns its End SID at offset 1 in that locator.
It declares `2001:db8:80::1` for color 128 and endpoint `2001:db8:ffff::2` with preference 100.
The plugin ignores locators whose next hop falls outside the granted endpoint prefixes.
If several matching locators share a next hop, the lowest SID wins.

Check `vinbero sr-policy list` for the plugin candidate.
With no stronger candidate, a VPN route with that color and next hop uses `2001:db8:80::1` before its service SID.
Before comparing preference, Vinbero favors this fresh plugin candidate over a BGP candidate marked `LLGR_STALE`.
At preference 100, a LOCAL candidate or a refreshed BGP candidate wins over the plugin.
Withdrawing the locator or removing the community makes the plugin select again.
Run `vinbero plugin cplane unregister --name color-steer` to withdraw the plugin's candidates.

The [shared controller](../../go/cplane/colorsteer/controller.go) also runs in the native and WASM parity test.
Keep this example while that test builds the module.
