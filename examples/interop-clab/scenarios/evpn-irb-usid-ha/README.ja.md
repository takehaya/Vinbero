# evpn-irb-usid-ha — 3-PE + FRR RR による EVPN Symmetric IRB、F4816 uSID、REPLACE-C-SID、SIGKILL HA

*(English: [README.md](./README.md))*

2 台の Vinbero PE (`pe-tokyo`、`pe-osaka`) と 1 台の FRR 10.2.1 PE (`pe-nagoya`) を、FRR 10.2.1 の Route Reflector (`rr-core`、AS 65100) 経由で対向させる複数 PE の interop と HA chaos ラボです。1 つのトポロジの上で BGP、EVPN、uSID、REPLACE-C-SID、HA の機能一式を end to end で検証します。

## トポロジ

```mermaid
flowchart TB
    CET["ce-tokyo<br/>10.10.0.10/24 (BD 100)"] --- PET["pe-tokyo (Vinbero)<br/>F4816 uSID + IRB + RT5<br/>TCP-MD5 + GR/LLGR + Policy"]
    PET ===|"2001:db8:1::/64<br/>TCP-MD5, GR+LLGR"| RR["rr-core (FRR 10.2.1 RR)<br/>AS 65100, BFD + GR Helper"]
    RR ===|"2001:db8:2::/64<br/>BFD single-hop"| PEO["pe-osaka (Vinbero)<br/>F4816 uSID + BD100/BD200 IRB<br/>BFD + End(REP) waypoint"]
    RR ===|"2001:db8:3::/64"| PEN["pe-nagoya (FRR 10.2.1 PE)<br/>L3VPN Color 100 + Sentinel"]
    PEO --- CEOA["ce-osaka-a<br/>10.10.0.20/24 (BD 100)"]
    PEO --- CEOB["ce-osaka-b<br/>10.20.0.10/24 (BD 200)"]
    PEN --- CEN["ce-nagoya<br/>10.30.0.10/24 (vrf-tenant)"]
```

## 証明すること

`test.sh` は次の 5 群の検査を実行します。

1. **BGP session の認証と死活監視**: `pe-tokyo <-> rr-core` は TCP-MD5 (`file:/etc/vinbero/bgp-secret`、mode `0600`) で `evpn`、`vpnv4`、`vpnv6` の session を確立し、`pe-osaka <-> rr-core` は両側で single-hop BFD を `up` にします。
2. **秘匿情報の非漏洩**: `vbctl bgp peer list` と `pe-tokyo` の `/metrics` のどちらにも TCP-MD5 の生パスワードが含まれないことを確かめます。
3. **全転送面の data plane**:
   - **F4816 uSID による EVPN L2VPN** (`48/16/16/0`): `ce-tokyo` (`10.10.0.10`) と `ce-osaka-a` (`10.10.0.20`) が BD 100 (`evi-100`) 上で ping 疎通します。
   - **EVPN Symmetric IRB** (Dual-TLV RT2 + `bd_irb_gw_map` + `svi_to_bd_map` + ARP/ND suppression): `ce-tokyo` (`10.10.0.10`、BD 100) と `ce-osaka-b` (`10.20.0.10`、BD 200) が `vrf-tenant` の anycast gateway (`10.10.0.1/24`、`10.20.0.1/24`) を越えてサブネット間で ping 疎通します。
   - **Color-100 REPLACE-C-SID steering による L3VPN と inbound route policy**: `pe-nagoya` は `color 100` を付けた `10.30.0.0/24` と sentinel prefix `10.254.254.0/24` を広告します。`pe-tokyo` は inbound route policy (`reject_sentinel_in`) で sentinel を拒否し、`10.30.0.0/24` を `pe-osaka` の `End(REP)` waypoint (`fd00:900:1:2::/64`) を通る Color-100 REPLACE-C-SID SR Policy (`--segment-meta 0x0065:48/0/16/0`) に steer し、`pe-osaka` の `vinbero_xdp_slot_packets_total{name="End.Replace"} >= 1` で wire 上の通過を証明します。
4. **Prometheus `/metrics` による観測**: `pe-osaka` が `vinbero_bgp_bfd_session_up == 1` を出力し、`pe-tokyo` が `vinbero_bgp_peer_prefixes_policy_rejected{family="vpnv4"} >= 1`、`vinbero_bgp_evpn_irb_host_routes{family="ipv4"} >= 1`、`vinbero_bgp_evpn_rt5_routes{family="ipv4"} >= 1`、`vinbero_bgp_evpn_irb_svi_neighbors >= 1`、`vinbero_bgp_graceful_restart_phase_peers`、`vinbero_bpf_map_entries{map="bd_irb_gw_map"} >= 1` を出力することを確かめます。
5. **SIGKILL と pin 済み bpffs による HA chaos**: `ce-tokyo` から `ce-osaka-b` (EVPN IRB) と `ce-nagoya` (REPLACE-C-SID steering された L3VPN) へ同時に 100 pps (`-i 0.01`) の ping を流し続けながら、`pe-tokyo` の `vinberod` を `SIGKILL` (`vinberod.sh stop KILL`) で落とします。停止中も `rr-core` が `pe-tokyo` の経路を stale として保持すること、`vinberod` 再起動 (`vinberod.sh start`) 後に End-of-RIB の掃除と `rr-core` 側の stale 解除が完了すること、そして両ストリームで **ping 損失が 0** であることを確かめます。

## 実行

```bash
cd examples/interop-clab
make all SCENARIO=evpn-irb-usid-ha
```

## Arista cEOS-lab 4.32+ の参照設定

Arista cEOS のコンテナイメージはベンダー認証が必要で公開 CI では取得できないため、F4816 uSID、EVPN Symmetric IRB (Dual-TLV RT2)、EVPN RT5、RFC 9494 LLGR を有効にして Arista EOS 4.32+ の PE を `rr-core` と対向させる参照設定を [`eos/arista-eos-pe.cfg`](./eos/arista-eos-pe.cfg) に同梱しています。

Arista EOS 4.32+ の Dual-TLV EVPN RT2 (F4816 の転置あり・なし両方)、EVPN RT5 (Interface-less および `RouterMacExtended` を伴う GW-IP overlay)、RFC 9494 Capability 71 / `LLGR_STALE` / `NO_LLGR`、RFC 8950 の unnumbered IPv4-over-IPv6 next-hop、RFC 9800 REPLACE-C-SID SAFI 73 `SegmentTypeB` の wire レベルの相互運用性は、`pkg/bgp/gobgp/nos_interop_test.go` でも決定的に検証しています。
