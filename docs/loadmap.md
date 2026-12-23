
## List of SRv6 functions of interest and status (Road Map)

### Reference list

- [RFC 8986: Segment Routing over IPv6 (SRv6) Network Programming](https://datatracker.ietf.org/doc/rfc8986/)
  - [draft-filsfils-spring-srv6-net-pgm-insertion-09](https://datatracker.ietf.org/doc/draft-filsfils-spring-srv6-net-pgm-insertion/09/)
- [RFC 9433: Segment Routing over IPv6 for the Mobile User Plane](https://datatracker.ietf.org/doc/rfc9433/)
  - [draft-murakami-dmm-user-plane-message-encoding](https://datatracker.ietf.org/doc/draft-murakami-dmm-user-plane-message-encoding/)
- [RFC 9800: Compressed SRv6 Segment List Encoding](https://datatracker.ietf.org/doc/rfc9800/)
- [RFC 9524: Segment Routing Replication for Multicast](https://datatracker.ietf.org/doc/rfc9524/)
- [RFC 9491: Integration of the NSH and SRv6](https://datatracker.ietf.org/doc/rfc9491/)
- [draft-ietf-spring-srv6-service-programming](https://datatracker.ietf.org/doc/draft-ietf-spring-srv6-service-programming/)

### Headend behaviors

| Function         | Status      | Description                                      | Reference |
|------------------|-------------|--------------------------------------------------|-----------|
| H.Insert         | Supported   | Headend with SRH insertion (existing IPv6)       | draft-filsfils-spring-srv6-net-pgm-insertion |
| H.Insert.Red     | Supported   | H.Insert with reduced SRH                        | draft-filsfils-spring-srv6-net-pgm-insertion |
| H.Encaps         | Supported   | Headend with encapsulation in outer IPv6 header  | RFC 8986 Sec.5.1 |
| H.Encaps.Red     | Supported   | H.Encaps with reduced SRH                        | RFC 8986 Sec.5.2 |
| H.Encaps.L2      | Supported   | H.Encaps with L2 payload                         | RFC 8986 Sec.5.3 |
| H.Encaps.L2.Red  | Supported   | H.Encaps.L2 with reduced SRH                     | RFC 8986 Sec.5.4 |
| H.M.GTP4.D       | Supported   | GTP-U/IPv4 => SRv6                               | RFC 9433 Sec.6.7 |
| H.M.GTP6.D       | Supported   | GTP-U/IPv6 => SRv6                               | RFC 9433 |

### Functions associated with a SID

| Function             | Status      | Description                                                 | Reference |
|----------------------|-------------|-------------------------------------------------------------|-----------|
| End                  | Supported   | Endpoint function                                           | RFC 8986 Sec.4.1 |
| End.X                | Supported   | Endpoint with Layer-3 cross-connect                         | RFC 8986 Sec.4.2 |
| End.T                | Supported   | Endpoint with specific IPv6 table lookup                    | RFC 8986 Sec.4.3 |
| End.DX2              | Supported   | Endpoint with decap and L2 cross-connect                    | RFC 8986 Sec.4.9 |
| End.DX2V             | Supported   | Endpoint with decap and VLAN L2 table lookup                | RFC 8986 Sec.4.10 |
| End.DT2U             | Supported   | Endpoint with decap and unicast MAC L2 table lookup         | RFC 8986 Sec.4.11 |
| End.DT2M             | Supported   | Endpoint with decap and L2 table flooding                   | RFC 8986 Sec.4.12 |
| End.DX6              | Supported   | Endpoint with decap and IPv6 cross-connect                  | RFC 8986 Sec.4.4 |
| End.DX4              | Supported   | Endpoint with decap and IPv4 cross-connect                  | RFC 8986 Sec.4.5 |
| End.DT6              | Supported   | Endpoint with decap and IPv6 table lookup                   | RFC 8986 Sec.4.6 |
| End.DT4              | Supported   | Endpoint with decap and IPv4 table lookup                   | RFC 8986 Sec.4.7 |
| End.DT46             | Supported   | Endpoint with decap and IP (v4/v6) table lookup             | RFC 8986 Sec.4.8 |
| End.B6.Insert        | Supported   | Endpoint bound to SRv6 policy with insertion                | draft-filsfils-spring-srv6-net-pgm-insertion |
| End.B6.Insert.Red    | Supported   | End.B6.Insert with reduced SRH                              | draft-filsfils-spring-srv6-net-pgm-insertion |
| End.B6.Encaps        | Supported   | Endpoint bound to SRv6 policy with encapsulation            | RFC 8986 Sec.4.13 |
| End.B6.Encaps.Red    | Supported   | End.B6.Encaps with reduced SRH                              | RFC 8986 Sec.4.14 |
| End.BM               |             | Endpoint bound to SR-MPLS policy                            | RFC 8986 Sec.4.15 |
| End.Replicate        |             | Replication segment for multicast                           | RFC 9524 |
| End.NSH              |             | NSH segment for SFC                                         | RFC 9491 |

### Mobile user plane (RFC 9433)

| Function             | Status      | Description                                                 | Reference |
|----------------------|-------------|-------------------------------------------------------------|-----------|
| Args.Mob.Session     | Supported   | GTP-U mobile session args in SID                            | RFC 9433 Sec.6.1 |
| End.MAP              |             | Endpoint function with SID argument mapping                 | RFC 9433 Sec.6.2 |
| End.M.GTP6.D         | Supported   | GTP-U/IPv6 => SRv6                                          | RFC 9433 Sec.6.3 |
| End.M.GTP6.D.Di      | Supported   | GTP-U/IPv6 => SRv6 with DI (Drop-In)                        | RFC 9433 Sec.6.4 |
| End.M.GTP6.E         | Supported   | SRv6 => GTP-U/IPv6                                          | RFC 9433 Sec.6.5 |
| End.M.GTP4.E         | Supported   | SRv6 => GTP-U/IPv4                                          | RFC 9433 Sec.6.6 |
| End.Limit            |             | Rate limiting function                                      | RFC 9433 Sec.6.8 |

### Compressed SID (RFC 9800)

| Function             | Status      | Description                                                 | Reference |
|----------------------|-------------|-------------------------------------------------------------|-----------|
| NEXT-CSID            | Partial     | uN / uA / uT + terminal uDT*/uDX* via /128 (F3216 / F4816 / F3232, L3VPN + EVPN BGP) | RFC 9800 |
| REPLACE-CSID         | Partial     | End / End.X / End.T, 32/16-bit C-SIDs, BGP SAFI 73 & headend container packing | RFC 9800 |
| End.LBS              | Supported   | Locator-Block Swap (NEXT-C-SID / REPLACE-CSID)              | RFC 9800 |
| End.XLBS             | Supported   | L3 cross-connect and Locator-Block Swap (NEXT / REPLACE)    | RFC 9800 |

NEXT-C-SID の実装範囲は次のとおりです。設計と運用上の注意は [uSID (NEXT-C-SID)](design/ja/usid.md) を参照してください。

- shift 系は uN (End)、uA (End.X)、uT (End.T、VRF table に bind) を実装しています。trigger prefix は F3216 なら uN / uT が /48、uA が /64 です (F4816 は /64 と /80、F3232 は /64 と /96)
- uDT4/uDT6/uDT46/uDX4/uDX6 のような terminal behavior は専用 action を持ちません。既存の End.* を zero-padded /128 に登録すると LPM で uN / uT の locator prefix に勝ち、container の最終 uSID として動きます (`examples/end-udt4/` で実証)
- flavor は単一値のみです。SRH ありの container 終端では PSP/USP/USD が classic End への fall-through で適用され、SRH なし (H.Encaps.Red) の終端では USD の outer decap を実装しています (`examples/end-un-usd/`)。End.X 系 (End.X/uA/End.X(REP)) の USD は adjacency へ転送します
- SID 構造は F3216 (block 32 bit、uSID 16 bit)、F4816 (block 48 bit、uSID 16 bit)、F3232 (block 32 bit、uSID 32 bit) に対応しています
- trigger prefix は uSID 専用にしてください。prefix 内のアドレスは uN / uA / uT SID 自身を除いてすべて container とみなされ、upper-layer protocol に関係なく shift されて転送されます
- 登録は trigger prefix の明示指定に加えて locator_ref にも対応しています。uN/uT は locator prefix、uA と 32 bit REPLACE-CSID は function CSID を mint した prefix になります
- L3VPN と EVPN (RT1/RT2/RT3/RT5/IRB) の BGP 統合を実装しています。uSID locator の経路は RFC 9252 SID Structure (32/16/16/0、48/16/16/0、32/32/32/0) 付きで advertise され、受信側は uSID 形状の経路を H.Encaps.Red / H.Encaps.L2.Red で設置します。FRR 10.2.1 との interop は `examples/interop-clab/scenarios/usid-l3vpn-2site/` (F3216) と `examples/interop-clab/scenarios/evpn-irb-usid-ha/` (F4816 EVPN + IRB + RT5) で検証しています

End.LBS / End.XLBS は NEXT-C-SID と REPLACE-CSID の両 flavor で実装しています。API では専用 action として登録し、実体は uN / uA / End(REP) / End.X(REP) の slot に target block を local property として持たせる形で動きます (`examples/end-lbs/` 参照)。

REPLACE-CSID は End / End.X / End.T を実装しています (`SRV6_LOCAL_ACTION_END_REPLACE` / `END_X_REPLACE`、End.T は仮想 action `END_T_REPLACE` を END_REPLACE + aux の VRF binding として格納)。C-SID 長は 32 bit (必須) と 16 bit (任意)、locator block は byte 境界の任意長で、trigger prefix は block + C-SID です。列の最終 C-SID は任意の behavior を block + C-SID の prefix で登録して受けます (`examples/end-replace/`、VRF 束縛は `examples/end-t-replace/` 参照)。BGP 統合として、RFC 9800 / RFC 9830 の SAFI 73 `SegmentTypeB` (`B`-flag) および VPN/EVPN RT5 経路での REPLACE-C-SID codepoint の送受信と、headend 側の container 自動 packing (`pkg/headend.PackSegments`) に対応しています (`examples/interop-clab/scenarios/evpn-irb-usid-ha/` で検証)。End.B6.Encaps への適用は aux レイアウトの都合で見送り、End.BM は MPLS data plane が無いため対象外です。

### Service programming (draft)

| Function             | Status      | Description                                                 | Reference |
|----------------------|-------------|-------------------------------------------------------------|-----------|
| End.AN               | Supported   | SR-aware function (native SRv6 service)                     | draft-ietf-spring-srv6-service-programming |
| End.AS               | Supported   | Static proxy (SR-unaware service, static config)            | draft-ietf-spring-srv6-service-programming |
| End.AD               | Supported   | Dynamic proxy (SR-unaware service, dynamic detection)       | draft-ietf-spring-srv6-service-programming |
| End.AM               | Supported   | Masquerading proxy (SR-unaware service, masquerade SRH)     | draft-ietf-spring-srv6-service-programming |

### Flavours

| Function | Status      | Description                    | Reference |
|----------|-------------|--------------------------------|-----------|
| PSP      | Supported   | Penultimate Segment Pop        | RFC 8986 Sec.4.16.1 |
| USP      | Supported   | Ultimate Segment Pop           | RFC 8986 Sec.4.16.2 |
| USD      | Supported   | Ultimate Segment Decapsulation | RFC 8986 Sec.4.16.3 |

### BGP control plane (SRv6 services)

In-process GoBGP speaker for exchanging SRv6 service routes (RFC 9252).
VPNv4/VPNv6 (L3) installs SRv6 H.Encaps headend entries, and EVPN (L2VPN)
bridges L2 over SRv6 with multi-homing; see the table below for the full
status.

| Function                   | Status    | Description                                              | Reference |
|----------------------------|-----------|----------------------------------------------------------|-----------|
| VPNv4/VPNv6 receive        | Supported | Decode SRv6 service SID/RD/RT, install H.Encaps headends | RFC 9252 |
| VPNv4/VPNv6 advertise      | Supported | Operator-explicit advertise/withdraw via BgpRouteService | RFC 9252 |
| IPv4/IPv6 unicast receive  | Supported | Inject BGP-learned IPv4/IPv6 routes (including RFC 8950 unnumbered IPv4-over-IPv6) into the kernel FIB | RFC 4760 / 8950 |
| SRv6 locator manager       | Supported | RPC-driven locator pool / SID allocation (classic, F3216/F4816/F3232 uSID) | RFC 8986 / 9800 |
| VRF <-> route-target binding | Supported | Import-RT filter for received VPN/EVPN/MUP routes        | RFC 9252 |
| SR Policy (SAFI 73)        | Supported | Color-based steering (control + data plane), including REPLACE-C-SID `SegmentTypeB` & container packing | RFC 9256 / 9800 / 9830 |
| BGP MUP (SAFI 85)          | Supported | MUP route exchange (ISD/DSD/T1ST/T2ST, IPv4/IPv6) + apply: GTP4/GTP6 downlink H.Encaps + uplink F-TEID (H.M.GTP4.D_TEID / H.M.GTP6.D_TEID) | draft-mpmz-bess-mup-safi |
| Automatic advertise        | Supported | VRF-export driven (config-time bindings and runtime VrfBgpBind RPC): connected/static prefixes auto-advertised as VPNv4/v6 and EVPN RT5, EVPN RT2/RT3/RT4 (including Dual-TLV IRB MAC/IP) driven by bridge/neighbour/binding lifecycles, local SR Policies (`advertise=true`) into SAFI 73, and local MUP routes into SAFI 85 | RFC 9252 / 7432 / 9135 / 9136 / 9256 / draft-mpmz-bess-mup-safi |
| EVPN (RT1/2/3/4/5 + IRB)   | Supported | L2VPN & L3VPN over BGP EVPN: RT1 A-D aliasing/mass-withdraw, RT2 MAC/IP (including Symmetric/Asymmetric IRB Dual-TLV + ARP/ND suppression), RT3 Inclusive Multicast, RT4 Ethernet Segment + RFC 8584 DF election / Local-Bias split-horizon, RT5 IP Prefix (Interface-less & GW-IP overlay), and uSID F3216/F4816/F3232 | RFC 9252 / 7432 / 8584 / 9135 / 9136 / 9800 |
| Graceful Restart & LLGR    | Supported | Full-family RFC 4724 GR (VPNv4/v6, EVPN, SR Policy, MUP, IPv4/v6 unicast, opaque) + RFC 9494 LLGR (Cap 71, `LLGR_STALE`/`NO_LLGR`) with pinned bpffs takeover & dependency-ordered sweep | RFC 4724 / 9494 |
| BGP Ops & HA Controls      | Supported | TCP-MD5 / TCP-AO auth (`file:`/`env:` secret refs), built-in BFD (single-hop & multi-hop), peer groups, dynamic neighbors, route policies (defined sets / statements / assignments), Prometheus `/metrics` | RFC 5880 / 5883 / 5925 |
