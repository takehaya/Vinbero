# API利用シーケンス

## 目次

- [L2VPN（P2MP）セットアップ](#l2vpnp2mpセットアップ)
- [L2VPN（P2P）セットアップ](#l2vpnp2pセットアップ)
- [L3VPN セットアップ](#l3vpn-セットアップ)
- [BGP L3VPN (VPNv4/VPNv6) セットアップ](#bgp-l3vpn-vpnv4vpnv6-セットアップ)
- [SR Policy (color steering)](#sr-policy-color-steering)
- [L3VPN + SR Policy (BGP 学習)](#l3vpn--sr-policy-bgp-学習)
- [L3 Headend (IPv4)](#l3-headend-ipv4)
- [L3 Headend (IPv6)](#l3-headend-ipv6)
- [End.DX4 / End.DX6 (L3クロスコネクト)](#enddx4--enddx6-l3クロスコネクト)
- [End.X (Nexthopクロスコネクト)](#endx-nexthopクロスコネクト)
- [End.B6 / End.B6.Encaps (ポリシーバインディング)](#endb6--endb6encaps-ポリシーバインディング)
- [GTP-U/SRv6 統合 (RFC 9433)](#gtp-usrv6-統合-rfc-9433)
- [FDB 動的学習フロー](#fdb-動的学習フロー)
- [FDB 静的エントリ管理](#fdb-静的エントリ管理)
- [plugin 拡張](#plugin-拡張)
- [統計観測](#統計観測)
- [エラーハンドリングとBulk操作](#エラーハンドリングとbulk操作)
- [リソース削除](#リソース削除)
- [再起動時のReconcile](#再起動時のreconcile)

---

## L2VPN（P2MP）セットアップ

Bridge Domainを使用したマルチポイントL2VPN。MAC学習+BUMフラッディングにより、複数PEでL2セグメントを共有する。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant R1 as Router1 (Vinbero)
    participant R3 as Router3 (Vinbero)

    Note over Op,R3: Phase 1: ネットワークリソース作成

    Op->>R3: VrfBridgeAttach<br/>{vrf_name: "evi-100",<br/>bridge: {name: "br100", bd_id: 100, members: ["eth1"]}}
    R3-->>R3: netlink: bridge作成 + member enslave<br/>+ VRF の L2 facet として記録 + FDBWatcher登録
    R3-->>Op: Vrf {bridge: {ifindex, ...}}

    Note over Op,R3: Phase 2: SID登録

    Op->>R3: SidFunctionCreate<br/>{trigger_prefix: "fc00:3::3/128", action: End.DT2,<br/>bd_id: 100, bridge_name: "br100"}
    R3-->>R3: bridge_name → ifindex解決 → BPF map書き込み
    R3-->>Op: Created

    Note over Op,R3: Phase 3: Headend L2 設定（両端）

    Op->>R1: HeadendL2Create<br/>{vlan_id: 100, interface_name: "eth0",<br/>segments: ["fc00:2::1","fc00:3::3"], bd_id: 100}
    R1-->>Op: Created

    Op->>R3: HeadendL2Create<br/>{vlan_id: 100, interface_name: "eth1",<br/>segments: ["fc00:2::2","fc00:1::2"], bd_id: 100}
    R3-->>Op: Created

    Note over Op,R3: Phase 4: リモートPE登録（両端）

    Op->>R1: BdPeerCreate<br/>{bd_id: 100, segments: ["fc00:2::1","fc00:3::3"]}
    R1-->>Op: Created

    Op->>R3: BdPeerCreate<br/>{bd_id: 100, segments: ["fc00:2::2","fc00:1::2"]}
    R3-->>Op: Created

    Note over Op,R3: L2VPN Ready
```

---

## L2VPN（P2P）セットアップ

`bd_id=0` を指定することで、BD/MAC学習を使わないシンプルなP2P L2VPN を構成する。全フレームが直接 SRv6 で encap される。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant R1 as Router1 (Vinbero)
    participant R3 as Router3 (Vinbero)

    Note over Op,R3: Phase 1: Endpoint SID登録（受信側）

    Op->>R1: SidFunctionCreate<br/>{trigger_prefix: "fc00:1::2/128", action: End.DX2,<br/>oif: 5}
    R1-->>R1: oif(ifindex) → aux map書き込み
    R1-->>Op: Created

    Op->>R3: SidFunctionCreate<br/>{trigger_prefix: "fc00:3::3/128", action: End.DX2,<br/>oif: 3}
    R3-->>R3: oif(ifindex) → aux map書き込み
    R3-->>Op: Created

    Note over Op,R3: Phase 2: Headend L2 設定（両端, bd_id=0）

    Op->>R1: HeadendL2Create<br/>{vlan_id: 0, interface_name: "eth0", bd_id: 0,<br/>segments: ["fc00:2::1","fc00:3::3"]}
    R1-->>R1: interface_name → ifindex解決 → BPF map書き込み
    R1-->>Op: Created

    Op->>R3: HeadendL2Create<br/>{vlan_id: 0, interface_name: "eth1", bd_id: 0,<br/>segments: ["fc00:2::2","fc00:1::2"]}
    R3-->>Op: Created

    Note over Op,R3: P2P L2VPN Ready（MAC学習なし, BUMフラッディングなし）
```

**P2MPとの違い:**
- Bridge/FDBWatcher の作成が不要
- End.DX2（固定OIF）を使用、End.DT2（MAC学習テーブル参照）は使わない
- BdPeer の登録が不要（BUM複製なし）

---

## L3VPN セットアップ

VRFを使用したL3VPN。End.DT4/DT6/DT46でdecapしたパケットをVRFのルーティングテーブルに転送する。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant R3 as Router3 (Vinbero)

    Note over Op,R3: Phase 1: VRF作成 (VrfService)

    Op->>R3: VrfCreate<br/>{name: "vrf100", table_id: 100,<br/>members: ["eth0"], enable_l3mdev_rule: true}
    R3-->>R3: netlink: VRF作成 + unreachable default + member enslave<br/>+ l3mdev rule + vrf_id 割り当て (一級 VRF オブジェクト)
    R3-->>Op: Created {vrf_id, ifindex}

    Note over Op,R3: Phase 2: SID登録

    Op->>R3: SidFunctionCreate<br/>{trigger_prefix: "fc00:3::3/128",<br/>action: End.DT4, vrf_name: "vrf100"}
    R3-->>R3: vrf_name → ifindex解決 → BPF map書き込み
    R3-->>Op: Created

    Note over Op,R3: L3VPN Ready
```

End.DT6 / End.DT46 も同様のフローで、`action` を変更するだけで対応可能。

---

## BGP L3VPN (VPNv4/VPNv6) セットアップ

前節の L3VPN を BGP で自動化する構成です。Vinbero は in-process の BGP speaker (gobgp) を持ち、`--bgp-enabled` で起動します。リモート PE (ここでは FRR) と iBGP を張り、VPNv4/VPNv6 経路を交換します。受信した VPN 経路は SRv6 service SID (End.DT4/DT6) を運び、applier がそれを headend_v4/v6 map の encap entry に変換します。RFC 9252 の SRv6 L3VPN です。

経路には RD と route target が付き、service SID は RFC 9252 §4 の transposition で運ばれます。Vinbero は decode 時に transposition を戻し、full SID へ encap します。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant VB as pe-tokyo (Vinbero)
    participant FRR as pe-osaka (FRR)

    Note over Op,FRR: Phase 1: ローカル設定 (locator + VRF + End.DT4)

    Op->>VB: LocatorCreate<br/>{name: LOC1, prefix: fd00:100::/48}
    VB-->>Op: Created
    Op->>VB: SidFunctionCreate<br/>{trigger_prefix: fd00:100:0:1::/128,<br/>action: End.DT4, vrf_name: vrf-cust}
    VB-->>Op: Created

    Note over Op,FRR: Phase 2: iBGP 確立 (VPNv4/VPNv6)

    VB->>FRR: BGP OPEN (AS 65100, families: vpnv4/vpnv6)
    FRR-->>VB: OPEN / Established

    Note over Op,FRR: Phase 3: ローカル顧客経路を広報

    Op->>VB: BgpAdvertiseVpn<br/>{family: vpnv4, prefix: 10.1.0.0/24, rd, route_targets,<br/>srv6_sid: fd00:100:0:1::, next_hop}
    VB->>FRR: UPDATE (VPNv4 NLRI + PrefixSID + RT)

    Note over Op,FRR: Phase 4: リモート経路を受信 → データプレーン反映

    FRR->>VB: UPDATE (10.2.0.0/24, service SID, RT)
    VB-->>VB: decode → RT import filter → buildHeadendEntry<br/>(H.Encaps, segments=[service SID])
    VB-->>VB: CreateHeadendV4 → headend_v4_map

    Note over Op,FRR: Data plane: ce-tokyo → 10.2.0.0/24 は<br/>service SID へ H.Encaps される
```

VPNv6 も同じフローで、`family` を vpnv6、service SID を End.DT6 にするだけで対応します。RT import filter は VrfBgpService で設定し、import RT にマッチしない経路は破棄します。

---

## SR Policy (color steering)

color extended community (RFC 9012) が付いた VPN 経路を、SR Policy (RFC 9256 / RFC 9830) の transport segment list に乗せて転送する構成です。SR Policy は {color, endpoint} で識別し、operator がローカル定義するか BGP で学習します。本節は operator 定義の例です。BGP 学習は次節で扱います。

applier は SR Policy ごとに opaque な policy_id を割り当て、headend エントリに stamp します。XDP は転送時に sr_policy_map を引いて transport SID を service SID の前に合成します (RFC 9252 §8 / RFC 9256 §8)。policy_id を介した間接参照なので、SR Policy の変更は map 1 本の書き換えで済み、経路エントリには触りません。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant VB as pe-tokyo (Vinbero)
    participant FRR as pe-osaka (FRR)

    Note over Op,FRR: 前提: BGP L3VPN が確立済み (前節)

    Note over Op,FRR: Phase 1: ローカル SR Policy を定義

    Op->>VB: SrPolicyCreate<br/>{color: 100, endpoint: FRR-loopback,<br/>segments: [transport SID]}
    VB-->>VB: applier: {color, endpoint} に policy_id 割当<br/>sr_policy_map[policy_id] = [transport SID]
    VB-->>Op: Created

    Note over Op,FRR: Phase 2: color 付き経路を受信 → 解決

    FRR->>VB: UPDATE (10.2.0.0/24, color 100,<br/>next_hop = FRR-loopback, service SID)
    VB-->>VB: color 100 + next_hop が {color, endpoint} に一致<br/>→ reserveID → headend エントリに policy_id を stamp
    VB-->>VB: createHeadend 成功後に steer() で参照を確定

    Note over Op,FRR: Phase 3: 転送時の合成 (XDP)

    Note over VB: headend lookup → policy_id != 0<br/>→ sr_policy_map 参照 → segments = transport ++ service<br/>→ H.Encaps → outer DA = transport SID

    Note over Op,FRR: 広報方向 (任意): SR Policy を BGP へ出す

    Op->>VB: BgpAdvertiseSrPolicy<br/>{color, endpoint, segments,<br/>distinguisher, next_hop}
    VB->>FRR: UPDATE (SR Policy NLRI + Tunnel Encap)
```

SR Policy が未着またはwithdrawの場合、sr_policy_map の lookup が miss し、経路は bare な service SID へ fallback します。policy_id は steering 経路を refcount し、参照も candidate も無くなった時点で回収して再利用します。

> 注記: 広報先の FRR 10.2 は SR Policy (SAFI 73) を受信しません。`BgpAdvertiseSrPolicy` の相互接続は SR Policy を受信できる実装 (Cisco IOS XR / Nokia SR OS / GoBGP / Vinbero) を peer に置いた場合に実現できます。

---

## L3VPN + SR Policy (BGP 学習)

SR Policy を operator がローカル定義するのではなく、別の controller が BGP (SAFI 73) で広報し、Vinbero PE が受信 (origin BGP) して steering する構成です。controller は SR Policy を話せる実装なら何でもよく、ここでは Vinbero を controller 役に置いています。これは前節のローカル定義版に対する、受信・decode 経路の検証構成です。

```mermaid
sequenceDiagram
    participant SC as srctl (SR Policy controller)
    participant VB as pe-tokyo (Vinbero PE)
    participant FRR as pe-osaka (FRR)

    Note over SC,FRR: 前提: VB↔FRR は VPNv4/VPNv6、VB↔SC は SR Policy (SAFI 73)

    Note over SC,FRR: Phase 1: controller が SR Policy を広報

    SC->>VB: UPDATE (SR Policy NLRI {distinguisher, color, endpoint}<br/>+ Tunnel Encap: Preference + Segment List(Type B))
    VB-->>VB: decode → SR Policy table に格納 (origin BGP)<br/>best-path 選定 → sr_policy_map[policy_id] = transport

    Note over SC,FRR: Phase 2: FRR が color 付き VPN 経路を広報

    FRR->>VB: UPDATE (10.2.0.0/24, color 100,<br/>next_hop = FRR-loopback, service SID)
    VB-->>VB: {color, endpoint} が BGP 学習済み policy に一致<br/>→ policy_id を headend エントリに stamp

    Note over SC,FRR: Phase 3: 転送時の合成 (XDP)

    Note over VB: headend → policy_id → sr_policy_map<br/>→ transport ++ service を H.Encaps
```

受信時の best-path 選定は RFC 9256 §2.9 に従います。Preference が高い候補、次に protocol-origin (local > BGP > PCEP)、次に originator (AS 番号とアドレス) の小さい候補、最後に distinguisher の大きい候補が active になります。operator 定義 (origin local) と BGP 学習 (origin BGP) は同一の {color, endpoint} テーブルで競合し、同じ規則で選定されます。

---

## L3 Headend (IPv4)

IPv4トラフィックをSRv6バックボーンに挿入する。`trigger_prefix` でマッチしたIPv4パケットに対してSRv6ヘッダを付与する。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero

    Note over Op,V: H.Encaps: 外側IPv6ヘッダ + SRHで完全カプセル化

    Op->>V: Headendv4Create<br/>{mode: H.Encaps, trigger_prefix: "10.0.0.0/24",<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::3"]}
    V-->>V: prefix パース → segments パース → BPF headend_v4_map 書き込み
    V-->>Op: Created [{trigger_prefix: "10.0.0.0/24"}]

    Note over Op,V: H.Encaps.Red: Reduced SRH（先頭セグメントを DA に設定し SRH から省略）

    Op->>V: Headendv4Create<br/>{mode: H.Encaps.Red, trigger_prefix: "10.1.0.0/24",<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::3"]}
    V-->>Op: Created

    Note over Op,V: 確認

    Op->>V: Headendv4List
    V-->>Op: [{mode: H.Encaps, trigger_prefix: "10.0.0.0/24"},<br/>{mode: H.Encaps.Red, trigger_prefix: "10.1.0.0/24"}]
```

`mode` は、その map の PROG_ARRAY に built-in の program がある値と、plugin の slot だけを受け付けます。slot に plugin が登録されているかは検査しません。登録するまで、kernel が転送するパケットは encap されずに出て行かないよう drop し、`SLOT_EMPTY_DROP` に数えます。kernel が転送しないパケット (この node のアドレスあて、経路の無い宛先) と、tenant の VRF の entry のパケットは kernel へ進み、後者は kernel がその VRF で経路を引きます ([troubleshooting.md](troubleshooting.md#ingress-vrf--パース--srh--hop-limit))。Headendv4 は H.Encaps、H.Encaps.Red、H.M.GTP4.D、H.M.GTP4.D (F-TEID) と plugin の slot (16-31)、Headendv6 はこれに H.Insert と H.Insert.Red を加え、GTP は H.M.GTP6.D とその F-TEID 版です。UNSPECIFIED、IPv4 の H.Insert、L2 の mode などを書くと、どのパケットでも tail call が失敗するので、作成の時点で拒否します。`segments` の先頭は outer の宛先なので、他の node から届く IPv6 のユニキャストアドレスに限り、IPv4、IPv4-mapped、loopback、link-local、multicast のアドレスを拒否します。2 個目以降は SRH に入るだけで、RFC 9800 では packed format の REPLACE-C-SID container でもよく、その 128 bit はこれらのどのアドレスにも読めるので、IPv6 であることだけを求め、IPv4、`::`、zone 付きを拒否します。空の segment は拒否します。`src_addr` も、packet の送信元に書く mode では同じ検査をします。H.Insert と H.Insert.Red は packet の送信元を残し、F-TEID の mode は session の送信元を使うので、`src_addr` を packet に書かず、アドレスとして読めることだけを検査します。built-in の mode は segment を 1 個以上必要とし、例外は session の segment を使う F-TEID の mode です。plugin の slot は segment なしでも作れます (CLI では `--segments` を省略します)。H.Insert は SRH に元の宛先も入るので 9 個までです。Get は指定した prefix そのものの entry を返し、それを含む広い prefix の entry しか無ければ NotFound を返します。Delete も、その prefix の entry が無ければ `not found` で始まる error を返します。

headend の entry は `{vrf_id, prefix}` で区別されます。`vrf_name` を省略した要求は、List と Flush を含めて global VRF (vrf_id 0) の entry を扱い、全 VRF は `all_vrfs` で指定します。名前を指定するとその VRF の entry になり、存在しない VRF は拒否します (VRF は作りません)。data plane はパケットを入口の AC の VRF の entry で引きます ([vrf.md](vrf.md#headend-entry-の-vrf))。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero

    Op->>V: Headendv4Create<br/>{trigger_prefix: "10.0.0.0/24", vrf_name: "tenant-a", ...}
    V-->>V: tenant-a → vrf_id (書き終えるまで VRF の削除を始めさせない)<br/>headend_v4_map {vrf_id, 10.0.0.0/24} 書き込み
    V-->>Op: Created [{trigger_prefix: "10.0.0.0/24", vrf_name: "tenant-a", vrf_id: 3}]

    Op->>V: Headendv4Create<br/>{trigger_prefix: "10.0.0.0/24", vrf_name: "tenant-x", ...}
    V-->>Op: errors: [{trigger_prefix: "10.0.0.0/24", reason: "unknown VRF \"tenant-x\""}]

    Op->>V: Headendv4List {}
    V-->>Op: [{trigger_prefix: "10.0.0.0/24"}] (global VRF)

    Op->>V: Headendv4List {all_vrfs: true}
    V-->>Op: [{trigger_prefix: "10.0.0.0/24"},<br/>{trigger_prefix: "10.0.0.0/24", vrf_name: "tenant-a", vrf_id: 3}]

    Op->>V: Headendv4Delete<br/>{trigger_prefixes: ["10.0.0.0/24"], vrf_name: "tenant-a"}
    V-->>Op: {deleted_trigger_prefixes: ["10.0.0.0/24"]} (global VRF の entry は残る)
```

---

## L3 Headend (IPv6)

IPv6トラフィックへのSRv6挿入。H.InsertはSRHを既存IPv6ヘッダに挿入し、H.Encapsは外側IPv6ヘッダで完全にカプセル化する。H.Insert と H.Insert.Red は、Hop-by-Hop Options header を持つパケットをそのまま kernel へ渡し、kernel は policy を使わずに入口の経路 (VRF device に enslave した AC なら VRF の table) で転送する。そこに経路が無ければ、vinberod が管理する VRF の unreachable default のときのように、ICMPv6 Destination Unreachable を返す。RFC 8200 Sec.4.1 はこの header を IPv6 header の直後に置くので、SRH はその後ろに入れることになるが、Vinbero の SID は IPv6 header の直後の SRH しか読まないためである ([usid.md](usid.md))。H.Encaps はこのパケットも丸ごと運ぶ。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero

    Note over Op,V: H.Insert: 既存IPv6ヘッダにSRHを挿入

    Op->>V: Headendv6Create<br/>{mode: H.Insert, trigger_prefix: "2001:db8::/32",<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::3"]}
    V-->>V: BPF headend_v6_map 書き込み
    V-->>Op: Created

    Note over Op,V: H.Encaps: 外側IPv6ヘッダでカプセル化

    Op->>V: Headendv6Create<br/>{mode: H.Encaps, trigger_prefix: "2001:db8:1::/48",<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::3"]}
    V-->>Op: Created

    Note over Op,V: 特定エントリの取得

    Op->>V: Headendv6Get<br/>{trigger_prefix: "2001:db8::/32"}
    V-->>Op: {mode: H.Insert, trigger_prefix: "2001:db8::/32",<br/>segments: ["fc00:2::1","fc00:3::3"]}
```

---

## End.DX4 / End.DX6 (L3クロスコネクト)

VRFを使わずに、SRv6パケットをdecapして直接特定の次ホップへ転送するL3クロスコネクト。`vrf_name` は使いません。付けても SID は作られますが (存在する device の名前に限ります)、保存されず、vinberod はそのような SID を作ったときに警告をログに出します。VRF の table で引くには End.DT4 / End.DT6 を使います。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant R1 as Router1 (Headend)
    participant R3 as Router3 (Endpoint)

    Note over Op,R3: Phase 1: Endpoint SID登録

    Op->>R3: SidFunctionCreate<br/>{trigger_prefix: "fc00:3::10/128", action: End.DX4,<br/>nexthop: "192.0.2.1"}
    R3-->>R3: aux map (nexthop) 書き込み<br/>→ BPF sid_function_map 書き込み
    R3-->>Op: Created

    Op->>R3: SidFunctionCreate<br/>{trigger_prefix: "fc00:3::20/128", action: End.DX6,<br/>nexthop: "fc00:34::4"}
    R3-->>R3: aux map (nexthop) 書き込み<br/>→ BPF sid_function_map 書き込み
    R3-->>Op: Created

    Note over Op,R3: Phase 2: Headend ルール設定

    Op->>R1: Headendv4Create<br/>{mode: H.Encaps, trigger_prefix: "192.168.0.0/24",<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::10"]}
    R1-->>Op: Created

    Op->>R1: Headendv6Create<br/>{mode: H.Encaps, trigger_prefix: "2001:db8:a::/48",<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::20"]}
    R1-->>Op: Created

    Note over Op,R3: パケットフロー
    Note right of R3: End.DX4: SRv6 decap → 内部IPv4を192.0.2.1へ送る<br/>End.DX6: SRv6 decap → 内部IPv6をfc00:34::4へ送る
```

**End.DT4/DT6 との違い:** DT系はVRFテーブルで宛先をルーティング、DX系はVRFを使わず、`nexthop` が指す adjacency へ内側のパケットを送ります (RFC 8986 Sec.4.4、4.5)。End.DX4 は IPv4 の nexthop を、End.DX6 は IPv6 の nexthop を取ります。End.DX6 の link-local の nexthop は、End.X と同じく interface を指定します。adjacency は End.X の USD flavor と同じように引きます ([adjacency への転送](forwarding_model.md#adjacency-への転送))。neighbour が未解決なら tc へ渡し、経路の無い nexthop と、もう一方の IP version の内側パケットは drop します。data plane が転送できない nexthop (interface の無い link-local のもの、multicast、loopback、予約済みのもの、もう一方の family のもの) は警告を log に残して受け付けますが保存せず、`nexthop` が無いときや `::`、`0.0.0.0` (Linux と同じく nexthop 無しの意味) のときと同じく内側のパケットを入口の interface で引き、拒否するのは IP アドレスでない値と、実在しない interface か互いに違う interface を指す zone と `oif` だけです。この変更の前は、作成時に指定した nexthop を保存せず、その SID もこの lookup で転送していました。作成し直した時点から nexthop へ送ります (再起動をまたいで残った SID は、それまで以前の entry のままです)。v0.1.1 以前の daemon が `plugin_aux_raw` か `plugin_aux_json` を付けて作った DX の SID は、作成し直してください。その bytes を nexthop として読むからです。

---

## End.X (Nexthopクロスコネクト)

SRv6パケットを特定のnexthopに転送するクロスコネクト。Flavor（PSP/USP/USD）の適用も可能。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero

    Note over Op,V: 基本的な End.X

    Op->>V: SidFunctionCreate<br/>{trigger_prefix: "fc00:1::a/128", action: End.X,<br/>nexthop: "fe80::1%eth0"}
    V-->>V: nexthop パース → eth0 を ifindex (2) に解決<br/>→ aux map (nexthop variant、nexthop と oif) 書き込み<br/>→ sid_function_map 書き込み (aux_index!=0)
    V-->>Op: Created

    Note over Op,V: Flavor付き End.X（PSP: Penultimate Segment Pop）

    Op->>V: SidFunctionCreate<br/>{trigger_prefix: "fc00:1::b/128", action: End.X,<br/>nexthop: "fc00:12::2", flavor: PSP}
    V-->>V: flavor フラグ設定 → BPF map書き込み
    V-->>Op: Created

    Note over Op,V: 確認

    Op->>V: SidFunctionGet<br/>{trigger_prefix: "fc00:1::a/128"}
    V-->>Op: {action: End.X, nexthop: "fe80::1", oif: 2,<br/>flavor: NONE}
```

**Flavor一覧:**
- PSP (Penultimate Segment Pop): SL=1の時にSRHを除去して転送
- USP (Ultimate Segment Pop): SL=0の時にSRHを除去し、次のヘッダの処理をkernelに任せる
- USD (Ultimate Segment Decapsulation): SL=0の時に、IPv4 か IPv6 の payload なら外部ヘッダごと除去。それ以外の payload (SID あての ICMPv6 echo request など) は、USD の無い SID と同じく kernel へ渡す

global の nexthop は `bpf_fib_lookup` で引きます。link-local の nexthop には interface を zone (`fe80::1%eth0`、ifindex なら `%2`) か `oif` で指定し、そこへのパケットは毎回 tc へ渡して `bpf_redirect_neigh` で送ります ([adjacency への転送](forwarding_model.md#adjacency-への転送))。Get と List は、zone を外した `nexthop` と ifindex の `oif` を返します。uA と End.X(REP) も nexthop を同じように受け取ります。data plane が転送できない nexthop (interface の無い link-local のもの、multicast と loopback のもの) は、従来どおり警告を log に残して受け付けます。End.X と、container の最後の uSID の uA はそのパケットを kernel へ渡して DA の経路で届け、shift する uA、End.X(REP)、USD flavor は drop します。global の nexthop に付けた zone は拒否します。

---

## End.B6 / End.B6.Encaps (ポリシーバインディング)

SIDに別のSRv6ポリシーをバインドし、階層的なSRv6構成を実現する。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero (Transit)

    Note over Op,V: End.B6.Encaps: 新しい外部IPv6+SRHでカプセル化

    Op->>V: SidFunctionCreate<br/>{trigger_prefix: "fc00:2::b6/128",<br/>action: End.B6.Encaps,<br/>src_addr: "fc00:2::1",<br/>segments: ["fc00:4::1","fc00:5::1"],<br/>headend_mode: H.Encaps}
    V-->>V: policy entry (HeadendEntry) 構築<br/>→ aux map (b6_policy variant) 書き込み<br/>→ sid_function_map 書き込み (aux_index!=0)
    V-->>Op: Created

    Note over Op,V: End.B6 (Insert): 既存 SRH の前に新しい SRH を挿入

    Op->>V: SidFunctionCreate<br/>{trigger_prefix: "fc00:2::b7/128",<br/>action: End.B6,<br/>src_addr: "fc00:2::1",<br/>segments: ["fc00:4::1","fc00:5::1"],<br/>headend_mode: H.Insert}
    V-->>Op: Created

    Note over Op,V: パケットフロー
    Note right of V: 受信SRv6パケットのSIDがEnd.B6.Encapsにマッチ<br/>→ SRHを次のsegmentへ進めて宛先を更新し、パケット全体を新しい外部ヘッダで包む<br/>→ バインドされたポリシーのsegment listで転送
```

**ユースケース:** ドメイン境界でのSRv6ポリシーの切り替え（inter-domain SRv6）

挿入した SRH は、その前に置かれた SRH の次の segment で終わります。policy は PSP なしで終えてもかまいません。Segments Left 0 の SRH の後ろに別の SRH がある packet を受けた SID は、RFC 8986 Sec.4.1 が次の header へ進むとおり、使い終えた SRH を除いて後ろの SRH を処理します。そのため、挿入した policy の最後の segment は End.DT4 でも、元の SRH に沿って進む End でもかまいません。network から届いた packet でも、この node の End や uN の shift が渡した packet でも同じです。除くのは使い終えた SRH 1 つで、その後ろの 2 つ目は SID の behavior に任せます。Segments Left 0 でも DA に segment が残りうる C-SID の behavior (uN、uA、uT、REPLACE-CSID) と plugin の SID には、届いたままの packet を渡すので、これらで終わる policy は PSP で終えます。

作成時の検査: End.B6 は 1〜9 個の segment と `H_INSERT` か `H_INSERT_RED`、End.B6.Encaps は 1〜10 個の segment と `H_ENCAPS` か `H_ENCAPS_RED` だけを受け付ける (`UNSPECIFIED` は `H_INSERT` / `H_ENCAPS` として動く)。segment が無い、多すぎる、または action が実行しない mode の SID は data plane がすべての packet を捨てるか別の mode で動くので、作成を失敗させる。End.DX2 も同じ理由で 0 でない `oif` を必須とする。End.B6.Encaps は `src_addr` を外側の IPv6 header の送信元に書くので、IPv6 address (`::` 以外) を必須とする。End.B6 の insert は `src_addr` を読まないので、省略してよい。

---

## GTP-U/SRv6 統合 (RFC 9433)

モバイルバックホールのGTP-Uトンネルと SRv6を相互変換する。`args_offset` でSID内のGTPセッション情報の位置を指定する。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant GW as GTP-U Gateway (Vinbero)

    Note over Op,GW: Uplink: GTP-U/IPv4 → SRv6 (H.M.GTP4.D)

    Op->>GW: Headendv4Create<br/>{mode: H.M.GTP4.D,<br/>trigger_prefix: "10.0.0.0/24",<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::3"],<br/>args_offset: 7}
    GW-->>GW: BPF headend_v4_map 書き込み (args_offset含む)
    GW-->>Op: Created

    Note over Op,GW: Uplink: GTP-U/IPv6 → SRv6 (End.M.GTP6.D)

    Op->>GW: SidFunctionCreate<br/>{trigger_prefix: "fc00:1::6d/128",<br/>action: End.M.GTP6.D,<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::3"],<br/>args_offset: 8}
    GW-->>GW: aux map (gtp6d variant) 書き込み
    GW-->>Op: Created

    Note over Op,GW: Downlink: SRv6 → GTP-U/IPv6 (End.M.GTP6.E)

    Op->>GW: SidFunctionCreate<br/>{trigger_prefix: "fc00:1:6e::/64",<br/>action: End.M.GTP6.E,<br/>src_addr: "fc00:1::1",<br/>dst_addr: "fc00:3::1",<br/>args_offset: 8}
    GW-->>GW: aux map (gtp6e variant) 書き込み
    GW-->>Op: Created

    Note over Op,GW: Downlink: SRv6 → GTP-U/IPv4 (End.M.GTP4.E)

    Op->>GW: SidFunctionCreate<br/>{trigger_prefix: "fc00:1:4e::/56",<br/>action: End.M.GTP4.E,<br/>gtp_v4_src_addr: "10.0.0.1",<br/>args_offset: 7}
    GW-->>GW: aux map (gtp4e variant) 書き込み
    GW-->>Op: Created

    Note over Op,GW: GTP-U ↔ SRv6 変換 Ready
```

**args_offsetについて:** SIDの128ビット中、`args_offset` バイト目から Args.Mob.Session (TEID等) を格納します。Args.Mob.Session は GTP4 (End.M.GTP4.E、H.M.GTP4.D) が 9 バイト、GTP6 (End.M.GTP6.D、End.M.GTP6.D.Di、End.M.GTP6.E、H.M.GTP6.D) が 5 バイトで、SID に収まる範囲として GTP4 は 0-7、GTP6 は 0-11 を指定します。範囲外の値は API が拒否します。End.M.GTP6.D、H.M.GTP4.D、H.M.GTP6.D は引数を送り先の SID に書くので、`args_offset` は省略できず、0 も拒否されます。SID の先頭は locator なので、0 から書くと locator が上書きされ、パケットはどこにも届きません。End.M.GTP6.D.Di は `args_offset` を読みません。H.Encaps など Args.Mob.Session を書かない headend の mode は `args_offset` を使わず、Headendv4 は 0-15、Headendv6 は 0-11 を受け付けます。H.M.GTP4.D と H.M.GTP6.D は引数を `segments` の最後の SID (SRH[0]) に書き、外側の宛先には segment が 1 つのときだけ書きます。それより前の SID は設定した値のまま送るので、/128 の SID にも一致します。上の例では `fc00:3::3` に引数が入り、宛先の `fc00:2::1` は変わりません。End.M.GTP4.E と End.M.GTP6.E は自身の宛先アドレスから引数を読むので、`trigger_prefix` の長さは `args_offset`×8 ビット以下にします (`args_offset` 7 なら /56 以下、8 なら /64 以下)。End.M.GTP6.D は引数を最後の SID (SRH[0]) に書き、次の SID が最後の SID のときだけ宛先にも書きます。自身の SID には書かないので、自身の SID は /128 で登録できます。

End.M.GTP6.D が受け取る入力には 2 つの形があります。従来の gNB が SID 宛てに送る SRH の無い GTP-U/IPv6 (RFC 9433 §6.3) は、H.M.GTP6.D が headend の entry に対して行うのと同じく、`segments` の SR policy に `src_addr` を送信元として encap します。宛先は最初の SID で、引数は最後の SID に入ります。`segments` を指定せずに作った SID は、これまでどおり、そのようなパケットを kernel へ渡すか、SID を含む prefix の H.M.GTP6.D の headend に任せます。Segments Left が 1 以上の SRH の後ろに GTP-U を運ぶ形は Vinbero 独自のもので、SID は UDP と GTP-U のヘッダを取り除き、その SRH の次の SID へ送ります。これは `segments` の有無によりません。Segments Left が 0 の SRH の後ろの GTP-U は変換しません。

---

## FDB 動的学習フロー

L2VPN (P2MP) 構成でのMAC学習の内部動作。BPFデータプレーンとFDBWatcherが協調してFDBを管理する。

```mermaid
sequenceDiagram
    participant CE as CE機器
    participant XDP as XDP (データプレーン)
    participant FDB as BPF fdb_map
    participant FW as FDBWatcher
    participant BR as Linux Bridge

    Note over CE,BR: ローカルMAC学習 (H.Encaps.L2 encap時)

    CE->>XDP: L2フレーム (src=AA:BB:CC:DD:EE:01)
    XDP->>FDB: MAC lookup (bd_id, src_mac)
    alt 未学習
        XDP->>FDB: CreateFdb(bd_id, mac, {oif, is_remote=0})
        Note right of FDB: last_seen = bpf_ktime_get_ns()
    end
    XDP->>XDP: SRv6 encap → 転送

    Note over CE,BR: リモートMAC学習 (End.DT2 decap時)

    XDP->>XDP: SRv6パケット受信 → decap
    XDP->>FDB: MAC lookup (bd_id, inner_src_mac)
    alt 未学習
        XDP->>FDB: CreateFdb(bd_id, mac, {peer_index, is_remote=1})
    end
    XDP->>BR: decapされたL2フレームをbridge宛に転送

    Note over CE,BR: Netlink FDB同期

    BR->>FW: RTM_NEWNEIGH (bridge FDB更新)
    FW->>FW: AF_BRIDGE? 登録bridge? → フィルタ
    FW->>FDB: CreateFdb(bd_id, mac, {oif=link_ifindex})

    Note over CE,BR: エージング

    FW->>FW: 定期タイマー (aging_seconds)
    FW->>FDB: AgeFdbEntries(max_age_ns, keep)
    FDB-->>FW: deleted: N entries
    Note right of FDB: is_static=1のエントリは削除されない
```

**is_remote フラグの意味:**
- `is_remote=0`: ローカルCEから学習したMAC（H.Encaps.L2が記録）
- `is_remote=1`: リモートPEからSRv6経由で受信したMAC（End.DT2が記録）

---

## FDB 静的エントリ管理

オペレータが手動でFDBエントリを追加・削除する。静的エントリはエージングで削除されない。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero

    Op->>V: FdbCreate<br/>{bd_id: 100, mac: "aa:bb:cc:dd:ee:01", oif: 5}
    V-->>V: MAC パース → BPF fdb_map 書き込み (is_static=1)
    V-->>Op: Created

    Op->>V: FdbList
    V-->>Op: [{bd_id: 100, mac: "aa:bb:cc:dd:ee:01",<br/>oif: 5, is_static: true, is_remote: false},<br/>{bd_id: 100, mac: "aa:bb:cc:dd:ee:02",<br/>oif: 0, is_static: false, is_remote: true,<br/>last_seen: 123456789, age_ns: 5000000000}]

    Op->>V: FdbDelete<br/>{bd_id: 100, mac: "aa:bb:cc:dd:ee:01"}
    V-->>Op: Deleted
```

**last_seen と age_ns:**
- `last_seen`: `bpf_ktime_get_ns()` の値。vinberod が動くホストの起動時刻から数えるので、別のホストの時計とは比べられない
- `age_ns`: 最後に観測してからの経過時間（ナノ秒）。vinberod が応答を作るときに自分のホストの時計で計算する。エージングの対象にならないエントリ（静的エントリ、`last_seen=0`）では省略される

`vinbero fdb list` の AGE 列は `age_ns` を表示する。`age_ns` がないとき（この項目を持たない古い vinberod に接続した場合を含む）は `-` になる。

---

## plugin 拡張

XDPデータプレーンのtail call dispatchを利用して、ユーザー定義のBPF plugin を動的に登録する。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero
    participant PA as PROG_ARRAY (BPF map)

    Note over Op,PA: plugin の登録

    Op->>V: PluginRegister<br/>{map_type: "endpoint", index: 32,<br/>bpf_elf: <compiled_elf_bytes>,<br/>program: "my_counter"}
    V-->>V: ELF パース → プログラム検証
    V-->>V: tailcall_epilogue 呼び出しか bpf_tail_call を確認
    V-->>V: 共有map置換 (tailcall_ctx_map, stats_map等)
    V-->>V: BPFプログラムロード
    V->>PA: PROG_ARRAY[32] = loaded_program_fd
    V-->>Op: Registered

    Note over Op,PA: パケット処理フロー
    Note right of PA: XDP main → action判定 → tail_call(PROG_ARRAY, 32)<br/>→ my_counter実行 → tailcall_epilogue()

    Note over Op,PA: plugin の解除

    Op->>V: PluginUnregister<br/>{map_type: "endpoint", index: 32}
    V->>PA: PROG_ARRAY[32] を削除
    V-->>Op: Unregistered
```

**slot 範囲:**
- endpoint: 32-63（SID の action で選ぶ dispatch 先）
- headend_v4: 16-31（IPv4 headend の mode で選ぶ dispatch 先）
- headend_v6: 16-31（IPv6 headend の mode で選ぶ dispatch 先）
- headend_l2: 16-31（BD peer の mode で選ぶ dispatch 先）

**plugin 実装の制約:** 出口ごとに `tailcall_epilogue()` を経由して return する（統計を記録する）か、登録した slot と同じ種類の PROG_ARRAY へ `bpf_tail_call` で渡すこと（登録時にサーバが検査しますが、簡単な静的検査なので素の return を見逃すことがあります。[plugin-sdk.md](plugin-sdk.md#戻りの契約)）

### plugin aux (SID 単位の設定値)

plugin 作者が C で `struct <program>_aux { ... };` を宣言し `VINBERO_PLUGIN_AUX_TYPE` マクロでアンカーすると BTF に型が残る。サーバは SID 作成時に JSON を BTF 経由で bytes に encode し、`sid_aux_entry.plugin_raw` に書き込む。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero
    participant PS as PluginServer (registry)
    participant AM as sid_aux_map

    Op->>V: PluginRegister {map_type: "endpoint", index: 32,<br/>bpf_elf, program: "my_plugin"}
    V-->>PS: spec.Types.TypeByName("my_plugin_aux") を保存
    V-->>Op: Registered

    Op->>V: SidFunctionCreate<br/>{trigger_prefix: "fc00:1::100/128", action: 32,<br/>plugin_aux_json: '{"limit": 100, "src_mac": "aa:bb:cc:dd:ee:ff"}'}
    V->>PS: AuxType(slot=32) → *btf.Struct
    V-->>V: BTF walk → bytes (256B 以内)
    V->>AM: sid_aux_map[idx] = bytes (plugin_raw variant)
    V-->>Op: Created
```

well-known typedef (`vinbero_mac_t` / `vinbero_ipv4_t` / `vinbero_ipv6_t` / `vinbero_ipv4_prefix_t` / `vinbero_ipv6_prefix_t`) は encoder が文字列形式 (`"aa:bb:cc:dd:ee:ff"` / `"10.0.0.0/24"` 等) を自動パース。`plugin_aux_raw` (生 hex) との排他。

---

## 統計観測

XDPパケット処理のカウンタを参照・リセットする。`enable_stats: true` の設定が必要。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero
    participant BPF as stats_map (per-CPU)

    Op->>V: StatsShow
    V->>BPF: per-CPU stats_map 読み取り
    BPF-->>V: 各CPUのカウンタ
    V-->>V: CPU間で集計
    V-->>Op: [{name: "RX_PACKETS", packets: 10000, bytes: 1500000},<br/>{name: "PASS", packets: 8450, bytes: 1267500},<br/>{name: "DROP", packets: 50, bytes: 7500},<br/>{name: "REDIRECT", packets: 1500, bytes: 225000},<br/>{name: "ABORTED", packets: 0, bytes: 0}]

    Op->>V: StatsReset
    V->>BPF: 全CPU/全キーをゼロクリア
    V-->>Op: Reset OK
```

**グローバル per-action カウンタ:** RX_PACKETS, PASS, DROP, REDIRECT, ABORTED (XDP_ABORTED = BPF プログラム異常時の action)。tail-call target slot ごとの invocation 数は `StatsSlotShow` / `vinbero stats slot show` で取得 (builtin / plugin 共通)。

---

## エラーハンドリングとBulk操作

Create/Delete系APIは複数エントリの一括操作に対応しており、個別にエラーを報告する（部分成功パターン）。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero

    Note over Op,V: Bulk Create（部分成功）

    Op->>V: Headendv4Create<br/>{headendv4s: [<br/>  {trigger_prefix: "10.0.0.0/24", ...},<br/>  {trigger_prefix: "INVALID", ...},<br/>  {trigger_prefix: "10.2.0.0/24", ...}<br/>]}
    V-->>V: 10.0.0.0/24 → 成功
    V-->>V: INVALID → パースエラー（スキップして継続）
    V-->>V: 10.2.0.0/24 → 成功
    V-->>Op: {created: [{trigger_prefix: "10.0.0.0/24", ...},<br/>{trigger_prefix: "10.2.0.0/24", ...}],<br/>errors: [{trigger_prefix: "INVALID", reason: "parse error"}]}

    Note over Op,V: Bulk Delete（部分成功）

    Op->>V: Headendv4Delete<br/>{trigger_prefixes: ["10.0.0.0/24","10.99.0.0/24"]}
    V-->>V: 10.0.0.0/24 → 成功
    V-->>V: 10.99.0.0/24 → key not found
    V-->>Op: {deleted_trigger_prefixes: ["10.0.0.0/24"],<br/>errors: [{trigger_prefix: "10.99.0.0/24", reason: "not found"}]}

    Note over Op,V: リソース参照チェック（削除ブロック）

    Op->>V: VrfDelete {names: ["vrf100"]}
    V-->>V: SID map全走査: "fc00:3::3/128" が vrf100 を参照中
    V-->>Op: {errors: [{trigger_prefix: "vrf100",<br/>reason: "VRF is referenced by SID fc00:3::3/128"}]}

    Op->>V: VrfDelete {names: ["tenant-a"]}
    V-->>V: headend map走査: tenant-a の vrf_id に entry が残っている
    V-->>Op: {errors: [{trigger_prefix: "tenant-a",<br/>reason: "headend entries remain in this VRF: 1 of the operator (headend-v4 / headend-v6 delete or flush --vrf tenant-a)"}]}

    Op->>V: VrfBridgeDetach {vrf_name: "evi-100"}
    V-->>V: SID aux map走査: "fc00:3::3/128" が br100 を参照中
    V-->>Op: FailedPrecondition:<br/>"bridge is referenced by SID fc00:3::3/128"
```

VrfDelete は SID 参照のほかにも、ingress AC の残存と vrf-bgp binding の存在で拒否します。先に `VrfAcRemove` / `VrfBgpUnbind` で外してから削除します ([vrf.md](vrf.md) の lifecycle を参照)。

**エラーレスポンス構造:**
```
OperationError {
  trigger_prefix: string  // 失敗したエントリの識別子
  reason: string          // エラー理由
}
```

---

## L2 VLAN Cross-connect（End.DX2V）セットアップ

End.DX2Vは1つのSIDで複数VLANを異なる出力ポートにクロスコネクトする。MACアドレス学習・FDB・フラッディングは行わない（RFC 8986 Sec.4.10）。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant R3 as Router3 (Vinbero)

    Note over Op,R3: Phase 1: VLANテーブル作成

    Op->>R3: VlanTableCreate<br/>{table_id: 1, vlan_id: 100, interface_name: "eth1"}
    R3-->>R3: interface_name → ifindex解決 → BPF dx2v_map書き込み
    R3-->>Op: Created

    Op->>R3: VlanTableCreate<br/>{table_id: 1, vlan_id: 200, interface_name: "eth2"}
    R3-->>R3: interface_name → ifindex解決 → BPF dx2v_map書き込み
    R3-->>Op: Created

    Note over Op,R3: Phase 2: SID登録

    Op->>R3: SidFunctionCreate<br/>{trigger_prefix: "fc00:3::3/128", action: End.DX2V,<br/>table_id: 1}
    R3-->>R3: BPF sid_function_map + sid_aux_map書き込み
    R3-->>Op: Created

    Note over Op,R3: VLAN Cross-connect Ready
```

---

## リソース削除

登録の逆順で削除します。依存関係がある場合はエラーになります。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero

    Op->>V: BdPeerDelete {bd_ids: [100]}
    V-->>Op: Deleted

    Op->>V: HeadendL2Delete {targets: [{interface_name: "eth0", vlan_id: 100}]}
    V-->>Op: Deleted

    Op->>V: SidFunctionDelete {trigger_prefixes: ["fc00:3::3/128"]}
    V-->>Op: Deleted

    Op->>V: VrfBridgeDetach {vrf_name: "evi-100"}
    V-->>V: SID参照チェック → なし → OK
    V-->>V: FDBWatcher解除 + netlink: bridge削除
    V-->>Op: Deleted
```

### 一括削除 (Flush)

各制御リソース service に `*Flush` RPC があり、対象 map を一括でクリアする。サーバ側は List → iterate → 1 件ずつ Delete (BPF map iterator 中の mutation を避けるため 2 フェーズ) で実行、`deleted_count` を返す。

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero
    participant BPF as BPF map

    Op->>V: SidFunctionFlush {}
    V->>BPF: ListSidFunctions → keys[]
    loop 各 key
        V->>BPF: RemoveSidFunction(key, OwnerRPC)<br/>(BGP や plugin が所有する SID は残す)
        V-->>V: 削除できた SID の built-in aux だけ:<br/>auxAlloc.FreeOwner(idx, AuxOwnerBuiltin)
    end
    V-->>Op: {deleted_count: N}
```

partial flush 対応: `FdbFlush` は `bd_id` / `keep_static` で、`BdPeerFlush` は `bd_id` で、`VlanTableFlush` は `table_id` で範囲を絞れる。CLI では `--yes` 必須 (`vinbero sid flush --yes`)。

---

## 再起動時のReconcile

`state.json` からは Network Resource (Bridge / VRF) を netlink で復元する。`settings.pin_maps.enabled` を有効にしていると、制御 BPF map 自体も `/sys/fs/bpf/<path>/` から再利用されるので SID / Headend / FDB / BD peer 等のエントリも一緒に引き継がれる。

```mermaid
sequenceDiagram
    participant V as Vinbero
    participant K as Linux Kernel
    participant S as state.json
    participant P as /sys/fs/bpf/vinbero/

    V->>S: 状態ファイル読み込み
    S-->>V: {bridges: [...], vrfs: [...]}

    loop 各管理リソース
        V->>K: netlink: LinkByName(name)
        alt 存在する
            K-->>V: ifindex=42
            V->>V: ifindex更新
        else 存在しない
            K-->>V: not found
            V->>K: netlink: 再作成
            K-->>V: ifindex=55
        end
    end

    V->>S: 状態保存

    opt pin_maps.enabled
        V->>P: 既存 map を open-or-create (PinByName)
        P-->>V: 25 control-state maps (SID/Headend/FDB/...)
        V-->>V: RecoverAuxIndices (allocator 状態を復元)
    end
```

詳細は [persistence.md](persistence.md) 参照。pin 無効時は SID / Headend 等は全て空で起動するので外部コントローラから再投入する。
