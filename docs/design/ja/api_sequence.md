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
- [L2 VLAN Cross-connect（End.DX2V）セットアップ](#l2-vlan-cross-connectenddx2vセットアップ)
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

    Op->>R1: HeadendL2Create<br/>{vlan_id: 100, interface_name: "eth0", bd_id: 100}
    R1-->>Op: Created

    Op->>R3: HeadendL2Create<br/>{vlan_id: 100, interface_name: "eth1", bd_id: 100}
    R3-->>Op: Created

    Note over Op,R3: Phase 4: リモートPE登録（両端）

    Op->>R1: BdPeerCreate<br/>{bd_id: 100, src_addr: "fc00:1::1",<br/>remote_src_addr: "fc00:3::3",<br/>segments: ["fc00:2::1","fc00:3::3"]}
    R1-->>Op: Created

    Op->>R3: BdPeerCreate<br/>{bd_id: 100, src_addr: "fc00:3::3",<br/>remote_src_addr: "fc00:1::1",<br/>segments: ["fc00:2::2","fc00:1::2"]}
    R3-->>Op: Created

    Note over Op,R3: L2VPN Ready
```

`bd_id > 0` の回線は、BD peer の `src_addr` と `segments` を使って encap します (回線自身の値は使いません)。`BdPeerCreate` の `remote_src_addr` に対向 PE の外側送信元アドレスを指定すると `bd_peer_reverse_map` に登録され、End.DT2 がその PE から届いたフレームの送信元 MAC を学習します。

上のシーケンスは R3 にだけ SID を登録しています。逆方向の通信にも同じ構成が要ります。R1 にも BD 100 の bridge を用意し、`fc00:1::2/128` をその bridge 宛ての `End.DT2` として登録してください。これが無いと、R3 が `fc00:1::2` へ送ったフレームは R1 で SID に一致せず、decap されません。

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

    Op->>R1: HeadendL2Create<br/>{vlan_id: 0, interface_name: "eth0", bd_id: 0,<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::3"]}
    R1-->>R1: interface_name → ifindex解決 → BPF map書き込み
    R1-->>Op: Created

    Op->>R3: HeadendL2Create<br/>{vlan_id: 0, interface_name: "eth1", bd_id: 0,<br/>src_addr: "fc00:3::3",<br/>segments: ["fc00:2::2","fc00:1::2"]}
    R3-->>Op: Created

    Note over Op,R3: P2P L2VPN Ready（MAC学習なし, BUMフラッディングなし）
```

**P2MPとの違い:**
- Bridge/FDBWatcher の作成が不要
- End.DX2（固定OIF）を使用、End.DT2（MAC学習テーブル参照）は使わない
- BdPeer の登録が不要（BUM複製なし）
- `HeadendL2Create` 自身の `src_addr` と `segments` で直接 encap する (`src_addr` を省略すると送信元は `::` になる)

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

color extended community (RFC 9012) が付いた VPN 経路を、SR Policy (RFC 9256 / RFC 9830) の transport segment list に乗せて転送する構成です。SR Policy は {color, endpoint} で識別し、operator の設定、BGP の学習経路、[control plane plugin](cplane-plugin.md) の宣言から candidate を選びます。本節は operator 定義の例です。BGP 学習は次節で扱います。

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

`SrPolicyCreate` に `advertise: true` を指定すると、ローカル定義の policy を distinguisher 0 としてそのまま BGP へ広報できます。同じ `{color, endpoint}` の distinguisher 0 に対しては、`SrPolicyCreate{advertise: true}` と `BgpAdvertiseSrPolicy` (`BgpWithdrawSrPolicy` を含む) は互いを拒否し、片方の service だけが広報を管理します。広報には in-process の BGP speaker (`--bgp-enabled`) と有効な IPv6 の `bgp.global.next_hop` が必要です。ローカルの policy は広報の検査より先に適用されるため、広報がエラーになってもローカルの policy は残ることがあります。最初の segment は policy を入れた headend での外側の宛先です。それが loopback、link-local、multicast の address のように、ほかの node から届かない address のときも、広報はそのまま送り、vinberod は address ごとに多くても 1 回 warning を出します。2 番目以降の segment は packed C-SID container でもよいので、この検査をしません。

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

受信時の best-path 選定は、まず `LLGR_STALE` でない候補を優先し (RFC 9494 §4.4)、その上で RFC 9256 §2.9 に従います。Preference が高い候補、次に protocol-origin (local > BGP > PCEP > plugin)、次に originator (AS 番号とアドレス) の小さい候補、最後に distinguisher の大きい候補が active になります。operator 定義 (origin local) と BGP 学習 (origin BGP) は同一の {color, endpoint} テーブルで競合し、同じ規則で選定されます。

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

`mode` は、その map の `PROG_ARRAY` に組み込みの program がある値と plugin の slot (`16-31`) だけを受け付け、`UNSPECIFIED`、IPv4 の `H.Insert`、L2 の mode などは作成時に拒否します。作成時点では slot に plugin が登録されているかは検査しません。登録するまでの間、global VRF の entry では kernel が転送するパケットを encap なしで出さないよう drop (`SLOT_EMPTY_DROP`) し、転送しないパケット (自ノード宛て、経路の無い宛先) は kernel へ渡します。tenant VRF の entry のパケットも kernel がその VRF で経路を引きますが、IRB のパケットは tail call に失敗した時点で drop (`PKT_PARSE_DROP`) します ([troubleshooting.md](troubleshooting.md#ingress-vrf--パース--srh--hop-limit))。

| service と `mode` | `segments` の個数 | `src_addr` の検査 |
|---|---|---|
| `Headendv4`: `H.Encaps`、`H.Encaps.Red`、`H.M.GTP4.D`<br/>`Headendv6`: `H.Encaps`、`H.Encaps.Red`、`H.M.GTP6.D` | 1〜10 個 | IPv6 ユニキャスト (IPv4、IPv4-mapped、loopback、link-local、multicast、zone 付きは拒否。到達性は検査しません)、または空文字 / `::` (このとき送信元は `::` で送出) |
| `Headendv6`: `H.Insert` | 1〜9 個 (元の宛先も SRH に入るため) | パケットに書かない (元の送信元を維持)。空文字または IP アドレスとして読めることだけを検査 |
| `Headendv6`: `H.Insert.Red` | 1〜10 個 | `H.Insert` と同じ |
| `Headendv4`: `H.M.GTP4.D` (F-TEID)<br/>`Headendv6`: `H.M.GTP6.D` (F-TEID) | 0〜10 個 (session の segment を使用) | パケットに書かない (session の送信元を使用)。空文字または IP アドレスとして読めることだけを検査 |
| plugin slot (`16-31`、`Headendv4` / `Headendv6`) | 0〜10 個 (CLI では `--segments` を省略可) | `H.Encaps` と同じ (空文字と `::` も可) |

`segments` では空文字と `::` は常に拒否します。先頭の要素は外側の宛先になるため、他のノードから到達できる IPv6 ユニキャストに限ります (IPv4、IPv4-mapped、loopback、link-local、multicast、zone 付きは拒否)。API が検査するのはアドレスの種類とスコープだけなので、到達性は運用者が確認してください。2 個目以降は SRH にだけ入るため、RFC 9800 の packed REPLACE-C-SID container (128 bit が上の範囲と同じ値になりうる) を許し、IPv4、`::`、zone 付きだけを拒否します。`Get` は指定した prefix ちょうどの entry だけを返し (それを含む広い prefix しか無ければ `NotFound`)、`Delete` もその prefix の entry が無ければ `not found` で始まるエラーを返します。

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

IPv6トラフィックへのSRv6挿入。H.InsertはSRHを既存IPv6ヘッダに挿入し、H.Encapsは外側IPv6ヘッダで完全にカプセル化する。

H.Insert と H.Insert.Red は、Hop-by-Hop Options header があるパケットにも、IPv6 header の直後に SRH を挿入する。このパケットを宛先まで届けるには、policy の最後の SID で PSP を有効にする。PSP で SRH を取り除くと、Hop-by-Hop Options header が再び IPv6 header の直後に来る。SRH が残っていると、Hop-by-Hop Options header がほかの拡張 header の後ろにあるため、宛先はパケットを破棄する (RFC 8200 第 4.1 節)。H.Encaps は元のパケットを外側の IPv6 header で包むので、この制約はない。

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
    V-->>Op: {action: End.X, nexthop: "fe80::1", oif: 2,<br/>flavor: UNSPECIFIED}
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

挿入した SRH は、その前に置かれた SRH の次の segment で終わります。policy は PSP なしで終えてもかまいません。Segments Left 0 の SRH の後ろに別の SRH がある packet を受けた SID は、RFC 8986 Sec.4.1 が次の header へ進むとおり、使い終えた SRH を除いて後ろの SRH を処理します。そのため、挿入した policy の最後の segment は End.DT4 でも、元の SRH に沿って進む End でもかまいません。network から届いた packet でも、この node の End や uN の shift が渡した packet でも同じです。除くのは使い終えた SRH 1 つで、その後ろの 2 つ目は SID の behavior に任せます。uB6 は先頭の SRH で処理する C-SID が残っていないことを確かめてから、その SRH を除きます。ほかの C-SID の behavior (uN、uA、uT、REPLACE-CSID) と plugin の SID には、届いたままの packet を渡すので、これらで終わる policy は PSP で終えます。

作成時の検査: End.B6 は 1〜9 個の segment と `H_INSERT` か `H_INSERT_RED`、End.B6.Encaps は 1〜10 個の segment と `H_ENCAPS` か `H_ENCAPS_RED` だけを受け付ける (`UNSPECIFIED` は `H_INSERT` / `H_ENCAPS` として動く)。segment が無い、多すぎる、または action が実行しない mode の SID は data plane がすべての packet を捨てるか別の mode で動くので、作成を失敗させる。End.DX2 も同じ理由で 0 でない `oif` を必須とする。End.B6.Encaps は `src_addr` を外側の IPv6 header の送信元に書くので、IPv6 address (`::` 以外) を必須とする。End.B6 の insert は `src_addr` を読まないので、省略してよい。最初の segment は外側の宛先なので IPv6 address でなければならず、IPv4、IPv4-mapped、`::`、zone 付きの address を拒否する。2 番目以降の segment は SRH の中だけを運ばれ、128 bit が IPv4-mapped address に見える packed REPLACE-C-SID container でもよいので、IPv4、`::`、zone 付きの address だけを拒否する。`Get` と `List` はそうした container を IPv4-mapped の形 (`::ffff:0.3.0.2`) で返し、`Create` はそれをそのまま受け付ける。End.AS と End.M.GTP6.D の segment も同じ規則に従う。

[圧縮した SID 列の binding SID (uB6)](usid.md) を作るには、`END_B6_ENCAPS_NEXT` または `END_B6_ENCAPS_REPLACE` を選び、End.B6.Encaps と同じ項目で policy を指定します。prefix と長さはそれぞれ uA、End(REPLACE) と同じです。`locator_ref` を渡して function を割り当てることもできます。Get と List は指定した action と、bit 単位の block 長、C-SID 長を返します。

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

`Args.Mob.Session` (TEID などのセッション情報) は 128 bit SID の `args_offset` バイト目から格納され、範囲外の値は作成時に API が拒否します。

| behavior / mode | `Args.Mob.Session` | 受け付ける `args_offset` | `Args.Mob.Session` の読み書き位置 | `trigger_prefix` の条件 |
|---|---|---|---|---|
| `H.M.GTP4.D` (`Headendv4`) | 9 バイト | `1`〜`7` (送り先 SID の locator を上書きしないよう `0` は拒否) | `segments` の最後の SID (`SRH[0]`) に書き、segment が 1 個のときだけ外側 DA にも書く | IPv4 prefix |
| `H.M.GTP6.D` (`Headendv6`) | 5 バイト | `1`〜`11` (`0` は拒否) | `H.M.GTP4.D` と同じ | IPv6 prefix |
| `End.M.GTP6.D` (`SidFunction`) | 5 バイト | `1`〜`11` (`0` は拒否) | 最後の SID (`SRH[0]`) に書き、次の SID が最後のときだけ外側 DA にも書く (自身の SID には書かない) | `/128` で登録可 |
| `End.M.GTP4.E` / `End.M.GTP6.E` (`SidFunction`) | 9 バイト (`GTP4.E`) / 5 バイト (`GTP6.E`) | `0`〜`7` (`GTP4.E`) / `0`〜`11` (`GTP6.E`) | 自身の宛先アドレスから読む | `args_offset × 8` bit 以下 (`7` なら `/56` 以下、`8` なら `/64` 以下) |
| `End.M.GTP6.D.Di` (`SidFunction`) と `Args.Mob.Session` を書かない headend mode | 不使用 | `0`〜`11` (`GTP6.D.Di`、`Headendv6`) / `0`〜`15` (`Headendv4`) | 無視 | 通常の prefix 条件 |
| F-TEID の gate: `H.M.GTP4.D` (F-TEID、`Headendv4`) / `H.M.GTP6.D` (F-TEID、`Headendv6`) | gate では不使用 | `0`〜`15` (`Headendv4`) / `0`〜`11` (`Headendv6`) | 無視。送信元、segment、offset は session の entry が決め、`MUP_ARGS_OFFSET_NONE` なら引数を書き込まない | IPv4 / IPv6 prefix |

`SRH[0]` より手前の SID は設定した値のまま送るため、`/128` の SID にも一致します (上の例では `fc00:3::3` に引数が入り、外側宛先の `fc00:2::1` は変わりません)。

End.M.GTP6.D が受け取る入力には 2 つの形があります。従来の gNB が SID 宛てに送る SRH の無い GTP-U/IPv6 (RFC 9433 §6.3) は、H.M.GTP6.D が headend の entry に対して行うのと同じく、`segments` の SR policy に `src_addr` を送信元として encap します。宛先は最初の SID で、引数は最後の SID に入ります。`segments` を指定せずに作った SID は、これまでどおり、そのようなパケットを kernel へ渡すか、SID を含む prefix の H.M.GTP6.D の headend に任せます。Segments Left が 1 以上の SRH の後ろに GTP-U を運ぶ形は Vinbero 独自のもので、SID は UDP と GTP-U のヘッダを取り除き、その SRH の次の SID へ送ります。これは `segments` の有無によりません。Segments Left が 0 の SRH の後ろの GTP-U は変換しません。End.M.GTP6.D.Di は SR policy を持ちません。`segments` と `src_addr` を受け付けますが使わず、`SidFunctionCreate` はそれらを指定して作った SID を挙げて警告を記録します。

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
    alt 未学習 (非 group MAC)
        XDP->>FDB: CreateFdb(bd_id, mac, {oif, is_remote=0})
        Note right of FDB: last_seen = bpf_ktime_get_ns()
    else 動的ローカルエントリ
        XDP->>FDB: last_seen を更新 (ポート移動時は oif も更新)
    end
    XDP->>XDP: SRv6 encap → 転送

    Note over CE,BR: リモートMAC学習 (End.DT2 decap時)

    XDP->>XDP: SRv6パケット受信 → decap
    XDP->>XDP: bd_peer_reverse_map(bd_id, outer_src) → peer_index
    XDP->>FDB: MAC lookup (bd_id, inner_src_mac)
    alt 既知の非 plugin peer かつ非 group MAC
        XDP->>FDB: {peer_index, is_remote=1} を記録・更新し last_seen を更新
        Note right of FDB: 静的エントリと ES peer (32..63) は上書きしない
    end
    XDP->>BR: decapされたL2フレームをbridge宛に転送

    Note over CE,BR: Netlink FDB同期

    BR->>FW: RTM_NEWNEIGH (bridge FDB更新)
    FW->>FW: AF_BRIDGE? 登録bridge? → フィルタ
    FW->>FDB: CreateFdb(bd_id, mac, {oif=link_ifindex})

    Note over CE,BR: エージング

    FW->>FW: 定期タイマー (settings.fdb_aging_seconds)
    FW->>FDB: AgeFdbEntries(max_age_ns, keep)
    FDB-->>FW: deleted: N entries
    Note right of FDB: is_static=1のエントリは削除されない
```

`fdb_map` の値は `fdb_entry` です。`is_remote` が転送先の種類を選び、どちらもフレームが届く前から学習または設定できます (`FdbCreate`、BGP RT2、control-plane plugin)。
- `is_remote=0`: ローカルの port `oif` (H.Encaps.L2 や FDBWatcher が学習したもの、`FdbCreate` が書いたもの) と、`peer_index` の場所に置くその先の回線の VLAN ([bridge_domain.md](bridge_domain.md#コアから届くフレームに回線の-tag-を付ける))
- `is_remote=1`: `peer_index` (外側送信元が `bd_peer_reverse_map` に一致したときに End.DT2 が学習したもの、BGP RT2 や plugin が書いたもの)。EVPN peer では、service SID を locator 長でマスクしたアドレス (SID に使える構造が無ければ `/48`) を reverse map のキーにするため、SID の locator の外から送信する PE は一致しません。`BdPeerCreate` は `remote_src_addr` を登録し、省略時は `src_addr` を使います。

ローカル・リモートとも、新しい動的 entry には BD の学習上限 (`settings.l2.bridge_domains[].max_learned_macs`) の空きが要ります。上限に達すると、新しい MAC からのフレームは転送しますが MAC は学習せず、その MAC 宛てのフレームは flood します。End.DT2 は plugin 所有の peer (owner tag が `plugin:` で始まる) を学習しません。この除外は peer の dispatch 先ではなく owner tag で決まるため、plugin slot を使う operator の peer からは学習します。

`settings.fdb_aging_seconds` の既定値は 300 秒です。`0` にすると全体のエージングは止まりますが、xdp mode の BD と、FDBWatcher に bridge を登録した tc mode の BD では、30 秒周期の pass が 300 秒を超えたローカルの動的 entry をエージングします。kernel の bridge がまだ持っている entry は残します。bridge を登録していない tc mode の BD はこの pass の対象外です。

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

`PluginUnregister` は SID、L3 headend entry、BD peer がその slot を参照していても拒否せず、その slot 向けに確保した独立 aux も解放しません。独立 aux が残っていれば警告をログに出すため、`PluginAuxFree` または `PluginAuxPurge` で解放します。slot が空の間、最初の dispatch に失敗したパケットのうち kernel が転送するものは drop (`SLOT_EMPTY_DROP`) します。headend entry では転送しないパケットをそのまま kernel へ渡し、SID では後段の global VRF の `headend_v6_map` を引いてから一致しなければ kernel へ渡します。SRH が無いとき、endpoint の plugin slot に入るのは内側が IPv4、IPv6、Ethernet のパケットだけです。behavior から次の local SID への引き渡しに失敗したパケットは drop し、`LOCAL_HANDOFF_DROP` を数えます。tenant VRF の L3 headend entry のパケットは通常 kernel がその VRF で経路を引きますが、IRB のパケットは tail call に失敗した時点で drop (`PKT_PARSE_DROP`) し、空の `headend_l2` slot を使う BD peer 宛ての既知ユニキャストも drop (`PKT_PARSE_DROP`) されます。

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
    V-->>Op: [{name: "RX_PACKETS", packets: 10000, bytes: 1500000},<br/>{name: "PASS", packets: 8450, bytes: 1267500},<br/>{name: "DROP", packets: 50, bytes: 7500},<br/>{name: "REDIRECT", packets: 1500, bytes: 225000},<br/>{name: "ABORTED", packets: 0, bytes: 0},<br/>... (全 STATS_MAX カウンタ)]

    Op->>V: StatsReset
    V->>BPF: 全CPU/全キーをゼロクリア
    V-->>Op: Reset OK
```

`StatsShow` は `stats_map` の全カウンタを返します。全体アクションの 5 カウンタ (`RX_PACKETS`、`PASS`、`DROP`、`REDIRECT`、および BPF 実行異常時の action である `ABORTED`) に加え、原因別の drop・引き継ぎ・BUM カウンタもすべて含まれます ([troubleshooting.md](troubleshooting.md))。tail-call target slot ごとの実行回数は `StatsSlotShow` / `vinbero stats slot show` で取得します (組み込みと plugin 共通)。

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

`VrfDelete` は ingress AC、`vrf-bgp` binding、attach 済みの bridge facet、この VRF に付いた IRB facet (または別の VRF からこの L3 VRF を参照する IRB facet)、この VRF に残る headend entry、SID 参照、plugin の decap-VRF grant のいずれかが残っている間は拒否します。先に `VrfAcRemove`、`VrfBgpUnbind`、`VrfIrbDetach`、`VrfBridgeDetach`、`Headendv4/v6Delete` または `Flush`、`SidFunctionDelete`、または control-plane plugin の宣言からの除去や `CplanePluginUnregister` で参照を外してから削除します ([vrf.md](vrf.md#削除))。headend の entry が消えても RPC や plugin の所有者記録だけが残っていることがあり、その記録があるだけでも削除は拒否されます。RPC の記録は対象 VRF の scoped flush (`Headendv4Flush` / `Headendv6Flush`) で、plugin の記録は所有する plugin 側 (宣言の変更または登録解除) で消してください。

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

    Op->>V: VrfDelete {names: ["evi-100"]}
    V-->>Op: Deleted
```

`VrfBridgeDetach` は bridge facet を外して bridge を削除するだけで、VRF オブジェクト自体は残ります。VRF ごと消すときは最後に `VrfDelete` を呼びます。SID の `bridge_name` と `vrf_name` は Linux の interface 名で解決するため、失敗するのは interface が無いときだけです (`uT` / `End.T(REP)` では VRF でない link も拒否します)。headend の `vrf_name` は登録済みの VRF ID でなければなりません。

| 順序を誤った呼び出し | 返されるエラー |
|---|---|
| `interface` の無い `bridge_name` を指定して `SidFunctionCreate` (`End.DT2` / `End.DT2M`) | entry ごとのエラー: `bridge "<name>": ...` (interface 未存在) |
| `interface` の無い `vrf_name` を指定して `SidFunctionCreate` (`End.DT4` / `DT6` / `DT46` / `End.T` / `uT` / `End.T(REP)`) | entry ごとのエラー: `vrf "<name>": ...` (interface 未存在)。`uT` / `End.T(REP)` は VRF でない link も `"<name>" is a <type> device, not a vrf` で拒否 |
| 登録済みでない `vrf_name` を指定して `Headendv4Create` / `Headendv6Create` | entry ごとのエラー: `unknown VRF "<name>"` |
| `PluginRegister` より前に `plugin_aux_json` 付きで `SidFunctionCreate` | entry ごとのエラー: `plugin at slot <N> does not declare <program>_aux BTF; register a plugin that uses VINBERO_PLUGIN_AUX_TYPE` |
| IRB facet が残る、exporter 以外の End.DT2/DT2M が bridge の ifindex を参照している、または実行時に追加した port (`VrfBridgeMemberAdd`) がまだ enslave されている状態で `VrfBridgeDetach` | `FailedPrecondition` (残っている IRB facet、参照中の SID、または実行時追加 port を通知) |
| AC、binding、bridge、IRB、headend entry、SID、plugin の decap-VRF grant が残っている、または headend の値の無い RPC / plugin の所有者記録が残ったまま `VrfDelete` | entry ごとのエラー (残っている参照を通知し、AC・binding・facet・headend entry では外し方も併記) |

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

範囲を絞った flush にも対応しています。`Headendv4Flush` と `Headendv6Flush` は `vrf_name` (省略時は global VRF) または `all_vrfs` で対象を選び、BGP や plugin の entry は残して RPC 所有および所有者記録の無い entry を削除します。`SidFunctionFlush` も RPC 所有および所有者記録の無い SID を削除し、`release_holds` を付けると operator の hold も解除します。`FdbFlush` は `bd_id` / `keep_static` で、`BdPeerFlush` は `bd_id` で、`VlanTableFlush` は `table_id` で範囲を絞れます。CLI では `--yes` が必須です (`vinbero sid flush --yes`)。

---

## 再起動時のReconcile

`state.json` からは、管理対象の kernel device (Bridge、VRF、IRB facet、実行時に attach した device) に加え、VRF ID、実行時の AC と ingress policy、API で作った L2 headend 回線 (`HeadendL2Create`)、Ethernet Segment (`EsCreate`)、実行時の locator、実行時の `vrf-bgp` binding を復元します。`--bgp-enabled` で起動したときは、さらに自動広報の service SID、ローカル SR Policy、MUP 経路、明示的な BGP 広報、実行時の BGP peer・keychain・policy も復元します。消えた管理対象の Bridge と VRF は作り直します。実行時に attach した device は、残っていれば reattach し、消えていれば記録を削除します。保存した L2 回線は、保存時と同じ ifindex、名前、MAC を持つ interface にだけ戻します。どれかが変わっていれば、その記録と entry を削除し、`pin_maps` が有効でも回線を作り直す必要があります。`settings.pin_maps.enabled` を有効にすると、pin された制御 BPF map も `settings.pin_maps.path` (既定 `/sys/fs/bpf/vinbero`) から再利用し、map だけに書かれる entry (SID、L3 headend、静的 FDB、operator の BD peer、VLAN table、SID hold) も引き継がれます。

```mermaid
sequenceDiagram
    participant V as Vinbero
    participant P as settings.pin_maps.path
    participant S as state.json
    participant K as Linux Kernel

    V->>P: 制御 map を open-or-create (pin_maps.enabled なら pin 済みのものを再利用)
    P-->>V: 制御 map (SID / Headend / FDB / BD peer / ...)
    V-->>V: RecoverAuxIndices + RecoverSidHolds

    V->>S: 状態ファイル読み込み
    S-->>V: {vrfs, bridges, irbs, devices, vrf_objects,<br/>runtime_l2_circuits, runtime_locators, ...}
    V->>V: Ethernet Segment (esi_map) と L2 回線 (headend_l2_map) を復元

    loop 各管理対象の kernel リソース
        V->>K: netlink: LinkByName(name)
        alt 存在する
            K-->>V: ifindex=42
            V->>V: adopt と ifindex 更新
        else 存在しない
            K-->>V: not found
            V->>K: netlink: 再作成
            K-->>V: ifindex=55
        end
    end

    V->>S: reconcile 後の状態保存
    V->>V: AC、locator、binding を復元し、<br/>(BGP 有効時) service SID、SR Policy、経路を復元
```

詳細は [persistence.md](persistence.md) を参照してください。pin が無効のとき、`state.json` に記録を持たない BPF map 直接書き込みの entry (`sid create`、`hv4` / `hv6 create`、`peer create`、`vt create`、`fdb create`、SID hold) は空で起動するため、外部コントローラから再投入します。`settings.sid_hold_time_sec` の既定値は `0` で、hold は無効です。正の値なら、削除した `/48` 以上の SID をその時間だけ保持します。hold が再起動を越えるのは `pin_maps` があるときだけで、再起動時は pin 済みの hold の期間を最初から数え直します。pin しない hold は再起動で消え、外部のコントローラから再投入することもできません。
