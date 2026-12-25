# L2VPN / L3VPN データプレーン設計

## 概要

SRv6でL2VPN/L3VPNを実現するためのデータプレーン設計について記述します。
XDPのhot-pathでパケット転送を行い、カーネルbridgeをslow-path/学習に活用します。

## L3VPN (End.DT4/DT6/DT46)

### 仕組み

Linux VRFの `bpf_fib_lookup(params.ifindex=VRF)` を活用します。
VRFデバイスの作成は `VrfService/VrfCreate` APIで行います。device は一級 VRF オブジェクトの kernel facet として作られ (vrf_id も同時に割り当てられる)、SID登録時に `vrf_name` から ifindex を解決します。VRF オブジェクトの全体像は [vrf.md](vrf.md) を参照してください。

```
VrfCreate API → netlink: VRF作成 + table の unreachable default (+ vrf_id 割り当て)
SidFunctionCreate API → vrf_name → ifindex解決 → BPF map書き込み

パケット処理:
  SRv6パケット → SID照合 → sid_aux_entry.l3vrf.vrf_ifindex
    → デカプセル → bpf_fib_lookup(ifindex=VRF) → redirect
      (VRF table に無い宛先は unreachable default に当たり drop)
```

## L2VPN (End.DT2 + H.Encaps.L2)

### Bridge Domain (BD)

FDBのスコーピングにBridge Domain IDを使用します。VLANではなくBD IDでFDBをnamespace化することで、VLAN重複時の衝突を防ぎます。

BD自体の詳細な解説は [bridge_domain.md](bridge_domain.md) を参照してください。

### データフロー

```
H.Encaps.L2 送信側（customer port）

  XDP:
    ① headend_l2_map[(ifindex, vlan_id)] → headend_entry（bd_id含む）
    ② src MAC学習: fdb_map[(bd_id, src_MAC)] = {oif=ingress_ifindex}
       read-before-writeにより既存エントリと同じなら書き込みをスキップする
       リモートエントリ（is_remote=1）は上書きしない
    ③ dst MACチェック
       ├─ broadcast/multicast → BUM meta + XDP_PASS → TC clone-to-self flood
       ├─ fdb_map hit, local → XDP_PASS → bridge forwarding
       ├─ fdb_map hit, remote → bd_peer_map → SRv6 encap → redirect
       └─ fdb_map miss → BUM meta + XDP_PASS → TC clone-to-self flood

  bd_id == 0 の場合:
    MAC学習なし。全フレームを直接 H.Encaps.L2 で SRv6 encap する（P2P用）

End.DT2 受信側

  XDP:
    ① SID照合 → sid_aux_entry.l2.bd_id, bridge_ifindex
    ② デカプセル → inner L2フレーム
    ③ inner src MACをリモートエントリとして学習する
       bd_peer_reverse_map で outer src → peer_index を O(1) 解決
       Ethernet Segment の peer（index 32〜63）を指すエントリは書き換えない
    ④ fdb_map[(bd_id, dst_MAC)] lookup
       ├─ hit, local → bpf_redirect(oif)（fast-path）
       ├─ hit, remote → XDP_PASS（routing loop防止）
       └─ miss → bpf_redirect(bridge_ifindex) → bridge flood

FDBウォッチャー（補助）
  VrfBridgeAttach API呼び出し時に FDBWatcher に動的登録される
  Netlink RTM_NEWNEIGH → MasterIndex で bridge を特定 → bd_id タグ付きで fdb_map 同期
```

### BUM転送

XDPは1パケットに対して1アクションしか返せないため、パケットクローンができません。
BUMトラフィックはTC BPFのclone-to-selfパターンで対向PEに転送します。

処理の流れは以下の通りです。
1. XDPがBUMフレームを検出し、`bpf_xdp_adjust_meta` で vlan_id をメタデータに書き込んでXDP_PASSする
2. TC Mode 1がメタデータを読み取り、bd_peer_mapの各PEに対してclone_redirectで自分に再投入する
3. TC Mode 2 が個別の clone に SRv6 ヘッダを付与し、フレームの VLAN tag を inner frame に書き戻して redirect する

tag を書き戻すのは、kernel が tc より前に、外側の VLAN tag をパケットデータから `skb->vlan_tci` に移すためです。generic XDP でも native XDP でも同じです。この tag を `bpf_skb_vlan_pop` で外すと、次の tag (QinQ フレームの内側の tag) が同じように `skb->vlan_tci` に移ります。そこに残った tag は SRv6 パケットに付いて送信されるので、TC Mode 2 はこの tag も外します。inner frame には、外した tag を TPID と TCI (priority を含む) のまま戻します。xdp モードと既知 unicast がフレームを運ぶときと同じ形です。untagged の回線のフレームに付いた priority tag (VID 0) も戻します。NIC が XDP より前に外した tag (RX VLAN offload) も `skb->vlan_tci` に入っています。XDP はこの tag を見ていませんが、これも同じように戻します。tag が 3 つ以上あるフレームはコピーしません。

### Port VLAN

`headend_l2_map` のキーは `(ifindex, vlan_id)` です。
同じVLANでもポートごとに別のBDに紐付けできます。untaggedは `vlan_id=0` で表現します。

| ケース | キー | 意味 |
|--------|------|------|
| tagged | `(eth1, VLAN=100)` | eth1のVLAN 100をL2VPNにする |
| untagged | `(eth1, VLAN=0)` | eth1のuntaggedトラフィックをL2VPNにする |
| 同一VLANで別BD | `(eth1, 100)` と `(eth2, 100)` | 異なるBDに紐付ける |

### XDP MAC学習

XDPがbridgeより先にフレームを処理するため、H.Encaps.L2処理時にXDP側でsrc MACを `fdb_map` に書き込みます。bridgeに頼らずXDPだけでFDB構築が可能です。FDBウォッチャーはXDP_PASSで落ちたフレームの学習を補助します。

XDP のローカル学習はリモートエントリを上書きしません。End.DT2で学習されたリモートMACが、H.Encaps.L2側のローカル学習で壊されることを防ぎます。kernel の bridge が port で学習したと通知した MAC はそれを置き換え、受信した RT2 にも MAC Mobility で代わります ([srv6_bgp.md](./srv6_bgp.md#mac-mobility) を参照)。

### BPF map

| map | キー | 値 | 用途 |
|--------|------|-----|------|
| `sid_function_map` | IPv6 prefix（LPM） | action, flavor, aux_index | SID → Endpoint function |
| `sid_aux_map` | aux_index | vrf_ifindex, bd_id, bridge_ifindex | SID の behavior ごとのパラメータ |
| `headend_l2_map` | (ifindex, vlan_id) | segments, src_addr, bd_id | Port+VLAN → L2 encap設定 |
| `fdb_map` | (bd_id, MAC) | oif, is_remote, peer_index, bd_id | BD内のMAC → 出力先判定 |
| `bd_peer_map` | (bd_id, index) | headend_entry | BD内のリモートPE。index 0〜31 が flood slot、32〜63 が Ethernet Segment の peer、64〜127 が RT2 などの unicast だけの peer |
| `bd_peer_reverse_map` | (bd_id, src_addr) | peer_index | outer src → peer_indexの逆引き |

`bd_peer_map` の index の範囲と、1 BD に入る node 数（リモート PE 32 台、計 33 node）は [bum_mode.md](bum_mode.md#flood-slot-と-bd-の-node-数) を参照してください。MAC 学習は、学習先の peer が flood slot でも unicast の範囲でも同じように FDB エントリを書き換えます。書き換えないのは、制御プレーンが Ethernet Segment の peer を指したエントリだけです。

## リソース管理

VRF device も Bridge も `VrfService` API で、一級 VRF オブジェクトの facet として管理します ([vrf.md](vrf.md) 参照)。Vinbero が netlink でリソースを作成し、JSON状態ファイルで永続化します。再起動時にはReconcileで状態を復元し、boot 時に VRF オブジェクトへ facet として seed されます。

VrfBridgeAttach を呼ぶと、FDBWatcherへの登録も同時に行われます。登録の時点で bridge が既に持つ FDB も `fdb_map` に入ります。daemon の起動時は、state の bridge と bridge facet をすべて登録してから FDBWatcher を起動するので、再起動の前に bridge が学習していた MAC も `fdb_map` に戻ります。FDBWatcher は neighbour の event を購読してから、既存の FDB を別の request で読みます。購読が終わったとき (受信 buffer の溢れなど) は、encap の next hop の keeper と同じ待ち方と log で購読し直し ([vrf.md](vrf.md#encap-の-next-hop-の-neighbour))、既存の FDB を読み直します。その間に学習や移動した MAC は読み直しで `fdb_map` に入ります。その間に bridge が消した MAC は、ageing の pass が消すまで `fdb_map` に残ります。既存の FDB の読み込みが失敗したとき (kernel が dump を中断したときを含みます) は、購読し直しと同じ待ち方で読み直し、warning (`netlink listing incomplete; retrying`) を error が変わったときだけ出します。

`HeadendL2Create` で作った回線 (`headend_l2_map` と ESI) は state ファイルにも保存し、再起動時に戻します。`EsCreate` で作った Ethernet Segment (`esi_map`、operator が決めた DF と RT4 の RD を含む) も state ファイルに保存し、`pin_maps` の有無にかかわらず回線より前に戻します ([persistence.md](persistence.md#ethernet-segment))。手で作った BD peer の ESI は `pin_maps` でだけ残り、BGP の RT2 / RT3 / RT4 から作った peer と ES の member は経路の受信で戻ります。前回の BGP applier が書いた EVPN の FDB entry と peer は、BGP の有無にかかわらず XDP attach の前に消し、BGP を有効にしていれば経路の受信で書き直します。どちらも詳細は [persistence.md](persistence.md#l2-headend-の回線) と [vrf.md](vrf.md#永続化と-boot) を参照してください。削除・detach 時はどちらもSIDが参照していないかを確認し、参照がある場合はエラーを返します (VRF の削除はさらに ingress AC、vrf-bgp binding、attach 済み bridge の残存でも拒否します)。

API呼び出しの依存関係と利用シーケンスは [api_sequence.md](api_sequence.md) を参照してください。
