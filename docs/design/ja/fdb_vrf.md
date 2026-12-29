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
       ├─ broadcast/multicast → tc mode は BUM meta + XDP_PASS → TC clone flood、xdp mode は devmap flood
       ├─ IRB gateway MAC → L3 VRF でルーティング
       ├─ fdb_map hit, local → tc mode は XDP_PASS（bridge 転送）、xdp mode は oif へ redirect
       ├─ fdb_map hit, remote → bd_peer_map → SRv6 encap → redirect
       └─ fdb_map miss → tc mode は BUM meta + XDP_PASS → TC clone flood、xdp mode は devmap flood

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
       ├─ hit, local → oif へ redirect（fast-path）
       ├─ hit, remote → flood: devmap（xdp mode）または bridge_ifindex（どちらも無ければ drop）
       └─ miss（または group 宛先）→ flood: devmap（xdp mode）または bridge_ifindex（どちらも無ければ drop）

FDBウォッチャー（補助）
  VrfBridgeAttach API呼び出し時に FDBWatcher に動的登録される
  Netlink RTM_NEWNEIGH → MasterIndex で bridge を特定 → bd_id タグ付きで fdb_map 同期
```

### BUM転送

既定の `tc` mode (`settings.l2.bum_mode: tc`。XDP の devmap で flood する `xdp` mode は [bum_mode.md](bum_mode.md) を参照) では、XDP は 1 パケットに 1 つの action しか返せないため、BUM フレームの複製を TC BPF に渡します。TC は peer の登録されている flood 用 slot ごとに 1 コピーを作り、`HEADEND_FLAG_FLOOD_EXCLUDE` の付いた peer と、送信元 AC と同じ Ethernet Segment の peer には送りません。peer の無い slot にも送りません。フレームが BUM の metadata を持てないときは TC はコピーを作らず、bridge のローカル flood だけが残ります。devmap がまだ無い xdp mode の BD (まだ用意していない、または control plane が xdp mode で扱えない BD) は、BUM を TC の複製に、ローカルユニキャストを bridge に任せます (tc mode と同じです)。devmap があれば、xdp mode はローカルユニキャストを別の port へ転送し、受信 port 自身で学習した MAC 宛てのフレームは drop します (`L2_HAIRPIN_DROP`)。

処理の流れは以下の通りです。
1. XDPがBUMフレームを検出し、`bpf_xdp_adjust_meta` で vlan_id をメタデータに書き込んでXDP_PASSする
2. TC Mode 1 がメタデータを読み取り、bd_peer_map の PE のうちフレームを flood する各 PE に対して clone_redirect で copy device (`vinbero-bum`) の ingress に投入する
3. TC Mode 2 が個別の clone に SRv6 ヘッダを付与し、フレームの VLAN tag を inner frame に書き戻して redirect する

tag を書き戻すのは、kernel が tc より前に、外側の VLAN tag をパケットデータから `skb->vlan_tci` に移すためです。generic XDP でも native XDP でも同じです。この tag を `bpf_skb_vlan_pop` で外すと、次の tag (QinQ フレームの内側の tag) が同じように `skb->vlan_tci` に移ります。そこに残った tag は SRv6 パケットに付いて送信されるので、TC Mode 2 はこの tag も外します。inner frame には、外した tag を TPID と TCI (priority を含む) のまま戻します。xdp モードと既知 unicast がフレームを運ぶときと同じ形です。untagged の回線のフレームに付いた priority tag (VID 0) も戻します。NIC が XDP より前に外した tag (RX VLAN offload) も `skb->vlan_tci` に入っています。XDP はこの tag を見ていませんが、これも同じように戻します。tag が 3 つ以上あるフレームはコピーしません。

copy device は、vinberod が起動時に作る veth です。相手側の端 (`vinbero-bum-p`) は down のままにするので、copy device は自分からは何も送らず、clone のほかは何も受け取りません。TCX ingress に `vinbero_tc_ingress` を載せ、XDP の program は載せません。clone を入力ポートの ingress に戻すと、generic XDP では clone が XDP の program をもう一度通ります。そのときには kernel が外側の VLAN tag を `skb->vlan_tci` に移しているので、tag 付きの回線の clone は、そのポートの untagged の回線 (`{ifindex, 0}`) のフレームとして扱われ、QinQ のフレームの clone は内側の tag の回線のフレームとして扱われます。default-deny なら破棄され、そこに別の顧客の回線があれば、その回線の peer へ encap されます。copy device に入れた clone は XDP を通らないので、generic XDP でも native XDP でも同じ経路で encap されます。TC Mode 2 は、送信元の AC を `skb->cb` から読み、その AC の ingress VRF と FIB を引きます。`skb->cb` の要求を受け取るのは、copy device の上か、要求が名指す送信元の AC の上だけです。copy device が無い間は、clone は送信元の AC へ行きます。ほかの device では、その bytes は別のものです (qdisc、GRO、veth の相手側の stack が自分の値を残します)。そのフレームはそのまま先へ進みます。ただし、Vinbero の XDP program の BUM の metadata も持っていれば、それは受け取らなかったコピーで、破棄します (後述)。encap したコピーは要求を消してから送るので、veth の相手側の tc の program は、この node でも、generic XDP の別の node でも、それを要求として受け取りません。copy device に名前を付けたときに送信元の AC へ戻る途中のコピーは、そこで受け取ります。copy device の名前を外したときに copy device へ向かう途中のコピーは受け取らず、相手側が down の copy device はそれをどこへも送りません。`graceful_restart` の再起動では、vinberod は copy device の以前の program を自分の program に差し替える前に、copy device の名前を自分の program に渡します。そのため、AC の上の以前の program がまだ作るコピーも受け取ります。copy device より前に作られた program が作り、以前の marker を付けて送信元の AC に戻ったコピーも、そのフレームの BUM の metadata を持ち、その AC の回線を名指していれば、そこで受け取ります。AC の上で受け取る要求は、その AC 自身の回線 (BD と VLAN) と、flood が送る先の peer を名指していなければなりません。veth の向こうの送信元がその bytes を選べるからです。受け取らなかったコピーは、どちらの marker でも、そのフレームの BUM の metadata を持っていれば破棄して `BUM_TC_COPY_DROP` に数えるので、2 度目の flood はしません。持っていなければ、通常のフレームとして進みます。vinberod は自分で作った veth に interface alias を付け、alias のない同じ名前の device は使わず、削除もしません。copy device を用意できないとき (vinberod が作ったのでない device や XDP の program が載った device が同じ名前である、同じ namespace の別の vinberod が使っていて ingress に別の TCX の program が載っている、相手側が同じ namespace の `vinbero-bum-p` でない、TCX の program を attach できないなど) と、vinberod の動作中に copy device が削除されたときは、警告をログに出し、clone を入力ポートの ingress に戻します。copy device が down の間、XDP の program が載っている間、相手側が別の namespace にある間、vinberod の TCX の link が外れている間も、警告を出して clone を入力ポートに戻します。通知を受け取れなかった削除や変化は、device watch の sweep が見つけます。sweep は、watch が subscribe している間、1 分ごとに動きます。`graceful_restart` の再起動中は、`TakeOverPrograms` まで、以前の process の program は自分の copy device の設定のままです。vinberod は copy device の相手側を、再利用する device でも、何かが相手側を up にしたときも down に保ち、ingress に TCX の program が残っていないときだけ device を削除します。`vinbero device attach` は copy device を拒否します。別の vinberod が印を付けた copy device も、どの名前で指定されても拒否し、`vinbero-bum` という名前のほかの interface はこれまでどおり attach します。native XDP ではそれで動きますが、generic XDP では上の問題が残ります。vinberod が止まると copy device を削除します。`graceful_restart` では残します ([persistence.md](persistence.md#xdp-program-の-attach))。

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

XDP のローカル学習はリモートエントリを上書きしません。End.DT2で学習されたリモートMACが、H.Encaps.L2側のローカル学習で壊されることを防ぎます。local の frame はリモートエントリの経過時間も更新しないので、この PE に移ってきたホストの frame が、core から学習したエントリを生かし続けることはありません。control plane が MAC を引き継ぐか、エントリが ageing で消えます。group bit の立った送信元 MAC (broadcast と multicast) は学習せず、group MAC 宛ての frame は FDB を引かずに flood します。kernel の bridge が port で学習したと通知した MAC はそれを置き換え、受信した RT2 にも MAC Mobility で代わります ([srv6_bgp.md](./srv6_bgp.md#mac-mobility) を参照)。
tc モードでは、ホストが元の port に戻って bridge が通知を出さずにエントリを更新した場合も、XDP の通知で受信した RT2 から MAC を引き継げます。
AC の port 自体がその BD の bridge に属し、AC が自 PE のどの Ethernet Segment にも属していないことが条件です。
segment 上では、bridge が MAC を学習したときの通知でのみ引き継ぎます。

### BPF map

| map | キー | 値 | 用途 |
|--------|------|-----|------|
| `sid_function_map` | IPv6 prefix（LPM） | action, flavor, aux_index | SID → Endpoint function |
| `sid_aux_map` | aux_index | vrf_ifindex, bd_id, bridge_ifindex | SID の behavior ごとのパラメータ |
| `headend_l2_map` | (ifindex, vlan_id) | segments, src_addr, bd_id | Port+VLAN → L2 encap設定 |
| `fdb_map` | (bd_id, MAC) | oif, is_remote, peer_index (local では回線の VLAN), bd_id | BD内のMAC → 出力先判定 |
| `bd_peer_map` | (bd_id, index) | headend_entry | BD内のリモートPE。index 0〜31 が flood slot、32〜63 が Ethernet Segment の peer、64〜127 が RT2 などの unicast だけの peer |
| `bd_peer_reverse_map` | (bd_id, src_addr) | peer_index | outer src → peer_indexの逆引き |

`bd_peer_map` の index の範囲と、1 BD に入る node 数（リモート PE 32 台、計 33 node）は [bum_mode.md](bum_mode.md#flood-slot-と-bd-の-node-数) を参照してください。MAC 学習は、学習先の peer が flood slot でも unicast の範囲でも同じように FDB エントリを書き換えます。書き換えないのは、制御プレーンが Ethernet Segment の peer を指したエントリだけです。

## IRB の転送

[RT5 と IRB の例](srv6_bgp.md#rt5-と-irb-で-subnet-間をルーティングする) で、`10.1.0.10` は `10.2.0.20` 宛の packet を BD 100 の gateway MAC に送ります。
XDP は L2 headend 回線から BD を特定し、宛先 MAC がその BD の gateway に一致すると、FDB を引く前に `blue` でルーティングします。

両方式とも、XDP は headend 経路かリモートの BD peer を選んでから TTL または Hop Limit を確認します。
値が 1 以下なら `HOP_LIMIT_DROP` で破棄し、それ以外は 1 減らします。

### 対称 IRB

PE 1 は宛先が自分の SID でも SID として処理せず、`blue` の headend 経路を引きます。
`10.2.0.20/32` (RT2) があればその経路を、なければ `10.2.0.0/24` (RT5) を使い、PE 2 の End.DT4 に向けて encap します。
PE 2 が decap して自分の `blue` の FIB を引くので、PE 1 に BD 200 の FDB は不要です。

headend 経路がないときや[ローカル経路が優先されるとき](vrf.md#connected-prefix-と自分のアドレス)は、XDP は packet をそのまま kernel に渡します。
選んだ経路の slot に program がなければ `PKT_PARSE_DROP` で破棄します。

### 非対称 IRB

PE 1 でルーティングし、PE 2 で bridge するには、PE 1 の入口の BD 100 に `irb-attach` で `--mode asymmetric` を指定します。
PE 1 にも出口の BD 200 を作り、`irb-attach` で `blue` に接続して `10.2.0.0/24` 内の gateway を設定します。
RT `65000:200` で BD 200 の RT2 を取り込みます。

PE 1 は `blue` の kernel FIB から出口の SVI と宛先 MAC を求めます。
取り込んだ MAC+IP を SVI の neighbour table に登録するには、BD 200 にも `--mode asymmetric` を指定するか、対称 IRB のまま `--arp-nd-suppression` を指定します。

BD 200 の FDB がリモートの PE を指し、BD peer があれば、XDP は送信元と宛先の MAC を書き換えて L2 で encap します。
neighbour が未解決のときや、FDB に宛先がない、宛先がローカル、BD peer がないときは frame をそのまま kernel に渡します。
[`blue` の table を閉じる unreachable default](vrf.md#kernel-device-facet) に一致すると、XDP は L3 headend 経路を引き、RT5 を使えます。
開いた table で経路がなければ kernel に渡します。

IRB gateway を持つ BD の [BUM 転送](bum_mode.md) には tc を使います。

## リソース管理

VRF device も Bridge も `VrfService` API で、一級 VRF オブジェクトの facet として管理します ([vrf.md](vrf.md) 参照)。Vinbero が netlink でリソースを作成し、JSON状態ファイルで永続化します。再起動時にはReconcileで状態を復元し、boot 時に VRF オブジェクトへ facet として seed されます。

VrfBridgeAttach を呼ぶと、FDBWatcherへの登録も同時に行われます。登録の時点で bridge が既に持つ FDB も `fdb_map` に入ります。daemon の起動時は、state の bridge と bridge facet をすべて登録してから FDBWatcher を起動するので、再起動の前に bridge が学習していた MAC も `fdb_map` に戻ります。FDBWatcher は neighbour の event を購読してから、既存の FDB を別の request で読みます。FDBWatcher は 1 MiB の受信 buffer を要求します。`SO_RCVBUFFORCE` で `net.core.rmem_max` を超える権限がない場合は、kernel の上限に従います。購読が終わったとき (受信 buffer の溢れなど) は、encap の next hop の keeper と同じ待ち方と log で購読し直し ([vrf.md](vrf.md#encap-の-next-hop-の-neighbour))、既存の FDB を読み直します。その間に学習や移動した MAC は読み直しで `fdb_map` に入ります。その間に bridge が消した MAC は、ageing の pass が消すまで `fdb_map` に残ります。bridge の FDB を replay すると `fdb_map` の entry の時刻も更新するため、その後 30 秒以内に bridge が期限切れ (`NUD_STALE`) を通知しても、XDP がその MAC からの frame を受け取ったかどうかにかかわらず、entry と RT2 は残ります。既存の FDB の読み込みが失敗したとき (kernel が dump を中断したときを含みます) は、購読し直しと同じ待ち方で読み直し、warning (`netlink listing incomplete; retrying`) を error が変わったときだけ出します。

`HeadendL2Create` で作った回線 (`headend_l2_map` と ESI) は state ファイルにも保存し、再起動時に戻します。保存した回線は、保存時と同じ ifindex、名前、MAC を持つ interface にだけ戻します。どれかが変わっていれば、その記録と entry を削除し、`pin_maps` が有効でも回線を作り直す必要があります。`EsCreate` で作った Ethernet Segment (`esi_map`、operator が決めた DF と RT4 の RD を含む) も state ファイルに保存し、`pin_maps` の有無にかかわらず回線より前に戻します ([persistence.md](persistence.md#ethernet-segment))。手で作った BD peer の ESI は `pin_maps` でだけ残り、BGP の RT2 / RT3 / RT4 から作った peer と ES の member は経路の受信で戻ります。前回の BGP applier が書いた EVPN の FDB entry と peer は、BGP の有無にかかわらず XDP attach の前に消します。ただし BGP が有効で `settings.graceful_restart.enabled` のときは、同じ local ASN の現行形式の entry を restart の掃除まで残します。その前に、旧形式で flood 用 slot にある、同じ local ASN または所有者なしの ES peer と、それを指す FDB entry は削除します ([vrf.md](vrf.md#起動時の-bgp-の-entry-の削除))。BGP を有効にしていれば経路の受信で書き直します。どちらも詳細は [persistence.md](persistence.md#l2-headend-の回線) と [vrf.md](vrf.md#永続化と-boot) を参照してください。削除・detach 時はどちらも SID が参照していないかを確認し (bridge の detach では EVPN exporter 自身の SID を除く)、参照があればエラーを返します。さらに `VrfBridgeDetach` は、IRB facet が残る間、exporter 以外の End.DT2/DT2M が bridge の ifindex を参照している間、実行時に追加した port がまだ enslave されている間も拒否します。`VrfDelete` は ingress AC、`vrf-bgp` binding、attach 済み bridge、この VRF に付いたかこの L3 VRF を参照する IRB facet、その VRF の headend entry (headend の値が無い RPC / plugin の所有者記録も含む)、plugin の decap-VRF grant が残っている間も拒否します。

API呼び出しの依存関係と利用シーケンスは [api_sequence.md](api_sequence.md) を参照してください。
