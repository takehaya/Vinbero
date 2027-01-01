# L2VPN / L3VPN データプレーン設計

## 概要

このドキュメントでは、SRv6 で L2VPN と L3VPN を実現するためのデータプレーン設計を説明します。XDP の hot-path でパケット転送を行い、カーネル bridge を slow-path と学習に活用します。

## L3VPN (End.DT4/DT6/DT46)

### 仕組み

L3VPN では Linux VRF の `bpf_fib_lookup(params.ifindex=VRF)` を活用します。VRF デバイスの作成は `VrfService/VrfCreate` API で行います。device は一級 VRF オブジェクトの kernel facet として作成され、`vrf_id` も同時に割り当てられます。SID 登録時に `vrf_name` から ifindex を解決します。VRF オブジェクトの全体像は [vrf.md](vrf.md) を参照してください。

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

FDB のスコーピングには Bridge Domain ID を使用します。VLAN ではなく BD ID で FDB を namespace 化することで、VLAN 重複時の衝突を防ぎます。

BD 自体の詳細な解説は [bridge_domain.md](bridge_domain.md) を参照してください。

### データフロー

```
H.Encaps.L2 送信側（customer port）

  XDP:
    ① headend_l2_map[(ifindex, vlan_id)] → headend_entry（bd_id含む）
    ② src MAC学習: fdb_map[(bd_id, src_MAC)] = {oif=ingress_ifindex}
       同じ回線の動的な local entry では last_seen だけを更新する
       リモートエントリと静的エントリは上書きしない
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
       End.DT2M で split horizon により一部の port を除外したら、学習せずに ④ へ進む
       bd_peer_reverse_map で outer src → peer_index を O(1) 解決
       plugin peer からは学習せず、静的エントリと ES peer（32〜63）を指すエントリは保持する
       End.DT2U と End.DT2M は自動広告する segment の RT4 メンバーからの受信時、その回線で学習後 30 秒未満の local entry を残す
       End.DT2M でこの entry を残し、src_MAC と dst_MAC が同じなら flood して ④ を省く
    ④ fdb_map[(bd_id, dst_MAC)] lookup
       ├─ local に一致 → oif へ redirect。End.DT2M がその port を除外した場合は drop
       └─ remote に一致、未登録、または group 宛て → flood
       End.DT2M で一部の port を除外した場合は、残りの port への flood を tc に渡す。
       local の宛先 port がポート表にない場合も tc に渡す。metadata の領域が足りない場合は先頭の segment で BD 全体を判定する。
       除外がなければ devmap（xdp mode）か bridge_ifindex で flood し、どちらもなければ drop する。

FDBウォッチャー（補助）
  VrfBridgeAttach API呼び出し時に FDBWatcher に動的登録される
  Netlink RTM_NEWNEIGH → MasterIndex で bridge を特定 → bd_id タグ付きで fdb_map 同期
```

### BUM転送

既定の `tc` mode (`settings.l2.bum_mode: tc`) では、XDP が 1 パケットに 1 つの action しか返せないため、BUM フレームの複製を TC BPF に渡します。XDP の devmap で flood する `xdp` mode については [bum_mode.md](bum_mode.md) を参照してください。

TC は peer が登録されている flood 用 slot ごとに 1 コピーを作ります。ただし `HEADEND_FLAG_FLOOD_EXCLUDE` の付いた peer、送信元 AC と同じ Ethernet Segment の peer、および peer の無い slot には送りません。フレームが BUM の metadata を持てないときは TC はコピーを作らず、bridge のローカル flood だけが残ります。

devmap がまだ無い `xdp` mode の BD (未作成、または control plane 非対応) は、`tc` mode と同じ動作になります。つまり BUM は TC の複製に、ローカルユニキャストは bridge に任せます。devmap がある場合、`xdp` mode はローカルユニキャストを別の port へ転送し、受信 port 自身で学習した MAC 宛てのフレームは `L2_HAIRPIN_DROP` で drop します。

処理の流れは次のとおりです。

1. XDP が BUM フレームを検出し、`bpf_xdp_adjust_meta` で `vlan_id` をメタデータに書き込んで `XDP_PASS` を返します。
2. TC Mode 1 がメタデータを読み取り、`bd_peer_map` のうち flood 対象となる各 PE に対して `clone_redirect` で copy device (`vinbero-bum`) の ingress に投入します。
3. TC Mode 2 が個別の clone に SRv6 ヘッダを付与し、フレームの VLAN tag を inner frame に書き戻して redirect します。

tag を書き戻すのは、kernel が tc より前に外側の VLAN tag をパケットデータから `skb->vlan_tci` へ移すためです。この動作は generic XDP でも native XDP でも同じです。この tag を `bpf_skb_vlan_pop` で外すと、QinQ フレームの内側の tag も同じように `skb->vlan_tci` へ移ります。残った tag は SRv6 パケットに付いて送信されるため、TC Mode 2 はこの tag も外します。inner frame には、外した tag を TPID と TCI (priority を含む) のまま戻し、xdp モードや既知 unicast と同じ形で運びます。untagged 回線のフレームに付いた priority tag (VID 0) も戻します。RX VLAN offload で NIC が XDP より前に外した `skb->vlan_tci` の tag も同様に書き戻します。tag が 3 つ以上あるフレームはコピーしません。

copy device (`vinbero-bum`) は、vinberod が起動時に作る veth です。相手側の端 (`vinbero-bum-p`) は down のままにするため、copy device は自分から何も送らず、clone 以外は受け取りません。TCX ingress に `vinbero_tc_ingress` を載せ、XDP program は載せません。

copy device を使うのは、generic XDP での再分類を防ぐためです。clone を入力ポートの ingress に戻すと、generic XDP では clone が XDP program をもう一度通ります。その時点では kernel が外側の VLAN tag を `skb->vlan_tci` に移しています。その結果、tag 付き回線の clone は untagged 回線 (`{ifindex, 0}`) として、QinQ の clone は内側 tag の回線として扱われてしまいます。default-deny なら破棄され、そこに別の顧客の回線があれば別顧客の peer へ encap されてしまいます。copy device に入れた clone は XDP を通らないため、generic XDP でも native XDP でも同じ経路で encap できます。

clone の要求処理と切り替わり時の動作は次のとおりです。

- TC Mode 2 は送信元 AC を `skb->cb` から読み、その AC の ingress VRF と FIB を引きます。`skb->cb` の要求を受け取るのは、copy device 上か、要求が名指す送信元 AC 上だけです。copy device が無い間は clone を送信元 AC へ送ります。
- ほかの device では `skb->cb` のバイト列は qdisc、GRO、veth 相手側の stack などが残した別用途の値であり、フレームはそのまま先へ進みます。ただし Vinbero の XDP program が付けた BUM metadata を併せ持つ場合は未処理のコピーとみなして破棄します。
- encap を終えたコピーは要求を消してから送るため、この node でも generic XDP の別 node でも、veth 相手側の tc program が要求として受け取ることはありません。
- copy device を有効化した直後に送信元 AC へ戻る途中のコピーは、その AC で受け取ります。無効化した直後に copy device へ向かう途中のコピーは受け取らず、相手側が down の copy device はどこへも送りません。
- `graceful_restart` の再起動では、copy device 上の以前の program を自分の program に差し替える前に、copy device の名前を新しい program へ渡します。そのため、AC 上に残る以前の program が作るコピーも受け取れます。copy device 導入前に作られた program が旧 marker で送信元 AC に戻したコピーも、BUM metadata を持ち、その AC の回線を名指していれば受け取ります。
- AC 上で受け取る要求は、その AC 自身の BD と VLAN、および flood 先の peer を名指している必要があります。veth の対向側が `skb->cb` のバイト列を任意に設定できるためです。受け取らなかったコピーは、新旧どちらの marker でも BUM metadata を持っていれば破棄して `BUM_TC_COPY_DROP` に数え、2 度目の flood を防ぎます。BUM metadata が無ければ通常フレームとして進みます。

copy device のライフサイクルと異常時のフォールバックは次のとおりです。

- vinberod は作成した veth に interface alias を付け、alias のない同名 device は使用も削除もしません。
- copy device を用意できない場合や動作中に削除された場合は、警告をログに出し、clone を入力ポートの ingress に戻します。用意できない例としては、vinberod 製でない device や XDP program 付き device が同名で存在する、同一 namespace の別 vinberod が使用中で別 TCX program が ingress に載っている、相手側が同一 namespace の `vinbero-bum-p` でない、TCX program を attach できない、といったケースがあります。
- copy device が down の間、XDP program が載っている間、相手側が別 namespace にある間、vinberod の TCX link が外れている間も、警告を出して clone を入力ポートに戻します。通知を取りこぼした削除や状態変化は、watch の購読中に 1 分ごとに動く device watch の sweep が検出します。
- `graceful_restart` の再起動中は、`TakeOverPrograms` まで以前の process の program が自身の copy device 設定を維持します。vinberod は再利用時や外部から up にされた場合も相手側を down に保ち、ingress に TCX program が残っていないときだけ device を削除します。
- `vinbero device attach` は、別の vinberod が印を付けたものを含め、どの名前で指定されても copy device を拒否します。一方、無関係な `vinbero-bum` という名前の interface は従来どおり attach できます。native XDP ではそれでも動作しますが、generic XDP では前述の再分類問題が残ります。
- vinberod の停止時に copy device を削除しますが、`graceful_restart` では残します。詳細は [XDP program の attach](persistence.md#xdp-program-の-attach) を参照してください。

### Port VLAN

`headend_l2_map` のキーは `(ifindex, vlan_id)` です。同じ VLAN でもポートごとに別の BD に紐付けできます。untagged は `vlan_id=0` で表現します。

| ケース | キー | 意味 |
|--------|------|------|
| tagged | `(eth1, VLAN=100)` | eth1 の VLAN 100 を L2VPN にする |
| untagged | `(eth1, VLAN=0)` | eth1 の untagged トラフィックを L2VPN にする |
| 同一 VLAN で別 BD | `(eth1, 100)` と `(eth2, 100)` | 異なる BD に紐付ける |

### XDP MAC学習

XDP が bridge より先にフレームを処理するため、H.Encaps.L2 の処理時に XDP 側で src MAC を `fdb_map` に書き込みます。bridge に頼らず XDP だけで FDB を構築でき、FDB ウォッチャーは `XDP_PASS` で落ちたフレームの学習を補助します。

XDP のローカル学習はリモートエントリを上書きしません。End.DT2 で学習されたリモート MAC が H.Encaps.L2 側のローカル学習で壊れるのを防ぐためです。ローカルフレームはリモートエントリの経過時間も更新しないため、この PE へ移ってきたホストのフレームが core 由来のエントリを生かし続けることはありません。control plane が MAC を引き継ぐか、エントリが ageing で消えます。

broadcast や multicast など group bit が立った送信元 MAC は学習しません。group MAC 宛てのフレームは FDB を引かずに flood します。kernel の bridge が port で学習したと通知した MAC はリモートエントリを置き換え、受信した RT2 も MAC Mobility で更新されます。詳細は [MAC Mobility](srv6_bgp.md#mac-mobility) を参照してください。

tc モードでは bridge が通知なしで entry を更新しても、XDP が受信 RT2 の持つ MAC の復帰を通知できます。
AC の port を BD の bridge に所属させてください。
Ethernet Segment 上では、`--auto-esi-routes` が有効で、受信 RT2 の ESI が回線の 0 以外の ESI と一致することも必要です。
この設定が有効なら、どちらのモードでも、core から動的に学習した remote entry をホストからのフレームで local entry に戻せます。
どちらのモードでも、End.DT2U と End.DT2M は最後にローカルで学習してから 30 秒間、動的な local entry を残します。
この条件が適用されるのは、回線で `--auto-esi-routes` が有効で、外側の送信元が同じ segment のメンバーの RT4 の next hop と一致するときです。

### BPF map

| map | キー | 値 | 用途 |
|--------|------|-----|------|
| `sid_function_map` | IPv6 prefix（LPM） | action, flavor, aux_index | SID → Endpoint function |
| `sid_aux_map` | aux_index | vrf_ifindex, bd_id, bridge_ifindex | SID の behavior ごとのパラメータ |
| `headend_l2_map` | (ifindex, vlan_id) | segments, src_addr, bd_id | Port+VLAN → L2 encap設定 |
| `fdb_map` | (bd_id, MAC) | oif, is_remote, is_static, peer_index (local では回線の VLAN), bd_id (legacy), last_seen, esi | BD内のMAC → 出力先判定 |
| `bd_peer_map` | (bd_id, index) | headend_entry | BD内のリモートPE。index 0〜31 が flood slot、32〜63 が Ethernet Segment の peer、64〜127 が RT2 などの unicast だけの peer |
| `bd_peer_reverse_map` | (bd_id, src_addr) | index (peer_index), esi | outer src → peer_indexの逆引き |

`bd_peer_map` の index 範囲と 1 BD の上限 (リモート PE 32 台、計 33 node) は、[flood slot と BD の node 数](bum_mode.md#flood-slot-と-bd-の-node-数) を参照してください。リモート MAC の学習は flood slot と unicast 範囲の動的エントリを同じように更新します。control plane plugin が所有する peer からは学習しません。ローカルとリモートのどちらの XDP 学習も、静的エントリ（`FdbCreate`、BGP RT2、control plane plugin が登録）と Ethernet Segment の peer を指すエントリは上書きしません。転送時は key の BD ID を使い、値に残る旧形式のコピーは参照しません。

## IRB の転送

[RT5 と IRB の例](srv6_bgp.md#rt5-と-irb-で-subnet-間をルーティングする) では、`10.1.0.10` が `10.2.0.20` 宛てのパケットを BD 100 の gateway MAC に送ります。XDP は L2 headend 回線から BD を特定し、宛先 MAC がその BD の gateway に一致すると、FDB を引く前に `blue` でルーティングします。

対称 IRB と非対称 IRB のどちらも、XDP は headend 経路かリモートの BD peer を選んでから TTL または Hop Limit を確認します。値が 1 以下なら `HOP_LIMIT_DROP` で破棄し、2 以上なら 1 減らします。

### 対称 IRB

PE 1 は宛先が自分の SID でも SID として処理せず、`blue` の headend 経路を引きます。`10.2.0.20/32` (RT2) があればその経路を、なければ `10.2.0.0/24` (RT5) を使い、PE 2 の End.DT4 に向けて encap します。PE 2 が decap して自分の `blue` の FIB を引くため、PE 1 に BD 200 の FDB は不要です。

headend 経路がないときや [ローカル経路が優先されるとき](vrf.md#connected-prefix-と自分のアドレス) は、XDP はパケットをそのまま kernel に渡します。選んだ経路の slot に program がなければ `SLOT_EMPTY_DROP` で破棄します。

### 非対称 IRB

PE 1 でルーティングして PE 2 で bridge するには、PE 1 の入口である BD 100 に `irb-attach` で `--mode asymmetric` を指定します。さらに PE 1 にも出口の BD 200 を作り、`irb-attach` で `blue` に接続して `10.2.0.0/24` 内の gateway を設定します。あわせて RT `65000:200` で BD 200 の RT2 を取り込みます。

PE 1 は `blue` の kernel FIB から出口の SVI と宛先 MAC を求めます。取り込んだ MAC と IP の組を SVI の neighbour table に登録するには、BD 200 にも `--mode asymmetric` を指定するか、対称 IRB のまま `--arp-nd-suppression` を指定します。

asymmetric IRB では、IP 以外のフレーム、優先度だけを示す tag（VLAN ID 0）が付いたフレーム、VLAN tag が複数あるフレームをそのまま kernel に渡します。
XDP が扱うのは tag なし、または 0 以外の VLAN ID を持つ tag が 1 個付いた IP フレームです。BD 200 の FDB がリモート PE を指し、BD peer が存在すれば、XDP は受信時の VLAN tag があれば外し、送信元と宛先の MAC を書き換えて L2 で encap します。
ECMP group または選んだ path を解決できない場合、XDP は peer 自身の segment を使います。この場合に備えて BGP は先頭 member の SID を ES peer に記録します。
参照先を解決できず、代わりに使う segment もないときだけ `ECMP_DEAD_DROP` で破棄します。L2 headend の slot が空なら `SLOT_EMPTY_DROP` で破棄します。次の場合はフレームをそのまま kernel に渡します。

- neighbour が未解決のとき
- FDB に宛先がない、または宛先がローカルのとき
- BD peer がないとき

[`blue` の table を閉じる unreachable default](vrf.md#kernel-device-facet) に一致した場合のほか、`blackhole` や `prohibit` が返った場合、または SVI から BD への対応がないインターフェースが選ばれた場合にも、XDP は L3 headend 経路を引き、RT5 を使えます。開いた table で経路がなければ kernel に渡します。なお、IRB gateway を持つ BD の [BUM 転送](bum_mode.md) には tc を使います。

## リソース管理

VRF device と Bridge はどちらも `VrfService` API を通じて、一級 VRF オブジェクトの facet として管理します。詳細は [vrf.md](vrf.md) を参照してください。Vinbero が netlink でリソースを作成し、JSON 状態ファイルへ永続化します。再起動時は Reconcile で状態を復元し、起動時に VRF オブジェクトへ facet として seed します。

`VrfBridgeAttach` を呼ぶと、FDBWatcher への登録も同時に行われます。FDBWatcher の動作と障害復旧の仕組みは次のとおりです。

- 登録時点で bridge が既に持つ FDB も `fdb_map` に入ります。daemon 起動時は state の bridge と bridge facet をすべて登録してから FDBWatcher を起動するため、再起動前に bridge が学習していた MAC も `fdb_map` に戻ります。
- FDBWatcher は neighbour event を購読してから、既存の FDB を別の request で読み込みます。受信 buffer には 1 MiB を要求し、`SO_RCVBUFFORCE` で `net.core.rmem_max` を超える権限がない場合は kernel の上限に従います。
- 受信 buffer の溢れなどで購読が途切れたときは、encap の next hop の keeper と同じ待ち方とログ出力で購読し直し、既存の FDB を読み直します。待ち方とログの詳細は [encap の next hop の neighbour](vrf.md#encap-の-next-hop-の-neighbour) を参照してください。
- 購読が途切れた間に学習や移動した MAC は読み直しで `fdb_map` に入りますが、その間に bridge が消した MAC は ageing の pass が消すまで `fdb_map` に残ります。bridge の FDB を replay すると `fdb_map` の entry 時刻も更新されるため、その後 30 秒以内に bridge が `NUD_STALE` を通知しても、XDP がその MAC からフレームを受けたかどうかにかかわらず entry と RT2 は残ります。
- kernel が dump を中断した場合を含め、既存 FDB の読み込みに失敗したときは、購読し直しと同じ待ち方で読み直します。このとき警告 `netlink listing incomplete; retrying` は error が変わったときだけ出力します。

L2 回線、Ethernet Segment、EVPN エントリの永続化と削除条件は次のとおりです。

- `HeadendL2Create` で作った回線 (`headend_l2_map` と ESI) は state ファイルに保存し、再起動時に戻します。復元対象は、保存時と同じ ifindex、名前、MAC を持つ interface だけです。どれかが変わっていればその記録と entry を削除するため、`pin_maps` が有効でも回線を作り直す必要があります。
- `EsCreate` で作った Ethernet Segment (`esi_map`、operator が決めた DF、RT4 の RD を含む) も state ファイルに保存し、`pin_maps` の有無にかかわらず回線より前に復元します。詳細は [Ethernet Segment](persistence.md#ethernet-segment) を参照してください。
- 手動で作った BD peer の ESI は `pin_maps` が有効なときだけ残ります。BGP の RT2、RT3、RT4 から作った peer と ES member は経路の再受信で復元します。
- 前回の BGP applier が書いた EVPN の FDB entry と peer は、BGP の有無にかかわらず XDP attach の前に削除します。ただし BGP が有効で `settings.graceful_restart.enabled` が有効なときは、同じ local ASN の現行形式 entry を restart の掃除まで残します。その前に、同じ local ASN の旧形式の ES peer（flood 用 slot）と、どちらの範囲（0〜31、32〜63）でも所有者のない ES peer を、それらを指す FDB entry とともに削除します。詳細は [起動時の BGP の entry の削除](vrf.md#起動時の-bgp-の-entry-の削除) を参照してください。BGP が有効であれば経路の受信で書き直されます。永続化と起動の詳細は [L2 headend の回線](persistence.md#l2-headend-の回線) と [永続化と boot](vrf.md#永続化と-boot) も参照してください。
- 削除や detach 時は、どちらも SID からの参照がないかを確認し、参照があればエラーを返します。bridge の detach では EVPN exporter 自身の SID を除外します。
- `VrfBridgeDetach` は、IRB facet が残っている間、exporter 以外の End.DT2/DT2M が bridge の ifindex を参照している間、または実行時に追加した port が enslave されたままの間は拒否します。
- `VrfDelete` は、ingress AC、`vrf-bgp` binding、attach 済み bridge、この VRF に付いたかこの L3 VRF を参照する IRB facet、その VRF の headend entry (headend の値が無い RPC や plugin の所有者記録を含む)、または plugin の decap-VRF grant が残っている間は拒否します。

API 呼び出しの依存関係と利用シーケンスは [api_sequence.md](api_sequence.md) を参照してください。
