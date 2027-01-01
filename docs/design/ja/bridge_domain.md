# Bridge Domain (BD)

## BDとは何か

BDは、どのMACアドレステーブル（FDB）を使うかを決めるグループIDです。

L2スイッチに例えると、BDごとに独立したMACアドレステーブルを持つようなものです。同じBD IDのポート同士だけがL2で通信できます。

## VLAN ID の限界

```
router1 の eth0 ──── VLAN 100 ──── 顧客A の host1
router1 の eth1 ──── VLAN 100 ──── 顧客B の host3
```

同じルータの異なるポートで VLAN 100 が別々の顧客に使われることがあります。FDBのキーが `(VLAN, MAC)` だと、顧客Aと顧客BのMACが同じテーブルに混在します。

BD IDを導入すると、次のように分離できます。

```
eth0/VLAN 100 → BD 100（顧客A）
eth1/VLAN 100 → BD 200（顧客B）
```

FDBは `(bd_id, MAC)` でキーイングされるため、顧客AとBのテーブルが完全に分離されます。

単純な構成であれば VLAN ID = BD ID で問題ありません。例えば VLAN 100 → BD 100 のように設定します。

## bd_id=0 と bd_id>0 の違い

```
bd_id=0:   全フレームをそのまま SRv6 encap する（P2P用）
bd_id>0:   MAC学習して効率的に転送する（P2MP用）
```

### bd_id=0 の場合は全フレームをencapする

```
host1 → [全フレーム] → SRv6 encap → 対向PE → decap → host2
```

1対1接続で使用します。入ってきたフレームをすべてSRv6で包んで送ります。MAC学習もBUM floodも行いません。

### bd_id>0 の場合はMACを学習して宛先を判定する

```
① 最初の通信（ARP broadcast）
   host1 → router1: MACが不明 → 全PEにflood → host2に届く

② 学習後のユニキャスト
   host1 → router1: host2のMACはPE3にいると判明 → PE3だけにencap → host2
```

MAC学習により、2回目以降のユニキャストは不要なPEに送らずに済みます。

## 各 API の使い方

### ① HeadendL2Create でポートをBDに所属させる

```json
{
  "headend_l2s": [
    {
      "vlan_id": 100,
      "interface_name": "eth0",
      "bd_id": 100
    }
  ]
}
```

`eth0` の VLAN 100 に入ってきたフレームを BD 100 として扱います。Vinbero が管理し、unreachable default で閉じた VRF に属するポートは指定できません。encap や BUM コピーの外側経路をそのポートの VRF table で引くと転送が止まるため、`HeadendL2Create` はエラーを返します。詳細は [vrf.md](vrf.md#encap-の外側の経路) を参照してください。

- `bd_id: 100` を指定すると、MAC 学習と FDB 判定が有効になります。encap には BD peer の `src_addr` と segment を使うため、回線の `src_addr` と `segments` はどちらも省略できます。指定しても encap には使われません。
- `bd_id` が 0（省略時の既定値）なら、回線の `segments` で全フレームを直接 encap します。H.Encaps.L2（既定）では 1〜9 個、H.Encaps.L2.Red では 1〜10 個の segment を指定できます。H.Encaps.L2 で 10 個指定すると Ethernet、IPv6、SRH の各ヘッダで 222 byte が必要です。generic XDP や headroom が 256 byte のドライバでは 216 byte しか使えず、XDP が全フレームを破棄します。
- 直接 encap する場合は、`src_addr` にこの PE の IPv6 アドレスを指定します。省略するか `::` を指定すると、外側の送信元は `::` になります。先頭の segment と、`::` 以外の `src_addr` には SRv6 ノードのアドレスを指定します。これは zone のない IPv6 unicast アドレスであり、loopback、link-local、IPv4-mapped を除いたものです。2 個目以降の segment には、IPv6 アドレスのほかに packed 形式の REPLACE-C-SID container（RFC 9800）も使えます。どの segment にも `::` と zone 付きアドレスは使えません。
- `bd_id` は 0〜65535、`vlan_id` は 0〜4095 です。範囲外の値は切り詰めず拒否します。
- `mode` は H.Encaps.L2（省略時）か H.Encaps.L2.Red です。dispatcher はこの 2 つ以外の mode を回線なしとして扱うため、ほかの mode や plugin slot は拒否します。

### ② SidFunctionCreate でdecap後のBDを指定する

```json
{
  "sid_functions": [
    {
      "trigger_prefix": "fc00:3::3/128",
      "action": "SRV6_LOCAL_ACTION_END_DT2",
      "bd_id": 100,
      "bridge_name": "br100"
    }
  ]
}
```

SRv6パケットをdecapした後、BD 100のFDBで宛先を検索します。

- `bd_id` は、inner frame の dst MAC を検索する FDB テーブルを指定します。有効範囲は 0〜65535 で、範囲外の値は拒否します。
- `bridge_name` は、FDB に載っていない MAC 宛てのフレームを flood する Linux bridge デバイスで、省略できます。xdp モードの BD はポートの map で flood します。どちらも無い場合、フレームは drop して `L2_NO_FLOOD_DROP` に数えます。背景は [decap 側で bridge が必要な理由](#decap側でbridgeが必要な理由) を参照してください。

### ③ BdPeerCreate でBDに対向PEを登録する

```json
{
  "peers": [{
    "bd_id": 100,
    "src_addr": "fc00:1::1",
    "remote_src_addr": "fc00:3::3",
    "segments": ["fc00:2::1", "fc00:3::3"]
  }]
}
```

BD 100 にリモート PE を追加します。BUM トラフィックが発生すると、ここに登録された全 PE にコピーが送出されます。

- `bd_id` は 1〜65535 です。BD 0 は BD を使わない回線専用で peer を参照しないため、拒否します。
- BUM コピーを encap するため、`segments` に 1〜10 個の segment を指定します。アドレスの条件は直接 encap する回線と同じです。
- H.Encaps.L2 で segment が 10 個あると、peer の追加時や plugin による EVPN 転送先の設定時に vinberod が警告を出します。ヘッダに 222 byte 必要なため、headroom が 216 byte の環境では XDP が unicast と xdp モードの BUM コピーを破棄します。tc モードの BD ではこの peer にも flood できます。H.Encaps.L2.Red ならどちらのモードでも 10 個分が収まります。
- `mode` には H.Encaps.L2（既定）、H.Encaps.L2.Red、または `headend_l2` plugin の slot（16〜31）を指定します。plugin slot が処理するのは unicast だけです。空の slot も指定できますが、plugin を登録するまでその peer 宛ての unicast は破棄されます。BUM コピーには H.Encaps.L2 を使うため、segment 10 個時の警告対象は XDP で送る BUM コピーのみとなり、破棄時は `BUM_EGRESS_DROP` に数えます。
- `src_addr` には自 PE の外側送信元、`remote_src_addr` には対向 PE の外側送信元を指定します。どちらにも SRv6 ノードのアドレスを使います。`src_addr` を省略するか `::` にすると、自 PE は `::` で送信します。
- End.DT2 は受信フレームの外側送信元を逆引きし、内側送信元 MAC を学習して peer の `esi` を適用します。`remote_src_addr` だけを指定した場合も、逆引きキーは `remote_src_addr` です。`remote_src_addr` を省略するか `::` にするとキーは `src_addr` になり、両方省略すると `::` になります。
- BGP EVPN で同じ BD の経路を受けている PE や、plugin が MAC を持つ peer を置く PE は `remote_src_addr` に指定しないでください。逆引きエントリは PE ごとに 1 つで、先に書き込んだ側が所有するため、後から来る作成要求や RT2 の peer、plugin の peer は書き込めません。
- `src_addr`、`segments`、`mode`、`esi` が同じ運用者 peer がすでにあれば、新しい flood slot を消費せず既存 slot を上書きして成功を返します。その slot の逆引きキーは今回の要求の `remote_src_addr`（省略時と `::` のときは `src_addr`）だけになり、以前の値は外れます。クライアントの再試行や `pin_maps` で残った map への再適用でも slot は増えません。
- `peer delete --bd-id`（`BdPeerDelete`）は、その BD の運用者 peer だけを削除します。BGP（IMET 経路）や plugin が入れた flood peer は `peer flush` と同じく残し、エラーにもしません。
- `peer delete` と `peer flush` は、削除対象 peer の背後で End.DT2 が学習したリモート MAC もコマンドごとに FDB を 1 回走査して削除します。残すと、その slot を次に使う peer へ既知 unicast が届いてしまうためです。`FdbCreate` で登録したエントリと static エントリは残します。削除した MAC は、該当 peer から再び受信した際に再学習されます。その間にローカルポートへ移った MAC に対応するため、vinberod は bridge の FDB をもう一度 EVPN 処理に通します。
- リモート MAC の削除が終わるまで、その slot は同じ範囲にほかの空き slot がない場合にだけ新たな peer（運用者、plugin、BGP EVPN を問わず）に割り当てます。削除に失敗した場合は、同じ範囲に次の peer を置く前と、次の `peer delete` または `peer flush` で再試行します。このとき `peer delete` はエラーを返し、`peer flush` は削除した peer 数を返します。

`FdbCreate` で静的エントリを作るときは、`oif` にこのホスト上のインターフェースの ifindex を指定します。0、2,147,483,647 を超える値、存在しないインターフェースの指定は `InvalidArgument` で拒否されます。別のポートを誤って指定しても、MAC 学習で静的エントリは書き換わりません。

BD 0 の静的エントリは、`bd_id` 0 の End.DT2 が参照するため作成できます。group MAC（先頭 octet の group bit が立った MAC）は警告を出して受け付けます。ただし group 宛てフレームはエントリを使わず flood されるため、登録しても転送には影響しません。

静的エントリのインターフェースが削除されると、vinberod はそのエントリを削除し、BD、MAC、ifindex を添えて `Removed a static FDB entry of a deleted interface` をログに出します。学習によって存在するポートで MAC を取り直せるようにするためです。この削除は link watcher の削除通知、または watch 購読中に 1 分ごとに行う sweep で実行されます。対象は `FdbCreate` が書いたエントリと、XDP plugin が `fdb_map` に書いたような所有者記録のないローカル静的エントリです。後者の走査は起動後に 1 回行い、その後は走査で見つけたエントリか、以降に `FdbCreate` が書いたエントリのインターフェースが削除されたときに実行します。EVPN と control-plane plugin のエントリは、それぞれの所有者が削除します。同じ名前で作り直したインターフェースは別の ifindex になるため、エントリを作り直してください。別の network namespace へ移したインターフェース（`ip link set X netns N`）も削除として扱われ、watcher が不在と判断した時点でエントリを消します。あとからインターフェースを戻しても、エントリは復元されません。

## Linux bridgeとの関係

BD自体はFDBスコーピング用のIDであり、概念としてはLinux bridgeを必要としません。ただし実用上、End.DT2（decap側）ではLinux bridgeが必要になります。

### decap側でbridgeが必要な理由

FDB miss のとき、decap したフレームをローカルの顧客ポートに届ける手段が必要です。decap したフレームは uplink（SRv6 トランジット IF）で受信されるため、そのまま `XDP_PASS` しても顧客ポートには届きません。

そのまま uplink のスタックに渡すと、テナントのフレームが underlay から届いたかのように扱われます。その結果、underlay の next hop を名乗る ARP や Neighbor Advertisement が届き、このノードの neighbour エントリを書き換えるおそれがあります。

そのため、bridge が無く xdp モードの BD でもない場合、フレームは drop して `L2_NO_FLOOD_DROP` に数えます。ローカルの FDB エントリ宛ての既知ユニキャストは、従来どおり該当ポートへ送ります。bridge があれば、member の顧客ポートへ flood できます。

```
bridge なし: decap → XDP_DROP (L2_NO_FLOOD_DROP) → 顧客ポートに届かない
bridge あり: decap → bpf_redirect(bridge_ifindex) → bridge が flood → 顧客ポートに届く
```

### headend側はbridgeなしでも動く

headend（H.Encaps.L2）側は、顧客ポートで直接XDPが処理するため、bridgeがなくても動作します。BUM floodの元パケットはTC_ACT_OKでkernel stackに渡りますが、顧客ポートが1つだけならローカルfloodの必要がありません。

同じBDに複数の顧客ポートがあり、ローカル間でもL2転送したい場合は、headend側にもbridgeが必要になります。

### まとめ

| 場所 | bridge | 理由 |
|------|--------|------|
| End.DT2（decap側） | 必要 | FDB miss時にdecapしたフレームを顧客ポートにfloodするため |
| H.Encaps.L2（headend側） | 顧客ポートが1つなら不要 | 複数ポート間のローカルL2転送が必要なら要る |

`settings.l2.bum_mode: xdp` の BD では、ローカルの flood と既知 unicast も XDP で行い、bridge を経路に使いません。その代わり STP や IGMP snooping などの bridge の機能は効きません。詳しくは [bum_mode.md](bum_mode.md) を参照してください。

### bridgeの作成方法

bridge は `VrfService/VrfBridgeAttach` API で VRF オブジェクトの L2 facet として作成します。仕様は [vrf.md](vrf.md) を参照してください。この API を呼ぶと、netlink で bridge を作成して member interface を enslave します。あわせて所有 VRF の facet として記録し、FDBWatcher にも自動登録します。1 つの `bd_id` はちょうど 1 つの VRF に属します。

### bridge の L3 role と host stack

bridge domain の bridge は L2 専用です。IP アドレスも gateway も持たせないでください。bridge デバイスにはホストの IP 入力経路があります。CNI L2 の pod など bridge ポート配下の機器が bridge の MAC 宛てにフレームを送ると、host stack に届きます。forwarding が有効だと、別 PE の SID やノード自身のアドレス宛てのフレームが underlay へ出たりローカル配送されたりして、テナント分離が崩れます。

これは VRF デバイスに enslave されていない AC の一例です。解説は [vrf.md](vrf.md#local-sid-と-ac) を参照してください。bridge をテナントの VRF デバイスに enslave しない構成では、IPv4 と IPv6 の両方で bridge デバイスの IP 入力を塞いでください。具体的には `disable_ipv6`、`ipv4.*.forwarding=0`、`rp_filter=1`、`arp_ignore=8` などの sysctl を設定します。

sysctl だけでは、送信元 `0.0.0.0` の broadcast と予約 group アドレス（`01:80:c2:00:00:0X`）宛てのフレームが残ります。bridge の tc ingress ですべて drop し、ポートの `group_fwd_mask` を `0xfffd` にすると、どちらも止められます。CNI L2 モードでは pod の attach 時にこれらを自動設定し、CHECK で検証します。設定一覧と理由は [cni.md](cni.md#bridge-に-l3-の役割を持たせない-host-stack-の分離) を参照してください。

### 複数の bridge domain にまたがる DF の交代

[回線の状態に応じて RT4 を広告する](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon)には、各 AC に segment と同じ ESI を指定します。
DF の VLAN 100 の回線が停止しても、VLAN 101 の回線が稼働していれば RT4 は残ります。
この場合、別の PE の VLAN 100 の回線が稼働していても、VLAN 100 のリモート BUM は届きません。
その service だけを別の PE に移すには、AC の状態を考慮する DF 選出をほかの PE と合意する必要がありますが、Vinbero は未対応です。
`vinbero es list` で bridge 回線の稼働数と総数を確認できます。
point-to-point 回線 (BD 0) は数えません。

### data plane が扱えない構成

vinberod は次の 2 つの構成を受け付けますが、data plane はこれらを扱えません。どちらも一部は動作するため拒否はしませんが、警告をログに出します。

1 つ目は、`HeadendL2Create` の `esi` 設定により AC が異なる Ethernet Segment に分かれたり、segment の有無が混在したりして、ポート単位のフィルタで扱えない BD です。該当するのは、BD 内で AC の VLAN ID が不揃いな場合、AC が 32 個超の場合、またはポートを持つ segment が 8 個超の場合です。同じポート上の 2 つの AC が異なる segment にある場合（segment の有無が異なる場合も含む）は VLAN ID が異なるため、必ずこれに当たります。

segment の有無が混ざる BD や複数 segment のポートを持つ BD で、split horizon と DF フィルタをポートごとに判定するにはポート表が必要です。詳細は [srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon) を参照してください。表が無いと、1 つの AC の segment 判定が BD 全体に適用されます。そのためリモート PE からの BUM フレームが全ポートに出るか、どのポートにも出ないかのどちらかになります。その結果、multi-homing の CE に重複フレームが届いたり、別ポート配下のホストに届かなかったりします。

これを防ぐには、BD 内の全 AC に同じ VLAN ID を付け、AC ごとに別のポートへ配置し、AC は 32 個まで、segment は 8 個までにしてください。回線作成でこの構成になったときと起動時に検出したときは、`bridge domain mixes ports of an Ethernet Segment` で始まる警告に BD、理由、判定に使う segment を添えてログに出します。`rfc7432` では `es list` の `FALLBACK_ESI` に先頭 segment を表示し、その BD の各 segment 行の `V`、`SOURCE`、`ROLE` がこれに従います。`DF_STATUS`、`N`、`RANK`は各行の segment の値です。

2 つ目は、AC の VLAN デバイスを bridge の member にする構成です。たとえば AC `{eth0, 100}` に対して `eth0.100` を bridge に入れる場合が該当します。リモート PE から届いて decap したフレームは AC の tag 100 を持ったままのため、`eth0.100` から出るときに 2 つ目の tag が付いてしまいます。その結果、そのポート配下のホストは ARP などリモート PE からの broadcast を受け取れません。

tc の BUM モードでは、bridge が flood する全 BUM フレームにこの問題が起きます。bridge が学習した FDB エントリが `eth0.100` を指す間の既知 unicast も同様です。xdp の BUM モードでは XDP が AC ポートへ直接 flood し、bridge の FDB 通知も無視します。そのため影響するのは bridge へ fallback したフレーム（`BUM_XDP_FALLBACK`）に限られます。たとえば BD に devmap が無い間などが該当し、詳細は [bum_mode.md](bum_mode.md#xdp-モードの経路) にあります。また、xdp の BUM 複製を使えないカーネルでは xdp モード設定の BD も tc モードで動くため、tc モードと同じ影響を受けます。条件は [bum_mode.md](bum_mode.md#コピーがバッファを共有するカーネル) を参照してください。

bridge の member には VLAN デバイスではなく、ポートそのもの（`eth0`）を指定してください。回線作成（`HeadendL2Create`）や bridge member 追加（`VrfBridgeAttach`、`VrfBridgeMemberAdd`）でこの構成を作ったときと起動時に検出したときは、`the VLAN device of an L2 headend circuit is a bridge port` で始まる警告をログに出します。

## MAC学習の仕組み

### ローカル学習で顧客ポートのMACを記録する

```
host1 → eth0 → XDP:
  src MAC = AA:BB:CC:DD:EE:FF はこのポート(eth0)にいると記録する
  → fdb_map[(BD100, AA:BB:CC:DD:EE:FF)] = { oif=eth0, local }
```

### リモート学習でSRv6経由のMACを記録する

```
SRv6パケット → End.DT2 decap → inner frame:
  src MAC = 02:22:33:44:55:66 は PE3(peer_index=0) の先にいると記録する
  → fdb_map[(BD100, 02:22:33:44:55:66)] = { remote, peer_index=0 }
```

次にこのMACへのユニキャストが来たら、BUM floodせずに直接PE3へSRv6 encapします。

End.DT2 がリモート MAC を学習するには、フレームの外側送信元がその BD の逆引きキーと一致する必要があります。EVPN の peer では、RT2 が広告した SRv6 SID から locator の base を求め、逆引きキーとして書き込みます。SID Structure がない場合は `/48` の locator とみなします。RT3 は flood slot だけを用意し、逆引きキーは書き込みません。

End.DT2M は、split horizon で除外する port が 1 つでもあれば送信元 MAC を学習しません。そのフレームは segment 上のホストから届いた可能性があり、この PE にとってローカルなホストだからです。segment を共有する運用者 peer は、配下の single-homed ホストの RT2 を送らないことがあります。その場合も End.DT2 は受信フレームの送信元 unicast MAC を学習できます。それまではそのホスト宛てのフレームを flood します。segment を共有しない peer からの BUM フレームなら End.DT2M も学習できます。

複数の segment を持つ BD でポート表を作れないときは、先頭の segment の判定を BD 全体に適用します。
AC が 32 個を超える場合、segment が 8 個を超える場合、または AC の VLAN ID が不揃いな場合がこれに当たります。
そのため、別の segment のメンバーから届いた BUM フレームが学習の対象になることがあります。
End.DT2M と End.DT2U は、最後にローカルで学習してから 30 秒未満の動的な local entry を次の条件で残します。
記録した回線で `--auto-esi-routes` が有効で、外側の送信元がその回線の segment の RT4 メンバーと一致する場合です。
この期間を延ばすのは、tc モードで bridge の FDB を読み直したときも含め、ローカルで学習したときだけです。
この条件で entry を残した場合も、内側の送信元 MAC と宛先 MAC が同じなら End.DT2M はそのフレームを flood します。

End.DT2 で MAC を学習させるには、送信側 PE で `source_locator` と `default_locator` の base を揃えてください。値が異なっていても、vinberod は警告を出したうえで経路を広告できます。受信側では、フレームの送信元が逆引きキーと一致しなくても、RT2 で受けた MAC を FDB に登録できます。

### コアから届くフレームに回線の tag を付ける

ローカルエントリには、MAC が属する回線の VLAN も記録します。格納場所は、リモートエントリが `peer_index` に使う 2 byte の領域です。untagged 回線や回線がない場合は 0 になります。XDP の学習はフレームが入ってきた回線の VLAN を記録し、ホストが同じポートの別回線へ移ると書き換えます。広告する MAC は変わらないため、control plane へ通知するのは別ポートへの移動だけです。

tc モードの bridge からの学習、xdp モードの通知による RT2 からの MAC の引き継ぎ、`FdbCreate` による静的エントリの作成では、ポートと BD だけが分かります。そのポートに該当 BD の回線が 1 つだけある場合はその VLAN を記録し、回線がない場合や複数ある場合は 0 を記録します。bridge の FDB を読み直すときも同じです。たとえば、その BD の回線が VLAN 200 の 1 つだけなら、tag なしフレームを送るホストを bridge が学習したときもエントリには VLAN 200 が入ります。静的エントリに回線の変更を反映するには、エントリを書き直してください。
`--auto-esi-routes` が有効な segment で、tc モードの通知により ESI が一致する RT2 から MAC を引き継ぐときは、回線が複数あっても受信時の VLAN を記録します。
core から学習した entry を XDP の通知で置き換えるときも、この設定が有効ならどちらのモードでも受信時の VLAN を記録します。

End.DT2U と、FDB に一致したときの End.DT2M は、tag のないフレームを VLAN 非ゼロのローカルエントリへ送る際に tag を補います。`{port, VLAN}` がまだその BD の回線であれば、redirect 前にその VLAN（優先度 0）の 802.1Q tag を付けます。これにより、`{port, VLAN}` 回線配下のホストが、他 PE から tag なしで届いたフレームを受け取れます。非対称 IRB でルーティングしたフレーム（入口 PE を tag なしで送出）や、他 PE の untagged 回線から来たフレームがこれに当たります。

tag は回線に固有であり、それを知っているのは回線を持つ PE だけです。RFC 7432 の 6.1 節でも、VLAN の変換はフレームを届ける PE 側で行うと定めています。すでに tag が付いたフレームはそのまま送ります。tag の除去や置換は行わないため、別 VLAN 回線からのフレームはその VLAN のまま届きます。FDB に無く flood するフレームや、1 つの PE 内の回線間で XDP が転送するフレームには tag を付けません。回線の tag 種別は記録しないため、802.1ad や QinQ のフレームを受ける回線にも 802.1Q tag を付けます。なお、untagged 回線では End.DT2U の比較が 1 回増え、tag を付ける場合は回線の lookup が 1 回増えます。

### 学習の保護

XDP のローカル学習はリモートエントリを上書きしません。End.DT2 で PE3 の先にいると学習した MAC の記録が、H.Encaps.L2 側のローカル学習で壊されるのを防ぐためです。ローカルフレームはリモートエントリの経過時間も更新しないため、自 PE へ移ってきたホストのフレームがリモートエントリを生かし続けることはありません。

control plane が MAC を引き継ぐ契機はモードで異なります。xdp モードの BD では学習で置き換えられない MAC の通知を使い、tc モードの BD では bridge の通知か、受信 RT2 に対する XDP の通知を使います。`--auto-esi-routes` が有効な segment では、どちらのモードでも、ホストから再びフレームが届くと XDP の通知で動的な remote entry を local entry に戻せます。引き継ぎが起きない場合、`fdb_aging_seconds` が 0 より大きければ動的に学習したリモートエントリは ageing で消え、ホストの次のフレームでローカルとして学習されます。

`fdb_aging_seconds: 0` の場合、動的に学習したリモートエントリは ageing で消えません。control plane による引き継ぎ、背後 peer の削除、または別 PE の RT2 による上書きまで残り続け、BD の `max_learned_macs` の枠を 1 つ消費します。BGP や control plane plugin が登録したリモートエントリは静的です。`fdb_aging_seconds` にかかわらず ageing の対象外で、この枠も使いません。動的に学習したリモートエントリで枠が埋まった BD は新しいローカル MAC を `fdb_map` に取り込みません。その結果、xdp モードでは該当 MAC 宛てのフレームが flood され、どちらのモードでもその MAC の RT2 は広告されません。

group bit の立った送信元 MAC（broadcast と multicast）は単一ホストを指さないため、ローカルでもコアからでも学習しません。group MAC 宛てのフレームは FDB を引かず flood します。

tc モードで bridge が MAC の学習を通知すると、End.DT2 で学習した remote entry を置き換えるか、[MAC Mobility](./srv6_bgp.md#mac-mobility) で受信 RT2 から MAC を引き継ぎます。
bridge が通知なしで entry を更新しても、AC の port 自体が BD の bridge に属していれば XDP がホストの復帰を通知できます。
Ethernet Segment 上では `--auto-esi-routes` を有効にしてください。静的な remote entry の場合は、回線の 0 以外の ESI と一致することも必要です。

### bridge の local エントリーと ageing

tc モードの BD では、FDB watcher がカーネルの bridge の FDB からエントリを `fdb_map` に写します。
その BD で EVPN 自動広告が有効なら、vinberod は学習した MAC を RT2 として広告します。

BD 0 では MAC を学習できないため、FDB watcher は起動時に `bd_id` が 0 の bridge を登録しません。
状態ファイルで 0 以外の `bd_id` が重複していても、該当する bridge はすべて登録します。
tc モードでは、bridge を指定していない静的な End.DT2 SID でも、いずれかの bridge だけが MAC を学習したホストへ転送できます。
この BD で学習した MAC を削除する前に、FDB watcher はカーネルに 1 回問い合わせて、port がどの bridge に属するかを確認します。

`bd_id` が 0 か重複している場合、vinberod は該当する bridge ごとに 1 回警告を出し、状態ファイルから VRF の bridge facet を復元しません。
その BD に bridge facet がなければ、EVPN で MAC を広告できません。
設定に記述した bridge facet は引き続き登録します。
状態ファイルの該当レコードを修正してください。

- bridge のポート自身の MAC と bridge 自身の MAC は `fdb_map` に写しますが、RT2 にはしません。decap したフレームは bridge の送信経路へ redirect されるため、ホストには届かないからです。一方、`bridge fdb add MAC dev tap0 master` のように運用者がポートへ設定した MAC は RT2 にします。
- bridge が port の MAC を自身のアドレスに使うと、Linux はその permanent エントリの削除を bridge 側でしか通知しないことがあります。
  次の ageing でその MAC を広告しないよう、vinberod は `fdb_map` に記録した port を確認します。
  port がすでに存在しなければ、該当する動的なローカルエントリを削除します。
  port がこの bridge から外れ、今もその MAC を自身のアドレスに使っている場合も同様です。
  ただし、同じ BD に登録した新しい bridge に port が移っていれば、古い bridge からの削除通知を無視し、エントリを残します。
  bridge に属さない port で XDP が学習した MAC は、port が存在し、port 自身の MAC と異なれば残します。
- 同じ BD に 2 つの bridge が登録されている間、vinberod は学習した MAC を削除する前に、port がどちらの bridge に属するかを確認します。
  port がもう一方の bridge に移っていれば、ローカルの FDB エントリと RT2 を残します。
  すでにリモート経路がローカルエントリを置き換えていれば、その経路を残し、自 PE の古い広告を取り下げます。
  port がすでに存在しなければ、通常どおり削除を処理します。
  それ以外の理由で確認できなければ、エントリを残します。
  このエントリも通常どおり ageing の対象です。
  FDB watcher はこの警告をすべての port と BD を合わせて 30 秒に 1 回まで記録します。
  警告を省いても削除通知の扱いは変わりません。
- どちらの ageing 処理でも、bridge が `fdb_map` と同じポートに持つローカル MAC は残します。ホストが別の bridge ポートへ移ると、XDP が移動先ポートを監視していなくても古いエントリは通常どおり ageing で消え、RT2 も取り下げます。その後 bridge が再学習するか、vinberod が FDB を replay すると再び RT2 を広告できます。
- bridge が MAC の期限切れを通知しても、直近 30 秒以内に `fdb_map` のエントリが更新されていれば、エントリと RT2 を残します。XDP 経由でリモートとだけ通信するホストは bridge から見えないためです。bridge の FDB を replay したときも更新時刻を更新します。以降に更新がなければ ageing で消えます。
- 同じポートにあり最後の更新から 30 秒を超えたエントリは、bridge が期限切れを通知すると RT2 を取り下げます。XDP が再び学習すれば、次の ageing 周期で RT2 を戻します。
- ホストが別ポートへ移りリモートとだけ通信している場合、XDP は `fdb_map` のエントリを新しいポートへ書き換えますが、bridge には古いポートの MAC が残ります。古いポートの MAC を bridge が port down や ageing で消しても、`fdb_map` のエントリは新しいポートにあるため残し、RT2 も取り下げません。

どちらのモードの BD でも、RT2 を広告した MAC が `fdb_map` のローカルエントリでなくなった場合は、次の周期に RT2 を取り下げます。周期は `fdb_aging_seconds: 0` なら 30 秒ごと、それ以外は `fdb_aging_seconds` ごとです。ホストが別 PE へ移ってコアからのフレームでリモートとして再学習された場合や、受信 RT2 が上書きした場合がこれに当たります。これらは通知を出さず、ローカル ageing もリモートエントリを対象外としているためです。ageing で消えたリモートエントリについても、該当 MAC の RT2 が残っていれば取り下げます。

attachment circuit が動作不能になったとき（carrier 喪失や down 設定）やインターフェース削除時は、モードを問わず学習 MAC を即座に処理します。vinberod は該当ポートの MAC を `fdb_map` から消し、RT2 も取り下げます。カーネルの bridge が転送を止めたポートを flush する動作と同じです。xdp モードにはこの役割を担う bridge が無いため、この処理がないと ageing まで MAC が残り、他 PE からのフレームが失われてしまいます。

ただし次の 3 種類のエントリは残します。削除されたインターフェース以外の静的エントリ、経路が書き込んだエントリ、そして tc モードで bridge がそのポートに保持しているエントリです。bridge は carrier 喪失時も静的エントリを残し、動的エントリは自分で消して通知するためです。一方、bridge がその MAC を別のポートに持っている場合は削除します。ホストが bridge から見えないまま障害ポートへ移った場合、bridge が古いポートの MAC を消しても `fdb_map` と RT2 が残ってしまうためです。回線が復旧すると、次のフレームから MAC を再学習します。

link 監視は XDP を attach したインターフェースを対象に行います。連続して届いた link 通知を処理し終えるたびに各インターフェースの状態を読み直し、その間に失われたポートを 1 回の `fdb_map` 走査でまとめて処理します。見落としを防ぐため、1 分ごとに加え、link 通知の購読開始時と再購読時にも掃除を行います。
FDB 監視の開始前に残った削除は、開始後の次の通知処理または掃除で実行できます。削除に失敗した場合は次の掃除で再試行します。

## 設定例

各 router のシェルで、`curl` を実行する前に、その router で動く vinberod の API の base URL を `API` に設定します。
JSON のリクエストで `Content-Type` header を省くと、Connect RPC API は本文が空の HTTP 415 を返します。

```bash
API=http://127.0.0.1:8080
```

どちらの例も VLAN 100 を使います。
顧客 host が veth 経由で tag 付きフレームを送る場合は、XDP が tag を読み取れるように、[送信側の親の veth で TX VLAN offload を無効にします](getting_started.md#l2vpn-p2mp-のセットアップ例)。

### P2P 構成（BD なし）

router3 では `net.ipv6.conf.all` と SRv6 の受信 interface の両方で `seg6_enabled=1` を設定し、SID を local 経路として登録します。

```bash
# router1: 全VLAN 100トラフィックをSRv6 encapする（bd_idは省略して0にする）
curl -X POST $API/vinbero.v1.HeadendL2Service/HeadendL2Create -H 'Content-Type: application/json' -d '{
  "headend_l2s": [{"vlan_id":100, "interface_name":"eth0",
    "src_addr":"fc00:1::1", "segments":["fc00:3::3"]}]
}'

# router3: decapして直接出力する（Linux native）
ip -6 route add local fc00:3::3/128 encap seg6local action End.DX2 oif eth0 dev lo
```

### P2MP 構成（BD あり）

先に[クイックスタートの手順](getting_started.md#l2vpn-p2mp-のセットアップ例)に従い、3 台のルーターすべてで IPv6 転送を有効にしてアンダーレイ経路を設定します。

```bash
# === router1（headend側） ===

# eth0/VLAN100 を BD100 に紐付ける
curl -X POST $API/vinbero.v1.HeadendL2Service/HeadendL2Create -H 'Content-Type: application/json' -d '{
  "headend_l2s": [{"vlan_id":100, "interface_name":"eth0",
    "src_addr":"fc00:1::1", "segments":["fc00:2::1","fc00:3::3"],
    "bd_id":100}]
}'

# BD100 にリモートPE（router3）を登録する
curl -X POST $API/vinbero.v1.BdPeerService/BdPeerCreate -H 'Content-Type: application/json' -d '{
  "peers": [{"bd_id":100, "src_addr":"fc00:1::1",
    "remote_src_addr":"fc00:3::3",
    "segments":["fc00:2::1","fc00:3::3"]}]
}'

# router3 からの復路を decap するため、router1 にも bridge と End.DT2 を設定する
curl -X POST $API/vinbero.v1.VrfService/VrfBridgeAttach -H 'Content-Type: application/json' -d '{
  "vrf_name": "evi-100",
  "bridge": {"name":"br100", "bd_id":100, "members":["eth0"]}
}'
curl -X POST $API/vinbero.v1.SidFunctionService/SidFunctionCreate -H 'Content-Type: application/json' -d '{
  "sid_functions": [{"trigger_prefix":"fc00:1::2/128",
    "action":"SRV6_LOCAL_ACTION_END_DT2",
    "bd_id":100, "bridge_name":"br100"}]
}'

# === router2（中継） ===

curl -X POST $API/vinbero.v1.SidFunctionService/SidFunctionCreate -H 'Content-Type: application/json' -d '{
  "sid_functions": [
    {"trigger_prefix":"fc00:2::1/128", "action":"SRV6_LOCAL_ACTION_END"},
    {"trigger_prefix":"fc00:2::2/128", "action":"SRV6_LOCAL_ACTION_END"}]
}'

# === router3（decap側） ===

# Bridge を VRF の L2 facet として attach（FDBWatcherにも自動登録される）
curl -X POST $API/vinbero.v1.VrfService/VrfBridgeAttach -H 'Content-Type: application/json' -d '{
  "vrf_name": "evi-100",
  "bridge": {"name":"br100", "bd_id":100, "members":["eth1"]}
}'

# End.DT2でdecapし、BD100のFDBで転送する。missの場合はbr100にfloodする
curl -X POST $API/vinbero.v1.SidFunctionService/SidFunctionCreate -H 'Content-Type: application/json' -d '{
  "sid_functions": [{"trigger_prefix":"fc00:3::3/128",
    "action":"SRV6_LOCAL_ACTION_END_DT2",
    "bd_id":100, "bridge_name":"br100"}]
}'

# return path として router3 から router1 への設定を行う
curl -X POST $API/vinbero.v1.HeadendL2Service/HeadendL2Create -H 'Content-Type: application/json' -d '{
  "headend_l2s": [{"vlan_id":100, "interface_name":"eth1",
    "src_addr":"fc00:3::3", "segments":["fc00:2::2","fc00:1::2"],
    "bd_id":100}]
}'
curl -X POST $API/vinbero.v1.BdPeerService/BdPeerCreate -H 'Content-Type: application/json' -d '{
  "peers": [{"bd_id":100, "src_addr":"fc00:3::3",
    "remote_src_addr":"fc00:1::1",
    "segments":["fc00:2::2","fc00:1::2"]}]
}'
```
