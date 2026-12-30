# Bridge Domain (BD)

## BDとは何か

BDは、どのMACアドレステーブル（FDB）を使うかを決めるグループIDです。

L2スイッチに例えると、BDごとに独立したMACアドレステーブルを持つようなものです。同じBD IDのポート同士だけがL2で通信できます。

## VLAN IDでは不十分な理由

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

## 3つのAPIでの使い方

### ① HeadendL2Create でポートをBDに所属させる

```json
{
  "vlan_id": 100,
  "interface_name": "eth0",
  "src_addr": "fc00:1::1",
  "segments": ["fc00:2::1", "fc00:3::3"],
  "bd_id": 100
}
```

eth0 の VLAN 100 に入ってきたフレームを BD 100 として扱います。Vinbero が管理し unreachable default で閉じた VRF の port はポートにできず、`HeadendL2Create` はエラーになります (encap と BUM のコピーの外側を、その interface で VRF table から引いて止まってしまうため。[vrf.md](vrf.md#encap-の外側の経路))。

- `bd_id: 100` を指定すると、MAC学習とFDB判定が有効になります。BD の peer の `src_addr` と segment で encap するので、回線の `segments` は省略でき、回線の `src_addr` と `segments` は encap に使われません。
- `bd_id` が 0（省略時の値）なら、回線の `segments` で全フレームを直接 encap します。
  H.Encaps.L2（既定）では segment を 1～9 個、H.Encaps.L2.Red では 1～10 個指定します。
  H.Encaps.L2 で 10 個指定すると、Ethernet、IPv6、SRH の header に 222 byte 必要です。
  generic XDP と headroom が 256 byte の driver では 216 byte しか使えず、XDP が全フレームを破棄します。
  以前の版で保存した回線が上限を超えていると、vinberod は警告を出して復元します。
  その回線は削除し、segment を減らして作り直してください。
- 直接 encap する場合は、`src_addr` にこの PE の IPv6 アドレスを指定します。
  省略するか `::` を指定すると、外側の送信元は `::` です。
  先頭の segment と `::` 以外の `src_addr` には SRv6 の node のアドレス（zone のない IPv6 unicast で、loopback、link-local、IPv4-mapped を除く）を指定します。
  2 個目以降には IPv6 アドレスのほか、packed 形式の REPLACE-C-SID container（RFC 9800）も使えます。
  どの segment にも `::` と zone 付きのアドレスは使えません。
- `bd_id` は 0-65535、`vlan_id` は 0-4095 です。範囲外の値は、切り詰めて別の BD や VLAN にせず拒否します。以前の版が 4095 を超える `vlan_id` で保存した回線は、`hl2 delete` で消せます。
- `mode` は H.Encaps.L2 (省略時) か H.Encaps.L2.Red です。dispatcher はこの 2 つ以外の mode の回線を回線なしとして扱うので、ほかの mode と plugin の slot は拒否します。

### ② SidFunctionCreate でdecap後のBDを指定する

```json
{
  "trigger_prefix": "fc00:3::3/128",
  "action": "SRV6_LOCAL_ACTION_END_DT2",
  "bd_id": 100,
  "bridge_name": "br100"
}
```

SRv6パケットをdecapした後、BD 100のFDBで宛先を検索します。

- `bd_id` は、inner frameのdst MACをどのFDBテーブルで引くかを指定します。0-65535 で、範囲外の値は拒否します。
- `bridge_name` は、FDBに載っていないMAC宛の場合にフレームをfloodするLinux bridgeデバイスです。省略できます。xdp モードの BD は port の map で flood します。どちらも無いと、そのフレームは drop して `L2_NO_FLOOD_DROP` に数えます ([理由](#decap側でbridgeが必要な理由))。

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

BD 100にリモートPEを追加します。BUM trafficが発生すると、ここに登録された全PEにコピーが送出されます。

- `bd_id` は 1-65535 です。BD 0 は BD を使わない回線のためのもので、peer を引かないので拒否します。
- BUM のコピーを encap するために、`segments` に 1～10 個の segment を指定します。
  アドレスの条件は直接 encap する回線と同じです。
- H.Encaps.L2 で segment が 10 個あると、運用者が peer を追加したときや plugin が EVPN の転送先を設定したときに vinberod が警告を出します。
  header に 222 byte 必要なため、使える headroom が 216 byte だと XDP は unicast のフレームと xdp モードの BUM のコピーを破棄します。
  tc モードの BD ではこの peer にも flood できます。
  H.Encaps.L2.Red ならどちらのモードでも 10 個分が収まります。
- `mode` には H.Encaps.L2（既定）、H.Encaps.L2.Red、headend_l2 の plugin の slot（16～31）のいずれかを指定します。
  plugin の slot が処理するのは unicast だけです。
  空の slot も指定できますが、plugin を登録するまで、この peer 宛ての unicast は破棄されます。
  BUM のコピーには H.Encaps.L2 を使うため、segment が 10 個のときの警告は XDP で送る BUM のコピーだけが対象です（`BUM_EGRESS_DROP`）。
- `src_addr` にはこの PE の外側の送信元、`remote_src_addr` には相手の PE の外側の送信元を指定します。
  どちらにも SRv6 の node のアドレスを使います。
  `src_addr` を省略するか `::` にすると、この PE は `::` で送信します。
- End.DT2 は受信したフレームの外側の送信元を逆引きし、内側の送信元 MAC を学習して peer の `esi` を適用します。
  `remote_src_addr` だけを指定した場合も、逆引きの key は `remote_src_addr` です。
  `remote_src_addr` を省略するか `::` にすると、key は `src_addr` です。
  両方とも省略すると key は `::` です。
- BGP の EVPN で同じ bridge domain に経路を受けている PE や、plugin が MAC を持つ peer を置く PE を `remote_src_addr` に指定しないでください。逆引きの entry は PE ごとに 1 つで、先に書いた側が持つため、後から来た側 (この create、その PE の RT2 の peer、または plugin の peer) は書けません。
- `src_addr`、`segments`、`mode`、`esi` が同じ operator の peer がすでにあれば、新しい flood slot を取らずに成功を返し、その peer の slot に書き直します。その slot の逆引きは、この要求の `remote_src_addr` （省略時と `::` のときは `src_addr`） だけになり、前に指定した source は外れます。owner の記録が無い同じ内容の peer (owner を記録しない版が pin した map に残ったもの) も operator の peer として扱います。client の再試行や、`pin_maps` で残った map に設定 script をもう一度流しても、新しい slot は増えません。ただし、これより前の版が同じ peer をすでに 2 つの slot に入れていた場合、書き直すのは番号の小さい slot だけで、もう 1 つは残ります。BD の operator の peer を `peer delete --bd-id` ですべて消してから作り直してください。
- `peer delete --bd-id` (`BdPeerDelete`) は、その BD の operator の peer を消します。BGP (IMET 経路) や plugin が入れた flood peer は、`peer flush` と同じく残し、error にもしません。
- `peer delete` と `peer flush` は、消す peer の背後で End.DT2 が学習した remote の MAC も、コマンドごとに FDB を 1 回読んで消します。残すと、その slot を次に使う peer へ既知 unicast が届くためです。`FdbCreate` で書いた entry と static な entry は残します。MAC は、それを送ってくる peer の背後でまた学習されます。その間にローカルの port へ移った MAC のために、vinberod は bridge の FDB をもう一度 EVPN の処理に通します。それらの MAC を消し終えるまでは、その slot は、その範囲にほかの空いた slot がないときにだけ peer (operator、plugin、BGP EVPN のどれのものでも) に渡します。消せなかったときは、その範囲に次の peer を置く前と、次の `peer delete` か `peer flush` で、もう一度消します。`peer delete` はそれをエラーとして返し、`peer flush` は消した peer の数を返します。

`FdbCreate` で静的な entry を作るときの `oif` は、このホストの interface の ifindex でなければなりません。静的な entry は学習で置き換わらないので、存在しない ifindex を書くと、その entry を削除するまで、End.DT2 で受けたその MAC 宛てのフレームはその ifindex への redirect になって捨てられます。ローカルの port から入るユニキャストフレームも、xdp mode で devmap を持つ BD では同じく捨てられます。tc mode の BD と devmap を持たない BD では bridge に渡し、その先は bridge の転送に従います。BD 0 の静的な entry は、`bd_id` 0 の End.DT2 が引くので作れます。 group MAC (先頭 octet の group bit が立った MAC) は warning を出して受け付けます。group 宛先のフレームは flood され、entry では転送しないので、entry は効果を持ちません。静的な entry の interface が削除されると、vinberod はその entry を消し (link watcher が削除の通知で、または次の sweep で。sweep は watch の購読中に 1 分ごとに動きます)、BD、MAC、ifindex を付けて `Removed a static FDB entry of a deleted interface` を log に出します。学習がその MAC を存在する port で取れるようにするためです。対象は `FdbCreate` が書いた entry です。XDP plugin が `fdb_map` に書いたものなど持ち主の記録の無いローカルの静的な entry も、watcher が FDB を走査するときに消します。走査するのは起動後に 1 回と、その後はその走査で見つけた entry か、それ以降に `FdbCreate` が書いた entry の interface が削除されたときだけです。EVPN と control-plane plugin の entry はそれぞれの持ち主が消します。同じ名前で作り直した interface は別の ifindex を持つので、entry を作り直してください。別の network namespace に移した interface (`ip link set X netns N`) もここでは削除として扱います。watcher がその interface が無いと判断した時点で entry を消し、interface を戻しても (たいてい同じ ifindex を持ちます) entry は戻りません。

## Linux bridgeとの関係

BD自体はFDBスコーピング用のIDであり、概念としてはLinux bridgeを必要としません。ただし実用上、End.DT2（decap側）ではLinux bridgeが必要になります。

### decap側でbridgeが必要な理由

FDB missのとき、decapしたフレームをローカルの顧客ポートに届ける手段が必要です。decapされたフレームはuplink（SRv6トランジットIF）で受信されるため、そのままXDP_PASSしても顧客ポートには届きません。代わりに tenant のフレームが、underlay から届いたかのように uplink 自身の stack に入り、underlay の next hop のアドレスを名乗る broadcast の ARP や multicast の Neighbor Advertisement が、この node のその neighbour entry を書き換えることがあります。そのため、bridge が無く xdp モードの BD でもなければ、このフレームは drop して `L2_NO_FLOOD_DROP` に数えます。local の FDB entry あての既知のユニキャストは、これまでどおりその port へ送ります。bridgeがあれば、bridge memberの顧客ポートにfloodできます。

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

bridgeは `VrfService/VrfBridgeAttach` APIで、VRF オブジェクトの L2 facet として作成します ([vrf.md](vrf.md) 参照)。APIを呼ぶとnetlinkでbridgeを作成し、member interfaceをenslaveし、owning VRF に facet として記録し、FDBWatcherにも自動登録します。1 つの bd_id はちょうど 1 つの VRF に属します。

### bridge の L3 role と host stack

bridge domain の bridge は L2 専用です。IP アドレスも gateway も持たせないでください。bridge device には host の IP 入力経路があり、bridge の port に入った機器 (CNI L2 の pod など) が bridge の MAC 宛にフレームを送ると host stack に届きます。forwarding が有効だと、別 PE の SID 宛や node のアドレス宛のフレームが underlay へ出たり local 配送されたりして、tenant の分離が崩れます。これは「VRF device に enslave されていない AC」の一例です ([vrf.md](vrf.md#local-sid-と-ac))。bridge を tenant の VRF device に enslave しない構成では、bridge device の IP 入力を両 family とも塞いでください (`disable_ipv6`、`ipv4.*.forwarding=0`、`rp_filter=1`、`arp_ignore=8` など)。sysctl だけでは、送信元 0.0.0.0 の broadcast と、予約 group address (`01:80:c2:00:00:0X`) 宛のフレームが残ります。bridge の tc ingress ですべて drop し、port の `group_fwd_mask` を 0xfffd にすると、どちらも止まります。CNI L2 mode はこれを pod の attach 時に自動で設定し、CHECK で検証します。設定の一覧と理由は [cni.md](cni.md#bridge-に-l3-の役割を持たせない-host-stack-の分離) を参照してください。

### data plane が扱えない構成

vinberod は次の 2 つの構成を受け付けますが、data plane はこれらを扱えません。どちらも一部は動くので、拒否はしません。

- **AC が異なる Ethernet Segment にあるか、segment にある AC とない AC が混ざり、その AC を port ごとの filter が扱えない BD** (`HeadendL2Create` の `esi`)。BD の AC の VLAN ID がすべて同じではない場合と、BD の AC が 32 を超えるか、port のある segment が 8 を超える場合です。同じ port の 2 つの AC が異なる segment にあるとき (segment にある AC とない AC のときも) は、VLAN ID が異なるので、必ずこれに当たります。segment に属さない port と segment の port が混ざる BD や、複数の segment の port を持つ BD で、split horizon と DF filter が port ごとに判定するには port の表が要ります ([srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon))。表が無いと、1 つの AC の segment の判定が BD のすべての port に使われ、remote PE からの BUM フレームは BD のすべての port に出るか、どの port にも出ないかのどちらかになります。そのため、multi-homing の CE に同じフレームが 2 つ届いたり、別の port の先の host には届かなかったりします。BD のすべての AC に同じ VLAN ID を付け、AC ごとに別の port に置き、AC は 32 まで、segment は 8 までにしてください。回線の作成で BD がこの構成になったときと、起動時に見つけたものごとに、vinberod は警告を log に出します。警告は `bridge domain mixes ports of an Ethernet Segment` で始まり、BD と理由と、判定を使う segment を示します。
  `rfc7432` では、`es list` の `FALLBACK_ESI` に先頭の segment を表示します。その BD の全 port で、`V`、`SOURCE`、`ROLE` は先頭の segment に従います。`DF_STATUS`、N、順位は各行の segment の値です。
- **AC の VLAN device を bridge の member にする**構成。たとえば AC `{eth0, 100}` に対して `eth0.100` を bridge に入れる場合です。remote PE から届いて decap したフレームは AC の tag 100 を持ったままなので、`eth0.100` から出るときに 2 つ目の tag が付きます。tc の BUM モードでは、bridge が flood するすべての BUM フレームと、bridge が学習した FDB エントリが `eth0.100` を指している間の既知 unicast がこれに当たります。xdp の BUM モードでは、XDP が AC の port へ flood し、その BD の bridge の FDB 通知は無視するので、これに当たるのは bridge へ fallback したフレーム (`BUM_XDP_FALLBACK` に数えるもの) だけです。BD に devmap が無い間などがこれに当たります ([bum_mode.md](bum_mode.md#xdp-モードの経路))。xdp の BUM 複製を使えない kernel では、xdp モードを設定した BD は tc モードで動き、tc モードと同じようにこれに当たります ([bum_mode.md](bum_mode.md#コピーがバッファを共有するカーネル))。その port の先の host は、ARP など remote PE からの broadcast を受け取れません。port そのもの (`eth0`) を bridge の member にしてください。回線 (`HeadendL2Create`) や bridge の member (`VrfBridgeAttach`、`VrfBridgeMemberAdd`) がこの構成を作ったときと、起動時に見つけたものごとに、vinberod は警告を log に出します。警告は `the VLAN device of an L2 headend circuit is a bridge port` で始まります。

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

End.DT2 が remote の MAC を学習するには、フレームの外側の送信元がその BD の逆引きの key と一致する必要があります。
EVPN の peer では、RT2 が広告した SRv6 SID から locator の base を求め、逆引きの key として書き込みます。
SID Structure がないときは /48 の locator とみなします。
RT3 は flood slot だけを用意し、逆引きの key は書きません。
End.DT2M は、この PE と BD の Ethernet Segment を共有する PE からは学習しません。そのフレームはその segment 上のホストから来た可能性があり、そのホストはここではローカルだからです。
End.DT2M は、そのような PE からは MAC を学習しません。
RT2 を送らない operator の peer の背後にいる single-homed のホストは、End.DT2 を通って届いた unicast のフレームからだけ学習し、それまではそのホスト宛てのフレームは flood されます。

End.DT2 で MAC を学習するには、送信側の PE で `source_locator` と `default_locator` の base を揃えます。
異なる場合も、vinberod は警告を出したうえで経路を広告できます。
受信側では、フレームの送信元が逆引きの key と一致しなくても、RT2 で受けた MAC を FDB に登録できます。

### コアから届くフレームに回線の tag を付ける

local エントリーは、MAC がいる回線の VLAN も記録します。場所は、remote エントリーが `peer_index` を置く 2 byte です (untagged の回線や回線が無いときは 0)。
XDP の学習は、フレームが入ってきた回線の VLAN を書き、ホストが同じポートの別の回線へ移ると書き直します。知らせるのは別のポートへの移動だけです。広告する MAC は変わらないからです。
tc mode の bridge からの学習、MAC の引継ぎ、`FdbCreate` による static エントリーの作成では、ポートと BD だけが分かります。
そのポートにその BD の回線が 1 つだけあれば、その回線の VLAN を記録します。回線がない場合や複数ある場合は 0 を記録します。
bridge の FDB を読み直すときも同じです。たとえば、その BD の回線が VLAN 200 の 1 つだけなら、そのポートで tag なしのフレームを送るホストにも、bridge から学習したエントリーは VLAN 200 を使います。
以前の版が書いたエントリーの値は 0 です。動的なエントリーは XDP が学習するか、bridge の FDB を読み直すと更新されます。static エントリーに回線の変更を反映するには、エントリーを書き直してください。

End.DT2U と、FDB に当たったときの End.DT2M は、tag の無いフレームを VLAN が 0 でない local エントリーへ送るとき、`{port, VLAN}` がまだその BD の回線であれば、redirect の前にその VLAN と優先度 0 の 802.1Q の tag を付けます。
これで、`{port, VLAN}` の回線の先のホストが、ほかの PE が tag 無しで送るフレームを受け取れます。非対称 IRB で route したフレーム (入口の PE を tag 無しで出ます) や、ほかの PE の BD の untagged の回線から来たフレームがそれにあたります。
tag は回線のもので、それを知っているのは回線がある PE だけです。RFC 7432 の 6.1 節も、VLAN の変換をフレームを届ける PE に置いています。
tag の付いたフレームはそのまま送ります。tag を取り除いたり置き換えたりはしないので、別の VLAN の回線から来たフレームは、これまでどおりその VLAN のままです。
FDB に無くて flood するフレームと、XDP が 1 つの PE の回線の間で転送するフレームには tag を付けません。
回線の tag の種類は記録しないので、802.1ad や QinQ のフレームを受ける回線にも 802.1Q の tag を付けます。
untagged の回線では End.DT2U の比較が 1 つ増えます。tag を付けるときは回線の lookup が 1 回増えます。

### 学習の保護

XDP のローカル学習はリモートエントリを上書きしません。End.DT2で「このMACはPE3の先にいる」と学習した内容が、H.Encaps.L2側のローカル学習で壊されることを防ぎます。local の frame はリモートエントリの経過時間も更新しないので、この PE に移ってきたホストの frame が、core から学習したリモートエントリを生かし続けることはありません。xdp モードの BD では学習で置き換えられない MAC の通知で、tc モードの BD では bridge の通知で control plane が MAC を引き継ぎます。そうでなければエントリは ageing で消え (`fdb_aging_seconds` が 0 より大きいとき)、ホストの次の frame で local として学習されます。`fdb_aging_seconds: 0` ではリモートエントリは ageing で消えません。control plane が MAC を引き継ぐか、背後の peer と一緒に消すか、別の PE の RT2 が置き換えるまで残り、その間は BD の `max_learned_macs` の枠を 1 つ使います。リモートエントリで埋まった BD は新しい local の MAC を `fdb_map` に取り込まず、xdp モードの BD ではその MAC 宛ての frame が flood され、どちらのモードでもその RT2 は出ません。group bit の立った送信元 MAC (broadcast と multicast) は 1 台のホストを指さないので、local でも core からでも学習せず、group MAC 宛ての frame は FDB を引かずに flood します。tc モードの BD の kernel の bridge が port で学習したと通知した MAC は、End.DT2 が学習したリモートエントリを置き換え、受信した RT2 のエントリにも MAC Mobility で代わります ([srv6_bgp.md](./srv6_bgp.md#mac-mobility) を参照)。
tc モードでは、ホストが元の port に戻って bridge が通知を出さずにエントリを更新した場合も、XDP の通知で受信した RT2 から MAC を引き継げます。
AC の port 自体がその BD の bridge に属し、AC が自 PE のどの Ethernet Segment にも属していないことが条件です。
segment 上では、bridge が MAC を学習したときの通知でのみ引き継ぎます。

### bridge の local エントリーと ageing

tc モードの BD では、kernel の bridge の FDB を `fdb_map` に写し、EVPN の自動広告では RT2 にします。

- bridge の port の MAC と bridge 自身の MAC は `fdb_map` には写しますが、RT2 にはしません。decap したフレームは bridge の送信経路に redirect されるので、host には届かないためです。`bridge fdb add MAC dev tap0 master` のように operator が port に置いた MAC は RT2 にします
- どちらの ageing 処理でも、bridge が `fdb_map` と同じ port に持つ local MAC は残します。ホストが別の bridge port に移ると、XDP が移動先の port を監視していなくても、古い entry は通常どおり ageing で消え、RT2 も取り下げます。bridge が MAC を学習し直すか、vinberod が FDB を replay すると、再び RT2 を広告できます。
- bridge が MAC の期限切れを通知しても、直近 30 秒以内に `fdb_map` の entry が更新されていれば、entry と RT2 を残します。XDP を通して remote とだけ通信するホストは bridge から見えないためです。bridge の FDB を replay したときも時刻を更新します。その後に更新がなければ ageing で消えます。
- 同じ port にある、最後の更新から 30 秒を過ぎた entry は、bridge が期限切れを通知すると RT2 を取り下げます。XDP がまた学習すると、次の ageing の周期で RT2 に戻します。
- ホストが別の port に移り、remote とだけ通信していると、XDP は `fdb_map` の entry を新しい port に書き換えますが、bridge は古い port に MAC を持ったままです。古い port の MAC を bridge が消しても (port の down や ageing)、`fdb_map` の entry は新しい port にあるので残し、RT2 も取り下げません

どちらのモードの BD でも、RT2 を広告した MAC が `fdb_map` の local エントリーでなくなったときは、次の周期（`fdb_aging_seconds: 0` なら 30 秒ごと、そうでなければ `fdb_aging_seconds` ごと）に RT2 を取り下げます。ホストが別の PE に移り、core から届いたフレームで data plane がその MAC を remote として学習し直したときや、受信した RT2 がその MAC を書き換えたときです。どちらも通知を出さず、local の ageing は remote のエントリーを見ないためです。ageing で消えた remote のエントリーも、その MAC の RT2 が残っていれば取り下げます。

attachment circuit が動かなくなったとき（carrier を失ったときや down にされたとき）や、その interface が削除されたときは、どちらのモードの BD でも、vinberod はその port で学習した MAC をすぐに `fdb_map` から消し、RT2 を取り下げます。kernel の bridge が転送をやめた port を flush するのと同じです。xdp モードの BD ではこれをする bridge がなく、それらの MAC は ageing まで残り、ほかの PE がそれらに送ったフレームは失われていました。static のエントリー (削除された interface のものは前述のとおり消えます)、route が書いたエントリー、tc モードの BD で bridge がその port にまだ持っているエントリーは残ります。bridge は carrier を失っても static のエントリーを残し、動的なエントリーは自分で消して通知するからです。bridge がその MAC を別の port に持っているときは消します。ホストが bridge に見えないまま失われた port に移ったので、bridge が古い port の MAC を消しても、`fdb_map` のエントリーと RT2 は残るためです。また動くようになった circuit は、次のフレームから MAC を学習します。link の監視は XDP を attach した interface について、続けて届いた link の通知を処理し終えるたびに、それぞれの interface の状態を読み直してから、その間に失われた port をまとめて 1 回の `fdb_map` の走査で確かめます。1 分ごとにも確かめるので、見落とした喪失もそのときに拾います。FDB の監視が動き出す前と、走査が失敗した後は、次の走査か 1 分ごとの確認まで消すのを待ちます。

## 設定例

`curl` のコマンドは、それぞれの router の vinberod の Connect RPC API を呼びます。先に base URL を設定します。`Content-Type` header の無い要求には、本文が空の HTTP 415 が返ります。

```bash
API=http://127.0.0.1:8080
```

### 最小構成としてP2PでBDを使わない場合

```bash
# router1: 全VLAN 100トラフィックをSRv6 encapする（bd_idは省略して0にする）
curl -X POST $API/vinbero.v1.HeadendL2Service/HeadendL2Create -H 'Content-Type: application/json' -d '{
  "headend_l2s": [{"vlan_id":100, "interface_name":"eth0",
    "src_addr":"fc00:1::1", "segments":["fc00:3::3"]}]
}'

# router3: decapして直接出力する（Linux native）
ip -6 route add fc00:3::3/128 encap seg6local action End.DX2 oif eth0 dev lo
```

### P2MP構成でBDを使う場合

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

# router3 からの return path を decap する。bridge と End.DT2 は後述の router3 と同じ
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
