# VRF オブジェクト設計

## 概要

Vinbero の VRF は 1 つの一級オブジェクトです。`pkg/vrf` の Manager が identity を持ち、ingress 分類、kernel device、BGP policy、MUP uplink はすべてこのオブジェクトに付く facet として表現します。「IngressVRF」や「uplink instance」のような別概念は存在せず、VRF は VRF です。

1 つの VRF は次を持ちます。

- name。全 facet を結ぶ唯一の join key です。
- vrf_id。data plane の数値 id です。0 は global/default VRF (underlay) に予約され、tenant VRF には 1 以上が割り当てられます。
- ingress access circuit (AC)。`ingress_vrf_map` で {interface, VLAN} の組をこの VRF の ID に対応付けます。
- kernel device facet (任意)。End.DT4/DT6/DT46 が decap 後の FIB lookup に使う Linux VRF device です。`table_id` は経路表、`members` は所属する port の一覧、`ifindex` は device 自身を示します。持たない VRF (deviceless) も正当で、MUP gateway のように ingress 分類だけを使う構成がこれにあたります。
- bridge facet (任意)。End.DT2/DT2M が decap したフレームを配送する Linux bridge と、FDB / EVPN 広告をスコープする bd_id です。L2 だけの EVI (kernel device なし) も正当です。
- IRB (任意)。bridge のトラフィックを L3 VRF に渡してルーティングする設定です。

この VRF オブジェクトに対し、BGP binding は名前をキーに既存の VRF を参照し、まだ存在しなければ新しく作成します。binding にはアドレス family ごとに route target を指定します。受信専用なら RD を省略できます。また MUP の上りでは、異なる VRF にある同じ F-TEID を `vrf_id` で区別します。

## identity と vrf_id

vrf_id は `vrf.Manager` が割り当てます。最初に参照された時点で遅延作成され (`Ensure`)、次のどの経路でも同じ VRF になります。

- `vinbero vrf ac-add` で AC を足す
- `vinbero vrf create` で kernel device を作る
- `vinbero vrf bridge-attach` で bridge を attach する
- `vinbero vrf-bgp bind` で BGP binding を張る (binding の公開前に Ensure が走るので、並行する route apply が vrf_id 未割当ての binding を見ることはありません)
- config の `vrfs.entries[]`

vrf_id は単調増加で、削除された VRF の id も別の VRF には使いません。割り当てる id は 1 から 4294967293 までです。使い切ると、新しい VRF を作る操作 (`vinbero vrf ac-add` 等) は失敗します。id 0 に戻ることはありません。vrf_id を key にした状態が VRF より長く残っても、別の tenant を指さないためです。割り当ては `state.json` に保存し、同じ VRF は再起動後も同じ id を持ちます。予約名 `global` は常に id 0 で、tenant には使えません。`global` に AC を足すと {ifindex, vlan} → 0 の明示エントリになり、default-deny 下でも underlay/control interface を通せます。`global` は kernel device も bridge も持てません (global VRF は underlay そのものを指すためです)。

## ingress facet

data plane は XDP 入口で ingress front door を 1 回だけ通します。`ingress_vrf_map` ({ifindex, vlan} → vrf_id) を引き、結果を `tailcall_ctx.vrf_id` に載せて下流のハンドラへ運びます。front door は AC が 1 つでも存在するか default-deny が有効なときだけ enable され、無効なら全パケットが vrf 0 になります。VRF を使わない構成は、すべて global VRF の表で転送されます。

- `VrfAcAdd` で足した AC の interface が後から消えた場合、reconcile はその AC を飛ばします (pod の veth が AC の削除より先に消えても、他の AC の操作を止めないためです)。warning は消えた AC ごとに 1 度だけ出します。AC は `VrfAcRemove` (`vinbero vrf ac-remove`) まで残り、同じ名前の interface が戻れば再び効きます。記録を自動では消さないのは、消すとその interface 名が vrf 0 に分類されるようになるためです。削除ではなく改名された場合 (前の reconcile で解決した ifindex の interface がまだあり、vinberod の XDP の link がまだその interface に付いている場合) と、それを確かめられない場合は飛ばさず、その ifindex の entry を残して warning を 1 度出します。飛ばすと、attach したままの port のパケットが vrf 0 に分類されるためです。interface が削除され、別の network namespace から移ってきた interface がその ifindex を持つ場合は、kernel が XDP の link を外しているので、消えた interface と同じく扱います (vinberod がその interface を新たに attach した後は除きます)。vinberod が attach していない interface の AC も、改名されると消えた interface と同じく扱います。ただし別の VRF の AC が新しい名前でその interface を指していれば、名前で解決したその AC が port を取ります。この AC は interface が消えたときと同じく飛ばし (`remove_with_interface` なら外し)、warning を 1 度出します。VRF の名前の順にはよりません。vinberod が attach 済みの device の改名を追うと ([device_attach.md](device_attach.md#消えた-interface-の後始末))、その interface を指す実行時の AC も新しい名前に変え、`state.json` にも書くので、再起動の後も port は VRF に残ります。config の AC は名前を変えません。以後 `VrfShow` はその AC を新しい名前で示し、`VrfAcRemove` も新しい名前で外します。古い名前では AC が見つからず、無い AC の削除と同じく何も変えずに成功します。AC は device の新しい名前より先に書くので、2 つの書き込みの間で止まっても、次の起動が AC の無いまま port を attach することはありません。新しい名前の AC が同じ VLAN に既にあれば名前を変えず、どの AC かを warning で示します。port の VRF はその AC で決まります。名前を変えなかった AC (改名をまだ追っていない、または追えなかった) は、その interface が削除されるか AC を `VrfAcRemove` で外すまで port を残します。再起動後の reconcile は前の ifindex を知らないので消えた interface として扱い、port は VRF から外れます。この AC を外して新しい名前で足し直してください。vinberod の停止中の改名も追えません。
- config の `vrfs.entries[].acs` の AC は、起動時に interface が解決できなければ起動を失敗させます (設定の誤りを見逃さないためです)。起動後に interface が削除された場合は、上と同じく warning を 1 度出してその AC だけを飛ばし、他の AC と policy の操作は続けられます。同じ名前の interface が戻れば、次の reconcile から再び効きます。戻る前にその AC を `VrfAcAdd` で指定すると、効いていないことが分かるようにエラーを返します。戻らないまま vinberod を再起動すると起動に失敗するので、使わない AC は config からも消します。削除ではなく改名された場合 (前の reconcile で直した ifindex の interface がまだあり、vinberod の XDP の link がまだその interface に付いている場合) と、それを確かめられない場合は飛ばさず、reconcile を失敗させて `ingress_vrf_map` を変えません。飛ばすと、その port のパケットが vrf 0 に分類されるためです。
- `VrfAcAdd` の AC に `remove_with_interface` を付けると (`vinbero vrf ac-add --remove-with-interface`)、interface が消えた後の最初の reconcile がその AC を VRF から外し、`state.json` からも消して info log を出します。reconcile は起動時と、AC と policy の RPC のたびに走ります。interface を作るたびに AC も足し直す持ち主のためのもので、CNI plugin は pod の veth の AC をこの印付きで足します ([cni.md](cni.md#vinberod-に届かないとき))。veth の名前は pod ごとに決まり、同じ名前の veth を作るのは同じ pod の ADD だけで、その ADD は XDP を attach する前に AC を足すので、vrf 0 に分類される時間はありません。消えたかどうかは名前の lookup が「無い」と答えたときだけで判断し、netlink の失敗では外しません。改名された interface の AC も、上と同じく外しません (別の VRF の AC が新しい名前でその port を取ったときと、vinberod の XDP がその interface に無いときを除きます)。再起動の後は、interface と一緒に名前を変えなかった AC は消えたものとして扱います。印は `VrfShow` と `VrfAcAdd` の応答の AC に出ます。同じ AC をもう一度足すと、印はその要求の値になり、その要求の reconcile から効きます。interface が既に無い AC を印付きで足し直すと、その reconcile で外れます。印の付いた AC を外すのは data plane への書き込みが成功した後なので、書き込みが失敗した reconcile では AC は残ります。
- `VrfAcAdd` で足した AC は `state.json` に記録し、再起動後に元の VRF へ戻します。interface が消えていれば上と同じく、印の無い AC は warning を出して飛ばして記録を残し、印の付いた AC は外します。不要になった記録は `vinbero vrf ac-remove --vrf <name> --interface <ifname>` で消します。config が同じ AC を宣言すると config の AC として扱い (印も外れます)、別の VRF に宣言されていれば config の VRF に移します。
- AC はちょうど 1 つの VRF に属します。別 VRF が持つ AC の追加は拒否されます (map の衝突キーを作らせない)。
- default-deny を有効にすると、どの VRF にも分類されない AC のパケットを drop (または pass) します。underlay/control interface を通すには `global` VRF に AC を足します。
- key の VLAN は、XDP から見たフレームの中の tag です。RX VLAN offload が有効な NIC は XDP の前に tag を外すので、その tag 付きのフレームは tag 無しで引かれます。{ifindex, 0} で引かれ、外側の tag を外された QinQ のフレームは内側の tag で引かれます。vinberod は device を attach するとき、device が許せば offload を無効にし、できなければ warning を出します ([device_attach.md](device_attach.md#rx-vlan-offload))
- front door は {ifindex, vlan} を完全一致で引きます。AC の無い {ifindex, vlan} は、default-deny が有効なら `deny_action` に従います。以下は default-deny が無効な場合です。
  - tag 付きのフレームの {ifindex, vlan} に AC が無く、同じ port の untagged 側 ({ifindex, 0}) が tenant VRF の AC なら、そのフレームは vrf 0 になりません。operator がその {ifindex, vlan} に設定した service proxy の戻り (IFACE-IN) か L2 headend の circuit だけが受け取れ、どちらも無ければ L3 や SID の処理の前に drop します。tenant が未使用の VLAN tag を付けて vrf 0 に入るのを防ぐためです
  - untagged 側が underlay (AC が無いか `global` の AC) の trunk では、AC の無い tag は vrf 0 になります
  - VLAN の AC しか持たない port に届いた untagged のフレームも vrf 0 になります。その port で同じ保証が要るときは default-deny を有効にします
- `ingress_vrf_map` の writer は `vrf.Manager.Reconcile` だけです。
- reconcile は、どの AC の interface も名前から ifindex に直して `ingress_vrf_map` を書きます。前の reconcile で直した ifindex は、その interface が今もその名前を持つと kernel が答えたときだけ使います。この確認には `SIOCGIFNAME` を使い、`rtnl_lock` を取りません。名前で netlink に問い合わせるのは、新しい AC と、確認できなかった AC だけです。名前は namespace の中で 1 つの interface にしか付かないので、確かめた ifindex は問い合わせても同じです。interface の消えた config の AC を飛ばすときは、すべての AC をもう一度直し、前の回と結果が同じになったときだけ書きます。名前は 1 つずつ問い合わせるので、その間に interface が作り直されたり改名されたりすると、使われている port の AC を飛ばしかねないためです。10 回直しても結果が揃わなければ reconcile を失敗させます。同じ名前で作り直した veth は ifindex が変わるので、問い合わせ直します。

詳細は [forwarding_model.md](forwarding_model.md) の VRF axis を参照してください。

### local SID と AC

local SID の表 (`sid_function_map`) を引くのは、vrf_id 0 に分類された入口から来たパケットだけです。tenant VRF の AC から来た IPv6 パケットは、宛先がこのノードの local SID でも SID の behavior を通りません。宛先が SID でないパケットと同じく headend の lookup へ進み、一致しなければ kernel へ渡します (XDP_PASS)。tenant のアドレス空間では、provider の SID と同じ値の宛先もただの tenant のアドレスなので、drop はしません。

SID ごとの例外は無く、tenant VRF の AC に分類した interface では SID は一切使えません。たとえば N3 の interface を VRF の AC にすると、その interface に届く IPv6 の GTP-U に End.M.GTP6.D は働かず、パケットはほかのパケットと同じく VRF の headend の lookup に進み、一致しなければ kernel へ渡ります。SRv6 を受ける interface は、AC を持たないままにするか `global` VRF の AC にします。

このゲートが守るのは、このノードの XDP が処理する local SID だけです。XDP が kernel へ渡したパケットは、kernel の VRF table が受け持ちます。Vinbero が作るか adopt した VRF の table は unreachable default で終わるので ([kernel device facet](#kernel-device-facet))、table に無い宛先は main table へ進まずにそこで止まります。別の PE の SID 宛のパケットも、table に locator の範囲への経路が無ければここで止まります。次の場合は守りません。

- VRF table に locator の範囲 (または default) への経路を置いた場合。パケットはその経路で underlay へ出て、別の PE の SID に underlay 側から届きます
- VRF を `no_unreachable_default` で作った場合と、Vinbero が管理していない VRF device の場合。table に一致する経路が無いと、kernel は main table へ進んで探します
- l3mdev rule (prio 1000) より前の ip rule が別の table を選ぶ場合。たとえば prio 100 の `ip rule add ... lookup main` に一致した tenant のパケットは、VRF table を引かずに main table で転送されます。kernel は l3mdev rule より前の rule を許すので、Vinbero はこれを止めません。ただし、そのような rule を見つけると warning に出します ([l3mdev rule](#l3mdev-rule))。tenant のパケットに一致しうる rule を l3mdev rule より前に置かないでください。XDP が VRF device で引く lookup (VRF を指定した decap と End.T / uT) は rule をたどらないので、この rule の影響を受けません ([ip rule と FIB lookup のコスト](#ip-rule-と-fib-lookup-のコスト))
- AC にした interface が VRF device に enslave されていない場合。kernel はそのパケットを main table で引きます。このような AC も使えますが、miss は global の table に届きます
- 同じ SID の kernel の seg6local route がある場合。XDP が渡したパケットを kernel が処理します

tenant の interface は VRF device に enslave し、同じ VRF の AC にしてください。AC にしないと、その interface から来たパケットの encap が VRF table で止まります ([encap の外側の経路](#encap-の外側の経路))。

### encap の外側の経路

headend が encap したパケットの外側の IPv6 ヘッダは underlay のパケットなので、`bpf_fib_lookup` は main table で引きます。引き方は入口の vrf_id で決まります。

- vrf_id 0 のパケットは、入口の interface で引きます。ip rule を通るので、underlay の policy routing も効きます
- tenant VRF の AC から来たパケットは、入口の interface を使わず main table を直接引きます (`BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_TBID`、table 254)。入口が VRF device に enslave されていると、入口で引いた lookup は l3mdev rule で VRF table へ進み、unreachable default で止まるか、SID を覆う tenant の経路に従ってしまうためです。この lookup は ip rule を通りません。tenant のパケットの外側には、ip rule による policy routing も、ip rule で選ぶ main 以外の table も効きません。入口が VRF device に enslave されていない AC でも同じです

この引き方には `bpf_fib_lookup` の `BPF_FIB_LOOKUP_TBID` (Linux 6.5、6.1.192 などの stable kernel にも取り込まれています) が要ります。vinberod は program を load する前に kernel が受け付けるかを確かめ、次のどちらかで動きます。

- 受け付ける kernel: 上のとおり tenant のパケットは main table を直接引き、管理する VRF の table を unreachable default で閉じます ([kernel device facet](#kernel-device-facet))
- 受け付けない kernel: すべてのパケットが入口の interface で引きます。閉じた table は enslave した入口からの encap を落としてしまうので、VRF の table は閉じません。unreachable default を足さず、前の起動が足したものは起動時に外します。起動時に 1 行 warning を出します。VRF table で一致しなかった tenant のパケットは main table へ進みます

`internal.bpf.fib_lookup_tbid: "off"` (既定は `"auto"`) は、受け付ける kernel でも後者の動きにします。

対象は H.Encaps と H.Encaps.Red (IPv4 / IPv6)、H.Insert と H.Insert.Red、H.Encaps.L2 系、MUP の H.M.GTP4.D と GTP6 の headend、service proxy の戻り (End.AS / End.AD / End.AM) です。vrf_id は front door が決めた値を tail call の文脈から渡すので、encap ごとの map lookup は増えません。

BUM の複製 (TC の clone と xdp mode の devmap egress) も、送信元の AC の vrf_id で同じように引きます。vrf_id は front door と同じく `ingress_vrf_map` で引きます。xdp mode では複製の計画を立てるときに 1 回、TC では clone ごとに 1 回です。control plane が flood 先の uplink を決める probe ([bum_mode.md](bum_mode.md#ecmp-の-underlay)) も、AC ごとに同じ値で引きます。probe と複製は同じ答えになります。tenant VRF の AC からの BUM の外側には、unicast の encap と同じく ip rule が効きません。

BUM の複製 (TC の clone と xdp mode の devmap egress) は、送信元の L2 headend の circuit の port で引きます。circuit の vrf_id が 0 なら、この lookup は ip rule をたどります。その port が閉じた VRF table の VRF device に enslave されていると、unicast の encap も BUM のコピーも VRF table で止まります。そのため閉じた VRF に限って、次を拒否します。拒否は circuit の vrf_id を見ません。VRF の AC でもある circuit も拒否します。閉じているかは table で決まります。Vinbero が管理する VRF のうち `no_unreachable_default` でないものが 1 つでもその table を使っていれば、その table の VRF はすべて閉じています (opt-out した VRF も、Vinbero が管理していない VRF device も、閉じた VRF と table を共有していれば閉じています)。管理していない VRF や opt-out した VRF だけが使う table の VRF の port は、そのまま使えます。

- `HeadendL2Create` で、閉じた VRF の port に circuit を作ること
- `VrfCreate` で、circuit を持つ port を閉じる VRF に入れること。要求の member に加えて、adopt する device に kernel が既に持つ port も確かめます。開いていた table をその VRF が閉じるときは、その table を使うほかの VRF device (管理していないものも含みます) の port も確かめます

起動時、管理する VRF が閉じようとする table を使う VRF の port に L2 headend の circuit があると、起動を止めずにその table を開けたままにします。table はその起動のあいだ開いたままで、warning が table、port、circuit を名指しします。`vinbero vrf show` (`VrfShow` の `table_held_open`) は、unreachable default を求める VRF に、table が開いていることとその circuit を出します。閉じるには circuit を消して再起動します。開けたままでよければ、table を使う管理 VRF をすべて opt-out にします (warning も出なくなります)。

確認は VRF device を作るか adopt する処理 (`pkg/netresource`) が、unreachable default を足す前と、閉じた table の VRF に port を enslave する前に行います。見る port は、table を使うすべての VRF device が今持つ port、table を使う管理 VRF が記録している member と config が宣言する member、これから enslave する member です。どの VRF を先に扱っても同じ集合になるので、table ごとの判断は VRF の順序に左右されません。経路と enslave はすべてここを通るので、起動時の reconcile と config の `vrfs:` もこの確認を飛ばせません。起動時は拒否する相手がいないので、circuit が見つかった table は閉じずに開けておきます。API で作った circuit は state から先に `headend_l2_map` へ戻すので ([persistence.md](persistence.md#l2-headend-の回線))、map を pin していなくてもこの判断に入ります。vinberod は Vinbero が前に足した経路をその table から外し、daemon はそのまま起動します。table を開いているとみなすのは、unreachable default が実際に無くなってからです。経路を外せなかったときや、Vinbero が足したのではない unreachable default が残っているときは、table を閉じたものとして扱い、error を 1 回出し、記録はそのまま残して、次の作成か次の起動でやり直します。起動後に同じ状況になる作成は拒否します。

Vinbero を通さずに、起動後に閉じた table の VRF へ enslave された port の circuit は、次の起動でその table を上のとおり開けたままにします。

閉じた VRF の device に enslave したまま AC にしていない interface は vrf_id 0 なので、encap の外側も入口で引き、VRF table の unreachable default で drop になります。直すには、その interface を VRF の AC にする (`vinbero vrf ac-add`、config の `vrfs.entries[].acs`) か、VRF を `no_unreachable_default` にします。

**閉じた VRF の member の警告**。vinberod は起動時に XDP を attach した後、閉じた VRF の member のうち、XDP が分類するのにその VRF の AC がない port ごとに警告を出します。
XDP が動く port の VLAN subinterface も対象です。
たとえば AC `{eth1, 100}` があれば `eth1.100` には警告が出ません。
dummy device、bridge、SVI など XDP が見ない member は対象外です。
member を指定して VRF を作り、その後で AC を追加する手順では、この警告は出ません。

`VrfAcRemove` はロックを解放した後で、閉じた VRF の member を確認します。
Vinbero の XDP が attach されていないと分かっている port は確認しません。
記録した ifindex は Linux が再利用することがあるため、VRF device は名前または altname と table で特定します。
device が見つからなければ member の確認を省きます。

- VLAN なしの AC で ifindex が分かるときは、その port だけを確認します。
- VLAN 付きの AC では VRF の member と VLAN の親を読み、削除した AC が対象としていた port を調べます。
- attach 状態が不確かで ifindex も不明な場合は、VLAN なしの AC でも全 member を確認します。
  このときはほかの member の警告も再び出ることがあります。

`vinbero vrf show` の `members_without_ac` で該当する port を確認できます。
`VrfShow` は request で `skip_member_check` を指定しない限り、host の全 interface を読みます。
CNI plugin は pod の ADD でこの指定をするため、応答の一覧は空になります。

VRF を指定していない local SID は、VRF device に enslave した port から来たパケットも受け付けます。local SID を引くのは vrf_id 0 のパケットだけです。VRF device に enslave した port でも、その port を覆う AC が無ければ、パケットは vrf_id 0 になります。VRF を指定していない SID は、入口の port (XDP が動く port) を ifindex にして FIB を引きます。その port が VRF device に enslave されていると、lookup は l3mdev rule があれば VRF の table へ進みます。rule が無ければ main を引きます。どちらになるかは、Vinbero が設定しない host の状態で決まります。

vinberod は、そのような port を warning に出します。対象は XDP が動く port のうち、管理する VRF の device に enslave され、vrf_id 0 のパケットが来るものです。AC と port は data plane と同じく ifindex で突き合わせ、AC の ifindex には最後に `ingress_vrf_map` へ書けたものを使います。reconcile が飛ばした AC は、同じ名前の interface が戻っても、次の reconcile が書くまでどの port も覆いません。altname で指定した AC もその port を覆います。VLAN subinterface は対象外です。XDP は親の port で動き、lookup も親の port で引くためです。そのようなパケットが来るのは、次の 2 つの場合です。

- port の AC のどれかを global VRF が持つ場合 (VLAN は問いません)
- AC `{port, 0}` を持つ VRF が無く、default deny でない場合

**local SID の警告**は、開いた VRF と閉じた VRF の両方が対象です。

- 起動時は該当する port ごとに 1 回警告を出します。
  閉じた VRF の member の警告に含まれる port は除きます。
- `SidFunctionCreate` で入口の port を使って経路を引く SID を作ると、該当する port と SID を 1 つの警告にまとめます。
  設定ファイル、BGP、plugin が SID を追加したときは、この確認を行いません。

AC を削除したときに行うのは、上の member の確認だけです。
`members_without_ac` には local SID の警告の対象になる port も含まれます。
どちらの警告も操作を妨げません。
解消するには、port をその VRF の AC にするか、VRF device から外します。

入口の port で引く SID は behaviour で決まります。End.T、End.DT4 / DT6 / DT46、uT、End.T(REP) は、`vrf_name` が無いときだけ入口の port で引きます。`vrf_name` があれば、その device で引きます。ほかの behaviour は `vrf_name` を使いません。End.DX2、End.DX2V、End.DT2、End.DT2M は FIB を引かずに転送し (SRH の無い IPv4 や IPv6 の payload を kernel が転送するかを引くのは、drop するか kernel へ渡すかを決めるためだけです)、End.AM は static MAC へ送るので、対象外です。End.M.GTP6.D.Di、End.BM、End.S、End.BPF はパケットを kernel へ渡すので対象外です。End.AS と End.AD は、inner が IPv4 か IPv6 で `service_mac` が無いときだけ入口の port で引きます。ほかの behaviour は、plugin の SID も含めて対象です。

Vinbero は、名前か altname が VRF の名前と一致し、その VRF の table を持つ link を、VRF の device とします。vinberod が device をその名前で作り、既にあればその名前で引いた link を使うためです。起動時の restore と VRF の削除も、device を名前で引きます。Vinbero の外で device の名前を変え、VRF の名前を altname にも残さないと、Vinbero はその device を消えたものとして扱います。閉じた VRF の member の warning も、local SID が受け付ける port の warning も、その device の port を出しません。次の起動では、VRF の名前で新しい device を作ります。device が名前で見つからない VRF では、VRF の記録に残る ifindex の link を見ます。その link がその VRF の table を持つ VRF device で、device を持つ管理対象のどの VRF の名前でもなければ、vinberod は device が名前で見つからないことを warning に出します。出すのは起動時と、閉じた VRF の `VrfAcRemove` の後と、入口の port で引く SID を作ったときです。直すには、device の名前を戻すか、VRF の名前を altname に足します。

### ip rule と FIB lookup のコスト

Linux では、network namespace (netns) で一度でも `ip rule` を足すと、その netns の「direct でない」FIB lookup は経路表を引く前に rule の一覧をたどるようになります。rule を消しても戻らず、netns が消えるまで続きます。初期 netns なら、戻すには reboot するしかありません。この状態は IPv4 と IPv6 で別々に持たれ、IPv6 は IPv6 の rule を足したときに、IPv4 は IPv4 の rule を足すか消したときに立ちます。VRF device を netns で最初に作ると kernel が両方の family に l3mdev rule を足すので、同じ状態になります。VRF device を消しても l3mdev rule は残り、rule を消した後もこの状態は残ります。rule を消すと `ip rule` の出力は既定の一覧に戻って見えるため、この状態は `ip rule` では分かりません。

根拠は kernel の次の関数です。IPv4 の `fib_lookup()` は `fib_has_custom_rules` が false の間、rule を読まずに table を直接引きます。IPv6 の `fib6_lookup()` も `fib6_has_custom_rules` で同じ分岐をします。この印は netns の作成時は false で、rule の追加 (`fib4_rule_configure()` と `fib6_rule_configure()`) で true になります。IPv4 は削除 (`fib4_rule_delete()`) でも true にします。rule の追加と削除は印を false に戻しません。VRF driver は netns で最初の VRF device を作るとき (`vrf_newlink()`) に限って l3mdev rule を足し、`vrf_dellink()` は rule を消しません。`bpf_fib_lookup` は `BPF_FIB_LOOKUP_DIRECT` を付けると table を 1 つ引くだけで rule を読まず、付けなければ上の `fib_lookup()` と `fib6_lookup()` を通ります。

Vinbero の lookup は次のように分かれます。印が立った family では、flags 0 の lookup が rule をたどります。

| lookup | 呼ぶ経路 | flags | rule をたどるか |
|---|---|---|---|
| encap の外側 (`srv6_fib_lookup_outer()`) で、入口の vrf_id が 0 | H.Encaps、H.Insert、L2 headend、GTP headend、service proxy の戻り (End.AS / End.AD / End.AM)、BUM の複製と uplink probe (XDP と tc) | 0 | たどる |
| 同じ lookup で、入口の vrf_id が 0 以外 (tenant VRF の AC) | 同上 | `DIRECT \| TBID` (main table) | たどらない |
| 同じ lookup で、TBID を使えない場合 | 上の vrf_id が 0 以外の経路すべて | 0 | たどる |
| VRF device での lookup | SID に VRF を指定した End.DT4 / DT6 / DT46、End.T、uT とその USD の decap、plugin の `decap_vrf` (`plugin_endt_vrf_map` の VRF) で入る built-in の decap | `DIRECT` (VRF の table) | たどらない |
| IPv6 の転送 | End、End.T、uN、uT、End.B6、End.M.GTP6.D と .E、IPv6 の decap 後の転送 (End.DT6 など)、service proxy の転送 | 0 | たどる |
| IPv6 の隣接解決 | End.X、uA、End.X 系の USD | 0 | たどる |
| IPv4 の転送 (`srv6_fib_lookup_and_update_v4()`) | End.DT4 など decap 後の IPv4、End.M.GTP4.E | 0 | たどる |

IPv6 と IPv4 の転送の行は、VRF を指定していない SID と、VRF device ではない interface での lookup です。SID の VRF に VRF device ではない device を指定した場合も、こちらの行です。

TBID を使えないのは、kernel が `BPF_FIB_LOOKUP_TBID` を受け付けない場合、起動時の確認が失敗した場合、`internal.bpf.fib_lookup_tbid: "off"` の場合です。End.DT4 / DT6 / DT46 と End.T / uT は、SID に VRF を指定していればその device を ifindex にして引きます。vinberod は SID を作るときにその device が VRF device かを確かめ、VRF device なら SID の aux の `vrf_device` を 1 にします。`vrf_device` が 1 の SID の flags は `BPF_FIB_LOOKUP_DIRECT` (table ID なし) です。plugin の `decap_vrf` は Vinbero が管理する VRF の device なので、常にこの flags です。kernel はその VRF の table だけを引き、ip rule は読みません。そのため次のどれにも左右されません。

- l3mdev rule が無い (netns で 2 つ目以降の VRF device では kernel は rule を足さないので、消した rule を kernel は戻しません。vinberod が足し直すのは [l3mdev rule](#l3mdev-rule) の場合だけです)
- l3mdev rule より前に別の table を選ぶ rule がある
- VRF の table が開いている (`no_unreachable_default`、または TBID を使えない kernel)

VRF の table に一致しない宛先は drop します。kernel の lookup なら main table へ進む宛先でも、main table は引きません。drop したパケットは、stats (`enable_stats: true`) の `DROP` に数えます。decap したパケットは、ほかに 1 つの counter にも数えます。開いた table に経路が無ければ `DECAP_NOT_HANDED`、unreachable default に一致すれば `DECAP_FIB_DROP` です ([forwarding_model.md](forwarding_model.md#decap-後の転送))。VRF を指定していない End.DT4 / DT6 / DT46 は入口の interface で引きます。VRF device ではない device を VRF に指定した SID は、その device で ip rule をたどって引きます。

VRF の外へ意図して出すには、VRF の table に経路を置き、その device を VRF に enslave されていないものにします (route leak)。たとえば `ip route add 198.51.100.0/24 via 192.0.2.1 dev eth2 table 100` を置きます。table 100 の VRF で decap した 198.51.100.0/24 宛のパケットは、eth2 の 192.0.2.1 へ redirect されます。l3mdev rule が無くても同じです。

1 回の lookup で増えるのは数十 ns です。`BPF_PROG_TEST_RUN` で `bpf_fib_lookup` だけを繰り返したところ、既定の rule だけの netns に比べて、rule をたどる lookup はおよそ 30 ns 長く、direct lookup は変わりませんでした。

運用では次の点に注意してください。

- 過去に VRF device か `ip rule` を作ったことのある node では、上の表で「たどる」経路が、一度も作ったことのない node より 1 packet あたり少し遅くなります。End.DT4 でテナントの VRF へ decap するには VRF device が要るので、VRF device を避ける必要はありません
- node 間や実行間で転送性能を比べるときは、rule の履歴をそろえてください
- 履歴の無い状態に戻せるのは、reboot か新しい netns だけです
- rule をたどる分を避けたいときは、次の `internal.bpf.fib_lookup_global: "auto"` が使えます

#### global VRF の direct lookup (`fib_lookup_global`)

`internal.bpf.fib_lookup_global` は、上の表で flags 0 の lookup (vrf_id 0 のもの、TBID を使えないときの tenant の encap を除く) の引き方を決めます。既定の `"rules"` ではすべて flags 0 のままです。`"auto"` にすると、vinberod が自分の netns の状態を見て、full lookup (flags 0) と同じ答えになると確かめられる間だけ、その family の lookup を `BPF_FIB_LOOKUP_DIRECT` (table ID なし) で引きます。direct lookup は table を 1 つだけ引き、rule を読みません。引く table は、lookup の device が VRF device か VRF device に enslave された port ならその VRF の table、それ以外は main table です。対象は表の flags 0 の行すべてです。encap の外側 (vrf_id 0) と転送 (IPv6 と IPv4) のほか、隣接解決と BUM の uplink probe (XDP と tc) も含みます。VRF device での lookup は、この設定にかかわらず `DIRECT` です。tenant の encap は今までどおり `DIRECT | TBID` で main table を引きます。

`"auto"` は table ID の lookup を前提にします。kernel が `BPF_FIB_LOOKUP_TBID` を受け付けない場合、起動時の確認が失敗した場合、`fib_lookup_tbid: "off"` の場合は、vinberod は起動時に warning を 1 行出して `"rules"` で動きます。この場合は VRF の table を閉じないので、下の条件を満たせないためです。

vinberod が family ごとに direct lookup を使うのは、次の条件をすべて満たす間です。

- その family の rule がすべて kernel 自身の入れる形をしている: すべての packet に一致し (送信元・宛先・`iif`・`oif`・`fwmark`・`uidrange`・`ipproto`・port・TOS などの selector が無く、`not` も無い)、動作が table の lookup で、`suppress_prefixlength` などが無い。table は local、main、(IPv4 のみ) default、または VRF device が足す l3mdev rule。main を引く rule があり、l3mdev rule は main の rule より前にある。local の rule の位置は問いません (VRF で local の rule を 32765 に移した構成も対象です)。vinberod が知らない属性を持つ rule は、この形ではないものとして扱います
- local table (255) の経路が、1 つの address への経路 (自分の address、broadcast、anycast) と、kernel が入れる `127.0.0.0/8` (IPv4) と `ff00::/8` (IPv6) だけで、1 つの address への経路が 8192 本以下である。`local 10.0.0.0/8` のような prefix の経路 (AnyIP) があると、その family は対象外です
- (IPv4) default table (253) に経路が無い
- VRF device があるときは、その family の l3mdev rule があり、すべての VRF の table が送信元も TOS も nexthop object も無い unreachable、blackhole、prohibit の default 経路を持ち、(IPv4) throw の経路と blackhole の nexthop object を通る経路 (dump では throw と区別できません) を持たない。Vinbero が作るか adopt して閉じた table はこの形です。`no_unreachable_default` の VRF があると、その family は対象外です

data plane は、宛先が local table の経路 (上の 1 つの address、`127.0.0.0/8`、`ff00::/8`) に当たる packet を direct mode でも full lookup で引きます。vinberod は local table の 1 つの address への経路を data plane の map (`fib_local_v4_map`、`fib_local_v6_map`) に写します。

この条件の下では、local table に当たらない宛先について、full lookup の rule のたどり方は kernel の関数から決まります。local と default の table は外れて次の rule へ進み (`fib_rules_lookup()` は `-EAGAIN`、IPv6 は null entry のときだけ次へ進みます)、l3mdev rule は lookup の device が VRF device か slave のときだけ一致して VRF の table を引き、閉じた VRF の table は必ずそこで答えを返します。それ以外の device は main table に着きます。どちらも direct lookup が引く table と同じで、table を引く関数 (`fib_table_lookup()`、`fib6_table_lookup()`) に渡る flow も、その後の multipath の選択 (`fib_select_path()`、`fib6_select_path()`、hash の入力) と neighbour の確認も同じです。そのため戻り値、next hop、出力 interface、neighbour の結果が一致します。IPv6 の送信元を条件にした経路、blackhole・unreachable・prohibit・throw の経路、multipath も table の中で同じように扱われます。

一度も rule を足していない netns では、full lookup は rule をたどらない kernel の近道を通ります。この近道と direct lookup の答えが違うのは 1 つだけです。IPv4 で、main table の blackhole、unreachable、prohibit の経路に当たり、かつ default table (253) が以前に経路を入れて空になったまま残っている場合、近道は default table を引いて `NOT_FWDED` を返し packet を kernel に渡しますが、direct lookup はそのまま drop します。kernel も同じ近道で packet を捨てるので、違いは kernel が ICMP の到達不能を返すかどうかです。

vinberod は、netns の rule、経路、link の変化を netlink で見張ります (`RTNLGRP_IPV4_RULE`、`RTNLGRP_IPV6_RULE`、`RTNLGRP_IPV4_ROUTE`、`RTNLGRP_IPV6_ROUTE`、`RTNLGRP_LINK` を 1 つの socket で購読します)。rule の追加と削除、local table・default table の経路の変化、VRF の table の default 経路と throw の経路の変化、VRF device の追加と削除を受け取ると、影響する family をすぐ full lookup に戻し、最後の変化から 200 ms 後に rule、VRF device、関係する table を読み直して、条件を満たせば direct lookup に戻します。main table などの経路の変化では何もしません。購読が切れたとき (受信 buffer のあふれなど)、読み直しが失敗したとき、data plane の map に書けなかったとき、起動直後と停止時は、両方の family が full lookup です。購読は 1 秒から倍々で 30 秒までの間隔で張り直し、張り直した後に全体を読み直してから direct lookup に戻ります。

制限は次のとおりです。

- 切り替えには窓があります。rule を足してから data plane が full lookup に戻るまでの間 (vinberod が netlink の通知を読んで map を書くまで) は、新しい rule は効きません。`ip rule add` が戻ってから map が書かれるまでを VM (kernel 7.0、6.12、6.6) で 40 回ずつ測ると、中央値 0.3〜1.2 µs、最大 1.9 µs でした。vinberod が CPU を得られなければ長くなり、上限は保証されません。policy routing を使う node では `"rules"` のままにしてください
- direct lookup の間は、上の条件で読んだもの以外は見ていません。条件を外れる変化は通知で full lookup に戻すので、direct lookup が rule を無視したまま続くことはありませんが、rule を足した直後の窓の間だけは無視されます
- 条件を満たさない family は、全体が full lookup です。開いた VRF の table が 1 つでもあれば、その family はほかの device の lookup も含めて full lookup になります
- VRF の table の default 経路と throw の経路が変わるたびに、その table を読み直します。大きな VRF の table では読み直しに時間がかかり、その間は full lookup です

どちらで引いているかは vinberod の log に出ます (`global VRF FIB lookups: direct lookup` / `full lookup` と理由、family ごとに状態が変わったときだけ)。

`"auto"` で direct lookup になっている間は、転送の速さが netns の rule の履歴に左右されなくなります。また、一度も rule を足していない netns の kernel の近道よりも少し速くなります。近道も IPv6 では local table を引いてから main table を引きますが、direct lookup は local table を引かず、local の宛先は map で確かめるためです。IPv4 の近道は local と main を 1 つの table として引くので、差はほとんどありません。つまり `"auto"` は rule をたどる分を取り戻すだけでなく、IPv6 では kernel 自身の近道より速い引き方です。

`BPF_PROG_TEST_RUN` で `bpf_fib_lookup` を繰り返した測定 (VM、kernel 7.0、6.12、6.6) では、direct mode の 1 回の lookup (direct lookup と local の map の確認) は、rule を一度足した netns の full lookup より IPv6 で 36〜43 ns、IPv4 で 26〜42 ns 短く、一度も rule を足していない netns では IPv6 で 4〜8 ns 短く、IPv4 では -1〜+1 ns でした。`"rules"` の program では direct lookup の部分を verifier が取り除き、lookup ごとに残るのは設定を読む 2 命令だけです。実際の `vinbero_main` (H.Encaps と End.DT4) を同じ方法で測ると、`"rules"` と変更前の差は 1 packet あたり ±3 ns の測定のばらつきの中でした。

### encap の next hop の neighbour

外側の next hop の neighbour が未解決 (NO_NEIGH) のとき、XDP は encap したパケットを kernel へ渡して解決させます。enslave した入口から渡したパケットは kernel が VRF table で引くので、unreachable default で止まり、解決のきっかけになりません。L2 と service proxy の戻りはそのようなパケットを drop します。

そのため vinberod は、encap が使う underlay の next hop をすべて managed の neighbour (`NTF_EXT_MANAGED`、`ip neigh` の `managed extern_learn`) にします。kernel は通信が無くてもその neighbour を解決し、解決したまま保ちます。BUM の flood 先の next hop と同じ仕組みです ([bum_mode.md](bum_mode.md))。vrf_id 0 の encap も対象です。

- 宛先: L3 の headend (IPv4 / IPv6、MUP の session、ECMP の各 path)、SR Policy の最初の transport SID、L2 headend の circuit、BD の peer、End.B6 / End.B6.Encaps の policy、service proxy の戻りの encap と End.AD の cache の宛先です。map への書き込みは、書いた entry の宛先を keeper に渡します。keeper は宛先の集合を持ち、まだ知らない宛先だけを解決します
- 全体の見直し: 起動時と 30 秒ごとに map を全部読み、宛先の集合を map に合わせます。起動時は経路、neighbour、link を購読してから見直すので、見直しの間の変化も見落としません。通知の無い書き込み (map を直接書く plugin、data plane が書く End.AD の cache) を拾います。
  - 宛先を落とすのは控えめにします。使われなくなった宛先は、最後まで読めた見直しが 2 回続けて見なかったときだけ落とします。途中で失敗した読み込みは宛先を足すだけで落とさず、読んでいる間に書き込まれた宛先は読み込みが見たものとして扱います。見直しの後に書き込まれた宛先は、次の pass が新しい宛先として解決し直します。宛先を落としても、その next hop の neighbour は消しません (後述)。
  - 解決し直すのは、nexthop object や ip rule が変わったときと、解決が読む table にある、集合の宛先を prefix に含む経路が変わったときです (BUM と同じ route の購読を使います)。宛先を含まない prefix の経路は宛先の最長一致に加わらず、解決の結果を変えないためです。default route はどの宛先も含みます。pod の veth の link-local の経路や /128 の host route で解決し直すのは、その prefix に宛先が入るときだけです。解決が読む table は local、main、default と、IPv6 の ip rule が名指す table です。IPv4 の経路と、どの rule も名指さない table (pod の経路が入る VRF の table など) の経路の変化でも解決し直しません。解決中の宛先も、経路を読む前から照らし合わせる対象に入れるので、読んだ直後の経路の変化も見落としません。
  - 集合の next hop の neighbour entry が消えたときは、誰が managed にした entry でも managed にし直します
- 失敗したとき: 書き込みや経路の変化を受けた解決が途中で失敗すると (main table の読み込み、経路の lookup、neighbour の読み込み、設定、managed のし直しの失敗)、keeper は解決しきれなかった宛先と確かめられなかった device の entry を覚えておき、1 秒後にやり直します。続けて失敗するたびに待ち時間を倍にし (最大 30 秒)、成功すると 1 秒に戻します。次の event や 30 秒ごとの見直しを待ちません。lookup が失敗した宛先は、見つかった next hop に加えて、それまでの next hop も保ちます。nexthop object の経路で next hop が読めない宛先も同じです。map の読み込みが途中で失敗した全体の見直しも、その前に書かれた宛先を解決し、その前に経路が変わっていれば集合の全体を解決し直します。見直しそのものも、同じ待ち時間でやり直します
- link の flap: device の carrier が落ちると、kernel はその device の neighbour を managed のものも含めて消します。keeper はその削除を受けて、集合の next hop の entry を約 200 ms 後に managed にし直します。keeper と BUM の flood 先のどちらが先に managed にした entry でも同じです。carrier が無い間、entry は解決できずに FAILED になります。carrier が戻る (device が up で `IFF_LOWER_UP` が立つ) と、keeper はその device の未解決の managed entry (`extern_learn` 付きのもの) を managed にし直します。kernel は FAILED の entry をすぐに解決し直すので、encap は carrier が戻ってから debounce (200 ms) と gateway の応答の時間ほどで再開します。carrier が落ちていたのが 3 秒ほど (solicitation 3 回分) より短く、entry がまだ解決を試みている途中 (INCOMPLETE) なら、kernel の次の再送 (既定で 1 秒以内) で解決します。最後の solicitation が carrier の戻る前に出ていた entry は、再送間隔の後に FAILED になります。carrier が戻ってから 10 秒以内にその device で entry が FAILED になったときは、keeper は device ごとに 1 回だけ、その device の未解決の entry をもう一度 managed にし直します。link の購読が途切れていた間に carrier が戻った場合は、購読し直した時点で up かつ carrier のある device をすべて carrier が戻ったものとして扱い、同じように managed にし直します
- 購読が途切れたとき: keeper は経路、neighbour、link の 3 つを購読します。どれかが終わると (受信 buffer の溢れなど)、1 秒待って購読し直し、失敗するたびに待ち時間を倍にします (最大 30 秒)。その間も keeper の残りは動き続けます。書き込みの通知、ほかの 2 つの購読、30 秒ごとの全体の見直しは止まりません。購読し直したら、途切れていた間の event を補うため、経路なら集合を解決し直し、neighbour なら集合の next hop の entry をすべて確かめて消えたものを managed にし直し、link なら上のとおり carrier を扱い直します (device の一覧を読めなければ、集合のすべての device で carrier が戻ったものとして扱います)。log は状態が変わったときだけ出します。購読が終わったとき (`netlink subscription ended; ...`、終わらせた error 付き) と購読し直しに失敗したとき (`netlink subscription: cannot subscribe; retrying`、error が前回と変わったときだけ) を warning で、戻ったとき (`netlink subscription restored; resyncing`) を info で出します。`subscription` field はどの購読かを示します (`encap next hops: neighbours` など)。購読している group に userspace の process が送った message は、netlink library が読み飛ばし、購読は続きます。これは debug でだけ log に出します。
  受信 buffer を大きくする購読 (1 MiB、FIB lookup mode の監視は 4 MiB) では、vinberod はまず `SO_RCVBUFFORCE` で `net.core.rmem_max` を超える大きさを指定できるかを確かめます。
  これには `CAP_NET_ADMIN` が必要です。
  確認に失敗したときや、`SO_RCVBUFFORCE` を使って購読できなかったときは、その購読に `SO_RCVBUF` を使い、kernel が要求値を `rmem_max` (多くの distribution で 212992 byte) に抑えます。
  FDB watcher は常に `SO_RCVBUF` を使います。
- 宛先の next hop は data plane の 2 つの引き方の両方で求め、両方を保ちます。main table を直接引いた結果 (tenant の encap) と、ip rule を通した host の経路 lookup の結果 (vrf_id 0 の encap) です。main table を読むときは、kernel に main table の IPv6 の経路だけを返させます。request は auto-advertise の table の読み込みと同じく strict checking を付けて送ります ([srv6_bgp.md](srv6_bgp.md#広報と取り消し))。経路は、どこへ送るかを示す部分 (device、gateway、metric、multipath の各 member) だけを vinberod が自分で読み、encap は読み飛ばします。netlink library は 1 つの経路を読めないと全体の読み込みを失敗にし (HMAC の TLV を持つ seg6 の encap など)、そのような経路が 1 つあるだけで main table を読めなくなるためです。ip rule を通した lookup の答えも同じように読みます。経路の購読もそのような経路を読めず、その通知を飛ばします。通知を飛ばしたと報告されると、keeper は集合の全体を解決し直します。main table を読めなかったときも、ip rule を通した lookup の next hop は使い、各宛先のそれまでの next hop も保ちます。multipath の経路は全 member を対象にし、gateway の無い on-link の経路では宛先そのものです。blackhole / prohibit / unreachable の経路の宛先には next hop が無く、エラーにも warning にもしません
- nexthop object を使う経路で `net.ipv4.nexthop_compat_mode=0` のとき (IPv6 にも効きます)、vinberod は経路から next hop を読めません。その宛先の next hop のうち、まだ知らないものは解決を保てないので (それまでの next hop は保ちます)、warning を 1 回出します。`net.ipv4.nexthop_compat_mode=1` (既定) にしてください
- 静的 (permanent、noarp) な entry と、すでに managed の entry はそのままにします。1 回の見直しで neighbour table を読むのは device と family ごとに 1 回です
- vinberod は、動いている間に managed の entry を消しません。どの宛先も使わなくなった next hop の entry も、device が消えるか、kernel が消すか (carrier が落ちたときなど)、operator が消すまで残ります。keeper はその entry を作り直さなくなるだけです。keeper が引かない lookup (BUM の flood 先や、iif の ip rule や VRF を通る AC の encap) がまだ使っている entry を見分けられず、使っている entry を消すと再び解決するまで通信が落ちるためです。残った entry のコストは table の 1 entry と、kernel の定期的な解決の試み (next hop が応答しなければ数秒ごとの solicitation) です
- keeper が managed にした entry は protocol 240、BUM の flood 先として managed にした entry は protocol 241 を持ちます (`ip neigh show proto 240`)。carrier が戻ったときの managed のし直しは protocol を変えず、その時点で消えている entry は作りません。その entry は次の pass が protocol 240 で作ります。再起動の前の vinberod が作った entry も残ります。protocol は作った者を示すだけで、まだ使われているかは示さないので、vinberod は起動時にも消しません。使われなくなった entry は、operator が `ip neigh del` で消してください
- End.AM の戻りの次の宛先はパケットの SRH にしかなく、map から知る方法がありません。End.AM の戻りの next hop は keeper の対象外で、ほかの通信で解決されている必要があります ([service_programming.md](service_programming.md))

## headend entry の VRF

L3 headend の表 (`headend_v4_map` / `headend_v6_map`) は `{vrf_id, prefix}` を key にします。同じ trigger prefix でも VRF が違えば別の entry で、owner も別に持ちます。entry を書く経路ごとの VRF は次のとおりです。

- operator の RPC と vinbero (`Headendv4Create` などの `vrf_name`、`vinbero headend-v4 create --vrf X`)。省略するか `global` を指定すると global VRF (vrf_id 0) です。それ以外の名前は既存の VRF でなければならず、未知の名前は拒否します。要求が VRF を作ることはありません (名前の打ち間違いで見えない entry ができるのを防ぐためです)。
- control plane plugin の宣言 (`PluginHeadendEntry.vrf`)。global VRF には grant が要りません。それ以外の VRF は plugin の scope の VRF list に入っている必要があります ([cplane-plugin.md](cplane-plugin.md#headend-の-vrf-と-prefix))。
- BGP の applier は、受信した VPN 経路 (vpnv4 / vpnv6) を、import RT が一致するすべての VRF に書きます。VRF ごとに ECMP group と trigger を持つので、同じ prefix でも VRF が違えば別の entry で、別の PE の path が混ざることはありません。その family を RT 付きで宣言する binding が 1 つも無い間は default-allow で、global VRF に書きます。RT は方向を問わず数えるので、その family を export するだけの binding でもこの既定は終わります。MUP のセッション (T1ST の downlink と T2ST の gate) は、import RT が一致した 1 つの VRF (複数一致すれば VRF 名が最小のもの) に書きます ([srv6_bgp.md](srv6_bgp.md))。

`vrf_name` を省略した要求は、どの操作でも global VRF を扱います。一覧 (`Headendv4List`、`vinbero headend-v4 list`) と Flush (`vinbero headend-v4 flush --yes`) も global VRF だけです。全 VRF を扱うには `all_vrfs` (`--all-vrfs`) を指定します。`vrf_name` と同時には指定できません。一覧の各 entry は VRF を持ちます。応答の `vrf_name` は global VRF では空、`vrf_id` は VRF の id です。Create は `vrf_id` を省略するか、`vrf_name` が指す VRF と同じ id を受け付けるので、一覧の entry をそのまま送り返せます。違う id は拒否します。

Flush は、その VRF (または全 VRF) にある RPC の entry と owner の無い entry に加えて、entry が消えて RPC の owner の記録だけが残ったものも消します。plugin や BGP の entry は消しません。

control plane plugin が存在しない VRF を宣言すると、その集合は拒否されます。host が受け取った入力を渡す plugin (input policy を持つもの。composition はこれです) と、公開前に宣言した集合は、host が保持して次の event で再試行します。それ以外の plugin の集合は保持しないので、plugin は VRF ができてから宣言し直します。

data plane は、front door が入口の AC から決めた vrf_id で headend の表を引きます。tenant VRF のパケットはその VRF の entry だけに一致し、一致しなければ global VRF を引き直さずに kernel へ渡します (XDP_PASS)。AC の無い入口のパケットは global VRF の entry を引きます。

### connected prefix と自分のアドレス

VRF に直結する subnet やノード自身のアドレスを **local prefix** として扱います。
operator がこれらを含む default route や集約経路を headend に設定しても、XDP は local prefix 宛てのパケットをそのまま kernel に渡します (`XDP_PASS`)。
たとえば symmetric IRB の gateway は、自分宛ての ping に応答でき、同じ PE の別の bridge domain 宛てのパケットをそちらの SVI から転送できます。

XDP が local prefix の map を引くのは、一致した headend entry に `HEADEND_FLAG_COVERS_LOCAL` が立っているときだけです。
このとき、同じ VRF で宛先に一致する最長の headend prefix と最長の local prefix を比べます。
長い方を優先するので、直結する subnet の中に remote host の EVPN RT2 host route があれば、その host 宛てのパケットは引き続き remote PE に送ります。
同じ長さなら、operator や plugin の entry と MUP の gate を最優先し、次に local prefix、最後に BGP で取り込んだ経路を使います。
ノード自身のアドレス宛てのパケットを encap するには、そのアドレスに完全に一致する entry を operator が設定します。

BGP は VPN 経路、EVPN の RT5 と RT2 の host route、MUP T1ST の downlink を取り込む際に `HEADEND_FLAG_YIELDS_LOCAL` を立てます。
このため、別の PE が同じ anycast アドレスを広告しても、手元の gateway が応答できます。
この flag を持たない旧版から引き継いだ entry は、BGP が書き直すまで同じ長さの local prefix より優先されます。

vinberod は headend entry を書くたびに VRF ごとの索引を引き、その経路と同じか、その経路に含まれる local prefix があれば `HEADEND_FLAG_COVERS_LOCAL` を立てます。
local prefix を map に追加する前にも、再起動時に引き継いだ entry を含め、その prefix を含むすべての headend entry にこの flag を立てます。
満杯の LPM trie の entry の書き換えを拒む kernel ([getting_started.md](getting_started.md#前提条件)) では、満杯の headend の map はこの flag の書き込みも拒みます。そのとき覆う entry はそのまま残って転送を続け、local prefix は追加しません。vinberod は 5 秒ごとに書き直しを試み、警告 (`local prefix not written; retrying`) を一度だけ出します。headend の map に空きができるまで、local prefix への packet は覆う entry に従います。
調べるのは `/0` から local prefix 自身まで、長さごとに 1 件です。
経路に含まれる最後の local prefix が消えても、経路を書き直すまで flag は残ります。
その間は XDP が余分に 1 回 map を引くだけで、転送先は変わりません。

vinberod は global VRF では main table と local table を、device を持つ VRF ではその device の table を読みます。
複数の VRF が同じ table を使う場合は、VRF ごとに local prefix を登録します。
対象は type が local、broadcast、anycast の経路と、直結する経路 (protocol が kernel で、出力先の device が 1 つあり、gateway がないもの) です。
IPv6 の link-local と multicast は XDP がもともと kernel へ渡すので、map から除きます。
IPv4 の link-local アドレスは含めます。
CE への static route など、ほかの kernel の経路については従来どおり headend を先に引きます。

vinberod は VRF と prefix を key にして、local prefix を `local_prefix_v4_map` と `local_prefix_v6_map` に書きます。
容量は既定で各 16,384 件です ([`settings.entries.local_prefix.capacity`](configuration.md#settingsentriescapacity))。
メモリは entry を追加するたびに確保します。
通常、IPv4 アドレスを 1 つ設定すると、subnet、アドレス自身、directed broadcast の 3 件が加わります。
map が満杯になると、vinberod は最初に入らなかった prefix を 1 回だけ警告に記録し、空きができるたびに待っている prefix を書き込みます。
それまでは map に入った entry だけで判定します。
件数は `vinbero_bpf_map_entries{map}` で確認できます。
local prefix は headend の容量を使わず、一覧と Flush の RPC の対象にも、VRF の削除を妨げる条件にもなりません。

vinberod は起動時に VRF を復元してから、program を attach する前 (graceful restart では device を引き継ぐ前) に、pin しないこの 2 つの map を埋めます。
起動時に table の一覧を取得できなければ、attach する前に起動を中止します。
経路と link の変更は netlink で追い、VRF を作るとその table を読み、削除するとその VRF の local prefix も消します。
device が down したり削除されたりすると、Linux が通知なしに IPv4 経路を消すことがあります。
vinberod は device と table の組ごとに索引を持ち、該当する device の経路だけを確認します。

### tenant が届く範囲

tenant VRF の AC から入ったパケットが届くのは、次の 2 つだけです。

- その VRF の headend entry が指す SID。entry は operator と plugin がその VRF に書いたものと、その VRF が import RT で取り込んだ BGP の経路です
- headend に一致しないか、上の判定で local prefix が優先されれば、kernel のその VRF の table にある宛先 (同じノードの、その VRF の port の先)。kernel はパケットを入口の table で引きます。それがその VRF の table になるのは、入口が VRF device に enslave されている場合だけです ([local SID と AC](#local-sid-と-ac))

global VRF と別の VRF の headend entry、このノードの local SID ([local SID と AC](#local-sid-と-ac))、main table の経路には届きません。main table に進まないのは、Vinbero が管理する VRF の table が unreachable default で終わり、入口が VRF device に enslave されている場合です。そうでない構成は [local SID と AC](#local-sid-と-ac) の一覧にあります。kernel が `BPF_FIB_LOOKUP_TBID` を受け付けない場合と `internal.bpf.fib_lookup_tbid: "off"` の場合も table は unreachable default で終わりません ([encap の外側の経路](#encap-の外側の経路))。

表は VRF ごとに分かれるので、tenant どうしで同じ prefix や同じアドレスを使えます。BGP で受けた経路をどの VRF に入れるかは RT だけで決まり、RD は経路を区別するためだけに使います。このノードが広告する経路は VRF ごとに、その VRF の RD で出るので、同じ prefix を広告する VRF には別の RD を付けます。

### access circuit の無い binding

BGP binding は経路を VRF に取り込みます。
受信したパケットを入口で直接その VRF に分類するには、access circuit (AC) を設定します。
port を Linux の VRF device の member にしても AC は作られません。

vinberod は起動時に、L3VPN か MUP の import RT があり、AC がない VRF ごとに警告を 1 行出します。
入口で直接その VRF に分類する AC がないことを知らせる警告で、起動は続きます。
EVPN だけの binding は対象外です。
RPC で追加した binding は次の起動時に確認します。
それまでに AC を確認するには `vinbero vrf show` を使います。

```text
VRF BGP binding has no access circuits; imported L3 routes are installed in this VRF, but no ingress is classified to it; configure vrf ac-add or vrfs.entries[].acs
  vrf=tenant-a vrf_id=7 families=[vpnv4]
```

入口で直接その VRF に分類するには、`vinbero vrf ac-add --vrf X --interface I` か `vrfs.entries[].acs` で tenant の port を AC にします。
symmetric IRB では、L3 VRF に AC がなくても、bridge domain の gateway MAC 宛てのフレームはその L3 VRF に取り込んだ経路を使えます。

### 起動時の BGP の entry の削除

vinberod は data plane を attach する前に、前回の起動でこの node の BGP applier が書いた headend の entry (VPN の trigger と MUP の downlink) と MUP uplink の F-TEID entry を、すべての VRF から消します。EVPN の状態も同じく attach の前に消します。消すのは applier の owner (`OwnerBGPEVPN`) を持つ FDB entry と bridge domain の peer、Ethernet Segment の peer 番号範囲 (applier だけが使います) の peer とそこを指す FDB entry、segment の ECMP group です。FDB entry を先に、peer を後に消し、group は両方が消えてから消します。operator と plugin の entry は owner で見分けて残します。pin した map では entry が再起動を越えて残り、binding が停止中に変わった場合などに、経路がもう import されない VRF に残るためです。残ると、その VRF のパケットが別の tenant の PE へ encap されます。経路は BGP から受信し直して書き直します。そのため `pin_maps` を有効にした再起動でも、BGP 由来の転送は経路を受信し直すまで止まります。graceful restart が entry を残す場合は、この節の終わりに書きます。operator、plugin、MUP gate の entry は消しません (uplink の無い gate は何も転送しません)。消せない entry があれば起動を止めます。

`bgp.global.local_asn` を変えて起動した場合は、前回の ASN の applier が書いた entry も同じく消します。headend の entry と MUP uplink、VPN の ECMP group、EVPN の FDB と peer と segment の ECMP group で、どの ASN の applier のものかは owner に入った ASN で見分けます。applier は自分の ASN の entry しか書き換えず消さないので、残すと同じ prefix や MAC の経路を受け直しても書き込みが owner の不一致で失敗し、取り消されても消えず、前回の entry で転送し続けます。消した ASN ごとに次の 1 行を log に出します。

```text
removed the entries an earlier run's BGP applier wrote under another ASN; BGP installs them again as routes arrive
  earlier_asn=65000 local_asn=65001 entries=12
```

`--bgp-enabled` を付けずに起動した場合も、前回の applier が書いた entry を、ASN に関係なく同じく消します (applier の ECMP group は、VPN のものも消します)。残すと、取り消しを受け取る session が無いまま前回の PE へ encap し続けます。`headend-v4 delete` や `flush` は operator の entry だけを対象にするので、操作でも消せません。BGP を有効にした起動と同じく、学習した remote の MAC のうち、もう無い peer を指すものも毎回消します。前回の起動が applier の peer を消したところで失敗していると、それを示す owner がもう残っていないためです。消した ASN ごとに次の 1 行を log に出します。

```text
removed the entries an earlier run's BGP applier wrote: BGP is disabled, so nothing would update or withdraw them
  earlier_asn=65000 entries=12
```

`--bgp-enabled` の起動で `settings.graceful_restart.enabled` のときは、同じ ASN の entry を消さずに残します。VPN の trigger と ECMP group、MUP の downlink と uplink を残します。EVPN の FDB entry、bridge domain の peer、segment の ECMP group も残します。どれも、経路を受け直すまでそのまま転送します。受け直さなかった分は、全 neighbor の End-of-RIB の後 (か `restart_time_sec` の後) に消します。binding が停止中に変わった場合、そこまでは前の binding のまま転送します ([srv6_bgp.md](srv6_bgp.md#graceful-restart))。前回の ASN の entry は、後で消すものが無いので、graceful restart でも起動時に消します。以前の版が flood 用の peer の範囲に書いた Ethernet Segment の peer も、そこを指す FDB entry とともに起動時に消します ([persistence.md](persistence.md#graceful-restart-での-evpn-の-entry))。

## kernel device facet

End.DT4/DT6/DT46 は decap 後に `bpf_fib_lookup(ifindex=VRF device)` で per-VRF FIB を引くため、Linux VRF device が必要です。この device の lifecycle を VRF オブジェクトが持ちます。

- 作成は `VrfService/VrfCreate` (CLI は `vinbero vrf create --name X --table-id N [--members ...] [--enable-l3mdev-rule[=false]] [--no-unreachable-default]`)。netlink 操作と JSON state への永続化は `pkg/netresource` が機構レイヤとして担い、`vrf.Manager` は `DeviceOps` interface 経由で駆動します (ingress facet に対する `Programmer`/`bpf.MapOperations` と同じ分離)。`%` を含む名前は、その呼び出しが device を作る必要がある VRF や bridge で拒否します。kernel がそれを format template として読み (`%d` は数値になる)、device が要求した名前にならないためです。interface が altname として既に持つ名前は拒否しないので、その名前で既存の device を adopt できます。そうした名前で保存した記録の device が無くなった場合は、作成も起動時の reconcile も device を作り直しません。新しい device は別の名前になるためです。直すには、同じ種類の device (VRF なら記録と同じ table のもの) にその名前を altname として付け直してください。その VRF や bridge をやめる場合は、config から外し、それを使う IRB とともに記録を削除します。IRB ごとに `vinbero vrf irb-detach` を実行してから、`vinbero vrf delete` か `vinbero vrf bridge-detach` を実行してください。reconcile が拒否したときは vinberod が起動しないので、state file から記録と、その device を指す IRB の記録を削除します。VRF の記録だけを削除すると、次の起動は IRB が L3 VRF を引くところで止まります。
- 同名 device が既に居る場合は adopt します。ただし link が本当に VRF device で table が一致するときだけです (名前一致だけで NIC を取り込まない)。adopt は device を up にし、不足 member を enslave し、`enable_l3mdev_rule: true` なら l3mdev rule を足します。
- vrf-bgp binding のある VRF では、`VrfCreate` はその binding を auto-advertise に渡し直します。auto-advertise は binding と device の ifindex を広告中のものと比べ、同じなら何もしません。adopt した device の ifindex が VRF の記録と違うとき (Vinbero の外で device が作り直されたとき)、`VrfCreate` は新しい ifindex を記録し、auto-advertise は広告する End.DT4/DT6/DT46 の SID を新しい ifindex で作り直して、VRF の経路を 1 回送り直します。同じ `vrf-bgp bind` を繰り返したときと同じです。その VRF を L3 VRF とする IRB facet は、`vrf irb-attach` を繰り返したときと同じように新しい device で設定し直します。bridge をその device に enslave し直し、data plane の IRB gateway に新しい ifindex を書き、End.DT4/DT6/DT46 の SID を作り直します。これに失敗したときは、create は VRF とともにそのエラーを返すので、`vrf irb-attach` をやり直してください。`sid create` で作った SID と plugin の decap grant は書き換えません。古い ifindex に残っている SID と grant をそれぞれ 1 つ挙げて vinberod が warning を出すので、作り直してください。別の ifindex で device を adopt した後に auto-advertise が binding を受け付けないとき、または受け付けなかった結果 VRF を別の ifindex で広告したままか、広告しなくなったときは、create は VRF とともにそのエラーを返します。create か `vrf-bgp bind` をやり直してください。それ以外では、この create は auto-advertise の動作を何も変えていません。binding を既に受け付けていなかった (起動時、またはそれを報告した前の create で) か、この device で VRF の広告を続けているかです。vinberod は warning を出し、create は成功させます。
- kernel が予約する table 253 (default)、254 (main)、255 (local) は VRF に使えません。`--no-unreachable-default` を付けても、既にある device の adopt でも、`VrfCreate` はエラーを返し、config の `table_id` なら起動を止めます。これらの table は、host 全体の lookup が既定の ip rule で引きます。特に local table は最初に引かれるので、unreachable default を足すと、host は自分のアドレス以外のどこへも届かなくなります
- 以前の版が作った記録が state に残っていて、その table が 253〜255 なら、起動時の reconcile は device も経路も足さずに起動を止めます。その前に、記録にある Vinbero が足した unreachable default をその table から外し、外したことを state に保存します。host の lookup はそこで止まらず、元の経路へ進みます。device と enslave は変えません。直す手順は次のとおりです
  - `ip route show table <table> type unreachable` と `ip -6 route show table <table> type unreachable` で、metric 4278198272 の default が残っていないか見ます。外すのに失敗した経路 (エラーに出ます) と、足した経路を state に記録しない古い版が足した経路は残ります。残っていて、operator が自分で足したものでなければ `ip route del unreachable default table <table> metric 4278198272` (IPv6 は `ip -6 route del`) で外します
  - `ip -d link show <name>` でその table の VRF device だと確かめ、`ip link show master <name>` で今の member を控えてから、`ip link del <name>` で device を消します
  - state の `vrfs` のその entry の `table_id` を別の table に変えます。控えた member が `members` に無ければ足します (adopt した device には、記録に無い member がありえます)。ほかの entry の `members` か `runtime_members` にも控えた member があれば、そちらから消します。config の `vrfs.entries[]` が、この VRF の device 以外の `members` か `bridge.members` (この entry の `bridge.members` も含みます) に宣言していれば、そちらからも消します。device を消した後の port はどの master も持たないので、2 つの記録が持つ port を起動時に 1 つに決める規則 ([persistence.md](persistence.md)) では、この entry に残るとは限りません。config の member は、起動時に port を取り戻します。entry に `unreachable_default_added` が残っていれば (経路か state の保存に失敗した場合です)、新しい table の経路を Vinbero のものと数えないように消します。config の `vrfs.entries[]` がその VRF の `table_id` を宣言していれば、同じ値に変えます。VRF が要らなければ、state と config の entry を消します
  - 起動すると、reconcile が新しい table に device を作り直し、member を enslave します。state に保存した vrf_id も引き継ぎます。`settings.pin_maps.enabled: true` で、その VRF を指す SID (End.DT4 など) が残っていれば、古い ifindex を指しているので作り直します
- 作成と adopt では、table に IPv4 と IPv6 の `unreachable default` (metric 4278198272、protocol boot) を足します。Linux の VRF のドキュメントが勧める経路で、metric を大きくしてあるので table の他の経路が常に優先されます。これが無いと、kernel の lookup は table で一致しなければ l3mdev rule を抜けて main table へ進みます。XDP が VRF device で引く lookup は、この経路の有無にかかわらず VRF の table しか引きません ([ip rule と FIB lookup のコスト](#ip-rule-と-fib-lookup-のコスト))。member を enslave する前に足すので、member のパケットが main table に届く間はありません。table に operator の default route が既にあれば置き換えず、そちらが使われ続けます。static の default route は `redistribute: [static]` で広報します ([srv6_bgp.md](srv6_bgp.md#広報と取り消し))。同じ metric の経路が既にあればそれを残します。protocol が boot なので、route watcher (redistribute `static` / `connected`) は広告しません。IPv6 の無い host (`ipv6.disable=1`) では IPv4 の経路だけを足し、そのことを 1 行 log に出します。kernel の `bpf_fib_lookup` が `BPF_FIB_LOOKUP_TBID` を受け付けない場合 (または `internal.bpf.fib_lookup_tbid: "off"`) は、どの table にも足しません ([encap の外側の経路](#encap-の外側の経路))
- vinberod は動作中、自分が足した経路が table に残っているかを 10 秒ごとに確かめ、消えていれば (`ip route flush table N` の後など) 足し直して warning を出します。そのため、経路を手で消しても table は開きません。table を開けたままにするには `--no-unreachable-default` を使います。Vinbero が足していない経路 (operator のもの) は足し直しません。opt-out した VRF の経路、L2 headend の circuit のために開けたままにした table の経路も足し直さず、`BPF_FIB_LOOKUP_TBID` の無い kernel で table を開けておくときも足しません。同じ metric に別の経路が入っていれば、そのままにします。1 回の確認は、Vinbero が table に足した family ごとに経路の要求を 1 つ出すだけで、table は読みません
- 次の構成では `--no-unreachable-default` (config では `no_unreachable_default: true`) を指定します。kernel の seg6 encap route を VRF table に置き、外側の SID を main table で引かせる構成や、tenant の通信を main table で折り返す構成です。この VRF の table に一致しない kernel の lookup は main table へ進みます。XDP の decap と End.T / uT のパケットは main table へ進まず、table に一致しなければ drop します。main table で折り返せるのは、kernel が転送するパケットだけです
- この設定は VRF ごとに state に記録し、`VrfCreate` と `VrfShow` は効いている値を返します。既にある VRF の設定を `VrfCreate` で変えることはできず、違う値の要求はエラーになります。config の `vrfs.entries[].no_unreachable_default` は次の起動で効きます。起動時の reconcile は、どの table にも経路を足す前に config の値を state の記録に当てはめるので、設定を書いた後の最初の起動から効きます。config の値を当てはめるのは、config がその VRF に与える table の記録だけです。config が VRF を別の table に宣言していれば、記録は自分の設定と経路を保ち、警告を出します。config の VRF を当てはめる段階で起動は止まります (VRF の table は変えられません)。table を変えるには、まず config の `table_id` を元の値に戻して vinberod を起動します。その VRF への参照をすべて外し、`vinbero vrf delete --name X` で VRF を削除します。その後、config の `table_id` を新しい値に変えて vinberod を再起動します。kernel の device だけを消しても記録が残るため、次の起動時に vinberod が元の table に device を作り直します。設定の項目ができる前の記録は「未決定」として扱い、config がその VRF を宣言していれば config の値、していなければ既定 (経路を足す) に決めて記録します。opt-out に変えた VRF からは、Vinbero が足した経路を外します (次の項目と同じ規則)
- Vinbero は、自分で足した経路 (family ごと) を state に記録します。足す前に、その経路を保留として保存します (`unreachable_default_pending`)。VRF の record を保存する前に vinberod が終わっても、経路は Vinbero のものに残ります。次の起動で、その table の VRF の record に渡すか、作成が record を保存しなかったときは、その名前の VRF device が table にある間は保留のまま残し (table を使う、opt-out していない別の追跡中の VRF があれば、その VRF が引き取ります)、device が無くなった後の最初の起動が削除と同じ規則 (次の項目) で外します。保留にするのは、table にまだ無い経路だけです。同じ metric の経路があると足す操作はそれを operator のものに残すので、crash でそれが Vinbero のものにならないよう、vinberod は先にその family の table を読みます。作成は、保留を VRF の record と一緒に保存し直します。起動は、全 VRF の保留を経路を足す前に 1 回で保存し、最後にもう 1 回 state を保存します。VRF の数によらず state file を書く回数は同じです。table は family ごとに 1 回だけ、record がその family の経路を持っていない VRF の分だけ読みます。読んだ後、足す前に同じ経路が table に入り、保留が片付く前に vinberod が終わったときは、次の起動はその経路を Vinbero のものと数えます。作成ではこの間は読んでから、VRF の record を保存して保留を片付けるまで (失敗した作成では、終わるときに残った保留を片付けるまで) で、起動では VRF の処理の前に読んでから処理が保留を片付けるまで、処理の途中で vinberod が終わったときは次の起動までです。失敗した作成が外せなかった経路も保留に残り、後でその VRF を作成すると自分のものとして引き取ります。`--no-unreachable-default` を付けた作成は引き取らずに保留のまま残し、次の起動で外します。途中で失敗した起動も、止まる前に足した経路と外した経路、VRF の `no_unreachable_default`、保留を保存します。ほかに変えた内容は保存しません ([persistence.md](persistence.md))。外すのはその経路だけで、adopt の時点で既にあった経路 (operator のもの) には触れません。記録した経路と同じ metric に別の経路が入っていれば、その経路も外しません。kernel は IPv6 の経路を消すときに type を比べないので、vinberod は IPv6 の経路を消す前に table の IPv6 経路を読み、unreachable の経路だけを消します
- 削除では、device を消したあとで、その VRF が足した経路を外します。device を使わない経路は device と一緒には消えないためです。ただし同じ table を、opt-out していない別の管理 VRF が使っていれば経路は残し、その VRF の記録に移します。Vinbero が管理していない VRF device が同じ table を使っていても経路は残します (その device が経路に頼っているかを Vinbero は知りえないため)。opt-out した VRF しか残らない table からは外します。Vinbero は、device の名前か altname が同じ table の VRF の記録と一致するときだけ、その device を管理対象とみなします。VRF が経路を持つときは、vinberod は device を消す前に VRF device の一覧を取ります。その間に別の VRF が同じ table を使い始めることがあるので、経路を外す直前にも一覧を取り直します。kernel が一覧の取得を中断したときは再試行します。最初の一覧を取得できなければ device を残します。2 回目を取得できなければ、削除をやり直せるように経路の所有を記録に残します。opt-out した VRF が、経路を持つ VRF と table を共有すると、table には経路が残るので warning を出します
- member の名前は、何かを変える前にすべて引きます。存在しない member があれば、port を 1 つも動かさずに失敗します。作成がそれより後で失敗した場合 (kernel が member を拒否したなど) は、その呼び出しで動かした port を元の master に戻し (master の無かった port は外し)、足した経路を外し、新しく作った device も消します。adopt の失敗では device を残し、port と経路だけを戻します。state の保存だけに失敗した場合は、device も port も巻き戻しません ([persistence.md](persistence.md))
- VRF driver は port を VRF device に enslave するときと外すときに port を down / up し、kernel は port の IPv6 address を消します (IPv4 address は残ります)。`keep_addr_on_down` が有効なとき (`net.ipv6.conf.all.keep_addr_on_down`、それが 0 なら port 自身の値) は、valid lifetime を付けずに付けた address を link-local のものを除いて残し、ほかは消します。vinberod は自分がこの変更をする前 (作成、adopt、起動、失敗した呼び出しの巻き戻し、VRF device の削除、bridge を L3 VRF に入れたり外したりする IRB の attach と detach。VRF device の削除では記録した member) に port の permanent な global IPv6 address を読み、変更の後に無くなったものを prefix 長、preferred lifetime、flag (`nodad`、`noprefixroute` など) とともに付け直します。router advertisement による address、temporary address、link-local address、site-local address、valid lifetime が有限の address は付け直しません。kernel は前の二つを router advertisement の後に作り直し、自分の link-local address も作り直します (`addr_gen_mode` が `none` でなければ)。operator が付けた `fe80::1` のような link-local address は `keep_addr_on_down` を設定しても消えるので、変更の後に付け直す必要があります。付け直しに失敗したときは address を示す warning を出し、呼び出しは失敗にしません。各読み取りは移動の直前に、その port の address だけを kernel に求める (strict checking、Linux 4.20 以降) ので、ほかの interface の address の数でコストは増えません。VRF から bridge へ移す port も同じです
- state への記録はマージです。members は、別の master に移った port を除いて (次の 2 項目)、記録と要求の union です。`enable_l3mdev_rule` は、指定した要求だけが記録を置き換えます。runtime は device を上方収束しかしない (enslave/add のみ) ため、未指定フィールドで記録が弱まることはありません。device を縮めたいときは delete して作り直します (table 変更と同じ)。
- `VrfCreate` と `VrfBridgeAttach` の member に、別の管理 device (VRF か bridge) が持つ port を指定すると、port はその device から移ります。移った port は、同じ書き込みで元の device の記録から外れます。port の master は 1 つだけなので、記録も 1 つの device にだけ残し、次の起動で元の device へ戻らないようにします。記録が port を altname で持っていても外れます。config の `vrfs:` が元の device の member に宣言している port は、次の起動で config が元へ戻します
- 記録のある VRF に対する `VrfCreate` は、要求の member に加えて、記録にある member も enslave します。device が Vinbero の外で消えた後や、空で作り直された後に `VrfCreate` をやり直すと、記録の port が device に戻ります。要求が名指ししていない port なので、取るのは master の無い port だけです。既に別の master にある port は動かさず、warning を出して記録から外します。host に無い port は warning を出して記録に残し、port が戻った後の作成か起動で enslave します。device が消えていても、別の table の VRF device が同じ名前を取っていても、記録と違う table の要求は拒否します (先に delete します)。応答と `VrfShow` の `members` は、この記録を返します
- l3mdev rule は本物の `from all lookup [l3mdev-table]` rule を prio 1000 に入れます (FRA_L3MDEV を raw rtnetlink で構築)。いつ入れるかは次の [l3mdev rule](#l3mdev-rule) のとおりです。

data plane の lookup キーはあくまで ifindex です (kernel FIB の要求)。vrf_id と ifindex の両方を 1 つの VRF が持つことで、operator からは 1 つのオブジェクトに見えます。

kernel は VRF の port と VRF device に付けた address の経路を、この table に入れます。BGP binding の `redistribute: [connected]` が広報するのは、そのうち subnet の経路と address 自身の local の経路です。VRF device に付けた IPv4 の /32 も広報します。IPv4 の broadcast address、IPv6 の anycast address と `ff00::/8` の経路、IPv6 の link-local と multicast の範囲の prefix (`fe80::/64` など) は広報しません。IPv4 の link-local の範囲 (`169.254.0.0/16`) の prefix は、ほかの unicast の prefix と同じように広報します ([srv6_bgp.md](srv6_bgp.md#広報と取り消し))。carrier を失った port だけを通る prefix は、喪失の 1 秒から 2 秒後の読み直しで取り消し、carrier が戻るまで広報しません。port 自身の address の local の経路は広報したままです ([srv6_bgp.md](srv6_bgp.md#広報と取り消し))。

### l3mdev rule

l3mdev rule は、VRF device か、それに enslave された interface での lookup を、その VRF の table へ向けます。kernel はこの rule を、netns で最初の VRF device を作ったときにだけ足します。一度消した rule を kernel は戻しません。rule が無いと、XDP が kernel へ渡した tenant の AC のパケットは main table で転送されます。

`enable_l3mdev_rule` を指定しない VRF は、kernel device と AC を持つ間、l3mdev rule を保ちます。vinberod は reconcile のたびに、family ごとに l3mdev rule を探します。reconcile は、起動時と、AC と policy の操作のたびと、AC を持つ VRF に device を作ったときに走ります。数えるのは、kernel が足すものと同じ形の rule です。selector や `not` の付いた l3mdev rule は tenant のパケットの一部にしか一致しないので、数えません。vinberod が読み取れない selector も、付いているものとして扱います。どの pref にも無ければ pref 1000 に足し、足したことと理由を info log に出します。動作中に消された rule も、次の reconcile で足します。rule を置きたくない VRF には `enable_l3mdev_rule: false` を指定します。info log もこの指定を案内します。ほかの rule は足さず、消さず、並べ替えません。自分で足した rule も消しません。VRF を消すときも vinberod を止めるときも、rule を消したり元に戻したりしません。起動時は、config を読んで設定が決まってから足します。

- `true`: device を作るときと adopt するときにも足します。AC が無くても reconcile で保ちます。
- `false`: この VRF のためには足しません。AC を持つ間、warning を 1 度出します。rule は netns で family ごとに 1 つなので、ほかの VRF のために足すことはあります。

reconcile は、kernel が l3mdev rule より先に読む rule も調べます。同じ pref の rule は足された順に読まれるので、l3mdev rule より先に足された同じ pref の rule も含みます。tenant のパケットを別の table へ送りうる rule があれば、`pref 100 from all lookup main` の形で warning に 1 度ずつ出します。rule は変えません。次の rule は tenant のパケットを動かさないので、warning に出しません。

- table を引かない rule (`blackhole` など)
- local table を引く rule
- `oif` を持つ rule (`not` の付いたものを除く)
- `uidrange` が uid 0 を含まない rule (`not` の付いたものを除く)。転送するパケットの lookup は uid 0 で行われます
- `iif` が AC でも VRF device でもない rule (`not` の付いたものを除く)
- `iif` が AC か VRF device で、その VRF の table を引く rule。1 つの interface に VLAN ごとに別の VRF の AC がある場合は除きます

l3mdev rule の追加や rule の一覧の取得に失敗しても、reconcile は続けます。失敗は family ごとに warning に 1 度出します。

## bridge facet

EVPN / L2VPN の bridge domain も VRF オブジェクトの facet です。End.DT2/DT2M が decap したフレームを配送する Linux bridge (FDB miss 時の flood 先) と、`fdb_map` や `bd_peer_map` をスコープする bd_id (1..65535) を 1 つの VRF が持ちます。

- attach は `VrfService/VrfBridgeAttach` (CLI は `vinbero vrf bridge-attach --vrf X --name brN --bd-id N [--members ...]`)。netlink と JSON state への永続化は device facet と同じく `pkg/netresource` が `BridgeOps` interface 経由で担い、state record は owning VRF 名も持ちます。attach は FDBWatcher への登録 (MAC 学習と EVPN RT2 の供給源) も行います。
- 一意性は attach 時に強制されます。1 つの VRF が持てる bridge は 1 つ、1 つの bridge device / 1 つの bd_id が属せる VRF も 1 つです。
- facet が bridge domain の唯一の出所です。BGP binding は bd を持たず、受信した EVPN route (RT2/RT3) は RT が一致した binding の VRF が持つ facet の bd に install されます。facet を持ち RT を import する VRF が複数あるときは、VRF 名が最小の VRF が経路を取り、その facet の bd を使います。facet の無い VRF の binding は RT2 と RT3 を bridge domain に import しません (fail-closed)。RT5 と RT2 の host route は L3 の経路で、別の規則で VRF に入ります ([srv6_bgp.md](srv6_bgp.md#受信した-l3-経路のインストール-rt5--rt2-の-host-route))。bridge facet を持ち、kernel device も AC も持たない VRF には host route を入れませんが、取り込む RT5 は入れます。その binding も、EVPN の RT を持つほかの binding と同じく、これらを global VRF に install するという既定を終わらせます。import 面 (binding + facet) がそろっていない間に届いた route は drop されますが、attach または bind で面が広がると、gobgp loc-rib の snapshot を受信経路に再適用して救済します (install は冪等なので重複適用は無害)。binding の変更と同じく、loc-rib を評価し直す goroutine で非同期に行うので、route は RPC が返った少し後に入り、他の VRF や binding の RPC はその完了を待ちません。loc-rib を読めなかった replay や失敗した書き込みは再試行します ([srv6_bgp.md](srv6_bgp.md#binding-と-locator-の変更による再評価))。bridge-attach を vrf-bgp bind より先に行う順序は引き続き推奨で、replay はその安全網です。逆に面が狭まったとき (binding の unbind、import RT の削除、bridge の detach) も loc-rib を評価し直し、bridge domain が決まらなくなった route が install したエントリを撤去します。
- adopt のセマンティクスは device facet と同じです。link が本当に bridge であること、state 上の bd_id / owner と矛盾しないことを検証し、up + 不足 member の enslave で収束します。途中で失敗したときも device facet と同じで、動かした port を元の master に戻し、その呼び出しで作った bridge を消します。state file だけを書けなかったときは bridge を残し、facet も付けます。attach は bridge を FDBWatcher に登録し、EVPN もいつもどおり enable したうえで、state file を書けなかったことを Internal error で返します。attach を繰り返すと保存し直します。
- bridge が Vinbero の外で消えた後や、空で作り直された後に attach をやり直すと、記録にある member も device facet と同じ規則で戻します。bridge の ifindex が変わっていれば、FDBWatcher と、IRB facet があればその SVI の neighbour の監視を新しい ifindex に移して古い ifindex を手放し、IRB facet を `vrf irb-attach` を繰り返したときと同じように新しい bridge で設定し直します (anycast MAC と address、master の L3 VRF、data plane の IRB gateway)。これに失敗したときは attach が Internal error を返すので、`vrf irb-attach` をやり直してください。`runtime_members` の port は起動時と同じ扱いで、消えているか別の device に enslave されていれば、warning を出して記録から外します。kernel が拒否した port は、warning を出して記録に残し、attach は失敗させません。bridge が消えていても、記録と違う bd_id や owner の要求は拒否します (先に detach します)。
- port の増減は `VrfService/VrfBridgeMemberAdd` / `VrfBridgeMemberRemove` (CLI は `vinbero vrf bridge-member-add|bridge-member-remove --vrf X --interface I`) で 1 つずつ行えます。追加した port は state の `runtime_members` に記録され、再起動時に消えていれば起動を止めずに捨てます。bridge facet の無い VRF での削除は、消す member が無いので成功します。bridge の detach 後や、bridge が無くて失敗した ADD の後でも、CNI の DEL が終わるようにするためです。bridge device が facet を attach したときのものと違う (ifindex が違う) とき、Vinbero の外で bridge が消されて作り直された後などは、追加を `ErrBridgeRecreated` (`FailedPrecondition`) で拒否します。FDB watcher は記録した ifindex で絞り込むままで、新しい device で学習した MAC を広告しないため、port は attach し直す必要があります (`vinbero vrf bridge-attach`)。詳細は [device_attach.md](device_attach.md#bridge-member-の実行時追加) を参照してください。
- vinbero CNI の L2 network が使う bridge (L2 ADD が node の stack への経路を塞いだ bridge。ingress に tc filter `vinbero_cni_drop` を持ちます) には IRB を付けられません。IRB の attach (`vinbero vrf irb-attach`) は、bridge に何も変えずに `FailedPrecondition` で拒否し、error で bridge を示します。anycast IPv6 address を持つ IRB は、IPv6 が無効な bridge (`net.ipv6.conf.<bridge>.disable_ipv6=1`) にも付けられず、同じく拒否します。kernel がその address を拒否するからです。起動時に、記録か config の IRB の bridge がこの状態になっていた (IRB を付けた後に L2 の pod が bridge に入った、または L2 network の bridge の IRB を config に足した) ときは、bridge を示す error を log に出し、その IRB の MAC、master、address を bridge に付けずに起動を続けます。記録のある IRB は VRF に残り、`VrfShow` にも data plane の gateway の entry にも残って、EVPN でも広告され続けます。detach してください。記録の無い config の IRB は attach されません。再起動で bridge が作り直されると filter も消えるので、IRB は bridge に付き、その後の L2 network の ADD が拒否されます。CNI の側も IRB を持つ bridge domain を拒否します ([cni.md](cni.md))。bridge の MTU が 1280 未満になると、kernel は IPv6 device と一緒に `disable_ipv6` も消します。起動時は、記録にある IRB でも config file で指定した IRB でも、vinberod は bridge と追加できなかった anycast IPv6 address を示す warning を出し、MAC、master、anycast IPv4 address を設定して起動を続けます。RPC で anycast IPv6 address を指定して attach した場合 (`vinbero vrf irb-attach`) は、attach が失敗し、変更を巻き戻します。記録は IPv6 address を残し、MTU が 1280 以上になった後の attach か起動がそれを足します。detach は、kernel がその bridge には無いと言う IPv6 address を、既に無いものとして扱います。
- detach (`vinbero vrf bridge-detach --vrf X`) は、次の間は拒否します。
  - IRB facet が付いている間。先に `vinbero vrf irb-detach` で外します
  - End.DT2/DT2M の SID が bridge を参照している間 (EVPN auto-advertise が自分で入れた lifecycle SID は除きます)。bridge は名前で消すので、VRF の削除と同じく、記録にある ifindex と bridge の名前がいま指す ifindex の両方を調べ、名前の lookup が「その interface は無い」以外の理由で失敗したときは拒否します
  - 実行時に追加した port (L2 の pod の veth など) が bridge に残っている間。bridge を消すと pod が bridge domain から切れ、CNI の記録だけが残るためです。消えた port は数えません

  削除に失敗したときは facet も watcher も無傷で、detach をやり直せます。成功したときは、次の順で行います。
  1. device を削除し、bridge と、kernel が bridge と一緒に消すその上の VLAN や VXLAN などの device を、それを member に持つすべての VRF device と bridge の記録から外します (warning を出します)。残すと、次の起動でその member を enslave できずに失敗するからです。Vinbero の外で既に消えていた bridge や、名前を別の種類の device が持っている bridge では、一緒に消えたものが分からないので、bridge の名前だけを外します。削除の前に host の interface を一覧できなかったとき (kernel が dump を 5 回続けて中断したときなど) も、bridge は削除し、warning を出して bridge の名前だけを外します
  2. FDBWatcher を解除し、EVPN auto-advertise を disable します
  3. bridge の port で学習した MAC を fdb_map から消します。対象は、bridge 自身と、削除直前に bridge の port だった interface と、port である VLAN subinterface の親の上の、owner の無い dynamic な local エントリです。watcher を外した後は bridge の RTM_DELNEIGH を受け取らないので、これらは `fdb_aging_seconds` の ageing でしか消えず、tc モードの bridge domain では `fdb_aging_seconds: 0` なら消えません (そのとき動く local の ageing は、bridge の無い tc モードの bridge domain を見ません)。ここで消さないと、その間に同じ bd_id で bridge を付け直したときに旧 port へ転送し、EVPN がその MAC を RT2 として広告し直します。bridge の port でない L2 circuit など、bridge domain のほかの port のエントリと、static、remote、owner の付いたエントリは残します。ただし fdb_map は VLAN を区別しないので、port である VLAN subinterface の親の上にある同じ bridge domain の circuit の MAC も消え、次のフレームで学習し直します。interface を読めなかったときと、bridge の ifindex のどれかがもう interface の中に無いとき (Vinbero の外で bridge が消されたときや別の ifindex で作り直されたとき、記録を保存できなかった前回の detach が消したとき) は、消えた bridge が持っていた port を見分けられないので、bridge domain のすべての port のエントリを消します。この消去に失敗しても detach は完了し、error がそう伝えます。`vinbero fdb flush --yes --keep-static --bd-id N` で消せますが、この bridge domain のほかの dynamic なエントリも消えます
  4. facet を消します
  5. binding が EVPN の import RT を持っていれば、EVPN の loc-rib の評価し直しを要求します。binding と import RT は変わらないので、ほかに評価し直す契機はありません。facet が無くなると、この bridge domain に入っていた受信 route は、持っている RT のどれかを bridge を持つほかの VRF が import していなければどの bridge domain にも入らなくなり、RT2 の FDB エントリと unicast の bd_peer、RT3 の flood の bd_peer、aliasing の group と ES peer が撤去されます。ほかの VRF が import していれば、その VRF の bridge domain へ移ります。MAC と IP address と L3 の service SID を持つ RT2 は、bridge facet の無い VRF と同じく、この VRF に host route を入れます。bridge facet を持ち、kernel の device も AC も無い VRF には入れません。operator の `fdb flush` や `bd-peer flush` は BGP が書いたエントリを残すので、これらを消せるのはこの撤去だけです。評価し直しは binding の変更のときと同じく非同期で、RPC は撤去の完了を待ちません。loc-rib を読めなかったときと撤去に失敗したときは、同じく再試行します ([srv6_bgp.md](srv6_bgp.md#binding-と-locator-の変更による再評価))。
- IRB (`vinbero vrf irb-attach --vrf X`) は bridge を L3 VRF の SVI にします。bridge に anycast MAC を設定し、bridge を L3 VRF に enslave し、anycast address を付け、IRB を state に記録します。起動時も記録から同じことをします。MAC は、bridge が別の MAC を持つときと、同じ MAC を設定ではなく port から得ているとき (その MAC は port に従って変わります。`/sys/class/net` から判別できないときは warning を出し、設定しません) だけ設定します。kernel は MAC を設定するたびに bridge の neighbour を消し、graceful restart で残す permanent な SVI の neighbour も消えるからです ([persistence.md](persistence.md))。後の手順か state の書き込みが失敗したときは、attach が変えたものを戻します。戻すのは、呼ぶ前の bridge に無かった address (前の run や operator が付けた anycast address は残します)、MAC、master です。すでに消した以前の anycast address は付け直します。記録は元のままです。記録と同じ parameter の attach で書き込みが失敗したときは、attach が付け直したものを bridge に残し、書き込みの error を返します。disk の記録がすでにその IRB を示しているからです。state の書き込みが失敗した detach は IRB を bridge に戻し、記録を残します。元に戻した attach と detach では、error は再試行するよう伝えます。IRB の記録が bridge か L3 VRF を名指ししている間は、その device の削除を拒否し、error で detach の方法 `vinbero vrf irb-detach --vrf X` を示します。`vrf bridge-detach` は `FailedPrecondition` を返し、`vrf delete` は応答の中でその名前の error として返します。記録が残ると次の起動が止まるからです。bridge が無くなった IRB の記録 (その名前の device が無いか、別の種類の device がその名前を持つ。以前の版はそのような bridge の削除を許していました) を起動時に見つけたときは、warning を出して記録を消し、起動を続けます

EVPN auto-advertise が有効な場合、bridge facet と EVPN export RT 付きの binding が両方そろった時点で RT3 広告と FDB replay (RT2) が走ります。coordinator は binding の VRF 名から facet を引いて bd_id と bridge ifindex を得るので、bd の数値 join はどこにもありません。

EVPN export RT 付きの binding の bind は、内容が前と同じでも毎回 exporter に渡します。RD、`default_locator` とその prefix、EVPN の export RT、bridge が前と同じで、SID がその locator に割り当てられたままなら、SID も広告も作り直さず、送れていない RT3 と RT2 (MAC) を送り直します。locator を強制削除して同じ名前で別の prefix や layout で登録し直した後は、SID はその locator に割り当てられていないので、同じ内容の bind でも SID を確保し直して有効にし直します。同じ prefix と layout で登録し直した locator は install 済みの SID を取り戻すので、同じ bind はその SID を使い続けます。`max_prefixes` (bridge domain ごとの RT2 の上限) だけを変えたときもこの扱いで、上げれば上限で出せなかった MAC を MAC address の小さい順に広告し、下げれば上限を超えた分を大きい順に取り消します。取り消しに失敗した分は、次の bind で取り消し直します。上限で出せなかった MAC は覚えていて、広告済みの MAC が消えて枠が空いたときも、小さい順に広告します。MAC は広告する前に、`fdb_map` の local の entry がまだあるかを確かめます。ほかの PE へ移った MAC や消えた MAC は広告せず、bind のときに広告済みの中から見つかれば取り消します。IRB の host の MAC と IP address の RT2 は host の neighbour entry に従い、加えて `fdb_map` がその MAC の remote の entry を持つ間 (host がほかの PE へ移ったとき) も、消えた MAC の RT2 を取り消す pass で取り消します (`fdb_aging_seconds` が 0 のときは 30 秒ごと、そうでなければ `fdb_aging_seconds` ごと)。MAC がまた local になれば広告し直します。entry が aging で消えた MAC や flush された MAC では、host の RT2 は neighbour entry が消えるまで残ります。locator が無くて有効にできなかった binding は、locator を登録してから同じ内容で bind すれば広告を始めます。FDB replay は exporter が有効にし直したときだけ走ります。同じ pass は、失敗した RT3 と、ほかの producer が key を持っていて拒否された RT3 も送り直します。拒否の間の warning は 1 度だけです。

bridge facet のある VRF の bind は、exporter が EVPN auto-advertise を有効にできないと失敗します (RD や `default_locator` が無い、`default_locator` の locator が登録されていない、SID を確保できない、など)。SID を確保している間に locator が消された場合も、同じ名前で登録し直されたかどうかにかかわらず失敗し、同じ bind を繰り返せばその時の locator で有効にします。binding は前のままで、RT2 と RT3 も前の binding のまま続きます。RD、`default_locator`、locator の有無は、ほかの経路の広告に触れる前に確かめます。新しい SID を作り直す bind し直しでは、前の SID を消す前に新しい SID を確保するので、その間だけ locator の function を 2 つ余分に使います (RD や export RT だけを変えたときは同じ SID を使い続けます)。新しい binding だった場合は何も bind しません。facet の無い VRF の bind ではこの確認をせず、bridge-attach のときに有効にできなければ warning を出して attach は成功させます。起動時に state file や config から戻した binding も、有効にできなければ warning を出して起動を続けます。

## lifecycle

### 作成

facet ごとに入口が違っても、name が同じなら同じ VRF に集まります。順序の制約はありません (ac-add が先でも vrf create が先でも同じ)。

### 削除

`VrfService/VrfDelete` (CLI は `vinbero vrf delete --name X`) は VRF オブジェクト全体を消します。参照が 1 つでも残っている間は拒否します (refuse-to-guess)。

1. ingress AC が残っている → 拒否 (`vrf ac-remove` で先に外す)
2. vrf-bgp binding が存在する → 拒否 (`vrf-bgp unbind` で先に外す。vpnv4 / vpnv6 の RT を持つ最後の binding を外すと、その family は default-allow に戻り、受信済みの経路がすべて入ります。[srv6_bgp.md](srv6_bgp.md#binding-と-locator-の変更による再評価))
3. bridge facet が付いている → 拒否 (`vrf bridge-detach` で先に外す)
4. その vrf_id の headend entry がある → 拒否。vrf_id は二度と使わないので、残すと名前で消せない entry になるためです。拒否の理由は owner ごとの件数と、それを消す操作を示します。BGP の entry は binding を外すと非同期に消える (loc-rib を評価し直して取り消す) ので、unbind の直後は拒否されることがあります。消えてから削除をやり直します
   - operator の entry: `vinbero headend-v4 delete --vrf X` か `headend-v4 flush --yes --vrf X` (v6 も同じ)
   - owner の無い entry: `headend-v4 flush --yes --vrf X`
   - control plane plugin の entry: plugin が宣言から外すか、`vinbero plugin cplane unregister --name P` で登録を外す
   - BGP の entry: その経路を取り込む vrf-bgp binding を外す
   - entry が消えて owner の記録だけ残ったものは、operator と plugin の分を数えます (上の flush と plugin の宣言で消えます)。それ以外の owner の記録は、どの API も表示も削除もしないので数えず、VRF と一緒に消します

   検査は、headend の entry を書く RPC と plugin が VRF の名前を id に解決してから書き終えるまでの間を避けて行い、検査を通った時点から名前の解決はその VRF を拒否します。そのため検査が書きかけの entry を見落とすことはありません。書き手が待つのは検査の間だけで、device の teardown や state の保存の間は待ちません
5. End.T/DT4/DT6/DT46 の SID が device ifindex を参照している → 拒否 (`sid delete` で先に外す)。参照チェック中に aux が読めない場合も fail-closed で拒否します (読めない aux が参照かもしれないため)。調べるのは、VRF の記録にある ifindex と、名前がいま指す ifindex の両方です。device は名前で消すので、Vinbero の外で device が作り直されると、次の `vrf create` か再起動が新しい ifindex を取り込むまで両者は食い違います。名前の lookup が「その interface は無い」以外の理由で失敗したときも拒否します
6. すべて clear なら device を teardown し (その VRF が足した unreachable default も外します。[kernel device facet](#kernel-device-facet))、identity を消します。id は他の VRF に使いません。device 削除が失敗した場合は identity に触れず、retry できます

`global` と、Vinbero 管理外の raw な kernel device (先に `vrf create` で adopt すれば管理下に入る) は削除できません。

## 永続化と boot

kernel device facet、vrf_id の割り当て、実行時に足した AC、`vinbero vrf policy` で決めた ingress policy、API で作った BGP binding と locator は `settings.state_path` の JSON state に永続化され、restart を跨いで生き残ります。boot 順序は次のとおりです。id は `ingress_vrf_map` に書く前に state に保存し、XDP と TC を attach する前に `ingress_vrf_map` と policy を書き終えます。attach された interface のパケットが未分類で流れる時間はありません。保存に失敗した場合 (state の置き場所が書けない等) は warning を出して起動を続けるので、その id は記録されないまま data plane で使われます。保存が成功するまでは、次の再起動で各 VRF が同じ id を受け取る保証はありません。

1. state に保存した Ethernet Segment を `esi_map` に戻します。Ethernet Segment は interface を持たないので照合しません。ESI を持つ回線の最初のフレームから split horizon と DF の判定が効くように、次の回線より前、attach より前に済ませます ([persistence.md](persistence.md#ethernet-segment))
2. state に保存した L2 headend の回線を `headend_l2_map` と ESI の表に戻します。保存した ifindex の interface が同じ名前と hardware address を持つものだけを戻し、削除中の印が付いたものと照合できないものは記録と entry を消します ([persistence.md](persistence.md#l2-headend-の回線))。次の reconcile が table を閉じるかを決める前に済ませます
3. `netresource.Reconcile` が state の device と bridge を kernel と突き合わせ、消えていれば再作成し、存在するものは Create と同じ検証と収束で adopt します。その前に、各 entry の unreachable default の設定を config の値で決め (config が宣言していない entry は記録の値、未決定なら既定)、opt-out になった entry が足した経路を外します。そのうえで opt-out していない entry の table に経路を足します。L2 headend の circuit が port にある table は開けたままにします ([encap の外側の経路](#encap-の外側の経路) の L2 circuit と同じ確認)。実体化できない entry があれば fail-closed で起動を拒否します (stale な ifindex を FDB watcher / EVPN / SID 参照ガードに渡さない。エラーに修復手順が出ます)。起動を止める前に state を保存するので、それより前の entry に足した経路は Vinbero のものとして記録に残ります
4. `Manager.Restore` が保存された vrf_id と次に割り当てる id、実行時の AC を戻します。これより前に id を割り当てる処理はありません。同じ id を持つ 2 つの VRF や `next_vrf_id` 以上の id のように矛盾した state は、推測で直さずに起動を拒否します。続けて、pin された map のうち vrf_id を key に持つもの (headend と MUP uplink、それぞれの owner map) にある最大の vrf_id より上から割り当てるようにします。state file を失った、または保存できなかった場合でも、map に状態が残っている id を新しい VRF に渡さないためです
5. `--bgp-enabled` のとき、config の `bgp.vrf_bindings` の VRF に id を割り当てます。続けて BGP の有無にかかわらず、state に保存した binding (API で作ったもの) の VRF を確かめます。保存した id があるので、通常は何も割り当てません
6. `seedVrfDevices` / `seedVrfBridges` が state を VRF オブジェクトに mirror します (restart 後も facet 付きの一級 VRF として見える)。facet 化以前の bridge record は owning VRF を持たないので、bridge 名を仮の VRF 名として seed します (state file の `vrf` フィールドを書いて再起動すれば本来の VRF に移せます。仮の VRF は何も持たなくなるので、8 の規則で戻りません)
7. `loadVRFs` が config の `vrfs:` を適用します (device / bridge は adopt 冪等、AC、policy)。config が `vrfs.default_deny` も `vrfs.deny_action` も書いていなければ、続けて state に保存した ingress policy (`vinbero vrf policy` で決めたもの) を戻します。次の 9 で data plane に書く前なので、attach の後の最初のパケットから効きます ([persistence.md](persistence.md#vrf-の-ingress-policy))
8. `Manager.FinishRestore` が、起動時の読み込みで作られた VRF (`config` 付き) のうち、config がもう宣言しておらず、AC も device も bridge も保存した binding も持たないものを外します。その id は再利用しません。API で作った VRF は `vinbero vrf delete` まで残ります。続けて、どの VRF も持たない vrf_id の headend entry と owner の記録を、owner に関係なく消し、id ごとに件数を log に出します。ここで外した VRF の entry と、state file が記録していなかった id の entry がこれにあたります。存在しない VRF は entry を持てないからで、起動時には拒否する相手がいないので、config に書かれた operator の意図に従います。BGP の applier と plugin の restore はこの後に動きます
9. state を保存し、`ingress_vrf_map` と policy を書きます。この reconcile で、interface の消えた `remove_with_interface` の AC を外し、もう一度保存します。続けて、前回の BGP applier が書いた entry を消します。`--bgp-enabled` を付けない起動でも消します ([起動時の BGP の entry の削除](#起動時の-bgp-の-entry-の削除))
10. `internal.devices` と、state に記録された実行時 attach の device に XDP / TC を attach します
11. state に保存した binding を戻します。config が同じ VRF を bind していれば config を使います ([persistence.md](persistence.md#vrf-の-bgp-binding))。BGP の applier、exporter、plugin はこの後に作られ、session もこの後に起動します
12. state の bridge とすべての bridge facet を FDB watcher に登録してから、watcher を起動します。起動時に 1 回だけ届く既存の FDB の dump を、登録済みの bridge で処理するためです。起動後に登録した bridge は、登録の時点で既存の FDB を `fdb_map` に入れます。VRF オブジェクトの復元前に登録しようとすると起動を失敗させるので、順序を入れ替えても bridge が黙って監視から漏れることはありません
13. locator を登録します。cplane plugin の SID 予約の復元、`--bgp-enabled` のときの config の `bgp.locators`、state に保存した locator (API で登録したもの、BGP の有無にかかわらず) の順です。予約の後なので plugin の function は使用中のまま戻り、config の後なので名前か prefix が config と重なる保存 locator は config に負けます。BGP の applier と exporter、session、plugin の restore、auto-advertise の有効化、RPC server はこの後なので、binding の `default_locator` と `bgp.global.source_locator` は最初から解決できます ([persistence.md](persistence.md#locator))
14. `--bgp-enabled` のとき、session の起動の後に、state から戻した Ethernet Segment の DF を選び直し、EVPN auto-advertise が有効なら RD を持つものの RT4 を広告します

5 から 7 の順は、id を保存していなかった頃の割り当て順と同じです。`vrf_objects` の無い state で初めて起動しても、各 VRF は前回の起動と同じ id を受け取ります。

起動時の VRF の作成が終わった後は、変更のたびに state を書きます。書き込みに失敗した RPC は、変更をメモリと data plane に反映したままエラーを返し、エラーにはそのことが書かれます。`VrfCreate` と `VrfDelete` は、その VRF を `created` / `deleted_names` に入れたうえで `errors` にも入れます。同じ RPC を繰り返すと保存し直し、それ以外の RPC の保存が成功したときも全量が書かれます。削除済みで保存できていない VRF への `VrfDelete` の再実行は、unknown VRF ではなく保存のやり直しになります。binding の RPC は扱いが異なり、書き込みに失敗すると binding を変えずにエラーを返します ([persistence.md](persistence.md#vrf-の-bgp-binding))。`VrfSetPolicy` も、書き込みに失敗するとメモリと data plane を前の policy に戻してエラーを返します。config が policy を書いているときは保存しません ([persistence.md](persistence.md#vrf-の-ingress-policy))。bind が VRF を新しく作るときは、その VRF の id を binding より先に保存します。config が bind している VRF の binding は保存しないので、その bind では state の書き込みに失敗しても warning に留め、割り当てた id は次に成功した保存で書きます。起動時の保存も warning に留めるので、state の置き場所が書けない環境でも起動できます。

config は加算的です。`vrfs.entries[]` から entry を消しても device は消えません。削除は明示的な `vinbero vrf delete` だけです。device も bridge も AC も持たない VRF は、config から消すと次の起動で戻りません (上の 8)。

## 操作サーフェス

RPC は `VrfService` に集約されています。

| 操作 | RPC | CLI |
|------|-----|-----|
| kernel device 作成 (adopt 込み) | `VrfCreate` | `vinbero vrf create --name X --table-id N` |
| VRF 全体の削除 | `VrfDelete` | `vinbero vrf delete --name X` |
| bridge attach (adopt 込み) | `VrfBridgeAttach` | `vinbero vrf bridge-attach --vrf X --name brN --bd-id N` |
| bridge detach | `VrfBridgeDetach` | `vinbero vrf bridge-detach --vrf X` |
| bridge member の追加 / 削除 | `VrfBridgeMemberAdd` / `VrfBridgeMemberRemove` | `vinbero vrf bridge-member-add\|bridge-member-remove --vrf X --interface I` |
| AC 追加 (VRF の遅延作成込み) | `VrfAcAdd` | `vinbero vrf ac-add --vrf X --interface I [--vlan V] [--remove-with-interface]` |
| AC 削除 | `VrfAcRemove` | `vinbero vrf ac-remove --vrf X --interface I [--vlan V]` |
| default-deny policy | `VrfSetPolicy` | `vinbero vrf policy [--default-deny[=false]] [--deny-action drop\|pass]` (どちらか 1 つは必要) |
| 一覧 (全 facet) | `VrfShow` | `vinbero vrf show` |

`vrf policy` で `--default-deny` を省くと、default-deny は今の設定のままです。無効にするには `--default-deny=false` と書きます。フラグを 1 つも付けない `vrf policy` は拒否します。`--deny-action` を省くと `drop` になります。`VrfSetPolicy` は policy 全体を置き換えるので、`policy` か `default_deny` の無い要求を `invalid_argument` で拒否します。省略を無効の指定として扱い、分類されない AC のパケットを通してしまわないためです。`default_deny` の省略と false を区別しない古い `vinbero` は、default-deny を無効にする要求もここで拒否されるので、daemon と同じ版を使ってください。

`vrf show` は 1 つの表で全 facet を出します。持たない facet の列は `-` になります。

```
VRF       VRF_ID  TABLE_ID  IFINDEX  BD_ID  BRIDGE  IRB_VRF   IRB_MAC            INTERFACE  VLAN
vrf-cust  1       100       3        -      -       -         -                  -          -
evi-100   2       -         -        100    br100   vrf-cust  02:00:00:00:01:01  -          -
vpn-a     3       -         -        -      -       -         -                  eth1       0
```

## config

```yaml
vrfs:
  default_deny: false      # 未分類 AC を drop するか (deny_action: drop | pass)
  entries:
    - name: vrf-cust
      table_id: 100        # != 0 で kernel device を作成 (adopt 冪等)
      members: [eth2]      # device に enslave する interface
      enable_l3mdev_rule: true
      # no_unreachable_default: true  # table に unreachable default を足さない
      acs:                 # ingress 分類 (deviceless でも可)
        - interface: eth1
          vlan: 100
    - name: evi-100
      bridge:              # L2 facet (adopt 冪等)
        name: br100
        bd_id: 100
        members: [eth3]
```

1 つの interface は 1 つの device の `members` にだけ書きます。interface の master は 1 つなので、config で 2 つの device (VRF device や bridge) に書いても vinberod は起動しますが、interface は config で最後の一覧の device に入り、書かれている一覧をすべて挙げた警告が出ます。同じ entry の中では、`members` の後に `bridge.members` を適用します。

`default_deny` か `deny_action` を書くと、値が既定と同じでも ingress policy は config のものになり、`vinbero vrf policy` の変更は保存されずに次の起動で config の値に戻ります。どちらも書かなければ、`vinbero vrf policy` で決めた policy が再起動の後も残ります。

`members` / `enable_l3mdev_rule` / `no_unreachable_default` は device の設定なので `table_id` なしでは拒否されます。`bgp.vrf_bindings[]` は bd_id を持ちません (旧 field は tombstone で、非 0 を設定すると Load 時にエラーになります。0 は未設定と同義です)。EVPN の bridge domain はこの `bridge` facet が唯一の出所です。フィールドの一覧は [configuration.md](configuration.md) を参照してください。

## 関連ドキュメント

- [forwarding_model.md](forwarding_model.md) — 転送テーブル全体でのスコープ軸と lookup chain
- [fdb_vrf.md](fdb_vrf.md) — End.DT* の data plane (device / bridge facet の消費者)
- [bridge_domain.md](bridge_domain.md) — bridge domain の概念と MAC 学習
- [srv6_bgp.md](srv6_bgp.md) — BGP facet (vrf-bgp binding) と MUP の per-VRF uplink
- [persistence.md](persistence.md) — state.json の永続化層
