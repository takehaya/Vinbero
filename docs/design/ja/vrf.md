# VRF オブジェクト設計

## 概要

Vinbero の VRF は 1 つの一級オブジェクトです。`pkg/vrf` の Manager が identity を管理します。ingress 分類や kernel device だけでなく、BGP policy や MUP uplink もすべてこのオブジェクトに付く facet として表現します。IngressVRF や uplink instance のような別概念は存在せず、VRF は一貫して VRF として扱います。

1 つの VRF は次の要素で構成されます。

- `name` は全 facet を結ぶ唯一の join key です。
- `vrf_id` は data plane の数値 ID です。0 は global/default VRF (underlay) に予約され、tenant VRF には 1 以上を割り当てます。
- ingress access circuit (AC) は、`ingress_vrf_map` で `{interface, VLAN}` の組をこの VRF の ID に対応付けます。
- kernel device facet は任意です。End.DT4/DT6/DT46 が decap 後の FIB lookup に使う Linux VRF device を表し、経路表の `table_id`、所属 port の `members`、device 自身の `ifindex` を持ちます。kernel device を持たない VRF (deviceless) も正当で、MUP gateway のように ingress 分類だけを使う構成がこれにあたります。
- bridge facet は任意です。End.DT2/DT2M が decap したフレームを配送する Linux bridge と、FDB および EVPN 広告をスコープする `bd_id` を持ちます。kernel device を持たない L2 のみの EVI も正当です。
- IRB は任意です。bridge のトラフィックを L3 VRF に渡してルーティングする設定です。

この VRF オブジェクトに対し、BGP binding は名前をキーに既存の VRF を参照し、まだ存在しなければ新しく作成します。binding には address family ごとに route target を指定し、受信専用であれば RD を省略できます。MUP の上りでは、異なる VRF にある同じ F-TEID を `vrf_id` で区別します。

## identity と vrf_id

VRF の識別子である `vrf_id` は、`vrf.Manager` が割り当てます。最初に参照された時点で `Ensure` によって遅延作成され、次のどの経路から参照しても同じ VRF になります。

- `vinbero vrf ac-add` で AC を追加します。
- `vinbero vrf create` で kernel device を作成します。
- `vinbero vrf bridge-attach` で bridge を attach します。
- `vinbero vrf-bgp bind` で BGP binding を設定します。binding の公開前に `Ensure` が実行されるため、並行する route apply が `vrf_id` 未割当ての binding を見ることはありません。
- config の `vrfs.entries[]` に記述します。

割り当てる `vrf_id` は単調増加であり、削除された VRF の ID も別の VRF には再利用しません。割り当て範囲は 1 から 4294967293 までです。使い切ると、新しい VRF を作る操作 (`vinbero vrf ac-add` 等) は失敗し、ID 0 に戻ることはありません。`vrf_id` をキーにした状態が VRF より長く残っても、別の tenant を指さないようにするためです。割り当て結果は `state.json` に保存され、同じ VRF は再起動後も同じ ID を持ちます。

予約名 `global` は常に ID 0 であり、tenant には使えません。`global` に AC を追加すると `{ifindex, vlan} -> 0` の明示エントリになり、default-deny 下でも underlay や control interface を通せます。global VRF は underlay そのものを指すため、`global` は kernel device も bridge も持てません。

## ingress facet

data plane は XDP 入口で ingress front door を 1 回だけ通します。`ingress_vrf_map` (`{ifindex, vlan}` から `vrf_id` への対応表) を引き、結果を `tailcall_ctx.vrf_id` に載せて下流のハンドラへ運びます。front door は AC が 1 つでも存在するか default-deny が有効なときだけ有効化され、無効なら全パケットが `vrf_id` 0 になります。VRF を使わない構成では、すべて global VRF の表で転送されます。

AC の基本規則は次のとおりです。

- AC はちょうど 1 つの VRF に属します。map のキー衝突を防ぐため、別 VRF が持つ AC の追加は拒否されます。
- `ingress_vrf_map` に書き込むのは `vrf.Manager` だけです。`Reconcile` はすべての AC を、`ReconcileDevice` はこれから attach する port の AC だけを解決します。
- default-deny を有効にすると、どの VRF にも分類されない AC のパケットを drop または pass します。underlay や control interface を通すには、`global` VRF に AC を追加します。
- `VrfAcAdd` で追加した AC は `state.json` に記録し、再起動後に元の VRF へ戻します。不要になった記録は `vinbero vrf ac-remove --vrf <name> --interface <ifname>` で削除します。config が同じ AC を宣言している場合は config の AC として扱い (`remove_with_interface` の印も外れます)、別の VRF に宣言されていれば config の VRF に移します。

`VrfAcAdd` で追加した AC の interface が後から消えたり改名されたりした場合は、次のように扱います。

- interface が消えた場合、reconcile はその AC を飛ばして処理を続けます。pod の veth が AC の削除より先に消えても、他の AC の操作を止めないためです。warning は消えた AC ごとに 1 度だけ出力します。AC は `VrfAcRemove` (`vinbero vrf ac-remove`) まで残り、同じ名前の interface が戻れば再び効きます。記録を自動で消すとその interface 名が `vrf_id` 0 に分類されるようになるため、自動では消しません。
- 削除ではなく改名された場合 (前の reconcile で解決した ifindex の interface がまだ存在し、vinberod の XDP link がまだ付いている場合) や、それを確かめられない場合は飛ばさず、その ifindex の entry を残して warning を 1 度出力します。飛ばすと attach したままの port のパケットが `vrf_id` 0 に分類されるためです。
- interface が削除され、別の network namespace から移ってきた interface が同じ ifindex を持つ場合は、kernel が XDP の link を外しているため、消えた interface と同じく扱います。ただし vinberod がその interface を新たに attach した後は除きます。vinberod が attach していない interface の AC も、改名されると消えた interface と同じく扱います。
- 別の VRF の AC が新しい名前でその interface を指している場合は、VRF の名前の順によらず、名前で解決したその AC が port を取ります。元の AC は interface が消えたときと同じく飛ばし (`remove_with_interface` が付いていれば外し)、warning を 1 度出力します。
- vinberod が attach 済みの device の改名を追従すると ([device_attach.md](device_attach.md#消えた-interface-の後始末) を参照)、その interface を指す実行時の AC も新しい名前に更新して `state.json` に保存するため、再起動後も port は VRF に残ります。config の AC は名前を変えません。以後 `VrfShow` はその AC を新しい名前で示し、`VrfAcRemove` も新しい名前で外します。古い名前での削除は、存在しない AC の削除と同じく何も変えずに成功します。
- AC は device の新しい名前より先に保存するため、2 つの書き込みの間で停止しても、次の起動が AC の無いまま port を attach することはありません。新しい名前の AC が同じ VLAN に既にあれば名前を変えず、対象の AC を warning で示します。その場合、port の VRF は既存の AC で決まります。
- 改名を追えていない、または名前を変えなかった AC は、その interface が削除されるか `VrfAcRemove` で外すまで port を維持します。ただし再起動後の reconcile は前の ifindex を知らないため消えた interface として扱い、port は VRF から外れます。この AC を外して新しい名前で追加し直してください。vinberod の停止中の改名も追えません。

config の `vrfs.entries[].acs` に宣言した AC は、起動時と起動後で次のように扱います。

- 設定の誤りを見逃さないため、起動時に interface を解決できなければ起動を失敗させます。
- 起動後に interface が削除された場合は、`VrfAcAdd` と同じく warning を 1 度出してその AC だけを飛ばし、他の AC や policy の操作を続けられます。同じ名前の interface が戻れば次の reconcile から再び効きます。戻る前にその AC を `VrfAcAdd` で指定すると、効いていないことが分かるようにエラーを返します。戻らないまま vinberod を再起動すると起動に失敗するため、使わない AC は config からも削除してください。
- 改名した port に vinberod の XDP link が残っていると確認できれば、その ifindex の entry を残して warning を出します。
  別の port が以前の名前を引き継いだ場合は、その port にも reconcile で同じ VRF を設定します。
  元の port の entry は、detach 後に初めて全体の reconcile を実行するまで残ります。
  それより先に AC を削除したり、その port の同じ VLAN に別の AC を指定したり、vinberod を再起動したりすると、以前の entry は消えます。
  entry が残っている間に、その tenant の VLAN に新しい AC を追加せずに[新しい名前で attach し直す](device_attach.md#port-の改名と-ifindex-の再利用)と、attach に失敗します。
  config で指定した名前の interface がなく、元の port に XDP link が残っているかも確認できない場合は、reconcile が失敗し、`ingress_vrf_map` は変わりません。

`VrfAcAdd` の AC に `remove_with_interface` を付ける (`vinbero vrf ac-add --remove-with-interface`) と、interface 消滅時に自動で片付けます。

- interface が消えた後の最初の reconcile でその AC を VRF から外し、`state.json` からも消して info log を出力します。reconcile は起動時と、AC および policy の RPC のたびに実行されます。
- これは interface を作るたびに AC も追加し直す持ち主のための機能です。CNI plugin は pod の veth の AC にこの印を付けます。詳細は [cni.md](cni.md#vinberod-に届かないとき) を参照してください。veth の名前は pod ごとに決まり、同じ名前の veth を作る同じ pod の ADD は XDP を attach する前に AC を追加するため、`vrf_id` 0 に分類される時間はありません。
- interface が消えたかどうかは、名前の lookup が不存在を返したときだけで判断し、netlink のエラーでは外しません。改名された interface の AC も外しません。ただし別の VRF の AC が新しい名前でその port を取った場合と、vinberod の XDP がその interface に無い場合は除きます。再起動後に interface と一緒に名前を変えなかった AC は、消えたものとして扱います。
- 印は `VrfShow` と `VrfAcAdd` の応答の AC に表示されます。同じ AC をもう一度追加すると印はその要求の値に更新され、その要求の reconcile から効きます。interface が既に無い AC を印付きで追加し直すと、その reconcile で外れます。
- 印の付いた AC を外すのは data plane への書き込みが成功した後であるため、書き込みが失敗した reconcile では AC が残ります。
- 再起動時に interface が消えている場合は、印の無い AC は warning を出して飛ばし記録を残しますが、印の付いた AC は外します。

VLAN tag と完全一致 lookup の仕様は次のとおりです。

- key の VLAN は、XDP から見たフレーム内の tag です。RX VLAN offload が有効な NIC は XDP の前に tag を外すため、tag 付きのフレームは tag 無し (`{ifindex, 0}`) として引かれ、外側の tag を外された QinQ フレームは内側の tag で引かれます。vinberod は device を attach するときに可能であれば offload を無効にし、できなければ warning を出力します。詳細は [device_attach.md](device_attach.md#rx-vlan-offload) を参照してください。
- front door は `{ifindex, vlan}` を完全一致で引きます。AC の無い `{ifindex, vlan}` は、default-deny が有効なら `deny_action` に従います。
- default-deny が無効な場合、tag 付きフレームの `{ifindex, vlan}` に AC が無くても、同じ port の untagged 側 (`{ifindex, 0}`) が tenant VRF の AC であれば `vrf_id` 0 にはしません。operator がその `{ifindex, vlan}` に設定した service proxy の戻り (IFACE-IN) か L2 headend の circuit だけが受け取れ、どちらも無ければ L3 や SID の処理の前に drop します。tenant が未使用の VLAN tag を付けて `vrf_id` 0 に入るのを防ぐためです。
- default-deny が無効な場合、untagged 側が underlay (AC が無いか `global` の AC) の trunk では、AC の無い tag は `vrf_id` 0 になります。VLAN の AC しか持たない port に届いた untagged フレームも `vrf_id` 0 になります。その port で同じ保証が要るときは default-deny を有効にしてください。

reconcile における interface 名の解決は次のように行います。

- reconcile は、すべての AC の interface を名前から ifindex に変換して `ingress_vrf_map` へ書き込みます。前の reconcile で解決した ifindex は、その interface が今もその名前を持つと kernel が答えたときだけ再利用します。この確認には `SIOCGIFNAME` を使うため `rtnl_lock` を取りません。名前で netlink に問い合わせるのは、新しい AC と確認できなかった AC だけです。名前は namespace 内で 1 つの interface にしか付かないため、確かめた ifindex は問い合わせても同じ結果になります。同じ名前で作り直した veth は ifindex が変わるため、問い合わせ直します。
- interface の消えた config の AC を飛ばすときは、すべての AC をもう一度解決し直し、前の回と結果が同じになったときだけ書き込みます。名前を 1 つずつ問い合わせる間に interface が作り直されたり改名されたりして、使われている port の AC を誤って飛ばすのを防ぐためです。10 回やり直しても結果が揃わなければ reconcile を失敗させます。

VRF axis の全体像は [forwarding_model.md](forwarding_model.md) を参照してください。

### local SID と AC

local SID の表 (`sid_function_map`) を引くのは、`vrf_id` 0 に分類された入口から来たパケットだけです。tenant VRF の AC から来た IPv6 パケットは、宛先がこのノードの local SID であっても SID の behavior を通りません。通常のパケットと同じく headend の lookup へ進み、一致しなければ `XDP_PASS` で kernel へ渡します。tenant のアドレス空間では、provider の SID と同じ値の宛先もただの tenant のアドレスであるため、drop はしません。

SID ごとの例外はなく、tenant VRF の AC に分類した interface では SID を一切使えません。たとえば N3 の interface を VRF の AC にすると、その interface に届く IPv6 の GTP-U に End.M.GTP6.D は働きません。パケットは VRF の headend lookup に進み、一致しなければ kernel へ渡ります。SRv6 を受ける interface は、AC を持たないままにするか `global` VRF の AC にしてください。

このゲートが守るのは、このノードの XDP が処理する local SID だけです。XDP が kernel へ渡したパケットは、kernel の VRF table が受け持ちます。Vinbero が作成または adopt した VRF の table は unreachable default で終わる設計です。詳しくは [kernel device facet](#kernel-device-facet) を参照してください。これにより、table に無い宛先は main table へ進まずにそこで止まります。別の PE の SID 宛のパケットも、table に locator の範囲への経路が無ければここで止まります。ただし、次の場合は守りません。

- VRF table に locator の範囲 (または default) への経路を置いた場合、パケットはその経路で underlay へ出て別の PE の SID に underlay 側から届きます。
- VRF を `no_unreachable_default` で作った場合や、Vinbero が管理していない VRF device の場合、table に一致する経路が無いと kernel は main table へ進んで探します。
- l3mdev rule (prio 1000) より前の ip rule が別の table を選ぶ場合、たとえば prio 100 の `ip rule add ... lookup main` に一致した tenant のパケットは VRF table を引かずに main table で転送されます。kernel は l3mdev rule より前の rule を許すため Vinbero はこれを止めませんが、該当する rule を見つけると warning を出力します。詳細は [l3mdev rule](#l3mdev-rule) を参照してください。tenant のパケットに一致しうる rule を l3mdev rule より前に置かないでください。なお、XDP が VRF device で引く lookup (VRF を指定した decap と End.T / uT) は rule をたどらないため、この rule の影響を受けません。詳細は [ip rule と FIB lookup のコスト](#ip-rule-と-fib-lookup-のコスト) を参照してください。
- AC にした interface が VRF device に enslave されていない場合、kernel はそのパケットを main table で引きます。このような AC も使えますが、miss は global の table に届きます。
- 同じ SID の kernel の `seg6local` route がある場合、XDP が渡したパケットを kernel が処理します。

tenant の interface は VRF device に enslave し、同じ VRF の AC にしてください。AC にしないと、その interface から来たパケットの encap が VRF table で止まります。詳細は [encap の外側の経路](#encap-の外側の経路) を参照してください。

### encap の外側の経路

headend が encap したパケットの外側の IPv6 ヘッダは underlay のパケットであるため、`bpf_fib_lookup` は main table を引きます。引き方は入口の `vrf_id` で決まります。

- `vrf_id` 0 のパケットは、入口の interface で引きます。ip rule を通るため、underlay の policy routing も効きます。
- tenant VRF の AC から来たパケットは、入口の interface を使わず `BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_TBID` で main table (table 254) を直接引きます。入口が VRF device に enslave されていると、入口で引いた lookup は l3mdev rule で VRF table へ進み、unreachable default で止まるか SID を覆う tenant の経路に従ってしまうためです。この lookup は ip rule を通らないため、tenant のパケットの外側には ip rule による policy routing や main 以外の table は効きません。入口が VRF device に enslave されていない AC でも同じです。

この引き方には `bpf_fib_lookup` の `BPF_FIB_LOOKUP_TBID` (Linux 6.5 以降、6.1.192 などの stable kernel にも取り込まれています) が必要です。vinberod は program を load する前に kernel が受け付けるかを確認し、次のように動作します。

- 受け付ける kernel では、tenant のパケットは main table を直接引き、管理する VRF の table を unreachable default で閉じます。詳細は [kernel device facet](#kernel-device-facet) を参照してください。
- 受け付けない kernel では、すべてのパケットを入口の interface で引きます。閉じた table は enslave した入口からの encap を落としてしまうため、VRF の table は閉じません。unreachable default を追加せず、前の起動が追加したものは起動時に外し、起動時に 1 行 warning を出力します。VRF table で一致しなかった tenant のパケットは main table へ進みます。

`internal.bpf.fib_lookup_tbid: "off"` (既定は `"auto"`) を指定すると、受け付ける kernel でも後者の動作になります。

この仕組みの対象となる動作は次のとおりです。

- H.Encaps と H.Encaps.Red (IPv4 / IPv6)、および H.Insert と H.Insert.Red です。
- H.Encaps.L2 系、MUP の H.M.GTP4.D と GTP6 の headend、および service proxy の戻り (End.AS / End.AD / End.AM) です。

front door が決めた `vrf_id` は tail call の文脈から渡されるため、encap ごとの map lookup は増えません。

BUM の複製 (TC の clone と xdp mode の devmap egress) も、送信元の AC の `vrf_id` で同様に引きます。その `vrf_id` は front door と同じく `ingress_vrf_map` で引き、xdp mode では複製の計画を立てるときに 1 回、TC では clone ごとに 1 回参照します。control plane が flood 先の uplink を決める probe ([bum_mode.md](bum_mode.md#ecmp-の-underlay) を参照) も、AC ごとに同じ値で引きます。このため probe と複製は同じ答えになります。tenant VRF の AC からの BUM の外側にも、unicast の encap と同じく ip rule は効きません。

L2 headend の circuit と閉じた VRF table の関係には制約があります。BUM の複製は送信元の L2 headend の circuit の port で引き、circuit の `vrf_id` が 0 なら ip rule をたどります。その port が閉じた VRF table の VRF device に enslave されていると、unicast の encap も BUM のコピーも止まります。

table が閉じているかは table 単位で決まります。Vinbero が管理する VRF のうち `no_unreachable_default` でないものが 1 つでも使っていれば、その table の VRF はすべて閉じています。table を共有する opt-out VRF や非管理の VRF device も同様に閉じた扱いになります。管理していない VRF や opt-out した VRF だけが使う table の VRF の port は、そのまま使えます。

閉じた VRF に限り、circuit の `vrf_id` を問わず (VRF の AC を兼ねる circuit も含めて) 次の操作を拒否します。

- `HeadendL2Create` で、閉じた VRF の port に circuit を作る操作を拒否します。
- `VrfCreate` で、circuit を持つ port を閉じる VRF に入れる操作を拒否します。要求の member に加え、adopt する device に kernel が既に持つ port も確認します。開いていた table をその VRF が閉じるときは、その table を使うほかの VRF device (管理していないものも含みます) の port も確認します。

起動時に、閉じようとする table を使う VRF の port に L2 headend の circuit がある場合は、起動を止めずに table を開けたままにします。table はその起動のあいだ開いたままで、warning が table、port、circuit を名指しします。`vinbero vrf show` (`VrfShow` の `table_held_open`) は、unreachable default を求める VRF に table が開いていることとその circuit を出力します。閉じるには circuit を消して再起動します。開けたままでよければ、その table を使う管理 VRF をすべて opt-out にしてください。そうすると warning も出なくなります。

この確認は、`pkg/netresource` が VRF device を作成または adopt する際に、unreachable default の追加前と閉じた table への enslave 前に行います。

- 確認対象の port は、その table を使うすべての VRF device が今持つ port、table を使う管理 VRF が記録している member、config が宣言する member、これから enslave する member です。どの VRF を先に扱っても同じ集合になるため、table ごとの判断は VRF の処理順に左右されません。
- 経路と enslave はすべてここを通るため、起動時の reconcile と config の `vrfs:` もこの確認を飛ばせません。API で作った circuit は state から先に `headend_l2_map` へ戻すため ([persistence.md](persistence.md#l2-headend-の回線) を参照)、map を pin していなくてもこの判断に入ります。
- 起動時は拒否する相手がいないため、circuit が見つかった table は閉じずに開けておきます。vinberod は以前 Vinbero が足した経路をその table から外し、そのまま起動します。
- table を開いているとみなすのは、unreachable default が実際に無くなってからです。経路を外せなかったときや、Vinbero が足したのではない unreachable default が残っているときは table を閉じたものとして扱い、error を 1 回出力します。記録はそのまま残し、次の作成か次の起動でやり直します。
- 起動後に同じ状況になる作成は拒否します。Vinbero を通さずに起動後に閉じた table の VRF へ enslave された port の circuit は、次の起動でその table を開けたままにします。

閉じた VRF の device に enslave したまま AC にしていない interface は `vrf_id` 0 になります。そのため encap の外側も入口で引き、VRF table の unreachable default で drop されます。解消するには、その interface を VRF の AC にする (`vinbero vrf ac-add` や config の `vrfs.entries[].acs`) か、VRF を `no_unreachable_default` にしてください。

閉じた VRF の member に対する警告の仕組みは次のとおりです。

- vinberod は起動時に XDP を attach した後、閉じた VRF の member のうち、XDP が分類するのにその VRF の AC がない port ごとに警告を出力します。XDP が動く port の VLAN subinterface も対象です。たとえば AC `{eth1, 100}` があれば `eth1.100` には警告が出ません。dummy device、bridge、SVI など XDP が見ない member は対象外です。member を指定して VRF を作り、その後で AC を追加する手順ではこの警告は出ません。
- `VrfAcRemove` はロックを解放した後で、閉じた VRF の member を確認します。Vinbero の XDP が attach されていないと分かっている port は確認しません。記録した ifindex は Linux が再利用することがあるため、VRF device は名前または altname と table で特定し、device が見つからなければ確認を省きます。
- VLAN なしの AC で ifindex が分かるときは、その port だけを確認します。VLAN 付きの AC では VRF の member と VLAN の親を読み、削除した AC が対象としていた port を調べます。attach 状態が不確かで ifindex も不明な場合は、VLAN なしの AC でも全 member を確認するため、ほかの member の警告も再び出ることがあります。
- `vinbero vrf show` の `members_without_ac` で該当する port を確認できます。`VrfShow` は request で `skip_member_check` を指定しない限り host の全 interface を読みます。CNI plugin は pod の ADD でこの指定をするため、応答の一覧は空になります。

VRF を指定していない local SID は、VRF device に enslave した port から来たパケットも受け付けます。local SID を引くのは `vrf_id` 0 のパケットだけです。VRF device に enslave した port でも、その port を覆う AC が無ければパケットは `vrf_id` 0 になります。VRF を指定していない SID は入口の port (XDP が動く port) を ifindex にして FIB を引きます。このため l3mdev rule があれば VRF の table へ進み、無ければ main を引きます。どちらになるかは、Vinbero が設定しない host の状態で決まります。

vinberod は、そのような port を警告として出力します。対象は、XDP が動く port のうち管理する VRF の device に enslave され、`vrf_id` 0 のパケットが来るものです。AC と port は data plane と同じく ifindex で突き合わせ、AC の ifindex には最後に `ingress_vrf_map` へ書けたものを使います。reconcile が飛ばした AC は、同じ名前の interface が戻っても次の reconcile が書くまでどの port も覆いません。altname で指定した AC もその port を覆います。XDP は親の port で動き lookup も親の port で引くため、VLAN subinterface は対象外です。`vrf_id` 0 のパケットが来るのは次の 2 つのケースです。

- VLAN を問わず、port の AC のいずれかを `global` VRF が持っているときです。
- AC `{port, 0}` を持つ VRF が無く、default-deny も無効になっているときです。

local SID の警告は、開いた VRF と閉じた VRF の両方が対象です。

- 起動時は該当する port ごとに 1 回警告を出力します。閉じた VRF の member の警告に含まれる port は除きます。
- `SidFunctionCreate` で入口の port を使って経路を引く SID を作ると、該当する port と SID を 1 つの警告にまとめます。設定ファイル、BGP、plugin が SID を追加したときはこの確認を行いません。
- AC を削除したときに行うのは、上の閉じた VRF の member の確認だけです。`members_without_ac` には local SID の警告の対象になる port も含まれます。どちらの警告も操作を妨げません。解消するには、port をその VRF の AC にするか、VRF device から外してください。

入口の port で FIB を引く SID は behaviour で決まります。

- `End.T`、`End.DT4` / `DT6` / `DT46`、`uT`、`End.T(REP)` は、`vrf_name` が無いときだけ入口の port で引きます。`vrf_name` があればその device で引きます。ほかの behaviour は `vrf_name` を使いません。
- `End.AS` と `End.AD` は、inner が IPv4 か IPv6 で `service_mac` が無いときだけ入口の port で引きます。
- `End.DX2`、`End.DX2V`、`End.DT2`、`End.DT2M` は FIB を引かずに転送するため対象外です。SRH の無い IPv4 や IPv6 の payload で引く経路は、drop するか kernel へ渡すかを決めるためだけに使います。
- `End.AM` は static MAC へ送るため対象外です。`End.M.GTP6.D.Di`、`End.BM`、`End.S`、`End.BPF` はパケットを kernel へ渡すため対象外です。
- そのほかの behaviour は、plugin の SID も含めて対象です。

Vinbero は、名前か altname が VRF の名前と一致し、その VRF の table を持つ link を VRF の device として扱います。vinberod は device をその名前で作り、既にあればその名前で引いた link を使うためです。起動時の restore と VRF の削除も、device を名前で引きます。Vinbero の外で device の名前を変え、VRF の名前を altname にも残さないと、Vinbero はその device を消えたものとして扱います。この場合、閉じた VRF の member の警告も local SID が受け付ける port の警告も、その device の port を出力しません。次の起動では VRF の名前で新しい device を作ります。

device が名前で見つからない VRF では、記録に残る ifindex の link を確認します。その link が同じ table を持つ VRF device であり、管理対象の別 VRF 名とも一致しないときは、device が名前で見つからない旨を警告に出します。出力するのは、起動時、閉じた VRF の `VrfAcRemove` の後、入口の port で引く SID を作ったときです。直すには、device の名前を戻すか VRF の名前を altname に追加してください。

### ip rule と FIB lookup のコスト

Linux の network namespace (netns) で一度でも `ip rule` を追加すると、非 direct の FIB lookup が rule 一覧をたどるようになります。この状態は rule を削除しても戻らず、netns が消滅するまで続きます。初期 netns の場合、元の状態に戻すには reboot するしかありません。

この状態は IPv4 と IPv6 で別々に管理されます。IPv6 は rule を追加したときに、IPv4 は rule を追加または削除したときに切り替わります。netns で最初の VRF device を作成すると kernel が両方の family に l3mdev rule を追加するため、同じ状態になります。VRF device を消しても l3mdev rule は残り、その rule を消しても状態は戻りません。rule を消すと `ip rule` の出力は既定の一覧に戻って見えるため、この状態は `ip rule` の出力からは判別できません。

`bpf_fib_lookup` は `BPF_FIB_LOOKUP_DIRECT` を付けると rule を読まずに 1 つの table だけを直接引き、付けなければ通常の FIB lookup として rule をたどります。Vinbero の各 lookup は次のように分かれます。状態が切り替わった family では、flags 0 の lookup が rule をたどります。

| lookup | 呼ぶ経路 | flags | rule をたどるか |
|---|---|---|---|
| encap の外側 (`srv6_fib_lookup_outer()`) で、入口の `vrf_id` が 0 | H.Encaps、H.Insert、L2 headend、GTP headend、service proxy の戻り (End.AS / End.AD / End.AM)、BUM の複製と uplink probe (XDP と tc) | 0 | たどる |
| 同じ lookup で、入口の `vrf_id` が 0 以外 (tenant VRF の AC) | 同上 | `DIRECT \| TBID` (main table) | たどらない |
| 同じ lookup で、TBID を使えない場合 | 上の `vrf_id` が 0 以外の経路すべて | 0 | たどる |
| VRF device での lookup | SID に VRF を指定した End.DT4 / DT6 / DT46、End.T、uT とその USD の decap、plugin の `decap_vrf` (`plugin_endt_vrf_map` の VRF) で入る built-in の decap | `DIRECT` (VRF の table) | たどらない |
| IPv6 の転送 | End、End.T、uN、uT、End.B6、End.M.GTP6.D と .E、IPv6 の decap 後の転送 (End.DT6 など)、service proxy の転送 | 0 | たどる |
| IPv6 の隣接解決 | End.X、uA、End.X 系の USD | 0 | たどる |
| IPv4 の転送 (`srv6_fib_lookup_and_update_v4()`) | End.DT4 など decap 後の IPv4、End.M.GTP4.E | 0 | たどる |

IPv6 と IPv4 の転送の行は、VRF を指定していない SID と、VRF device ではない interface での lookup です。SID の VRF に VRF device ではない device を指定した場合もこちらに該当します。

TBID を使えないのは、kernel が `BPF_FIB_LOOKUP_TBID` を受け付けない場合、起動時の確認が失敗した場合、`internal.bpf.fib_lookup_tbid: "off"` を指定した場合です。

End.DT4 / DT6 / DT46 と End.T / uT は、SID に VRF を指定していればその device を ifindex にして引きます。vinberod は SID を作るときにその device が VRF device かを確認し、VRF device なら SID の aux の `vrf_device` を 1 にします。`vrf_device` が 1 の SID の flags は `BPF_FIB_LOOKUP_DIRECT` (table ID なし) です。plugin の `decap_vrf` は Vinbero が管理する VRF の device であるため、常にこの flags になります。kernel はその VRF の table だけを引き、ip rule は読みません。そのため次のいずれにも左右されません。

- l3mdev rule が無い状態です。netns で 2 つ目以降の VRF device では kernel は rule を追加しないため、消した rule を kernel は戻しません。vinberod が追加し直すのは [l3mdev rule](#l3mdev-rule) で述べる場合だけです。
- l3mdev rule より前に別の table を選ぶ rule がある状態です。
- `no_unreachable_default` や TBID 非対応 kernel により VRF の table が開いている状態です。

VRF の table に一致しない宛先は drop します。kernel の lookup なら main table へ進む宛先でも、main table は引きません。drop したパケットは stats (`enable_stats: true`) の `DROP` に数えます。decap したパケットは別の counter にも数え、開いた table に経路が無ければ `DECAP_NOT_HANDED`、unreachable default に一致すれば `DECAP_FIB_DROP` になります。詳細は [forwarding_model.md](forwarding_model.md#decap-後の転送) を参照してください。VRF を指定していない End.DT4 / DT6 / DT46 は入口の interface で引きます。VRF device ではない device を VRF に指定した SID は、その device で ip rule をたどって引きます。

VRF の外へ意図して出すには、VRF の table に経路を置いて route leak を構成します。その際、出力先 device には VRF に enslave されていないものを指定してください。たとえば `ip route add 198.51.100.0/24 via 192.0.2.1 dev eth2 table 100` を置くと、table 100 の VRF で decap した `198.51.100.0/24` 宛のパケットは `eth2` の `192.0.2.1` へ redirect されます。l3mdev rule が無くても同じです。

rule をたどる lookup では、1 回あたり数十 ns のオーバーヘッドが加わります。運用では次の点に注意してください。

- 過去に VRF device や `ip rule` を作ったことのある node では、上の表で rule をたどる経路が、一度も作ったことのない node より 1 packet あたりわずかに遅くなります。ただし End.DT4 でテナントの VRF へ decap するには VRF device が必要なため、VRF device 自体を避ける必要はありません。
- node 間や実行間で転送性能を比較するときは、rule の作成履歴をそろえてください。
- 履歴の無い状態に戻せるのは、reboot か新しい netns の作成だけです。
- rule をたどる分のコストを避けたいときは、次の `internal.bpf.fib_lookup_global: "auto"` を利用できます。

#### global VRF の direct lookup (`fib_lookup_global`)

`internal.bpf.fib_lookup_global` は、上の表で flags 0 となる `vrf_id` 0 の lookup (TBID 非対応時の tenant encap を除く) の引き方を決めます。既定の `"rules"` ではすべて flags 0 のままです。`"auto"` にすると、vinberod が自分の netns の状態を監視します。そして full lookup (flags 0) と同じ答えになると確かめられる間だけ、その family の lookup を `BPF_FIB_LOOKUP_DIRECT` (table ID なし) で引きます。

direct lookup は table を 1 つだけ引き、rule を読みません。lookup の device が VRF device かその slave port なら VRF の table を、それ以外は main table を引きます。対象は表の flags 0 の行すべてです。encap の外側 (`vrf_id` 0) と転送 (IPv6 と IPv4) に加え、隣接解決と BUM の uplink probe (XDP と tc) も含みます。VRF device での lookup はこの設定にかかわらず `DIRECT` であり、tenant の encap は従来どおり `DIRECT | TBID` で main table を引きます。

`"auto"` は table ID の lookup を前提にします。次のいずれかに当てはまる場合は VRF の table が開いたままになり下の条件を外れるため、起動時に warning を 1 行出して `"rules"` で動作します。

- kernel が `BPF_FIB_LOOKUP_TBID` を受け付けないときです。
- 起動時の確認が失敗したとき、または `fib_lookup_tbid: "off"` が指定されているときです。

vinberod が family ごとに direct lookup を使うのは、次の条件をすべて満たす間です。

- その family の rule がすべて kernel 自身の入れる標準形であることです。すなわち、すべての packet に一致し (送信元・宛先・`iif`・`oif`・`fwmark`・`uidrange`・`ipproto`・port・TOS などの selector や `not` が無く)、動作が table の lookup で `suppress_prefixlength` などが無いことが必要です。table は local、main、(IPv4 のみ) default、または VRF device が追加する l3mdev rule に限られます。main を引く rule があり、l3mdev rule は main の rule より前にある必要があります。local の rule の位置は問わないため、VRF で local の rule を 32765 に移した構成も対象です。vinberod が知らない属性を持つ rule は標準形ではないものとして扱います。
- local table (255) の経路が、単一アドレスへの経路 (自分のアドレス、broadcast、anycast) と、kernel が入れる `127.0.0.0/8` (IPv4) および `ff00::/8` (IPv6) だけであり、単一アドレスへの経路が 8192 本以下であることです。`local 10.0.0.0/8` のような prefix の経路 (AnyIP) があると、その family は対象外になります。
- IPv4 では、default table (253) に経路が無いことです。
- VRF device があるときは、その family の l3mdev rule が存在することです。さらにすべての VRF の table が、送信元・TOS・nexthop object のいずれも無い unreachable、blackhole、prohibit の default 経路を持ち、IPv4 では throw の経路と blackhole の nexthop object を通る経路 (dump では throw と区別できません) を持たないことが必要です。Vinbero が作成または adopt して閉じた table はこの形になります。`no_unreachable_default` の VRF があると、その family は対象外になります。

data plane は、宛先が local table の経路に当たる packet を direct mode でも full lookup で引きます。対象は上の単一アドレス、`127.0.0.0/8`、および `ff00::/8` です。vinberod は local table の単一アドレスへの経路を data plane の map (`fib_local_v4_map`、`fib_local_v6_map`) に写します。

これらの条件を満たす間、local table に当たらない宛先では full lookup と direct lookup が同じ table を引きます。VRF device またはその slave なら VRF table、それ以外は main table になります。multipath の選択や neighbour の確認も同じです。IPv6 の送信元条件付き経路や blackhole・unreachable・prohibit・throw の経路も同様に扱われます。そのため戻り値、next hop、出力 interface、neighbour の結果がすべて一致します。

一度も rule を追加していない netns では、full lookup は rule をたどらない kernel の近道を通ります。この近道と direct lookup の答えが異なるのは 1 ケースだけです。IPv4 で main table の blackhole・unreachable・prohibit 経路に一致する場合です。そのうえで、空の default table (253) が残っていると挙動が分かれます。空の default table は、過去に経路を入れて削除すると残ります。近道は default table を引いて `NOT_FWDED` を返して packet を kernel に渡しますが、direct lookup はそのまま drop します。kernel も同じ近道で packet を捨てるため、実質的な違いは kernel が ICMP の到達不能を返すかどうかだけです。

vinberod は netns の rule と経路および link の変化を 1 つの netlink socket (`RTNLGRP_IPV4_RULE`、`RTNLGRP_IPV6_RULE`、`RTNLGRP_IPV4_ROUTE`、`RTNLGRP_IPV6_ROUTE`、`RTNLGRP_LINK`) で監視します。

- rule の追加と削除、local table・default table の経路の変化、VRF の table の default 経路と throw の経路の変化、VRF device の追加と削除を受け取ると、影響する family を即座に full lookup に戻します。
- 最後の変化から 200 ms 後に rule、VRF device、関係する table を読み直し、条件を満たせば direct lookup に戻します。main table などの経路の変化では何もしません。
- 購読が切れたとき (受信 buffer のあふれなど)、読み直しに失敗したとき、data plane の map に書けなかったとき、起動直後と停止時は、両方の family が full lookup になります。購読は 1 秒から倍々で最大 30 秒の間隔で再確立し、全体を読み直してから direct lookup に戻ります。

運用上の制限は次のとおりです。

- 切り替えには短い時間窓があります。rule を追加してから vinberod が netlink の通知を読んで map を更新するまでの間は、新しい rule が効きません。vinberod が CPU を得られなければこの窓は長くなり、上限は保証されないため、policy routing を使う node では `"rules"` のままにしてください。
- direct lookup の間は上の条件で確認したもの以外を参照しません。条件を外れる変化は通知で full lookup に戻すため rule を無視したまま続くことはありませんが、追加直後の時間窓の間だけは無視されます。
- 条件を満たさない family は全体が full lookup になります。開いた VRF の table が 1 つでもあれば、その family はほかの device の lookup も含めて full lookup になります。
- VRF の table の default 経路と throw の経路が変わるたびにその table を読み直すため、大きな VRF の table では読み直しに時間がかかり、その間は full lookup になります。

どちらの mode で引いているかは、family ごとに状態が変わったときだけ vinberod の log (`global VRF FIB lookups: direct lookup` または `full lookup` と理由) に出力されます。

`"auto"` で direct lookup が有効な間は、転送性能が netns の rule の履歴に左右されなくなります。さらに IPv6 では local table を引かずに map で確認するため、一度も rule を追加していない netns の kernel 近道よりも高速になります。なお IPv4 の近道は local と main を一体で引くため、差はほとんどありません。また `"rules"` では verifier が direct lookup の処理を取り除くため、設定を読むわずかなコスト以外は残りません。

### encap の next hop の neighbour

外側の next hop の neighbour が未解決 (`NO_NEIGH`) のとき、XDP は encap したパケットを kernel へ渡して解決させます。しかし enslave した入口から渡したパケットは kernel が VRF table で引くため unreachable default で止まり、解決のきっかけになりません。L2 と service proxy の戻りはそのようなパケットを drop します。

そのため vinberod は、encap が使う underlay の next hop をすべて managed の neighbour (`NTF_EXT_MANAGED`、`ip neigh` の `managed extern_learn`) にします。kernel は通信が無くてもその neighbour を解決し、解決したまま保ちます。これは [bum_mode.md](bum_mode.md) で扱う BUM の flood 先の next hop と同じ仕組みです。`vrf_id` 0 の encap も対象に含まれます。

管理対象の宛先と定期的な見直しの動作は次のとおりです。

- 対象とする宛先は、L3 の headend (IPv4 / IPv6、MUP の session、ECMP の各 path)、SR Policy の最初の transport SID、L2 headend の circuit、BD の peer、End.B6 / End.B6.Encaps の policy、service proxy の戻りの encap、End.AD の cache の宛先です。map への書き込みは書いた entry の宛先を keeper に渡し、keeper はまだ知らない宛先だけを解決します。
- 起動時と 30 秒ごとに map をすべて読み込み、宛先の集合を map に合わせます。起動時は経路、neighbour、link を購読してから見直すため、見直しの間の変化も見落としません。これにより、map を直接書く plugin や data plane が書く End.AD の cache のように通知の無い書き込みも拾います。
- 使われなくなった宛先は、最後まで読めた見直しで 2 回続けて見つからなかったときだけ集合から落とします。途中で失敗した読み込みでは宛先を足すだけで落とさず、読み込み中に書き込まれた宛先は確認済みのものとして扱います。見直しの後に書き込まれた宛先は、次の pass が新しい宛先として解決します。なお、宛先を落としてもその next hop の neighbour は削除しません。
- 再解決を行うのは、nexthop object や ip rule が変わったときと、解決が読む table (local、main、default、および IPv6 の ip rule が名指す table) にある経路のうち集合の宛先を prefix に含む経路が変わったときです。BUM と同じ route の購読を使います。default route はどの宛先も含みますが、pod の veth の link-local 経路や `/128` の host route など宛先を含まない経路の変化や、IPv4 の経路およびどの rule も名指さない VRF table の経路の変化では再解決しません。解決中の宛先も経路を読む前から照合対象に含めるため、読んだ直後の変化も見落としません。
- 集合の next hop の neighbour entry が消えたときは、誰が managed にした entry であっても managed にし直します。

解決失敗、link flap、購読断への耐性は次のように設計されています。

- 書き込みや経路変化を受けた解決が途中で失敗した場合 (main table 読み込み、経路 lookup、neighbour 読み込みや設定、managed 再設定の失敗)、keeper は解決しきれなかった宛先と確認できなかった device の entry を覚えておき、1 秒後に再試行します。連続して失敗するたびに待ち時間を倍にして最大 30 秒まで延ばし、成功すると 1 秒に戻します。次の event や 30 秒ごとの見直しを待ちません。lookup に失敗した宛先や nexthop object の経路で next hop を読めない宛先は、見つかった next hop に加えてそれまでの next hop も保ちます。map の読み込みが途中で失敗した全体の見直しでも、その前に書かれた宛先の解決や経路変化に伴う再解決を実行し、見直し自体も同じバックオフでやり直します。
- device の carrier が落ちると、kernel は managed を含めてその device の neighbour を消します。keeper は削除通知を受けて約 200 ms 後に集合の next hop の entry を managed にし直します。keeper と BUM のどちらが先に managed にした entry でも同じです。carrier が無い間、entry は `FAILED` になります。carrier が戻る (device が up かつ `IFF_LOWER_UP` が立つ) と、keeper はその device の未解決の managed entry (`extern_learn` 付きのもの) を managed にし直します。kernel は `FAILED` の entry を直ちに解決し直すため、encap は debounce (200 ms) と gateway の応答時間ほどで再開します。
- carrier 断が約 3 秒 (solicitation 3 回分) より短く entry が `INCOMPLETE` のままなら、kernel の次の再送 (既定で 1 秒以内) で解決します。最後の solicitation が carrier 復帰前に出ていた entry は再送間隔の後に `FAILED` になります。carrier が戻ってから 10 秒以内にその device で entry が `FAILED` になったときは、keeper は device ごとに 1 回だけ未解決の entry をもう一度 managed にし直します。link の購読が途切れていた間に carrier が戻った場合は、再購読時に up かつ carrier のある device をすべて復帰したものとして同様に扱います。
- keeper は経路、neighbour、link の 3 つを購読します。受信 buffer のあふれなどでいずれかが終了すると、1 秒待って再購読し、失敗するたびに最大 30 秒まで倍々で待ち時間を延ばします。その間も書き込み通知、残りの 2 つの購読、30 秒ごとの見直しは止まりません。再購読後は欠落した event を補うため、経路なら集合を再解決し、neighbour なら集合の next hop entry をすべて確認して消えたものを再設定し、link なら上のとおり carrier 復帰処理を行います。なお、device 一覧を読めなければ集合の全 device を対象にします。
- 購読状態の log は状態が変わったときだけ出力します。終了時は `netlink subscription ended; ...`、再購読失敗時は前回と異なるエラーのときだけ `netlink subscription: cannot subscribe; retrying` を warning で出力し、復帰時は `netlink subscription restored; resyncing` を info で出力します。`subscription` field が `encap next hops: neighbours` などの対象を示します。購読中の group に userspace の process が送った message は netlink library が読み飛ばして購読を続け、debug log のみ出力します。
- 受信 buffer を大きくする購読 (1 MiB、FIB lookup mode の監視は 4 MiB) では、まず `SO_RCVBUFFORCE` で `net.core.rmem_max` を超える大きさを指定できるか確認します。これには `CAP_NET_ADMIN` が必要です。確認に失敗したときや `SO_RCVBUFFORCE` で購読できなかったときは `SO_RCVBUF` を使い、kernel が要求値を `rmem_max` (多くの distribution で 212992 byte) に抑えます。FDB watcher は常に `SO_RCVBUF` を使います。

経路解決の細部と neighbour entry のライフサイクルは次のとおりです。

- 宛先の next hop は data plane の 2 つの引き方、すなわち main table の直接参照 (tenant の encap) と ip rule を通した host の経路 lookup (`vrf_id` 0 の encap) の両方で求め、両方を保ちます。main table を読むときは auto-advertise の読み込みと同じく strict checking を付けて IPv6 経路だけを返させます。詳細は [srv6_bgp.md](srv6_bgp.md#広報と取り消し) を参照してください。
- 経路は転送先を示す部分 (device、gateway、metric、multipath の各 member) だけを vinberod が自前で読み、encap 情報は読み飛ばします。HMAC の TLV を持つ seg6 の encap のように netlink library が読めない経路が 1 つあるだけで全体の読み込みが失敗するのを防ぐためです。ip rule を通した lookup の答えも同じように読みます。経路の購読が未対応経路の通知を読み飛ばしたと報告したときは、keeper が集合の全体を再解決します。main table を読めなかったときも ip rule 経由の next hop は使い、それまでの next hop も保ちます。multipath は全 member を対象にし、gateway の無い on-link 経路では宛先そのものを next hop とします。blackhole・prohibit・unreachable の経路の宛先は next hop が無く、エラーにも warning にもしません。
- nexthop object を使う経路で `net.ipv4.nexthop_compat_mode=0` のとき (IPv6 にも効きます)、vinberod は経路から next hop を読めません。まだ知らない next hop の解決を保てないため、それまでの next hop は保ちつつ warning を 1 回出力します。`net.ipv4.nexthop_compat_mode=1` (既定) を維持してください。
- 静的 (`permanent`、`noarp`) な entry とすでに managed の entry はそのままにします。1 回の見直しで neighbour table を読むのは device と family ごとに 1 回です。
- vinberod は動作中に managed の entry を削除しません。どの宛先も使わなくなった next hop の entry も、device が消えるか、carrier 断などで kernel が消すか、operator が消すまで残り、keeper が再作成しなくなるだけです。keeper が引かない lookup (BUM の flood 先や `iif` の ip rule、VRF を通る AC の encap) がまだ使っている entry を見分けられず、誤って消すと再解決まで通信が途切れるためです。残った entry のコストは table の 1 entry と kernel の定期的な solicitation だけです。
- keeper が managed にした entry は protocol 240、BUM の flood 先として managed にした entry は protocol 241 を持ち、`ip neigh show proto 240` などで確認できます。carrier 復帰時の再設定は protocol を変えず、その時点で消えている entry は作りません。消えた entry は次の pass が protocol 240 で作成します。再起動前の vinberod が作った entry も残りますが、protocol は作成者を示すだけで使用中かは示さないため、起動時にも消しません。不要になった entry は operator が `ip neigh del` で削除してください。
- End.AM の戻りの次の宛先はパケットの SRH にしかなく map から知る方法がないため、keeper の対象外です。ほかの通信で解決されている必要があります。詳細は [service_programming.md](service_programming.md) を参照してください。

## headend entry の VRF

L3 headend の表 (`headend_v4_map` / `headend_v6_map`) は `{vrf_id, prefix}` を key にします。同じ trigger prefix でも VRF が違えば別の entry になり、owner も別々に管理します。entry を書く経路ごとの VRF の扱いは次のとおりです。

- operator の RPC と CLI (`Headendv4Create` などの `vrf_name`、`vinbero headend-v4 create --vrf X`) では、省略するか `global` を指定すると global VRF (`vrf_id` 0) になります。それ以外の名前は既存の VRF でなければならず、未知の名前は拒否します。名前の打ち間違いで見えない entry ができるのを防ぐため、要求が VRF を新しく作ることはありません。
- control plane plugin の宣言 (`PluginHeadendEntry.vrf`) では、global VRF に grant は不要です。それ以外の VRF は plugin の scope の VRF list に入っている必要があります。詳細は [cplane-plugin.md](cplane-plugin.md#headend-の-vrf-と-prefix) を参照してください。
- BGP の applier は、受信した VPN 経路 (vpnv4 / vpnv6) を import RT が一致するすべての VRF に書き込みます。VRF ごとに ECMP group と trigger を持つため、同じ prefix でも VRF が違えば別の entry になり、別の PE の path が混ざることはありません。その family を RT 付きで宣言する binding が 1 つも無い間は default-allow となり、global VRF に書き込みます。RT は方向を問わず数えるため、その family を export するだけの binding でもこの既定は終わります。MUP のセッション (T1ST の downlink と T2ST の gate) は、import RT が一致した 1 つの VRF (複数一致すれば VRF 名が最小のもの) に書き込みます。詳細は [srv6_bgp.md](srv6_bgp.md) を参照してください。

`vrf_name` を省略した要求は、どの操作でも global VRF を扱います。一覧 (`Headendv4List`、`vinbero headend-v4 list`) と Flush (`vinbero headend-v4 flush --yes`) も global VRF だけが対象です。全 VRF を扱うには `all_vrfs` (`--all-vrfs`) を指定しますが、`vrf_name` と同時には指定できません。一覧の各 entry は VRF を持ち、応答の `vrf_name` は global VRF では空、`vrf_id` は VRF の ID です。Create は `vrf_id` の省略、または `vrf_name` が指す VRF と同じ ID を受け付けるため、一覧の entry をそのまま送り返せます。異なる ID は拒否します。

Flush は、指定した VRF (または全 VRF) の RPC entry と owner の無い entry を削除します。entry が消えて RPC の owner 記録だけが残ったものも合わせて削除しますが、plugin や BGP の entry は消しません。

control plane plugin が存在しない VRF を宣言すると、その集合は拒否されます。ただし、input policy を持つ plugin (composition が該当) と公開前に宣言した集合は、host が保持して次の event で再試行します。それ以外の plugin の集合は保持しないため、plugin は VRF が作成されてから宣言し直します。

data plane は、front door が入口の AC から決めた `vrf_id` で headend の表を引きます。tenant VRF のパケットはその VRF の entry だけに一致し、一致しなければ global VRF を引き直さずに `XDP_PASS` で kernel へ渡します。AC の無い入口のパケットは global VRF の entry を引きます。

### connected prefix と自分のアドレス

VRF に直結する subnet やノード自身のアドレスは local prefix として扱います。これらを含む default route や集約経路が headend にあっても、XDP は local prefix 宛てのパケットを `XDP_PASS` で kernel に渡します。たとえば symmetric IRB の gateway は自分宛ての ping に応答できます。さらに、同じ PE の別の bridge domain 宛てのパケットもそちらの SVI から転送できます。

XDP が local prefix の map を引くのは、一致した headend entry に `HEADEND_FLAG_COVERS_LOCAL` が立っているときだけです。このとき、同じ VRF で宛先に一致する最長の headend prefix と最長の local prefix を比べ、長い方を優先します。そのため直結 subnet 内に remote host の EVPN RT2 host route があれば、引き続き remote PE に送ります。同じ長さなら、operator や plugin の entry と MUP の gate が最優先です。次に local prefix、最後に BGP で取り込んだ経路を使います。ノード自身のアドレス宛てのパケットを encap するには、そのアドレスに完全に一致する entry を operator が設定してください。

BGP は VPN 経路、EVPN の RT5 と RT2 の host route、MUP T1ST の downlink を取り込む際に `HEADEND_FLAG_YIELDS_LOCAL` を立てます。このため、別の PE が同じ anycast アドレスを広告しても、手元の gateway が応答できます。この flag を持たない旧版から引き継いだ entry は、BGP が書き直すまで同じ長さの local prefix より優先されます。

vinberod は headend entry を書くたびに VRF ごとの索引を引き、その経路と同じかその経路に含まれる local prefix があれば `HEADEND_FLAG_COVERS_LOCAL` を立てます。local prefix を map に追加する前にも、それを覆う全 headend entry (再起動時の引き継ぎ分も含む) にこの flag を立てます。

- 調べる範囲は `/0` から local prefix 自身まで、長さごとに 1 件です。経路に含まれる最後の local prefix が消えても経路を書き直すまで flag は残りますが、その間は XDP が余分に 1 回 map を引くだけで転送先は変わりません。
- 満杯の LPM trie の entry の書き換えを拒む kernel ([getting_started.md](getting_started.md#前提条件) を参照) では、満杯の headend map はこの flag の書き込みも拒みます。そのとき覆う entry はそのまま残って転送を続け、local prefix は追加しません。vinberod は 5 秒ごとに書き直しを試み、警告 (`local prefix not written; retrying`) を一度だけ出力します。headend map に空きができるまで、local prefix への packet は覆う entry に従います。

vinberod は global VRF から main table と local table を読みます。device を持つ VRF からは、その device の table を読みます。複数の VRF が同じ table を使う場合は、VRF ごとに local prefix を登録します。対象は、type が local・broadcast・anycast の経路と、kernel が生成した直結経路 (出力先 device が 1 つで gateway なし) です。IPv6 の link-local と multicast は XDP がもともと kernel へ渡すため除きます。一方、IPv4 の link-local アドレスは map に含めます。CE への static route など、ほかの kernel の経路については従来どおり headend を先に引きます。

vinberod は VRF と prefix を key にして、local prefix を `local_prefix_v4_map` と `local_prefix_v6_map` に書き込みます。容量は既定で各 16,384 件であり、[`settings.entries.local_prefix.capacity`](configuration.md#settingsentriescapacity) で変更できます。メモリは entry を追加するたびに確保します。通常、IPv4 アドレスを 1 つ設定すると subnet、アドレス自身、directed broadcast の 3 件が加わります。map が満杯になると、最初に入らなかった prefix を 1 回だけ警告に記録し、空きができるたびに待っている prefix を書き込みます。それまでは map に入った entry だけで判定します。件数は `vinbero_bpf_map_entries{map}` で確認できます。local prefix は headend の容量を使わず、一覧と Flush の RPC の対象にも、VRF の削除を妨げる条件にもなりません。

vinberod は起動時に VRF を復元した後、pin しないこれら 2 つの map を埋めます。この処理は program の attach 前 (graceful restart では device の引き継ぎ前) に完了します。起動時に table の一覧を取得できなければ、attach する前に起動を中止します。経路と link の変更は netlink で追い、VRF を作るとその table を読み、削除するとその VRF の local prefix も消します。device の down や削除時には Linux が通知なしで IPv4 経路を消すことがあります。そのため vinberod は device と table の組ごとに索引を持ち、該当 device の経路だけを確認します。

### tenant の到達範囲

tenant VRF の AC から入ったパケットが届くのは、次の 2 つだけです。

- その VRF の headend entry が指す SID です。entry は operator と plugin がその VRF に書いたものと、その VRF が import RT で取り込んだ BGP の経路です。
- headend に一致しないか、上の判定で local prefix が優先された場合は、kernel のその VRF の table にある宛先 (同じノードの、その VRF の port の先) です。kernel はパケットを入口の table で引きますが、それがその VRF の table になるのは入口が VRF device に enslave されている場合だけです。詳細は [local SID と AC](#local-sid-と-ac) を参照してください。

global VRF や別の VRF の headend entry には届きません。同様に、このノードの local SID ([local SID と AC](#local-sid-と-ac) を参照) や main table の経路にも届きません。main table に進まないのは、管理 VRF の table が unreachable default で終わり、入口が enslave されている場合です。そうでない構成は [local SID と AC](#local-sid-と-ac) の一覧にまとめています。kernel が `BPF_FIB_LOOKUP_TBID` を受け付けない場合や `internal.bpf.fib_lookup_tbid: "off"` の場合も、table は unreachable default で終わりません。詳細は [encap の外側の経路](#encap-の外側の経路) を参照してください。

表は VRF ごとに分かれるため、tenant 同士で同じ prefix や同じアドレスを使えます。BGP で受けた経路をどの VRF に入れるかは RT だけで決まり、RD は経路を区別するためだけに使います。このノードが広告する経路は VRF ごとにその VRF の RD で出るため、同じ prefix を広告する VRF には別の RD を付けてください。

### access circuit の無い binding

BGP binding は経路を VRF に取り込みます。受信したパケットを入口で直接その VRF に分類するには、access circuit (AC) を設定します。port を Linux の VRF device の member にしても AC は作られません。

vinberod は起動時に、L3VPN か MUP の import RT があり、AC がない VRF ごとに警告を 1 行出力します。入口で直接その VRF に分類する AC がないことを知らせる警告であり、起動は続きます。EVPN だけの binding は対象外です。RPC で追加した binding は次の起動時に確認するため、それまでに AC を確認するには `vinbero vrf show` を使います。

```text
VRF BGP binding has no access circuits; imported L3 routes are installed in this VRF, but no ingress is classified to it; configure vrf ac-add or vrfs.entries[].acs
  vrf=tenant-a vrf_id=7 families=[vpnv4]
```

入口で直接その VRF に分類するには、`vinbero vrf ac-add --vrf X --interface I` か `vrfs.entries[].acs` で tenant の port を AC にします。symmetric IRB の場合、L3 VRF に AC がなくても、bridge domain の gateway MAC 宛てのフレームはその L3 VRF の経路を使えます。

### 起動時の BGP の entry の削除

vinberod は data plane の attach 前に、前回の起動で自ノードの BGP applier が書いた entry を全 VRF から削除します。対象は次のとおりです。

- headend の entry (VPN の trigger と MUP の downlink) と MUP uplink の F-TEID entry です。
- EVPN の状態として、applier の owner (`OwnerBGPEVPN`) を持つ FDB entry と bridge domain の peer、Ethernet Segment の peer 番号範囲 (applier のみが使用します) の peer とそこを指す FDB entry、および segment の ECMP group です。FDB entry を先に、peer を後に消し、group は両方が消えてから消します。

operator、plugin、MUP gate の entry は owner で見分けて残します。なお、uplink の無い gate は何も転送しません。消せない entry があれば起動を止めます。pin した map では entry が再起動を越えて残ります。停止中に binding が変わると、import 対象外の経路が残って別 tenant の PE へ encap される恐れがあるため、起動時に削除します。経路は BGP から受信し直して書き直すため、`pin_maps` を有効にした再起動でも BGP 由来の転送はいったん止まります。graceful restart 時の例外は後述します。

`bgp.global.local_asn` を変えて起動した場合は、前回の ASN の applier が書いた entry も同様に削除します。対象は headend entry・MUP uplink・VPN の ECMP group と、EVPN の FDB・peer・segment の ECMP group です。どの ASN の applier のものかは owner に入った ASN で見分けます。applier は自分の ASN の entry しか書き換えも削除もしません。残すと同じ prefix や MAC の経路を受け直しても owner 不一致で書き込みに失敗し、取り消されても消えずに前回の entry で転送し続けてしまいます。消した ASN ごとに次の 1 行を log に出力します。

```text
removed the entries an earlier run's BGP applier wrote under another ASN; BGP installs them again as routes arrive
  earlier_asn=65000 local_asn=65001 entries=12
```

`--bgp-enabled` を付けずに起動した場合も、前回の applier が書いた entry と VPN の ECMP group を ASN に関係なく同様に削除します。残すと、取り消しを受け取る session が無いまま前回の PE へ encap し続け、operator の `headend-v4 delete` や `flush` でも消せません。BGP を有効にした起動と同じく、学習した remote の MAC のうち、もう無い peer を指すものも毎回消します。前回の起動が applier の peer を消したところで失敗していると、それを示す owner がもう残っていないためです。消した ASN ごとに次の 1 行を log に出力します。

```text
removed the entries an earlier run's BGP applier wrote: BGP is disabled, so nothing would update or withdraw them
  earlier_asn=65000 entries=12
```

`--bgp-enabled` の起動で `settings.graceful_restart.enabled` が有効なときは、同じ ASN の entry を消さずに残します。残るのは VPN の trigger と ECMP group、MUP の downlink と uplink です。EVPN の FDB entry、bridge domain の peer、segment の ECMP group も残します。いずれも経路を受け直すまでそのまま転送を続け、受け直さなかった分は全 neighbor の End-of-RIB の後、または `restart_time_sec` の後に削除します。停止中に binding が変わった場合も、そこまでは前の binding のまま転送します。詳細は [srv6_bgp.md](srv6_bgp.md#graceful-restart) を参照してください。一方、前回の ASN の entry は後で消す主体が無いため、graceful restart でも起動時に削除します。以前の版が flood 用 peer の範囲に書いた Ethernet Segment の peer も、そこを指す FDB entry とともに起動時に削除します。詳細は [persistence.md](persistence.md#graceful-restart-での-evpn-の-entry) を参照してください。

### plugin slot が空のときの経路

[設定](configuration.md#settingsempty_plugin_slots) が `auto`（既定）の場合、入口の SID と global VRF の L3 headend は受信ポートの FIB を調べます。VLAN device、bridge、macvlan に設定した VRF はそこから見えません。たとえば bridge の VRF で Linux が持つ SID 宛てでも、下のポートから main table の転送経路が見えると drop します。tenant VRF の L3 headend は IRB を除いてそのまま Linux に渡します。

`drop` なら必ず破棄し、`linux` なら後続の headend 判定をせず必ず Linux に渡すため、どちらも受信ポートの経路には左右されません。Linux は受信 device と ip rule で table を選びます。開いた VRF table に経路がなければ main table に進むことがあります。unreachable のデフォルト経路で閉じればそこで止まりますが、より具体的な経路があればトンネルを通さずに転送できます。

## kernel device facet

End.DT4/DT6/DT46 は decap 後に `bpf_fib_lookup(ifindex=VRF device)` で per-VRF FIB を引くため、Linux VRF device が必要です。この device の lifecycle を VRF オブジェクトが管理します。

作成と adopt の基本仕様は次のとおりです。

- 作成は `VrfService/VrfCreate` (CLI は `vinbero vrf create --name X --table-id N [--members ...] [--enable-l3mdev-rule[=false]] [--no-unreachable-default]`) で行います。netlink 操作と JSON state への永続化は `pkg/netresource` が機構レイヤとして担い、`vrf.Manager` は `DeviceOps` interface 経由で駆動します。これは ingress facet に対する `Programmer` / `bpf.MapOperations` と同じ分離です。
- 同名 device が既に存在する場合は adopt します。ただし、名前一致だけで通常の NIC を取り込むことはなく、link が実際に VRF device であり table が一致するときに限ります。adopt では device を up にし、不足している member を enslave し、`enable_l3mdev_rule: true` であれば l3mdev rule を追加します。
- `%` を含む名前は、その呼び出しで device を新規作成する必要がある VRF や bridge では拒否します。kernel が `%d` などを format template として解釈し、要求した名前にならないためです。既に interface が altname として持つ名前は拒否せず、既存 device を adopt できます。そうした名前で保存した記録の device が無くなった場合、作成も起動時の reconcile も device を作り直しません。修復するには、同じ種類の device (VRF なら記録と同じ table のもの) にその名前を altname として付け直してください。その VRF や bridge をやめる場合は config から外し、IRB ごとに `vinbero vrf irb-detach` を実行したうえで `vinbero vrf delete` か `vinbero vrf bridge-detach` を実行します。reconcile が拒否して vinberod が起動しない場合は、state file からその記録とそれを指す IRB の記録を一緒に削除してください。VRF の記録だけを削除すると、次の起動が IRB の L3 VRF 解決で止まります。

`vrf-bgp` binding がある VRF で `VrfCreate` を実行した場合の動作は次のとおりです。

- `VrfCreate` はその binding を auto-advertise に渡し直します。auto-advertise は binding と device の ifindex を広告中のものと比べ、同じであれば何もしません。
- adopt した device の ifindex が VRF の記録と異なる場合 (Vinbero の外で device が作り直された場合など) は、新しい ifindex を記録し、auto-advertise が広告する End.DT4/DT6/DT46 の SID を新しい ifindex で作り直して VRF の経路を 1 回送り直します。これは `vrf-bgp bind` を繰り返したときと同じ動作です。
- その VRF を L3 VRF とする IRB facet は、`vrf irb-attach` を繰り返したときと同じように新しい device で設定し直します。具体的には、bridge の再 enslave、data plane の IRB gateway への新しい ifindex 書き込み、End.DT4/DT6/DT46 の SID の再作成を行います。これに失敗した場合は create が VRF とともにエラーを返すため、`vrf irb-attach` をやり直してください。
- `sid create` で作った SID と plugin の decap grant は書き換えません。古い ifindex に残っている SID と grant をそれぞれ 1 つ挙げて vinberod が warning を出力するため、作り直してください。
- 別の ifindex で device を adopt した後に auto-advertise が binding を受け付けない場合や、受け付けなかった結果として VRF を別の ifindex で広告したままか広告しなくなった場合は、create は VRF とともにエラーを返します。create か `vrf-bgp bind` をやり直してください。それ以外の場合 (起動時や前回の create から既に受け付けていなかった場合、またはこの device で広告を継続している場合) は、warning を出力して create を成功させます。

kernel が予約する table 253 (default)、254 (main)、255 (local) は VRF に使えません。`--no-unreachable-default` を付けても、既存 device の adopt でも、`VrfCreate` はエラーを返し、config の `table_id` に指定されていれば起動を止めます。これらの table は host 全体の lookup が既定の ip rule で引きます。特に local table に unreachable default を足すと、host が自分のアドレス以外のどこへも届かなくなります。

以前の版が作った記録が state に残っており、その table が 253 から 255 の場合、起動時の reconcile は device も経路も足さずに起動を止めます。その前に記録にある Vinbero 追加分の unreachable default をその table から外し、結果を state に保存します。これにより host の lookup が止まるのを防ぎます。なお、device と enslave は変えません。修復手順は次のとおりです。

- `ip route show table <table> type unreachable` と `ip -6 route show table <table> type unreachable` で metric 4278198272 の default が残っていないか確認します。外すのに失敗した経路や、足した経路を state に記録しない古い版が足した経路が残っており、operator が自分で足したものでなければ `ip route del unreachable default table <table> metric 4278198272` (IPv6 は `ip -6 route del`) で削除します。
- `ip -d link show <name>` でその table の VRF device であることを確認し、`ip link show master <name>` で現在の member を控えてから `ip link del <name>` で device を削除します。
- state の `vrfs` の該当 entry の `table_id` を別の table に変更します。控えた member が `members` に無ければ追加し、ほかの entry の `members` や `runtime_members`、あるいは config の `vrfs.entries[]` の別 device の `members` や `bridge.members` (この entry の `bridge.members` も含みます) にある場合はそちらから削除します。device を消した後の port は master を持たないため、起動時の帰属決定規則 ([persistence.md](persistence.md) を参照) では別の記録に取られる可能性があります。entry に `unreachable_default_added` が残っていれば、新しい table の経路を Vinbero のものと誤認しないよう削除します。config の `vrfs.entries[]` が同じ VRF の `table_id` を宣言していれば同じ値に変更し、VRF が不要であれば state と config の両方から entry を削除します。
- 起動すると、reconcile が新しい table に device を作り直して member を enslave し、state の `vrf_id` も引き継ぎます。`settings.pin_maps.enabled: true` でその VRF を指す SID (End.DT4 など) が残っていれば、古い ifindex を指しているため作り直してください。

unreachable default 経路の管理規則は次のとおりです。

- 作成と adopt では、table に IPv4 と IPv6 の `unreachable default` (metric 4278198272、protocol `boot`) を追加します。metric が大きいため table の他の経路が常に優先され、一致する経路が無い場合に kernel の lookup が l3mdev rule を抜けて main table へ進むのを防ぎます。なお、XDP が VRF device で引く lookup はこの経路の有無にかかわらず VRF の table しか引きません。詳細は [ip rule と FIB lookup のコスト](#ip-rule-と-fib-lookup-のコスト) を参照してください。member を enslave する前に追加するため、member のパケットが main table に漏れる時間はありません。
- table に operator の default route や同じ metric の経路が既にあれば置き換えず残します。static の default route は `redistribute: [static]` で広報します。詳細は [srv6_bgp.md](srv6_bgp.md#広報と取り消し) を参照してください。protocol が `boot` のため、route watcher (`redistribute` の `static` / `connected`) はこの unreachable default を広告しません。IPv6 の無い host (`ipv6.disable=1`) では IPv4 の経路だけを足して 1 行 log に出力します。kernel の `bpf_fib_lookup` が `BPF_FIB_LOOKUP_TBID` を受け付けない場合や `internal.bpf.fib_lookup_tbid: "off"` の場合は、どの table にも追加しません。詳細は [encap の外側の経路](#encap-の外側の経路) を参照してください。
- vinberod は動作中、自分が足した経路が table に残っているかを 10 秒ごとに確認し (`ip route flush table N` などで消えていれば) 足し直して warning を出力します。そのため手動で消しても table は開きません。開けたままにするには `--no-unreachable-default` を指定します。Vinbero が足していない経路、opt-out した VRF、L2 headend circuit のために開けたままにした table、および `BPF_FIB_LOOKUP_TBID` の無い kernel では足し直さず、同じ metric に別の経路が入っていればそのままにします。1 回の確認は family ごとに経路の要求を 1 つ出すだけで、table 全体は読みません。
- kernel の seg6 encap route を VRF table に置いて外側の SID を main table で引かせる構成や、tenant の通信を main table で折り返す構成では、`--no-unreachable-default` (config では `no_unreachable_default: true`) を指定します。この VRF の table に一致しない kernel の lookup は main table へ進みますが、XDP の decap と End.T / uT のパケットは main table へ進まず table に一致しなければ drop されます。
- この設定は VRF ごとに state に記録し、`VrfCreate` と `VrfShow` は効いている値を返します。既存 VRF の設定を `VrfCreate` で変更することはできず、異なる値の要求はエラーになります。config の `vrfs.entries[].no_unreachable_default` は次の起動の reconcile で経路を追加する前に state へ反映されますが、対象は config がその VRF に与える table の記録だけです。config が別の table を宣言していれば警告を出して起動を止めます。table を変更するには、まず config の `table_id` を元の値に戻して起動し、その VRF への参照をすべて外して `vinbero vrf delete --name X` で削除してから、新しい `table_id` に変えて再起動してください。kernel の device だけを削除しても記録が残るため、次の起動で元の table に再作成されます。設定項目ができる前の記録は未決定として扱い、config の宣言があればその値、なければ既定 (経路を追加する) に決めて記録します。opt-out に変えた VRF からは、Vinbero が足した経路を削除します。
- Vinbero は自分で足した経路を family ごとに state に記録し、追加前に保留 (`unreachable_default_pending`) として保存します。これにより、VRF の record 保存前に vinberod が終了しても所有権を失いません。保留にするのは table にまだ無い経路だけであり、既存の同じ metric の経路を誤って Vinbero のものにしないよう事前にその family の table を確認します。起動時は全 VRF の保留を 1 回で保存し、完了時にもう 1 回保存するため、VRF 数によらず state file の書き込み回数は一定です。record 保存前に終了した場合は、次の起動で同じ table の追跡中 VRF (opt-out していないもの) に引き継ぐか、device がある間は保留のまま残し、device が無くなった後の最初の起動で削除します。失敗した作成が外せなかった経路も保留に残り、後の作成で引き取ります。ただし `--no-unreachable-default` 付きの作成では引き取らず、次の起動で外します。途中で失敗した起動も、止まる前に足した経路・外した経路・`no_unreachable_default`・保留だけを保存します。詳細は [persistence.md](persistence.md) を参照してください。削除時に触れるのは Vinbero が足した経路だけであり、IPv6 では kernel が削除時に type を比べないため、事前に table の IPv6 経路を読んで unreachable 経路だけを削除します。
- 削除時は device を消した後に、その VRF が足した経路を外します。device を使わない経路は device 削除と一緒には消えないためです。ただし、同じ table を opt-out していない別の管理 VRF や Vinbero が管理していない VRF device が使っていれば経路を残します。前者では、その VRF の記録へ所有を移します。opt-out した VRF しか残らない table からは外します。Vinbero は名前または altname が同じ table の VRF 記録と一致する device だけを管理対象とみなします。経路を持つ VRF の削除では、device 削除前と経路削除直前の 2 回 VRF device 一覧を取得します。kernel による中断時は再試行します。1 回目に失敗すれば device を残し、2 回目に失敗すれば削除をやり直せるよう経路の所有を記録に残します。opt-out した VRF が経路を持つ VRF と table を共有すると、table に経路が残るため warning を出力します。

member 操作、IPv6 アドレス保護、および state マージの仕様は次のとおりです。

- member の名前は何かを変更する前にすべて解決します。存在しない member があれば port を 1 つも動かさずに失敗します。それ以降で失敗した場合 (kernel が member を拒否した場合など) は、その呼び出しで動かした port を元の master に戻し (元が master なしなら外し)、追加した経路を外し、新規作成した device も削除します。adopt の失敗では device を残し、port と経路だけを戻します。state の保存だけに失敗した場合は、device も port も巻き戻しません。詳細は [persistence.md](persistence.md) を参照してください。
- VRF driver は port を VRF device に enslave または解放する際に port を down / up し、kernel は port の IPv6 アドレスを消去します。IPv4 アドレスは残ります。`keep_addr_on_down` (`net.ipv6.conf.all.keep_addr_on_down` または port 自身の値) が有効でも link-local アドレスや有限の valid lifetime を持つアドレスは消去されます。vinberod は変更の直前 (作成、adopt、起動、失敗時の巻き戻し、VRF device 削除時の記録済み member、bridge を L3 VRF に出し入れする IRB の attach / detach、VRF から bridge への port 移動) に、その port だけの permanent な global IPv6 アドレスを strict checking (Linux 4.20 以降) で読み取り、変更後に失われたものを prefix 長・preferred lifetime・flag (`nodad`、`noprefixroute` 等) とともに付け直します。router advertisement 由来、temporary、link-local、site-local、および有限 valid lifetime のアドレスは付け直しません。operator が手動で付けた `fe80::1` のような link-local アドレスは `keep_addr_on_down` を設定しても消えるため、変更後に付け直す必要があります。付け直しに失敗したときはアドレスを示す warning を出し、呼び出し自体は失敗にしません。
- state への記録はマージです。`members` は記録と要求の union から、別の device や VRF のものになった port (後述) を除いたものになり、`enable_l3mdev_rule` は指定した要求だけが記録を置き換えます。runtime は device を上方収束するだけ (enslave / add のみ) であるため、未指定フィールドで記録が弱まることはありません。device を縮小したいときは、table 変更と同様に delete して作り直してください。
- `VrfCreate` や `VrfBridgeAttach` の member に別の管理 device (VRF または bridge) が持つ port を指定すると、port はその device から移り、同じ書き込みで元の device の記録から外れます。altname で記録されていた場合も同様に外れます。ただし config の `vrfs:` が元の device の member として宣言している port は、次の起動で config が元へ戻します。
- 記録のある VRF に対する `VrfCreate` は、要求の member に加えて記録にある member も enslave します。device が Vinbero の外で消えた後や空で作り直された後に `VrfCreate` をやり直すと、記録の port が戻ります。要求で名指ししなかった記録済みの port も、すでにこの device に属していればそのまま残します。
  master が無い port は、config がこの device の member として宣言しているか、[規則](persistence.md#作成や-attach-のやり直し) に照らして別の VRF に属する AC がなければ、この device に入れます。
  それ以外の port は動かさずに warning を出して記録から外し、応答の `dropped_members` に示します。
  host に無い port は warning を出して記録に残し、戻った後の作成か起動で enslave します。device が消えていても、別の table の VRF device が同じ名前を取っていても、記録と違う table の要求は拒否するため、先に delete してください。応答と `VrfShow` の `members` はこの記録を返します。
- l3mdev rule は本物の `from all lookup [l3mdev-table]` rule (`FRA_L3MDEV` を raw rtnetlink で構築) を prio 1000 に入れます。追加する条件は次の [l3mdev rule](#l3mdev-rule) で説明します。

data plane の lookup キーは kernel FIB の要求どおり ifindex です。1 つの VRF に `vrf_id` と ifindex の両方を持たせることで、operator から単一のオブジェクトとして扱えます。

kernel は VRF の port と VRF device に付けたアドレスの経路をこの table に入れます。BGP binding の `redistribute: [connected]` が広報するのは、そのうち subnet の経路とアドレス自身の local 経路です。VRF device に付けた IPv4 の `/32` や IPv4 の link-local 範囲 (`169.254.0.0/16`) は広報します。一方、IPv4 の broadcast アドレスや IPv6 の anycast・`ff00::/8`・link-local・multicast 範囲 (`fe80::/64` 等) は広報しません。carrier を失った port だけを通る prefix は喪失から 1 秒から 2 秒後の読み直しで取り消し、復帰するまで広報しません。ただし、port 自身のアドレスの local 経路は広報したままにします。詳細は [srv6_bgp.md](srv6_bgp.md#広報と取り消し) を参照してください。

### l3mdev rule

l3mdev rule は、VRF device かそれに enslave された interface での lookup を、その VRF の table へ向けます。kernel はこの rule を netns で最初の VRF device を作ったときにだけ追加し、一度消した rule を戻しません。rule が無いと、XDP が kernel へ渡した tenant の AC のパケットは main table で転送されます。

`enable_l3mdev_rule` を省略すると、vinberod は kernel device のある VRF が有効な AC を持つか、IRB の bridge SVI から `l3_vrf` として参照されている間、l3mdev rule を保ちます。
vinberod は reconcile のたびに family ごとに l3mdev rule を探します。起動時や AC、IRB、policy の変更時などに reconcile を実行します。数えるのは kernel が追加するものと同じ標準形の rule だけです。selector や `not` が付いたもの (vinberod が読み取れない selector を含むものも含む) は、一部のパケットにしか一致しないため対象外とします。どの pref にも無ければ pref 1000 に追加し、追加した事実と理由を info log に出力します。動作中に消された rule も、次の reconcile で再追加します。

rule を置きたくない VRF には `enable_l3mdev_rule: false` を指定します。info log でもこの指定を案内します。vinberod はほかの rule の追加・削除・並べ替えを行わず、自分で追加した rule も VRF の削除時や vinberod の停止時に消したり戻したりしません。起動時は config を読んで設定が決まってから追加します。

- `enable_l3mdev_rule: true` を指定すると、device の作成時と adopt 時にも rule を追加し、AC が無くても reconcile で保ちます。
- `enable_l3mdev_rule: false` を指定すると、この VRF のためには rule を追加せず、有効な AC または IRB の bridge SVI を持つ間に warning を 1 度出力します。ただし rule は netns で family ごとに 1 つのため、ほかの VRF のために追加することはあります。

reconcile は、kernel が l3mdev rule より先に読む rule も調べます。同じ pref で l3mdev rule より先に追加された rule も対象です。tenant のパケットを別の table へ送りうる rule があれば、rule 自体は変更せずに `pref 100 from all lookup main` の形式で warning を 1 度ずつ出力します。次の rule は tenant のパケットを動かさないため warning に出しません。

- table の lookup と `goto` 以外の action を実行する rule (`blackhole` など) です。
- local table を引く rule です。
- `oif` を持つ rule (`not` の付いたものを除きます) です。
- `uidrange` が uid 0 を含まない rule (`not` の付いたものを除きます) です。転送するパケットの lookup は uid 0 で行われます。
- `iif` が AC、VRF device、IRB の bridge SVI のどれにも該当しない rule (`not` の付いたものを除きます) です。
- `iif` に対応する VRF の table が 1 つだけで、その table を引く rule (`not` の付いたものを除きます) です。

l3mdev rule の追加や rule の一覧の取得に失敗しても reconcile は続け、失敗は family ごとに warning を 1 度出力します。

## bridge facet

EVPN / L2VPN の bridge domain も VRF オブジェクトの facet です。1 つの VRF は、End.DT2/DT2M の decap フレームを配送する Linux bridge (FDB miss 時の flood 先) を持ちます。さらに `fdb_map` や `bd_peer_map` をスコープする `bd_id` (1 から 65535) も保持します。

attach と EVPN 経路との対応付けは次のとおりです。

- attach は `VrfService/VrfBridgeAttach` (CLI は `vinbero vrf bridge-attach --vrf X --name brN --bd-id N [--members ...]`) で行います。netlink と JSON state への永続化は device facet と同じく `pkg/netresource` が `BridgeOps` interface 経由で担い、state record には owning VRF 名も記録します。attach では MAC 学習と EVPN RT2 の供給源となる FDBWatcher への登録も行います。
- 一意性は attach 時に強制されます。1 つの VRF が持てる bridge は 1 つであり、1 つの bridge device および 1 つの `bd_id` が属せる VRF も 1 つです。
- bridge facet が bridge domain の唯一の出所です。BGP binding は `bd_id` を持たず、受信した EVPN route (RT2 / RT3) は RT が一致した binding の VRF が持つ facet の bridge domain に install されます。facet を持ち RT を import する VRF が複数あるときは、VRF 名が最小の VRF が経路を取り、その facet の bridge domain を使います。facet の無い VRF の binding は fail-closed とし、RT2 と RT3 を bridge domain に import しません。
- RT5 と RT2 の host route は L3 の経路であり、別の規則で VRF に入ります。詳細は [srv6_bgp.md](srv6_bgp.md#受信した-l3-経路のインストール-rt5--rt2-の-host-route) を参照してください。bridge facet を持ち kernel device も AC も持たない VRF には host route を入れませんが、取り込む RT5 は入れます。その binding も EVPN の RT を持つほかの binding と同じく、これらを global VRF に install する既定動作を終わらせます。
- import 面 (binding と facet) がそろっていない間に届いた route は drop されますが、attach または bind で面が広がると、GoBGP の loc-rib snapshot を受信経路に再適用して救済します。install は冪等のため重複適用は無害です。binding の変更と同じく loc-rib を評価し直す goroutine で非同期に行うため、route は RPC が返った少し後に入り、他の VRF や binding の RPC はその完了を待ちません。loc-rib を読めなかった replay や失敗した書き込みは再試行します。詳細は [srv6_bgp.md](srv6_bgp.md#binding-と-locator-の変更による再評価) を参照してください。`bridge-attach` を `vrf-bgp bind` より先に行う順序が引き続き推奨され、replay はその安全網です。逆に binding の unbind、import RT の削除、bridge の detach で面が狭まったときも loc-rib を評価し直し、bridge domain が決まらなくなった route が install したエントリを撤去します。

adopt、再作成、および実行時の port 増減は次のとおりです。

- adopt のセマンティクスは device facet と同じです。link が実際に bridge であること、state 上の `bd_id` および owner と矛盾しないことを検証し、up と不足 member の enslave で収束します。途中で失敗したときも動かした port を元の master に戻し、その呼び出しで作った bridge を削除します。state file だけを書けなかったときは bridge を残して facet も付け、FDBWatcher 登録と EVPN 有効化を行ったうえで Internal error を返します。attach を繰り返すと保存し直します。
- bridge が Vinbero の外で消えた後や空で作り直された後に attach をやり直すと、記録にある member も device facet と同じ規則で戻します。bridge の ifindex が変わっていれば、FDBWatcher と IRB の SVI neighbour 監視を新しい ifindex に移して古い ifindex を手放し、IRB facet を `vrf irb-attach` を繰り返したときと同様に新しい bridge で設定し直します。再設定の対象は anycast MAC とアドレス、master の L3 VRF、data plane の IRB gateway です。これに失敗したときは attach が Internal error を返すため、`vrf irb-attach` をやり直してください。`runtime_members` の port は、消えている場合も起動時と同じく warning を出して記録から外し、kernel が拒否した port は warning を出して記録に残しつつ attach を成功させます。bridge が消えていても、記録と違う `bd_id` や owner の要求は拒否するため、先に detach してください。
- port の増減は `VrfService/VrfBridgeMemberAdd` / `VrfBridgeMemberRemove` (CLI は `vinbero vrf bridge-member-add|bridge-member-remove --vrf X --interface I`) で 1 つずつ行えます。追加した port は state の `runtime_members` に記録され、再起動時に消えていれば起動を止めずに捨てます。bridge facet の無い VRF での削除は、bridge の detach 後や失敗した ADD の後でも CNI の DEL を完了できるよう成功させます。Vinbero の外で bridge が作り直されて ifindex が変わっている場合、FDB watcher が古い ifindex で絞り込むままになって新しい device の MAC を広告しないため、追加は `ErrBridgeRecreated` (`FailedPrecondition`) で拒否します。この場合は `vinbero vrf bridge-attach` で attach し直してください。詳細は [device_attach.md](device_attach.md#bridge-member-の実行時追加) を参照してください。

IRB と CNI L2 bridge および IPv6 の制約は次のとおりです。

- vinbero CNI の L2 network が使う bridge (ingress に tc filter `vinbero_cni_drop` を持ち node の stack への経路を塞いだ bridge) には IRB を付けられません。`vinbero vrf irb-attach` は bridge に何も変えずに `FailedPrecondition` で拒否し、error で bridge を示します。anycast IPv6 アドレスを持つ IRB は、IPv6 が無効な bridge (`net.ipv6.conf.<bridge>.disable_ipv6=1`) にも付けられず、同じく拒否します。CNI の側も IRB を持つ bridge domain を拒否します。詳細は [cni.md](cni.md) を参照してください。
- 起動時に記録か config の IRB の bridge がこの状態になっていた場合は、bridge を示す error を log に出し、その IRB の MAC・master・アドレスを bridge に付けずに起動を続けます。記録のある IRB は VRF に残り、`VrfShow`・data plane の gateway entry・EVPN 広告にも残るため detach してください。記録の無い config の IRB は attach されません。再起動で bridge が作り直されると filter も消えて IRB が付き、その後の L2 network の ADD が拒否されます。
- bridge の MTU が 1280 未満になると、kernel は IPv6 device と一緒に `disable_ipv6` も消します。起動時は記録と config のどちらの IRB でも、bridge と追加できなかった anycast IPv6 アドレスを示す warning を出し、MAC・master・anycast IPv4 アドレスを設定して起動を続けます。RPC で anycast IPv6 アドレスを指定して attach した場合 (`vinbero vrf irb-attach`) は失敗して変更を巻き戻しますが、記録には IPv6 アドレスを残し、MTU が 1280 以上になった後の attach か起動で追加します。detach は、kernel がその bridge に無いと返す IPv6 アドレスを既に無いものとして扱います。
- IRB は bridge を L3 VRF の SVI にし、anycast MAC の設定、L3 VRF への enslave、anycast アドレスの付与、state への記録を行います。起動時も記録から同じ処理を行います。MAC を設定するたびに kernel が bridge の neighbour (graceful restart で残す permanent な SVI neighbour を含みます。詳細は [persistence.md](persistence.md) を参照) を消去するため、MAC は bridge が別の MAC を持つときか、同じ MAC を設定ではなく port から得ているときだけ設定します。なお、`/sys/class/net` から判別できないときは warning を出して設定しません。
- IRB の attach の途中で失敗した場合や state 書き込みに失敗した場合は、呼ぶ前の bridge に無かったアドレス (前の run や operator が付けた anycast アドレスは残します)、MAC、master を元に戻し、消していた以前の anycast アドレスを付け直します。ただし記録と同じ parameter の attach で書き込みに失敗したときは、disk の記録が既にその IRB を示しているため、付け直した状態を bridge に残して書き込みの error を返します。state の書き込みに失敗した detach は IRB を bridge に戻して記録を残します。元に戻した attach と detach では error で再試行を促します。
- IRB の記録が bridge か L3 VRF を名指ししている間は、次の起動が止まるのを防ぐためその device の削除を拒否し、error で `vinbero vrf irb-detach --vrf X` を案内します。`vrf bridge-detach` は `FailedPrecondition` を返し、`vrf delete` は応答の error で返します。bridge が無くなった IRB の記録 (その名前の device が無いか別種の device になっている場合) を起動時に見つけたときは、warning を出して記録を消し起動を続けます。

detach (`vinbero vrf bridge-detach --vrf X`) の拒否条件と実行手順は次のとおりです。次のいずれかに当てはまる間は detach を拒否します。

- IRB facet が付いている間は拒否します。先に `vinbero vrf irb-detach` で外してください。
- End.DT2/DT2M の SID (EVPN auto-advertise が自分で入れた lifecycle SID は除きます) が bridge を参照している間は拒否します。bridge は名前で消すため、VRF の削除と同じく記録にある ifindex と現在の名前が指す ifindex の両方を調べ、名前の lookup が不存在以外の理由で失敗したときも拒否します。
- 実行時に追加した port (L2 の pod の veth 等) が bridge に残っている間は拒否します。消えた port は数えません。bridge を消すと pod が bridge domain から切れて CNI の記録だけが残るためです。

削除に失敗したときは facet も watcher も無傷であり、detach をやり直せます。成功したときは次の順で処理します。

1. device を削除し、bridge と、kernel が bridge と一緒に消すその上の VLAN や VXLAN などの device を、それらを member に持つすべての VRF device と bridge の記録から外して warning を出力します。残すと次の起動で enslave できずに失敗するためです。Vinbero の外で既に消えていた場合、別種の device が名前を持っている場合、または削除前に host の interface 一覧を取得できなかった場合 (kernel が dump を 5 回続けて中断した場合など) は、bridge を削除したうえで warning を出し、bridge の名前だけを控除します。
2. FDBWatcher を解除し、EVPN auto-advertise を disable します。
3. bridge の port で学習した MAC を `fdb_map` から消します。対象は、bridge 自身、削除直前に bridge の port だった interface、および port である VLAN subinterface の親の上にある、owner の無い dynamic な local エントリです。watcher を外した後は `RTM_DELNEIGH` を受け取らず、`fdb_aging_seconds` による ageing まで消えない (tc モードで `fdb_aging_seconds: 0` なら消えない) ため、同じ `bd_id` で付け直した際に旧 port へ転送したり EVPN が再広告したりするのを防ぎます。L2 circuit など bridge domain のほかの port のエントリや、static・remote・owner 付きのエントリは残します。ただし `fdb_map` は VLAN を区別しないため、port である VLAN subinterface の親の上にある同じ bridge domain の circuit の MAC も消え、次のフレームで再学習します。interface を読めなかった場合や、bridge の ifindex がもう見つからない場合は、bridge domain のすべての port のエントリを消します。この消去に失敗しても detach は完了してエラーで通知します。後から `vinbero fdb flush --yes --keep-static --bd-id N` で消せますが、ほかの dynamic エントリも消えます。
4. facet を削除します。
5. binding が EVPN の import RT を持っていれば、EVPN の loc-rib の評価し直しを非同期に要求します。RPC は撤去の完了を待たず、失敗時は再試行します。詳細は [srv6_bgp.md](srv6_bgp.md#binding-と-locator-の変更による再評価) を参照してください。facet が無くなると、ほかの bridge 付き VRF が import していない受信 route は RT2 の FDB エントリと unicast の `bd_peer`、RT3 の flood の `bd_peer`、aliasing の group と ES peer が撤去され、ほかの VRF が import していればそちらの bridge domain へ移ります。MAC・IP アドレス・L3 service SID を持つ RT2 は、bridge facet の無い VRF と同じくこの VRF に host route を入れます。ただし bridge facet を持ち kernel device も AC も無い VRF には入れません。operator の `fdb flush` や `bd-peer flush` は BGP が書いたエントリを残すため、これらを消せるのはこの撤去だけです。

EVPN auto-advertise が有効な場合、bridge facet と EVPN export RT 付きの binding がそろうと広告が始まります。この時点で RT3 広告と FDB replay (RT2) が実行されます。coordinator は binding の VRF 名から facet を引いて `bd_id` と bridge ifindex を得るため、bd の数値 join はどこにもありません。

EVPN export RT 付きの binding の再 bind と失敗時の挙動は次のとおりです。

- 内容が前と同じでも毎回 exporter に渡します。RD、`default_locator` とその prefix、EVPN の export RT、bridge が前と同じで SID がその locator に割り当てられたままであれば、SID も広告も作り直さず、送れていない RT3 と RT2 (MAC) だけを送り直します。locator を強制削除して同じ名前で別の prefix や layout で登録し直した後は、SID を確保し直して有効にし直します。同じ prefix と layout で登録し直した場合は install 済み SID を取り戻すため、そのまま使い続けます。
- `max_prefixes` (bridge domain ごとの RT2 の上限) だけを変えた場合、上げれば上限で出せなかった MAC を MAC アドレスの小さい順に広告し、下げれば上限を超えた分を大きい順に取り消します。取り消しに失敗した分は、次の bind で取り消し直します。上限で出せなかった MAC は保持しており、広告済み MAC が消えて枠が空いたときも小さい順に広告します。広告前には `fdb_map` の local entry の存在を確認し、他 PE へ移った MAC や消えた MAC は広告せず、広告済みの中から見つかれば取り消します。
- IRB の host の MAC と IP アドレスの RT2 は host の neighbour entry に従い、さらに `fdb_map` にその MAC の remote entry がある間 (host が他 PE へ移った間) は、消えた MAC の RT2 を取り消す定期処理 (`fdb_aging_seconds` が 0 なら 30 秒ごと、そうでなければ `fdb_aging_seconds` ごと) で取り消します。MAC が再び local になれば再広告します。aging や flush で消えた MAC では、neighbour entry が消えるまで host の RT2 が残ります。
- locator 不在で有効にできなかった binding は、locator 登録後に同じ内容で bind すると広告を始めます。FDB replay は exporter が有効にし直したときだけ実行されます。同じ定期処理は、失敗した RT3 や他 producer のキー衝突で拒否された RT3 も送り直します。拒否中の warning は 1 度だけです。
- bridge facet のある VRF の bind は、exporter が EVPN auto-advertise を有効にできない場合 (RD や `default_locator` の欠如、locator 未登録、SID 確保失敗、SID 確保中の locator 削除など) に失敗します。binding は前の状態のままで、RT2 と RT3 も前の binding のまま継続します。新規 binding の場合は何も bind しません。RD・`default_locator`・locator の有無はほかの経路の広告に触れる前に確認します。新しい SID を作り直す再 bind では、前の SID を消す前に新しい SID を確保するため、その間だけ locator の function を 2 つ余分に使います。RD や export RT だけの変更では同じ SID を使い続けます。facet の無い VRF の bind ではこの確認を行わず、`bridge-attach` 時や起動時の復元で有効にできなければ warning を出して処理を続けます。

## lifecycle

### 作成

facet ごとに入口が違っても、name が同じなら同じ VRF に集まります。`ac-add`、`vrf create`、`bridge-attach`、`vrf-bgp bind` はどの順でも実行できます。

`irb-attach` の前に、`--vrf` で指定する VRF に bridge を attach し、`--l3-vrf` で指定する VRF の kernel device を作成します。`--l3-vrf` を省くと `--vrf` と同じ VRF を使います。
anycast MAC と、prefix 長を付けたアドレスを少なくとも 1 つ (`--anycast-ipv4`、`--anycast-ipv6`、または両方) 指定します。
たとえば `evi-100` に bridge があり、`blue` に device がある場合は `vinbero vrf irb-attach --vrf evi-100 --l3-vrf blue --anycast-mac 02:00:00:00:00:01 --anycast-ipv4 10.10.0.1/24` を実行します。

### 削除

`VrfService/VrfDelete` (CLI は `vinbero vrf delete --name X`) は VRF オブジェクト全体を削除します。refuse-to-guess の方針により、参照が 1 つでも残っている間は拒否します。

1. ingress AC が残っている場合は拒否します。先に `vrf ac-remove` で外してください。
2. `vrf-bgp` binding が存在する場合は拒否します。先に `vrf-bgp unbind` で外してください。なお、vpnv4 または vpnv6 の RT を持つ最後の binding を外すと、その family は default-allow に戻って受信済みの経路がすべて入ります。詳細は [srv6_bgp.md](srv6_bgp.md#binding-と-locator-の変更による再評価) を参照してください。
3. この VRF が IRB facet を持つ場合や、別の VRF がこの VRF を `l3_vrf` として参照している場合は、該当する各 IRB facet を `vrf irb-detach` で外してください。
4. bridge facet は `vrf bridge-detach` で外してください。
5. その `vrf_id` の headend entry がある場合は拒否します。`vrf_id` は二度と使わないため、残すと名前で消せない entry になるためです。拒否の理由には owner ごとの件数と削除操作が表示されます。BGP の entry は binding を外すと loc-rib の再評価で非同期に消えるため、unbind 直後は拒否されることがありますが、消えてからやり直してください。
   - operator の entry は `vinbero headend-v4 delete --vrf X` または `headend-v4 flush --yes --vrf X` (v6 も同様) で削除します。
   - owner の無い entry は `headend-v4 flush --yes --vrf X` で削除します。
   - control plane plugin の entry は plugin が宣言から外すか、`vinbero plugin cplane unregister --name P` で登録を外します。
   - BGP の entry はその経路を取り込む `vrf-bgp` binding を外します。
   - entry が消えて owner の記録だけ残ったものは、operator と plugin の分を数えます。これらは上の flush や plugin の宣言更新で消えます。それ以外の owner の記録はどの API も表示も削除もしないため数えず、VRF と一緒に消します。

   検査は、headend entry を書く RPC や plugin が VRF 名を解決してから書き終えるまでの間を避けて行います。検査を通った時点から名前解決はその VRF を拒否するため、書きかけの entry を見落とすことはありません。書き手が待つのは検査の間だけで、device の teardown や state の保存の間は待ちません。
6. End.T / End.DT4 / End.DT6 / End.DT46 / uT / End.T(REP) の SID または plugin の decap-VRF grant が device ifindex を参照している場合は、先に `sid delete` で SID を削除するか、grant を取り消してください。参照チェック中に aux が読めない場合も fail-closed で拒否します。調べるのは VRF の記録にある ifindex と現在の名前が指す ifindex の両方です。Vinbero の外で device が作り直されると、次の `vrf create` か再起動まで両者は食い違います。名前の lookup が不存在以外の理由で失敗したときも拒否します。
7. すべて clear であれば device を teardown し (その VRF が足した unreachable default も外します。詳細は [kernel device facet](#kernel-device-facet) を参照)、identity を削除します。ID は他の VRF には使いません。device 削除が失敗した場合は identity に触れず、再試行できます。

`global` と、Vinbero 管理外の raw な kernel device (先に `vrf create` で adopt すれば管理下に入ります) は削除できません。

## 永続化と boot

VRF に関する状態は `settings.state_path` の JSON state に永続化され、再起動を越えて維持されます。永続化の対象は次のとおりです。

- kernel device facet、`vrf_id` の割り当て、実行時に追加した AC です。
- `vinbero vrf policy` の ingress policy、および API で作った BGP binding と locator です。

ID は `ingress_vrf_map` への書き込み前に state へ保存します。さらに XDP と TC の attach 前に `ingress_vrf_map` と policy を書き終えるため、attach 済み interface のパケットが未分類で流れる時間はありません。state の保存先が書けない場合などは warning を出して起動を続けます。ただし保存が成功するまでは、次の再起動で各 VRF が同じ ID を受け取る保証はありません。

起動時の処理順序は次のとおりです。

1. state に保存した Ethernet Segment を `esi_map` に戻します。Ethernet Segment は interface を持たないため照合は行いません。ESI を持つ回線の最初のフレームから split horizon と DF 判定が効くように、次の回線より前かつ attach より前に完了させます。詳細は [persistence.md](persistence.md#ethernet-segment) を参照してください。
2. state に保存した L2 headend の回線を `headend_l2_map` と ESI の表に戻します。保存した ifindex の interface が同じ名前と hardware address を持つものだけを戻し、削除中の印が付いたものと照合できないものは記録と entry を削除します。詳細は [persistence.md](persistence.md#l2-headend-の回線) を参照してください。次の reconcile が table を閉じるかを決める前に完了させます。
3. `netresource.Reconcile` が state の device と bridge を kernel と突き合わせ、消えていれば再作成し、存在するものは Create と同じ検証と収束で adopt します。その前に各 entry の unreachable default の設定を config の値で決め (config に無い entry は記録の値、未決定なら既定)、opt-out になった entry が足した経路を外したうえで、opt-out していない entry の table に経路を追加します。L2 headend の circuit が port にある table は、[encap の外側の経路](#encap-の外側の経路) の確認と同じ基準で開けたままにします。実体化できない entry があれば stale な ifindex を FDB watcher や EVPN、SID 参照ガードに渡さないよう fail-closed で起動を拒否し、エラーに修復手順を出力します。起動を止める前に state を保存するため、それより前の entry に足した経路は Vinbero のものとして記録に残ります。
4. device への attach に先立ち、記録済みの XDP plugin を slot に戻します。`Manager.Restore` が保存された `vrf_id`、次に割り当てる ID、および実行時の AC を戻します。これより前に ID を割り当てる処理はありません。同じ ID を持つ 2 つの VRF や `next_vrf_id` 以上の ID のように矛盾した state は推測で直さずに起動を拒否します。続けて、pin された map のうち `vrf_id` を key に持つもの (headend と MUP uplink、それぞれの owner map) にある最大の `vrf_id` より上から割り当てるようにし、state file を失った場合でも状態が残っている ID を新しい VRF に渡さないようにします。
5. `--bgp-enabled` のとき、config の `bgp.vrf_bindings` の VRF に ID を割り当てます。続けて BGP の有無にかかわらず、state に保存した API 作成 binding の VRF を確認します。保存した ID があるため、通常は何も割り当てません。
6. `seedVrfDevices`、`seedVrfBridges`、`seedVrfIRBs` が state を VRF オブジェクトに mirror し、再起動後も facet 付きの一級 VRF として見えるようにします。facet 化以前の bridge record は owning VRF を持たないため、bridge 名を仮の VRF 名として seed します。state file の `vrf` フィールドを書いて再起動すれば本来の VRF に移せ、仮の VRF は手順 8 の規則で消えます。
7. `loadVRFs` が config の `vrfs:` (冪等な device / bridge adopt、AC、policy) を適用します。config が `vrfs.default_deny` も `vrfs.deny_action` も書いていなければ、続けて state に保存した ingress policy (`vinbero vrf policy` で決めたもの) を戻します。手順 9 で data plane に書く前のため、attach 後の最初のパケットから効きます。詳細は [persistence.md](persistence.md#vrf-の-ingress-policy) を参照してください。
8. `Manager.FinishRestore` が、起動時の読み込みで作られた VRF (`config` 付き) のうち、config がもう宣言しておらず AC・device・bridge・IRB facet・保存した binding のいずれも持たず、`l3_vrf` としても参照されていないものを外します。その ID は再利用せず、API で作った VRF は `vinbero vrf delete` まで残ります。続けて、どの VRF も持たない `vrf_id` の headend entry と owner 記録を owner に関係なく削除し、ID ごとに件数を log に出力します。BGP の applier と control plane plugin の restore はこの後に動作します。
9. state を保存し、`ingress_vrf_map` と policy を書き込みます。この reconcile で interface の消えた `remove_with_interface` の AC を外し、もう一度保存します。続けて、前回の BGP applier が書いた entry を削除します。`--bgp-enabled` を付けない起動でも同様に削除します。詳細は [起動時の BGP の entry の削除](#起動時の-bgp-の-entry-の削除) を参照してください。
10. `internal.devices` と、state に記録された実行時 attach の device に XDP / TC を attach します。
11. state に保存した API の binding を戻します。config が bind する VRF はここでは飛ばします。詳細は [persistence.md](persistence.md#vrf-の-bgp-binding) を参照してください。BGP の applier、exporter、control plane plugin はこの後に作成され、session もこの後に起動します。
12. state の bridge とすべての bridge facet を FDB watcher に登録してから watcher を起動し、起動時に 1 回だけ届く既存の FDB dump を登録済み bridge で処理します。起動後に登録した bridge は、登録時点で既存の FDB を `fdb_map` に入れます。VRF オブジェクトの復元前に登録しようとすると起動を失敗させるため、順序の誤りで監視から漏れることはありません。
13. locator を登録します。順序は cplane plugin の SID 予約の復元、`--bgp-enabled` 時の config の `bgp.locators`、state に保存した API 登録 locator (BGP の有無にかかわらず) です。予約の後なので plugin の function は使用中のまま戻り、config と名前または prefix が重なる保存 locator は config に負けます。`--bgp-enabled` 時は locator を登録した後で `bgp.vrf_bindings` を適用します。BGP の applier・exporter・session、control plane plugin の restore、auto-advertise の有効化、RPC server はこの後なので、binding の `default_locator` と `bgp.global.source_locator` は最初から解決できます。詳細は [persistence.md](persistence.md#locator) を参照してください。
14. `--bgp-enabled` のとき、session 起動の後に state から戻した Ethernet Segment の DF を選び直し、EVPN auto-advertise が有効であれば RD を持つものの RT4 を広告します。

手順 5 から 7 の順は、ID を保存していなかった頃の割り当て順と同じです。`vrf_objects` の無い state で初めて起動しても、各 VRF は前回の起動と同じ ID を受け取ります。

起動時の VRF 作成が終わった後は、変更のたびに state を保存します。書き込みに失敗した場合の挙動は RPC ごとに異なります。

- 一般の RPC では、変更をメモリと data plane に反映したままエラーを返し、その旨をエラーメッセージに記載します。`VrfCreate` と `VrfDelete` は、その VRF を `created` や `deleted_names` に入れたうえで `errors` にも入れます。同じ RPC を繰り返すと保存し直し、ほかの RPC の保存が成功したときも全量が書き出されます。削除済みで保存できていない VRF への `VrfDelete` の再実行は、unknown VRF ではなく保存のやり直しになります。
- binding の RPC は、書き込みに失敗すると binding を変えずにエラーを返します。詳細は [persistence.md](persistence.md#vrf-の-bgp-binding) を参照してください。bind が VRF を新しく作るときはその VRF の ID を binding より先に保存しますが、config が bind している VRF の binding は保存しないため、state の書き込みに失敗しても warning に留め、割り当てた ID は次に成功した保存で書きます。
- `VrfSetPolicy` も、書き込みに失敗するとメモリと data plane を前の policy に戻してエラーを返します。config が policy を書いているときは保存しません。詳細は [persistence.md](persistence.md#vrf-の-ingress-policy) を参照してください。
- 起動時の保存も warning に留めるため、state の置き場所が書けない環境でも起動できます。

config は加算的です。`vrfs.entries[]` から entry を消しても device は消えず、削除は明示的な `vinbero vrf delete` だけです。ただし device・bridge・AC のいずれも持たない VRF は、config から消すと手順 8 により次の起動で戻りません。

## 操作サーフェス

RPC は `VrfService` に集約されています。

| 操作 | RPC | CLI |
|------|-----|-----|
| kernel device 作成 (adopt 込み) | `VrfCreate` | `vinbero vrf create --name X --table-id N` |
| VRF 全体の削除 | `VrfDelete` | `vinbero vrf delete --name X` |
| bridge attach (adopt 込み) | `VrfBridgeAttach` | `vinbero vrf bridge-attach --vrf X --name brN --bd-id N` |
| bridge detach | `VrfBridgeDetach` | `vinbero vrf bridge-detach --vrf X` |
| IRB gateway の attach | `VrfIrbAttach` | `vinbero vrf irb-attach --vrf evi-100 --l3-vrf blue --anycast-mac 02:00:00:00:00:01 --anycast-ipv4 10.10.0.1/24` |
| IRB gateway の detach | `VrfIrbDetach` | `vinbero vrf irb-detach --vrf evi-100` |
| IRB gateway の一覧 | `VrfIrbList` | `vinbero vrf irb-list` |
| bridge member の追加 / 削除 | `VrfBridgeMemberAdd` / `VrfBridgeMemberRemove` | `vinbero vrf bridge-member-add\|bridge-member-remove --vrf X --interface I` |
| AC 追加 (VRF の遅延作成込み) | `VrfAcAdd` | `vinbero vrf ac-add --vrf X --interface I [--vlan V] [--remove-with-interface]` |
| AC 削除 | `VrfAcRemove` | `vinbero vrf ac-remove --vrf X --interface I [--vlan V]` |
| default-deny policy | `VrfSetPolicy` | `vinbero vrf policy [--default-deny[=false]] [--deny-action drop\|pass]` (どちらか 1 つは必要) |
| 一覧 (全 facet) | `VrfShow` | `vinbero vrf show` |

`vrf policy` で `--default-deny` を省くと、default-deny は現在の設定のまま維持されます。無効にするには `--default-deny=false` と指定します。フラグを 1 つも付けない `vrf policy` は拒否されます。`--deny-action` を省くと `drop` になります。`VrfSetPolicy` は policy 全体を置き換えるため、省略を無効指定と誤認して分類されない AC のパケットを通してしまわないよう、`policy` または `default_deny` の無い要求を `invalid_argument` で拒否します。`default_deny` の省略と false を区別しない古い `vinbero` は default-deny を無効にする要求も拒否されるため、daemon と同じ版を使ってください。

`vrf show` は 1 つの表で全 facet を表示します。持たない facet の列は `-` になります。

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

各 interface は、VRF device か bridge のどれか 1 つの `members` にだけ指定します。
interface が持てる master は 1 つです。
複数の device に同じ interface を指定すると、vinberod は指定箇所をすべて警告に記して起動を続けます。
名前が異なっても、同じ ifindex に解決できれば同じ interface として扱います。
その interface は、最後に指定した device に所属します。
同じ entry の中では、`members` の後に `bridge.members` を適用します。

`default_deny` か `deny_action` を書くと、値が既定と同じでも ingress policy は config のものになり、`vinbero vrf policy` の変更は保存されずに次の起動で config の値に戻ります。どちらも書かなければ、`vinbero vrf policy` で決めた policy が再起動後も残ります。

`members`、`enable_l3mdev_rule`、`no_unreachable_default` は device の設定であるため、`table_id` なしでは拒否されます。`bgp.vrf_bindings[]` は `bd_id` を持ちません。旧 field は tombstone であり、0 は未設定と同義ですが非 0 を設定すると Load 時にエラーになります。EVPN の bridge domain はこの `bridge` facet が唯一の出所です。フィールドの一覧は [configuration.md](configuration.md) を参照してください。

## 関連ドキュメント

- [forwarding_model.md](forwarding_model.md) では、転送テーブル全体でのスコープ軸と lookup chain を説明しています。
- [fdb_vrf.md](fdb_vrf.md) では、End.DT* の data plane (device / bridge facet の消費者) を説明しています。
- [bridge_domain.md](bridge_domain.md) では、bridge domain の概念と MAC 学習を説明しています。
- [srv6_bgp.md](srv6_bgp.md) では、BGP facet (`vrf-bgp` binding) と MUP の per-VRF uplink を説明しています。
- [persistence.md](persistence.md) では、`state.json` の永続化層を説明しています。
