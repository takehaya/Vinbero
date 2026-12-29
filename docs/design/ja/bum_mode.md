# BUM 複製モード（settings.l2.bum_mode）

Bridge Domain（BD）の BUM（broadcast、未知 unicast、multicast）フレームを、どの hook で複製するかを選びます。BD の概念は [bridge_domain.md](bridge_domain.md) を参照してください。

| モード | 複製する場所 | ローカルの flood | 既定 |
|---|---|---|---|
| `tc` | TC ingress の `bpf_clone_redirect`（リモート PE ごとに 1 回） | kernel の bridge | ○ |
| `xdp` | XDP の devmap broadcast（`BPF_F_BROADCAST`） | XDP（同じ devmap） | |

`tc` は、下の copy device を除いて、これまでと同じ動作です。`xdp` を設定しない限り、xdp モードの命令列も動きません（`bum_xdp_enabled` 定数が 0 のとき、xdp モードの分岐は verifier が取り除きます）。

tc モードは、BUM フレームのリモートへのコピーを vinberod が作る copy device (`vinbero-bum`) の ingress に clone し、そこで encap して uplink へ送ります。copy device には XDP の program が無いので、コピーが XDP の program をもう一度通ることはありません。tc はコピーの要求を、copy device の上か、要求が名指す送信元の AC (copy device が無いときのコピーの行き先) の上でだけ `skb->cb` から読み、コピーを送る前に消します。そのため、veth で直接つないだ 2 つの node は、generic XDP でも、相手のコピーを要求として受け取りません。仕組みと、copy device を作れないときの動作は [fdb_vrf.md](fdb_vrf.md#bum転送) を参照してください。

tc が BUM フレームを 1 つずつ encap できるように、native XDP は CPU ごとに連続するフレームの metadata を変えて、GRO がまとめないようにします。
それでも GSO の packet が tc に届くと、uplink で分割した後も各 packet の IPv6 Payload Length に分割前の長さが残ることがあります。
そこで tc はリモート向けのコピーだけを破棄し、`BUM_TC_COPY_DROP` に数えます。
ローカルへの転送は続きます。

generic XDP では、kernel が XDP の実行前にまとめた TCP フレームを flood するとき、veth の uplink で分割せずに送れる場合でも、tc はリモート向けのコピーをすべて破棄します。
この破棄を避けるには、native XDP を使うか、AC のポートとその対向の両方で GRO と TSO を無効にしてください。

## flood slot と BD の node 数

BD のリモート PE は `bd_peer_map` の `{bd_id, index}` に入ります。index の範囲で役割が決まります。

| index | 役割 | 入るもの |
|---|---|---|
| 0〜31 | flood slot（BUM のコピー先） | EVPN の RT3（End.DT2M）の peer、`vinbero peer create` の peer、plugin の flood peer |
| 32〜63 | Ethernet Segment の peer（EVPN aliasing の合成 peer。[ecmp.md](ecmp.md)） | BGP applier が作る peer |
| 64〜127 | 既知 unicast だけに使う peer | EVPN の RT2（End.DT2U）の peer、plugin の unicast 専用の peer |

どちらのモードも、BUM の複製では flood slot（0〜31）だけを見ます。RT2 の peer は flood slot を使いません。そのため、1 つの BD に入る node 数は flood slot の数で決まります。

- 1 BD のリモート PE は 32 台まで、ローカルの PE を含めて 33 node までです。リモート PE は RT3 の peer ごとに slot を 1 つ使います。
- `vinbero peer create` の peer と plugin の flood peer も同じ 32 slot を使います。手動の peer を作ると、その数だけ入る PE が減ります。同じ内容の `peer create` を繰り返しても、slot は 1 つのままです。
- RT2 の peer は BD あたり 64 個までです（リモート PE の End.DT2U SID ごとに 1 個）。
- 空きがないとき、`peer create` はエラーを返します。BGP の経路は書き込まず、警告をログに出します。その BD の同じ範囲で peer が消えて空きができると、vinberod は受信済みの EVPN 経路をすべて入れ直し、入らなかった経路を書き込みます。

複製は、BD の使っている slot だけを回ります。TC モードは `bd_flood_slots_map`（BD ごとに、peer のある slot のビット集合）を、xdp モードは `bum_slots_map`（次節）を引きます。リモート PE が 2 台の BD は、32 slot すべてではなく 2 slot ぶんの処理で済みます。`bd_flood_slots_map` は control plane が peer を書く前にビットを立て、消した後に下ろします。pin しない map なので、起動時に `bd_peer_map` から作り直します。

xdp モードで 1 つの BD に入れられる数（ローカル AC のデバイス、flood slot の uplink）は「要件と制約」を参照してください。

## xdp モードの経路

送信側（AC から入った BUM）:

1. XDP の L2 headend がいつもどおり送信元 MAC を学習し、宛先が multicast か FDB miss なら、BD の devmap（`bum_flood_map[bd_id]`）で broadcast します。
2. devmap のメンバーはローカル AC（key は ifindex）と、リモートの flood slot（key は `0x80000000 | 組み立て番号 << 8 | index`。後述）です。slot のエントリーの値は、その peer へ向かう uplink の ifindex と egress program です。egress program は全エントリー共通の 1 本（`bum_remote_egress`）です。同じ uplink の先に peer が k 個あれば、その uplink のエントリーも k 個になり、broadcast はその uplink 向けに k 個のコピーを作ります。ローカル AC のエントリーにも、generic XDP でも native XDP でも、同じ egress program を付けます。送信元の AC へ戻るコピーを、この program が破棄します（手順 4）。native XDP では、どのみちすべてのエントリーに要ります（「native XDP」の節）。
3. ingress program は broadcast の直前に、そのフレームの複製計画（以下 plan）を CPU ごとのリングに書きます（次節）。
4. `bpf_redirect_map(BPF_F_BROADCAST)` で、`BPF_F_EXCLUDE_INGRESS` を付けずに broadcast します。入力ポートにもコピーが 1 つ行き、egress program がそれを破棄します。このフラグは入力ポートの上位の device も除きます。そのポートの上の VLAN device で、BD の別の AC であるものや uplink であるものです。そうした device が 8 個を超えると、カーネルは broadcast 全体を断り (`get_upper_ifindexes`)、そのフレームのコピーはすべて失われます。テナントごとに VLAN device を作る trunk では、9 個の VLAN でそうなります。そのため、AC から入る BUM フレーム 1 つにつき、自分のポートへのコピーが 1 つ増えます。generic XDP では、ローカルのコピーも egress program を通るので、カーネルはそのコピーに clone ではなく専用のバッファを用意します（2 つ後の節）。plan を書くときに引いた devmap をそのまま使うので、control plane が devmap を差し替えている最中でも、plan と broadcast が別々の版を見ることはありません。
5. egress program はコピーごとに、plan から自分の uplink の項目を探して次の slot を 1 つ取り、`bd_peer_map[{bd_id, slot}]` の peer へ H.Encaps.L2（.Red）をかけて、FIB の結果で MAC を書き換えます。

ローカルの既知 unicast は bridge を通さず、FDB の出力ポートへ `bpf_redirect` します（入力ポートと同じなら破棄）。devmap のない BD では、これまでどおり bridge に渡します。

受信側（End.DT2 / End.DT2M の decap 後）: FDB miss のとき、bridge への redirect の代わりに `bum_local_map[bd_id]`（ローカル AC のみ）へ broadcast します。そのエントリーにも egress program が付いていて、これらのコピーをそのまま送ります。native XDP ではコピーに BUM の metadata が無く、generic XDP では ingress program がその flood について decap 後のものだと示す plan (`decap`) を書くからです。DF と RX split horizon の判定はその前に行われ、変わりません。segment に属さない port と segment の port が混ざる BD や、複数の segment の port を持つ BD で一部の port を外す flood は、tc モードと同じく tc へ渡し、tc が残りの port へ送ります ([srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon))。

devmap は control plane が `headend_l2_map`、`bd_peer_map`、BD のモードから組み立て直します（HeadendL2 の作成・削除のたび、flood slot の BdPeer の作成・更新・削除のたび、起動時、経路の変化時）。Ethernet Segment と unicast の範囲の peer（RT2 や segment の peer）には flood しないので、それを書いても devmap は組み立て直しません。新しい内側の map を作ってから、外側の map のエントリーを差し替えます。内側の map の大きさは、入れるエントリー数（ローカル AC のデバイスと slot の数）を 2 のべき乗に切り上げた値（最小 4）です。broadcast は DEVMAP_HASH のバケットをすべてたどるので、小さい BD は小さい devmap で済みます。

組み立てるたびに番号を振り、slot の key にその番号を入れます。差し替えの前に、その組み立てで devmap に入れた slot の集合と番号を `bum_slots_map[bd_id]` に書きます。組み立て直しの最中に読んだフレームは、番号と集合を別々の組み立てから読むことがあります。その場合も送り先を誤ることはありません。devmap にない番号なら key が見つからず tc モードの経路へ回り、集合が小さければ、入っていない slot のコピーは plan に項目がなく、egress program が破棄します（次節の手順 3）。ingress program は、この集合の slot だけを、その番号の key で devmap から引きます。1 つでも見つからなければ、引いた devmap は別の組み立てのもの（差し替えの最中や、デバイスの登録解除で kernel が消したエントリーがある場合）なので、そのフレームは tc モードの経路へ回します（`BUM_XDP_FALLBACK`）。plan の項目がない slot のコピーを broadcast しないためです。集合が空の BD は、slot のエントリーを持たない `bum_local_map[bd_id]` で broadcast します。devmap がない BD（作成前や、ローカル AC がない BD）は TC モードの経路にフォールバックし、`BUM_XDP_FALLBACK` を数えます。デバイスが消えている AC や slot は、警告を出して devmap から外し、残りで組み立てます。存在するデバイスを加えられないときは、組み立てを失敗にします（後述の失敗の扱い）。

xdp モードで正しく扱えない BD には、control plane は devmap を作りません。次の 5 つです。

- IRB の gateway を持つ BD (`vinbero vrf irb-attach`)。ホストは anycast gateway を bridge 越しの ARP/ND で解決しますが、xdp モードは BUM を bridge に届けません。
- AC の VLAN ID が揃っていない BD。xdp モードはフレームを VLAN tag ごとそのまま送ります（後述）。
- AC のデバイスと slot の合計が 256 を超える BD。
- flood slot の peer の uplink が 9 個以上ある BD。plan は uplink を 8 個まで持ちます（次節）。
- AC によって peer の uplink の答えが割れる BD（「ECMP の underlay」の節）。

このような BD は、BUM も既知 unicast も TC モードと同じ経路（TC の複製と bridge）を通り、BUM は `BUM_XDP_FALLBACK` に数えます。理由は、状態が変わったときに 1 回、警告としてログに出します。構成が直れば、次の組み立てで xdp モードに戻ります。MAC 学習の通知（次段落）は、その間も XDP の学習から出ます。

xdp モードの BD では kernel の bridge が MAC を学習しないため、XDP の学習（新規・移動。2 つの port を行き来する MAC が ring buffer を埋めないよう、移動は CPU ごとに 1 秒に 64 回まで）と、学習で置き換えられない remote のエントリを持つ MAC のローカルの port からのフレーム（MAC ごとに 1 秒に 1 回まで、[srv6_bgp.md](srv6_bgp.md)）を ring buffer（`fdb_event_rb`）で通知し、EVPN RT2 の自動広告に使います。その BD の bridge の FDB 通知は無視します。新規学習と移動の通知の取りこぼしは FDB エージングの周期で `fdb_map` から補います。
tc モードでも watcher は `fdb_event_rb` を読み、RT2 が持つ送信元 MAC が元の port に戻っても bridge が通知を出さない場合に備えます。
AC の port 自体がその BD の bridge に属している必要があります。
自 PE の Ethernet Segment では、bridge が MAC を学習したときの通知だけを使ってホストの復帰を検出します。
remote エントリについての通知を取りこぼすと、新たなフレームか bridge の学習通知が必要です。tc モードの BD では、bridge が持っているローカルの MAC は bridge が自分のエージング（既定 300 秒）で消し、その通知で RT2 を取り下げます。bridge が持っていない MAC（remote だけと通信するホストを XDP が学習し直したもの）は `fdb_aging_seconds: 0` のときも 300 秒使われなければ消えて RT2 を取り下げます。xdp モードの BD の MAC は bridge に載らないので、`fdb_aging_seconds: 0` のときは、vinberod が 30 秒ごとに、その BD のローカルの MAC のうち 300 秒使われていないものを消して RT2 を取り下げ、あわせて取りこぼしを補います。

### 複製計画（plan）

同じフレームのコピーは中身が同じで、同じ uplink へ向かうコピーは出力デバイスも同じです。egress program はコピーを見ただけでは、どの peer 宛てか判断できません。そこで ingress program が、broadcast の直前にフレームごとの plan を書きます。

| map | 型 | 中身 |
|---|---|---|
| `bum_seq` | `PERCPU_ARRAY`（1 エントリー、u64） | CPU ごとの通し番号。AC から入った BUM フレーム 1 つごとに `seq = (*p)++`。generic XDP では decap 後の flood ごとにも数える（その plan は `decap` を示すだけ） |
| `bum_plan_ring` | `PERCPU_ARRAY`（1024 エントリー、各 128 バイト） | `seq & 1023` の位置に、そのフレームの plan |

plan の中身は次のとおりです。

- `seq`（照合用）、送信元 AC の ifindex、`bd_id`、フレーム長
- uplink ごと（最大 8 個）の項目: uplink の ifindex、送る slot の集合（32 ビット。ビット i が slot i、小さい順に割り当てる）、個数 `n`、割り当て済みの数 `next_idx`、そのデバイスがこの BD のローカル AC でもあるか（`local`。送信元 AC 自身なら 0）。項目は、devmap に slot のエントリーがある uplink すべてに作ります（送る slot が 0 個でも）
- ingress 時点の `ctx->data`（共有バッファの検出用、後述）

送る slot は ingress で決めます。対象は、`bum_slots_map` の集合にあって devmap にエントリーがあり（uplink にはそのエントリーの ifindex を使う）、`bd_peer_map` に peer があり、`HEADEND_FLAG_FLOOD_EXCLUDE` がなく、送信元 AC と同じ Ethernet Segment にない（RFC 9252 の split horizon）slot です。判定の規則は TC モードの `tc_dispatch_bum_clones` と同じで、split horizon で除いた slot は `SPLIT_HORIZON_TX` に数えます。encap のヘッダーは plan に入れず、egress program が `bd_peer_map` から引きます。ヘッダーまで入れると、CPU 数 × 1024 × 32 slot 分の容量が要るためです。

egress program の手順は次のとおりです。

1. 担当する `seq` と送信元 AC を決めます。generic XDP では、この CPU の最新の seq（`bum_seq` の値 − 1）と `ctx->ingress_ifindex` です。native XDP では、コピーが運ぶ metadata から読みます（後述）。
2. `bum_plan_ring[seq & 1023]` を引き、plan の `seq`、送信元 AC、フレーム長がコピーと一致するか確かめます。一致しなければ破棄し、`BUM_PLAN_STALE` を数えます。
3. `ctx->egress_ifindex` で uplink の項目を探し、`idx = next_idx++` とします。項目がなければ、slot のエントリーがないデバイス、つまりローカル AC へのコピーなので、そのまま `XDP_PASS` で送ります。ただし、そのデバイスが送信元 AC なら、コピーは自分のフレームが戻ってきたものなので、数えずに破棄します。BD のローカル AC（flood の devmap の key）でないときは破棄し、`BUM_PLAN_SURPLUS` を数えます。それは、plan が組み立て直しの最中に読んだ slot の集合から漏れた slot のコピーで、encap せずに uplink へ出してはいけないためです。
4. `idx < n` なら、集合の `idx` 番目の slot の peer へ encap し、FIB の出力先がエントリーの uplink と一致することを確かめてから、`XDP_PASS` で送ります。
5. `idx == n` で `local` が 1 なら、そのデバイスのローカル AC へのコピーとして、そのまま `XDP_PASS` で送ります。コピーはどれも同じなので、どのコピーをローカル用にしても結果は変わりません。
6. それ以外は破棄し、`BUM_PLAN_SURPLUS` を数えます。devmap のエントリーは uplink の先の peer の数だけあるので、split horizon や `HEADEND_FLAG_FLOOD_EXCLUDE` で ingress が除いた分だけコピーが余ります。入力ポートが uplink でもあるときは、slot を使い切った後の最初のコピーが送信元 AC 自身へのもの（そこでは `local` は 0）で、数えずに破棄します。

### 「最新の seq」で足りる理由

generic XDP の broadcast は、ingress program が返った直後に、同じ CPU の同じ呼び出しの中で、各コピーの devmap program を順に実行します（`do_xdp_generic` → `xdp_do_generic_redirect` → `dev_map_redirect_multi` → `dev_map_generic_redirect`）。この区間は BH が無効です（NAPI や backlog の softirq、threaded NAPI、tun などの `local_bh_disable`）。同じ CPU で別のフレームの ingress program が割り込むことはないので、コピーの egress program から見たこの CPU の最新の seq は、必ずそのコピーのフレームの seq です。generic XDP は devmap program に metadata を渡さないので、seq をフレームと一緒には運べません。

PREEMPT_RT のカーネルは例外です。`CONFIG_PREEMPT_RT_NEEDS_BH_LOCK` がなければ、BH 無効の区間どうしが同じ CPU で入れ替わることがあり、この前提が成り立ちません。`/sys/kernel/realtime` が 1 のカーネルでは、generic でも native でも、xdp モードでの起動を拒否します（`bum_seq` の更新も、BH 無効の区間が入れ替わらないことを前提にしています）。

フレームの識別に `ctx->data` のアドレスは使えません。「コピーがバッファを共有するカーネル」の節の修正が入ったカーネルでは、egress program を持つコピーはそれぞれ別のバッファに複製され、アドレスが ingress のものと一致しないためです。plan との照合には、seq に加えて送信元 AC とフレーム長を使います。

### native XDP（`device_mode: driver`）

native XDP は redirect したフレームを CPU と出力デバイスごとの bulk queue にため、devmap program を NAPI poll の終わりの flush でまとめて実行します（`bq_enqueue` → `bq_xmit_all`）。その時点では、この CPU の最新の seq は後続のフレームのものになっていることがあります。そこで ingress program は、broadcast の直前にフレームの前へ 16 バイトの metadata（`struct bum_xdp_meta`: マーカー、送信元 AC、seq）を書きます。broadcast のコピー（`xdpf_clone`）はフレームを headroom ごと複製するので、どのコピーも同じ metadata を運びます。egress program はそこから seq と送信元 AC を読み、metadata を取り除いてから encap します。flush は同じ CPU、同じ poll の中で行われ、1 poll のフレーム数（NAPI の budget）はリングの 1024 エントリーより十分少ないので、plan は上書きされる前に使われます。万一上書きされていれば、seq の照合で `BUM_PLAN_STALE` になります。

コピーが自分の uplink の項目のどの slot を取るかは、plan の `next_idx` で決まります。plan は CPU ごと、項目は uplink ごとなので、これは CPU × 出力デバイスごとの状態です。同じ uplink のコピーは同じ bulk queue に入り、同じ CPU で順に処理されます。

native XDP の bulk queue には、もう 1 つ性質があります。queue は flush のあと最初に入ったフレームの devmap program を記録し、poll の終わりまで、その queue のフレーム全部にその program を実行します（`bq_enqueue`）。program のないフレームが先に入ると、その poll のそのデバイスへの BUM のコピーは egress program を通らず、リモートへのコピーは encap されないまま出てしまいます。逆に program のある queue に入ったローカルへのコピーは、リモートへのコピーと区別できなければいけません。これを防ぐため、xdp モードを native XDP で動かすときは、BD の devmap が送るデバイスの queue で、常に egress program が動くようにします。

- 2 つの BD devmap（`bum_flood_map`、`bum_local_map`）のすべてのエントリーに、ローカル AC のものも含めて egress program を付けます。program は BUM の metadata のないフレーム（decap 後の flood のコピー）をそのまま送ります。metadata のあるコピーは plan で振り分けます。slot のエントリーがないデバイスへのコピーはそのデバイスのローカル AC へのもので、metadata を取り除いてそのまま送ります。
- BD の devmap が送るデバイス（ローカル AC と slot の uplink）への redirect は、すべて `bum_tx_map`（ifindex → {デバイス、`bum_remote_egress`}）を通ります。メインの program の redirect は全部 `xdp_redirect_dev` を使い、`bum_tx_map` にある出力デバイスにはこの map で、それ以外には `bpf_redirect` で送ります。XDP の redirect を受けない device は、この map を引く前に tc へ渡します ([forwarding_model.md](forwarding_model.md#xdp-の-redirect-を受けない-device-への転送))。tc へ渡したフレームは queue に入りません。egress program は metadata のないフレーム（unicast）をそのまま送ります。control plane は、BD の devmap を入れる前に、その devmap が送るデバイスを `bum_tx_map` に加えます。加えたデバイスは取り除きません（どの BD も使わなくなったデバイスへのフレームが、egress program を 1 回通るだけです）。
- ingress program は、届いたフレームの metadata を最初に自分の 4 bytes の 0 に置き換えます ([forwarding_model.md](forwarding_model.md))。他のホストの native XDP から redirect されたフレームは、その program の metadata を持ったまま届くことがあるためです。
- この決まりがあるので、あるデバイスが AC と uplink を兼ねていても（同じ BD でも、別々の BD でも）、そのデバイスの queue に入るフレームはすべて egress program を通ります。BD の組み立ての順番によらず、program のないコピーが混ざることはありません。
- 新しいデバイスを `bum_tx_map` に加えたときは、BD の devmap を入れる前に 10 ms 待ちます。加える直前に、そのデバイスへ program なしで redirect した NAPI poll が終わるのを待つためです。全 BD を組み立て直すときは、全 BD のデバイスを先に加えて 1 回だけ待ちます。XDP の program を付ける前（起動時の組み立て）は待ちません。
- `bum_tx_map`（256 エントリー）にデバイスを加えられない BD には devmap を作らず、tc モードで動かします（警告と `BUM_XDP_FALLBACK`）。

native XDP では、コピーはそれぞれ別のバッファにあるので、次節の問題は起きません。起動時の確認も行いません。

### コピーがバッファを共有するカーネル

"bpf: Run generic devmap egress prog on private skb" が入っていないカーネルでは、generic XDP の broadcast のコピー（`skb_clone`）がすべて同じパケットバッファを共有します。egress program がフレームの前に書いたヘッダーは共有部分に入るので、送信待ちのコピーは全部、最後に書かれたヘッダーを運びます。xdp モードはコピーごとに別の peer 宛てのヘッダーを書くので、このようなカーネルでは使えません。

vinberod は起動時に、これを実際に試して確かめます。

1. 使い捨ての network namespace を作り、その中に veth のペアを置きます。
2. 片側に generic XDP の program を付けます。この program は、受け取ったフレームを同じ veth を指す 2 つの devmap エントリーへ broadcast します。2 つのエントリーの egress program は、フレームにそれぞれ別の値を 1 バイト書きます。
3. 反対側から通常の AF_PACKET socket で 3 フレームを送り、戻ってきたコピーの値を比べます。1 フレームの 2 つのコピーの値が違えば、コピーは別々のバッファにあります。

所要時間は 40 ms ほどです。namespace とその中の veth は、確認の終わりに消えます。

コピーがバッファを共有していた場合、または確認そのものが失敗した場合（network namespace を作れないなど）、vinberod は xdp モードを設定した BD を tc モードで動かします。理由つきの警告（`xdp BUM replication unavailable on this kernel`）をログに出し、その BD の BUM フレームを `BUM_XDP_FALLBACK` に数えます。ローカルの flood と MAC 学習は、tc モードと同じく kernel の bridge が担います。

egress program も、念のため共有を検出します。コピーの `ctx->data` が plan に記録した ingress のアドレスと同じなら、共有バッファ上のコピーとみなします。共有バッファ上で encap するのは最初の 1 コピーだけで、2 つ目以降は破棄して `BUM_SHARED_BUFFER` を数えます。

## 要件と制約

- generic XDP か native XDP（`internal.bpf.device_mode: generic` か `driver`）で動きます。offload は使えません。
- PREEMPT_RT のカーネルでは使えません（起動時に拒否します）。
- generic XDP では、broadcast のコピーにそれぞれ別のバッファを渡すカーネルが必要です。そうでないカーネルでは tc モードで動きます（前節）。
- native XDP では、AC のドライバーが XDP の metadata を扱えること（tc モードの VNBU マーカーと同じ条件。扱えないドライバーでは、BUM フレームは tc モードの経路へ回り、`BUM_XDP_META_FAIL` を数えます。tc モードと同じく、リモートへのコピーは作られず、bridge のローカルの flood だけになります）と、redirect 先のデバイスがすべて XDP の redirect を受けられること（ドライバーが `ndo_xdp_xmit` を持つこと。veth は相手側に XDP program があるか GRO が有効なこと）が必要です。BD の devmap は XDP でだけ送り、XDP の redirect を受けない device を tc へ渡す仕組み ([forwarding_model.md](forwarding_model.md#xdp-の-redirect-を受けない-device-への転送)) は使いません。BD の devmap が送るデバイス（AC と uplink）への unicast の redirect もすべて egress program を 1 回通るので、そのぶん少し遅くなります。
- native XDP では、同じホストの vinbero 以外の XDP program から、BD の devmap が送るデバイスへ `bpf_redirect` しないでください。`bum_tx_map` を通らない redirect は、上の決まりを破ります。vinbero の plugin は `bpf_redirect` を呼べない（読み込み時の検査で拒否されます）ので、この心配はありません。
- flood の対象は BD の HeadendL2 で登録した AC だけです。bridge の他のポートや bridge 自身には届きません。
- AC の VLAN tag は、ローカルへのコピーでも既知 unicast でもリモートへのコピーでも、そのまま運びます。BD のすべての AC が同じ VLAN ID なら、bridge のメンバーがポートそのものであるときの bridge と同じ結果です。AC の VLAN デバイスを bridge のメンバーにしないでください。リモートの PE から届いたフレームは AC の tag を持ったままなので、VLAN デバイスから出るときに 2 つ目の tag が付きます（[bridge_domain.md](bridge_domain.md#data-plane-が扱えない構成)）。xdp モードでこれが起きるのは bridge へ fallback したフレーム (`BUM_XDP_FALLBACK`) だけで、tc モードでは bridge が flood するすべての BUM フレームと、bridge が学習した FDB エントリが VLAN デバイスを指している間の既知 unicast に起きます。VLAN ID の違う AC が混ざる BD では、フレームが他の AC でどう見えるべきかは bridge の構成で決まり、同じポートの別の VLAN どうしも、bridge を通らなければ届きません。そこで、このような BD は tc モードで動かします（前述）。
- devmap は 1 BD あたり 256 エントリー（ローカル AC のデバイスとリモートの slot 32 個までの合計）、flood slot の uplink は 1 BD あたり 8 個、xdp モードの BD は 4096 個までです。収まらない BD は tc モードで動かします。
- `bum_plan_ring` は CPU ごとに 128 KiB（128 バイト × 1024）を使います。`bum_slots_map`（512 KiB）と `bd_flood_slots_map`（256 KiB）は CPU 数によりません。
- egress program は出力デバイスを変えられません。FIB の結果が devmap の uplink と違うコピーは破棄し、`BUM_UPLINK_MISMATCH` を数えます。control plane が uplink をどう決め、変化にどう追従するかは「ECMP の underlay」の節を参照してください。
- egress program は、next hop の neighbour エントリーが解決していないコピーを kernel に渡して解決させることができません（メインの program は `XDP_PASS` で渡します）。そこで control plane は、devmap を組み立てるたびに、各 slot の uplink の next hop（経路の gateway、on-link なら peer 自身）を managed の neighbour エントリー（`NTF_EXT_MANAGED`、`ip neigh` の `managed extern_learn`）にします。kernel は、通信がなくてもこのエントリーを解決し、解決したまま保ちます。next hop が応答しない間も定期的に解決を試みます（`extern_learn` は、失敗中のエントリーを neighbour の GC に消させないために付けます）。静的なエントリー（permanent、noarp）はそのままにします。managed にしたエントリーは protocol 241 を持ち（`ip neigh show proto 241`）、slot が使わなくなっても、vinberod が止まっても残ります。まだ解決していないコピーは破棄し、`BUM_EGRESS_NO_NEIGH` を数えます。
- uplink の MTU は「内側フレーム + 外側 IPv6 + SRH」以上にしてください（devmap の MTU 確認は encap 前の長さで行われます）。
- generic XDP では、devmap による broadcast は kernel が受け付けない最初のメンバーで止まります。down したデバイス（`IFF_UP` が無い）と、MTU がフレームより小さいデバイスです。devmap でそれより後のメンバーにはコピーが届かず、`BUM_XDP_FLOOD` はそのフレームを数えたままです。そこで generic XDP では、control plane は down した AC と slot の uplink を BD の devmap から外し、device watch が up に戻ったのを見たときに戻します。こうして外した slot は、uplink を解決できない slot と同じようにログに出ます。`graceful_restart` で vinberod が止まっている間は devmap を組み立て直さないので、停止中に up になったメンバーにコピーが届くのは次の起動からで、停止中に down になったメンバーは、次の起動まで、それより後のメンバーへの broadcast を止めます。carrier を失っただけでは broadcast は止まりません。MTU はこの方法では扱えないので、BD の AC はすべて同じ MTU にし、uplink はそれに encap の分を足した値以上にしてください（前の項目）。BD のいずれかの AC より MTU の小さいメンバーがあると、vinberod は両方を挙げた警告を 1 回ログに出します。native XDP は受け付けないメンバーを飛ばすので、フレームが届かないのはそのメンバーだけです。native XDP の devmap は、down したメンバーも外しません。
- native XDP では、BUM フレーム 1 つのリモートへのコピー（slot の数だけ）が、uplink の XDP の送信キューにまとめて入ります。kernel は NAPI poll の終わりの flush で受け側を起こすので、1 回の poll で多くの BUM フレームを受けると、コピーが送り先のキューに収まらないことがあります。veth の受け側のリングは 256 フレームで、slot 32 個の BD なら BUM フレーム 8 つ分です。収まらないコピーは kernel が破棄し、送り側の veth の `ethtool -S` の `tx_queue_<n>_xdp_xmit_errors` に数えます。vinbero の統計では、egress program が encap したところで `BUM_EGRESS_TX` に数えたままです。
- BD の flood devmap はリモートの slot に egress program を持ち、egress program は `bum_flood_map` を使うので、互いの参照が輪になります。devmap と map of maps には、`PROG_ARRAY` のように最後の user reference で中身を空にする仕組みが kernel に無いため、そのままでは vinberod が終わった後も、map と program（CPU ごとの `bum_plan_ring` を含み、1 回あたり約 2 MB）が残ります。vinberod は停止のときに `bum_flood_map` を空にして輪を切ります。`pin_maps` を有効にしていれば、load ごとの `bum_flood_map` を `<pin_maps.path>/links/progs/<id>/` に pin するので、crash した vinberod の分も次の起動で空にして外します。輪ができる前に見つけられるよう、pin は flood devmap を作る前に済ませます。pin に失敗した load は flood devmap を作らず、xdp モードの BD も tc の経路で複製します (`BUM_XDP_FALLBACK` で数えます)。`pin_maps` が無効で crash したときは、host を再起動するまで残ります。`graceful_restart` では、停止しても program が attach したまま devmap で flood するので空にしません。次の vinberod が、その load の program がどの device でも動かなくなった時点で空にします。program を差し替えた後、`graceful_restart` を無効にした起動、pin した link がどれもその load を使っていない起動 (起動の途中で失敗した load の分) がこれにあたります ([persistence.md](persistence.md#xdp-program-の-attach))。空にできなかった load の pin は残し、次の起動がもう一度試します。

## ECMP の underlay

peer への経路が複数の uplink に分かれていても（ECMP）、xdp モードは各 peer に 1 本の経路で 1 コピーずつ送ります。tc モードと同じく、BUM の flow label は 0 で、peer ごとの経路はフレームごとには変わりません。uplink ごとの分散は「peer ごと」です。

kernel の multipath は、送信元、宛先、flowinfo、L4 ポートのハッシュで next hop を選びます。egress program の `bpf_fib_lookup` は、送信元に peer の encap 送信元、宛先に最初のセグメント、それ以外は 0 を渡すので、control plane が同じ peer の uplink を引くときも、同じ引数で同じ helper を呼ばなければ同じ答えになりません。`ip route get` の宛先だけの答えは、このハッシュの入力が違うため一致しません。そこで uplink は、次のようにして決めます。

- `bum_uplink_probe` という map を持たない XDP program を `BPF_PROG_TEST_RUN` で実行します。この program は egress program と同じ関数（`srv6_fib_lookup_v6_params`）で `bpf_fib_lookup` を呼びます。入力は `fib_params.ifindex` に BD の AC、`ipv6_src` に encap 送信元、`ipv6_dst` に最初のセグメントです。AC の vrf_id も渡します。vrf_id は front door と同じく `ingress_vrf_map` から読みます。0 以外なら、egress program と同じく main table を直接引きます ([vrf.md](vrf.md#encap-の外側の経路))。
- 出力の `fib_params.ifindex` が uplink、`ipv6_dst` が next hop です（経路に gateway がなければ宛先のままです）。`BPF_FIB_LKUP_RET_NO_NEIGH` でもこの 2 つは分かるので、そのまま使います。managed の neighbour エントリーは、この next hop に対して作ります。同じ ECMP の別の next hop を選んだ peer が増えれば、その peer の分のエントリーが増えます。
- 同じ BD に AC が複数あれば、AC ごとに引きます。ハッシュは入力デバイスを使いませんが、table の選択（AC への iif の ip rule や VRF）は AC に依存します。tenant VRF の AC は main table を直接引くので、ip rule には左右されません。AC によって答えが割れる BD（一部の AC だけ経路がない場合を含みます）は 1 つの devmap では表せないので、VLAN ID が揃わない BD などと同じく devmap を作らず、tc モードの経路で動かします（警告と `BUM_XDP_FALLBACK`）。tc モードの経路では、フレームごとにその AC で FIB を引くので、AC ごとの table どおりに送れます。tc モードの経路も neighbour が未解決のコピーは破棄するので、このような BD でも、すべての AC が選んだ next hop の neighbour エントリーを管理します。組み立て直しで AC の答えが揃えば、xdp モードに戻ります。AC のデバイスが消えているときは、その AC は無視します。AC ごとに同じ uplink の別の next hop を選ぶ場合は、それぞれの next hop の neighbour エントリーを管理します。

経路が変わったときは、次の契機で全 BD の devmap を組み立て直します（200 ms の debounce を挟みます）。

- route の通知と、nexthop object（`RTNLGRP_NEXTHOP`）、IPv6 の ip rule（`RTNLGRP_IPV6_RULE`）の通知。group の member の削除や `nexthop_compat_mode=0` のように、route の通知が出ない変更があるためです。
- netlink library が読めなかった route の通知（HMAC の TLV を持つ seg6 の encap など）。購読はその通知を飛ばし、飛ばしたことを報告します。ほかのプロセスが route の group に送った message も購読は飛ばして報告しますが、route は変わらないので組み立て直しません。
- これらの通知の購読を始めたとき（起動時）。起動時の組み立てから購読を始めるまでの変化には、受け取る通知がないためです。
- front door の分類（`ingress_vrf_map` と `ingress_policy_map`）が変わったとき。AC の vrf_id が変わると、その AC からのコピーの引き方が変わるためです。
- egress program が `BUM_UPLINK_MISMATCH` か `BUM_EGRESS_NO_NEIGH` を数えたとき、または FIB lookup が成功しなかったコピーを `BUM_EGRESS_DROP` に数えたとき（どれも 1 秒ごとに確認します）。通知なしで peer の next hop が変わる場合があるためです。`fib_multipath_hash_policy` 3 の hash field やハッシュの seed の変更、hash-threshold の nexthop group で gateway の neighbour が FAILED や INCOMPLETE になったとき（その next hop は選ばれなくなり、戻ると元に戻ります）、carrier の変化、device を落としたときの nexthop の削除などです。組み立て直しで uplink と next hop を引き直し、neighbour エントリーも作り直します。neighbour が flush された場合（carrier の変化など）もここで回復します。BD の peer は encap の next hop の keeper の宛先でもあるので、encap の宛先と同じ next hop の entry は、keeper も flush の約 200 ms 後に作り直し、carrier が戻るとすぐに解決し直します（[vrf.md](vrf.md#encap-の-next-hop-の-neighbour)）。これらの数え上げは `enable_stats` に関係なく働きます（`bum_uplink_resync`）。

- 30 秒ごとの再試行。uplink を引けずに外れた slot や、AC の答えが割れて tc モードで動いている BD、組み立てに失敗した BD、device が消えて devmap から外れた AC や uplink、managed にできなかった slot の next hop（managed にできるか、続けて 10 回の組み立て直しで試されなくなるまで）があるときだけ行います。これらの多くはコピーを出さないのでカウンタでは分からず、原因の解消（AC の forwarding sysctl など）に通知が出ないこともあるためです。外れた slot のログは、外れたときと原因が変わったときに警告を 1 回出し、再試行の間は debug レベルです。

BD の devmap の組み立て（map の作成、存在する AC や uplink の devmap への追加、元にする map や ingress の VRF の map の読み込み、uplink の probe の実行、devmap の差し替え）に失敗したときは、その BD の devmap を外し、BD の BUM を tc モードの経路で複製します。古い devmap には、BD から外れた AC や、加わる前の peer の構成が残っているためです。tc モードの経路はフレームごとに map を読みます。失敗の前に引けた slot の next hop は、その場合も managed にします。外した BD は上の 30 秒ごとの再試行で組み立て直します。消えた device は devmap から外すだけにし、戻ってきたら 30 秒ごとの再試行で devmap に入れます。全 BD の組み立て直しで元にする map（`headend_l2_map`、IRB の map、devmap の外側の map）を読めなかったときは、すべての BD の devmap を外し、同じように再試行します。

組み立て直しても devmap の中身が変わらず、実際の devmap にもエントリーが残っている BD は、map を差し替えず、neighbour エントリーの維持だけを行います（デバイスを登録解除すると kernel はそのエントリーを devmap から消すので、確認します）。原因の解消しない破棄（応答しない gateway など）が続いても、毎秒の組み立て直しの負荷はこの程度に収まります。外れた slot の再試行も同じです。

組み立て直しの前に落ちたコピーは戻りません。経路が変わった直後は、少数のフレームがこれらのカウンタに数えられて落ちることがあります。

## xdp モードで失う bridge の機能

| 機能 | xdp モード | 理由 |
|---|---|---|
| STP / RSTP | 使えない | BPDU も devmap で flood され、bridge が受け取らない |
| IGMP / MLD snooping | 使えない | multicast はすべて BD 全体へ flood する |
| bridge netfilter（nftables bridge family、ebtables） | 効かない | フレームが bridge を通らない |
| `bridge fdb show` での可視化 | 見えない | 学習は `fdb_map` だけ（`vinbero fdb list` で確認する） |
| bridge に演算子が置いた IP | 使えない | 宛先がホストの BUM もホストに渡らない |
| Vinbero の EVPN IRB の gateway | BD は tc モードで動く | BUM は tc に切り替わり、ARP と ND が bridge に届きます。どちらのモードでも XDP は gateway の MAC を照合し、宛先がローカルならフレームを Linux に渡すことがあります |

これらが必要な BD は `tc` モードのままにしてください。

## 設定例

```yaml
internal:
  bpf:
    device_mode: driver       # native XDP（generic でも動く）
settings:
  enable_stats: true          # BUM_* カウンタを見る場合
  l2:
    bum_mode: xdp             # 全 BD の既定（省略時は tc）
    bridge_domains:           # BD ごとの上書き
      - bd_id: 200
        bum_mode: tc          # この BD は bridge の機能を使う
```

モードは起動時の設定で決まり、実行中には変えられません。

## 統計カウンタ

`vinbero stats show`（`enable_stats: true` のとき）に次のカウンタが加わります。

| カウンタ | 意味 |
|---|---|
| `BUM_XDP_FLOOD` | AC から入った BUM を devmap で broadcast した |
| `BUM_XDP_LOCAL_FLOOD` | decap 後の flood をローカル AC へ broadcast した |
| `BUM_XDP_FALLBACK` | xdp モードの BD で TC / bridge の経路を使った（devmap がない、devmap が `bum_slots_map` と別の組み立てのもの、xdp モードで扱えない構成の BD、またはこのカーネルで xdp モードを使えない） |
| `BUM_EGRESS_TX` | egress program がリモートへのコピーを encap した |
| `BUM_EGRESS_DROP` | egress program がコピーを破棄した（plan の後で peer が消えた、encap や FIB の失敗） |
| `BUM_UPLINK_MISMATCH` | FIB の出力先が devmap の uplink と違った（破棄して組み立て直す） |
| `BUM_PLAN_STALE` | コピーと plan の seq・送信元 AC・長さが一致しなかった（破棄） |
| `BUM_PLAN_SURPLUS` | uplink の plan に残りの slot がないコピーだった（破棄） |
| `BUM_SHARED_BUFFER` | コピーが他のコピーとバッファを共有していた（2 つ目以降を破棄） |
| `BUM_EGRESS_NO_NEIGH` | uplink の next hop の neighbour エントリーが未解決で、コピーを破棄した（組み立て直して解決する） |
| `BUM_XDP_META_FAIL` | native XDP で、AC のドライバーが metadata を書かせず、BUM フレームを tc モードの経路へ回した（`BUM_XDP_FALLBACK` にも数える） |

split horizon で落としたコピーは、TC モードと同じ `SPLIT_HORIZON_TX` に数えます。

tc モードは、失ったコピーを 2 つのカウンタに数えます。`BUM_TC_CLONE_FAIL` は、`bpf_clone_redirect` が作れなかった、または届けられなかった clone の数です。`BUM_TC_COPY_DROP` は、tc が copy device の上、または送信元の AC に戻った先で破棄したコピーの数です。BD や slot が範囲外、slot に peer が無いか flood が外す peer (`HEADEND_FLAG_FLOOD_EXCLUDE`、送信元の AC の Ethernet Segment) である、tc が受け取らなかったコピー ([fdb_vrf.md](fdb_vrf.md#bum転送))、GSO の packet、tag が 3 つ以上ある、外側のヘッダーを置く場所が無い、外側のヘッダーの route や解決済みの neighbour が無い、のどれかです。tc モードの clone は 1 つずつカーネルの CPU ごとの backlog (`netif_rx`) を通ります。backlog は、その CPU のすべての device で合わせて `net.core.netdev_max_backlog` 個 (既定は 1000) のパケットを持てます。1 つのフレームは flood の peer 1 つにつき 1 つの場所を使うので、peer が 32 ある BD に 64 フレームがまとめて来ると、2048 の場所が要ります。入りきらない分はカーネルが破棄し、その clone を `BUM_TC_CLONE_FAIL` に数えます。同じ backlog を通るその CPU のほかの device (veth、tun、RPS を使う NIC) のフレームも、backlog が埋まっている間に来たものは一緒に失われます (`/proc/net/softnet_stat` の 2 列目)。flood の peer が 16 以上なら、`netdev_max_backlog` を上げるか、xdp モードを使ってください。
