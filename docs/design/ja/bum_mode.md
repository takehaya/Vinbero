# BUM 複製モード（settings.l2.bum_mode）

Bridge Domain（BD）の BUM（broadcast、未知 unicast、multicast）フレームを、どの hook で複製するかを選びます。BD の概念は [bridge_domain.md](bridge_domain.md) を参照してください。

| モード | 複製する場所 | ローカルの flood | 既定 |
|---|---|---|---|
| `tc` | TC ingress の `bpf_clone_redirect`（リモート PE ごとに 1 回） | kernel の bridge | ○ |
| `xdp` | XDP の devmap broadcast（`BPF_F_BROADCAST`） | XDP（同じ devmap） | |

`tc` は下の copy device を除いて従来どおりの動作です。`xdp` を設定しない限り、xdp モードの命令列は動きません。定数 `bum_xdp_enabled` が 0 のとき、verifier が xdp モードの分岐を取り除きます。

tc モードでは、vinberod が作成した copy device（`vinbero-bum`）の ingress へリモート向け BUM コピーを clone します。そのうえで encap し、uplink へ送ります。copy device には XDP プログラムがないため、コピーが XDP を再通過することはありません。tc は copy device 上か、copy device 不在時の転送先である送信元 AC 上でのみ `skb->cb` からコピー要求を読み、送出前に消去します。そのため、veth で直結した 2 ノード間でも、generic XDP で相手のコピーを要求として誤認しません。仕組みと copy device 作成不可時の動作は [fdb_vrf.md](fdb_vrf.md#bum転送) を参照してください。

tc が BUM フレームを 1 つずつ encap できるよう、native XDP は CPU ごとに連続フレームの metadata を変えて GRO による結合を防ぎます。それでも GSO パケットが tc に届くと、uplink での分割後も各パケットの IPv6 Payload Length に分割前の長さが残ることがあります。そこで tc はリモート向けコピーだけを破棄して `BUM_TC_COPY_DROP` に数え、ローカル転送は継続します。

generic XDP では、カーネルが XDP 実行前にまとめた TCP フレームを flood する場合、tc がリモート向けコピーをすべて破棄します。これは veth の uplink で分割せずに送れる場合でも同様です。この破棄を避けるには、native XDP を使うか、AC ポートとその対向の両方で GRO と TSO を無効にしてください。

## flood slot と BD の node 数

BD のリモート PE は `bd_peer_map` の `{bd_id, index}` に入ります。index の範囲で役割が決まります。

| index | 役割 | 入るもの |
|---|---|---|
| 0〜31 | flood slot（BUM のコピー先） | EVPN の RT3（End.DT2M）の peer、`vinbero peer create` の peer、plugin の flood peer |
| 32〜63 | Ethernet Segment の peer（EVPN aliasing の合成 peer。[ecmp.md](ecmp.md)） | BGP applier が作る peer |
| 64〜127 | 既知 unicast だけに使う peer | EVPN の RT2（End.DT2U）の peer、plugin の unicast 専用の peer |

どちらのモードも、BUM の複製では flood slot（0〜31）だけを見ます。RT2 の peer は flood slot を使いません。そのため、1 つの BD に入る node 数は flood slot の数で決まります。

- 1 BD のリモート PE は 32 台まで、ローカル PE を含めて 33 ノードまでです。リモート PE は RT3 の peer ごとに slot を 1 つ使います。
- `vinbero peer create` の peer と plugin の flood peer も同じ 32 slot を使います。手動 peer を作ると、その数だけ収容できるリモート PE が減ります。同じ内容の `peer create` を繰り返しても slot は 1 つのままです。
- RT2 の peer はリモート PE の End.DT2U SID ごとに 1 個使い、BD あたり 64 個まで登録できます。
- 空きがないとき、`peer create` はエラーを返します。BGP 経路は書き込まず警告をログに出します。その BD の同じ範囲で peer が消えて空きができると、vinberod は受信済みの EVPN 経路をすべて入れ直し、入らなかった経路を書き込みます。

複製処理は BD が使用中の slot だけを巡回します。tc モードは BD ごとに使用中 slot のビット集合を持つ `bd_flood_slots_map` を、xdp モードは後述の `bum_slots_map` を参照します。リモート PE が 2 台の BD なら 32 slot すべてではなく 2 slot 分の処理で済みます。`bd_flood_slots_map` は control plane が peer を書く前にビットを立て、消した後に下ろします。pin しない map のため、起動時に `bd_peer_map` から再構築します。

xdp モードで 1 つの BD に収容できるローカル AC デバイスや flood slot の uplink 数の上限は、[要件と制約](#要件と制約) を参照してください。

## xdp モードの経路

送信側（AC から入った BUM）の処理は次のとおりです。

1. XDP の L2 headend が通常どおり送信元 MAC を学習し、宛先が multicast または FDB miss であれば、BD の devmap（`bum_flood_map[bd_id]`）で broadcast します。
2. devmap のメンバーはローカル AC（キーは ifindex）とリモート flood slot（キーは `0x80000000 | 組み立て番号 << 8 | index`）です。slot エントリの値は、その peer へ向かう uplink の ifindex と全エントリ共通の egress プログラム（`bum_remote_egress`）です。同じ uplink の先に peer が k 個あればその uplink のエントリも k 個になり、broadcast は k 個のコピーを作ります。ローカル AC のエントリにも generic XDP、native XDP を問わず同じ egress プログラムを付け、手順 4 で送信元 AC へ戻るコピーを破棄します。native XDP では、後述のとおり全エントリに egress プログラムが必要です。
3. ingress プログラムは broadcast の直前に、そのフレームの複製計画（以下 plan）を CPU ごとのリングへ書き込みます。plan の詳細は次節で説明します。
4. `bpf_redirect_map(BPF_F_BROADCAST)` は `BPF_F_EXCLUDE_INGRESS` を付けずに実行し、入力ポートへ戻った 1 コピーを egress プログラムが破棄します。このフラグは入力ポートの上位デバイス（そのポート上の VLAN デバイスである別 AC や uplink）も除外対象としますが、上位デバイスが 8 個を超えるとカーネルが broadcast 全体を拒否（`get_upper_ifindexes`）し、コピーがすべて失われます。テナントごとに VLAN デバイスを作る trunk では 9 個の VLAN でこの上限に達します。フラグを外す代償として、AC から入る BUM フレームごとに自ポートへのコピーが 1 つ増えます。また generic XDP ではローカルコピーも egress プログラムを通るため、カーネルは clone ではなく専用バッファを用意します。なお、plan 作成時に引いた devmap をそのまま使うため、devmap 差し替え中でも plan と broadcast が別々の版を参照することはありません。
5. egress プログラムはコピーごとに plan から自分の uplink 項目を探し、次の slot を 1 つ取り出します。続いて `bd_peer_map[{bd_id, slot}]` の peer へ H.Encaps.L2 または H.Encaps.L2.Red で encap し、FIB の結果に従って MAC を書き換えます。

ローカルの既知 unicast は bridge を通さず、`xdp_redirect_dev_as_arrived` で FDB の出力ポートへ送ります。tc への引き継ぎが必要なポートでは、先に引き継ぎを試みます。それ以外の native XDP では `bum_tx_map` を使い、見つからなければ `bpf_redirect` を使います。出力ポートが入力ポートと同じなら破棄します。devmap のない BD ではローカルの既知 unicast を bridge に渡します。

受信側（End.DT2 や End.DT2M の decap 後）は、FDB miss 時に bridge への redirect に代えて `bum_local_map[bd_id]` へ broadcast します。この map はローカル AC のみを含み、各エントリに付いた egress プログラムがコピーをそのまま送出します。native XDP ではコピーに BUM metadata がありません。generic XDP では ingress プログラムが decap 後の flood を示す plan（`decap`）を書き込みます。DF と RX split horizon の判定はその前に通常どおり行います。segment の有無が混ざる BD や複数 segment を持つ BD で一部ポートを外す flood は、tc モードと同じく tc へ渡して残りのポートへ送ります。詳しくは [srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon) を参照してください。

devmap は control plane が `headend_l2_map`、`bd_peer_map`、BD モードから組み立て直します。契機は HeadendL2 の作成・削除、flood slot の BdPeer の作成・更新・削除、起動時、および経路変化時です。RT2 や segment peer のように flood 対象外の peer を更新しても、devmap は組み立て直しません。新しい内側 map を作ってから外側 map のエントリを差し替えます。内側 map のサイズは、入れるエントリ数（ローカル AC デバイスと slot の合計）を 2 のべき乗に切り上げた値（最小 4）です。broadcast は `DEVMAP_HASH` のバケットをすべてたどるため、小さい BD ほど小さい devmap で済みます。

組み立てのたびに番号を振り、slot のキーにその番号を埋め込みます。差し替え前に、今回 devmap に入れた slot 集合と番号を `bum_slots_map[bd_id]` へ書き込みます。差し替えの最中に処理されたフレームが番号と集合を別々の版から読んでも、誤った宛先へ送ることはありません。devmap に含まれない番号はキー不一致で tc モード経路へ回り、集合から漏れた slot コピーは plan に項目がないため egress プログラムが破棄します。

ingress プログラムは、この集合の slot だけを該当番号のキーで devmap から検索します。1 つでも見つからなければ、差し替え中かデバイス登録解除でエントリが消えた別版の devmap です。plan にない slot のコピーを出さないよう、このフレームは tc モード経路へ回して `BUM_XDP_FALLBACK` を数えます。集合が空の BD は slot エントリを持たない `bum_local_map[bd_id]` で broadcast します。作成前やローカル AC 不在などで devmap がない BD も tc モード経路にフォールバックし、`BUM_XDP_FALLBACK` を数えます。組み立て時にすでに device が消えている AC は外し、消失を検出した最初の 1 回だけ BD ID と ifindex を警告 log に記録します。
AC や uplink slot の追加中にデバイスが消えた場合は警告を出し、そのエントリを外して処理を続けます。存在するデバイスを追加できない場合は後述の組み立て失敗として扱います。

xdp モードで正しく扱えない次の 5 種類の BD には、control plane は devmap を作りません。

- `vinbero vrf irb-attach` で IRB gateway を持つ BD です。ホストは anycast gateway を bridge 越しの ARP/ND で解決しますが、xdp モードは BUM を bridge に届けません。
- AC の VLAN ID が揃っていない BD です。後述のとおり、xdp モードはフレームを VLAN tag ごとそのまま送ります。
- ローカル AC デバイスと flood slot の合計が 256 を超える BD です。
- flood slot の peer が使う uplink が 9 個以上ある BD です。次節のとおり plan が保持できる uplink は 8 個までです。
- AC によって peer の uplink 解決結果が割れる BD です。詳しくは [ECMP の underlay](#ecmp-の-underlay) を参照してください。

該当する BD は BUM も既知 unicast も tc モードと同じ経路（tc 複製と bridge）を通り、BUM は `BUM_XDP_FALLBACK` に数えます。状態が変わった際に 1 回だけ理由を警告ログへ出します。構成が解消されれば次の組み立てで xdp モードへ戻ります。なお、その間も MAC 学習の通知は XDP の学習から発行されます。

xdp モードの BD ではカーネルの bridge が MAC を学習しません。そのため XDP の学習イベントと、リモートエントリを持つ MAC のローカル受信イベントを ring buffer（`fdb_event_rb`）で通知し、EVPN RT2 自動広告に使います。ring buffer 枯渇を防ぐため、2 ポート間を往復する移動通知は CPU ごとに毎秒 64 回までに制限します。リモートエントリのローカル受信通知は MAC ごとに毎秒 1 回、かつ CPU ごとに毎秒 64 回までです。詳細は [srv6_bgp.md](srv6_bgp.md) を参照してください。xdp モード BD では bridge の FDB 通知を無視し、新規学習や移動の通知漏れは FDB エージング周期で `fdb_map` から補います。

tc モード（fallback を含みます）でも watcher は `fdb_event_rb` を読み、ホストが戻っても bridge が通知を出さない場合に備えます。
AC の port 自体をその BD の bridge に所属させてください。
Ethernet Segment 上では、`--auto-esi-routes` が有効で、受信 RT2 の ESI が回線の 0 以外の ESI と一致するときだけ、XDP がその送信元 MAC を通知します。
この設定が有効なら、どちらのモードでも、core から動的に学習した remote entry をホストからのフレームで local entry に戻せます。
通知を取りこぼした場合は、条件を満たす次のフレームか bridge の学習通知が必要です。

エージングの動作もモードで異なります。tc モードでは bridge が保持するローカル MAC を既定 300 秒の bridge エージングで消し、RT2 を取り下げます。bridge にない MAC（リモート通信のみのホストを XDP が再学習したもの）は、`fdb_aging_seconds: 0` でも 300 秒未使用で消して RT2 を取り下げます。xdp モードの MAC は bridge に載りません。そのため `fdb_aging_seconds: 0` のときは vinberod が 30 秒ごとに確認し、300 秒未使用のローカル MAC を消して RT2 を取り下げ、あわせて通知漏れを補います。

### 複製計画（plan）

同じフレームのコピーは内容が同一であり、同じ uplink へ向かうコピーは出力デバイスも同一です。egress プログラムはコピー単体から宛先 peer を判別できないため、ingress プログラムが broadcast 直前にフレームごとの plan を書き込みます。

| map | 型 | 中身 |
|---|---|---|
| `bum_seq` | `PERCPU_ARRAY`（1 エントリー、u64） | CPU ごとの通し番号。AC から入った BUM フレーム 1 つごとに `seq = (*p)++`。generic XDP では decap 後の flood ごとにも数える（その plan は `decap` を示すだけ） |
| `bum_plan_ring` | `PERCPU_ARRAY`（1024 エントリー、各 128 バイト） | `seq & 1023` の位置に、そのフレームの plan |

plan の中身は次のとおりです。

- 照合用の `seq`、送信元 AC の ifindex と `vrf_id`、`bd_id`、フレーム長
- uplink ごと（最大 8 個）の項目として、uplink の ifindex、送信対象 slot の 32 ビット集合（ビット i が slot i で小さい順に割り当て）、個数 `n`、割り当て済み数 `next_idx`、そのデバイスがこの BD のローカル AC を兼ねるかを示す `local`（送信元 AC 自身なら 0）を保持します。devmap に slot エントリがある全 uplink について、送る slot が 0 個でも項目を作ります。
- 共有バッファ検出用として、ingress 時点の `ctx->data` を記録します。

送る slot は ingress で決定します。対象は `bum_slots_map` に含まれ、devmap と `bd_peer_map` の両方に存在し、`HEADEND_FLAG_FLOOD_EXCLUDE` が立っていない slot です。さらに RFC 9252 の split horizon に従い、送信元 AC と同じ Ethernet Segment に属する slot を除外します。uplink には devmap エントリの ifindex を使います。判定規則は tc モードの `tc_dispatch_bum_clones` と同じで、split horizon で除いた slot は `SPLIT_HORIZON_TX` に数えます。CPU 数 × 1024 × 32 slot 分の容量消費を避けるため、encap ヘッダは plan に入れず egress プログラムが `bd_peer_map` から引きます。

egress プログラムの手順は次のとおりです。

1. 担当する `seq` と送信元 AC を特定します。generic XDP ではこの CPU の最新 seq（`bum_seq` の値 − 1）と `ctx->ingress_ifindex` を使い、native XDP では後述のとおりコピーが運ぶ metadata から読みます。
2. `bum_plan_ring[seq & 1023]` を引き、plan の `seq`、送信元 AC、フレーム長がコピーと一致するか確認します。一致しなければ破棄して `BUM_PLAN_STALE` を数えます。
3. `ctx->egress_ifindex` で uplink 項目を探し、`idx = next_idx++` とします。項目がなければ slot エントリのないデバイス（ローカル AC）へのコピーなので、そのまま `XDP_PASS` で送ります。ただし送信元 AC 自身なら自フレームの戻りコピーなので数えずに破棄します。BD のローカル AC（flood devmap のキー）でない場合は、組み立て直し中に plan の集合から漏れた slot コピーを非 encap で送出しないよう破棄し、`BUM_PLAN_SURPLUS` を数えます。
4. `idx < n` なら、集合の `idx` 番目の slot の peer へ encap し、FIB の出力先がエントリの uplink と一致することを確認したうえで `XDP_PASS` で送ります。
5. `idx == n` かつ `local` が 1 なら、そのデバイスのローカル AC 向けコピーとしてそのまま `XDP_PASS` で送ります。コピーはすべて同一のため、どれをローカル用にしても結果は変わりません。
6. それ以外は破棄し、`BUM_PLAN_SURPLUS` を数えます。devmap には uplink 配下の peer 数だけエントリがあるため、split horizon や `HEADEND_FLAG_FLOOD_EXCLUDE` で ingress が除いた分だけコピーが余ります。入力ポートが uplink を兼ねる場合、slot を使い切った後の最初のコピーは送信元 AC 自身向け（`local` は 0）なので数えずに破棄します。

### generic XDP と最新 seq

generic XDP の broadcast は、ingress プログラムが返った直後に同じ CPU の同一呼び出し内で各コピーの devmap プログラムを順に実行します。呼び出し経路は `do_xdp_generic`、`xdp_do_generic_redirect`、`dev_map_redirect_multi`、`dev_map_generic_redirect` です。この区間は NAPI や backlog の softirq、threaded NAPI、tun の `local_bh_disable` により BH が無効化されています。同じ CPU で別フレームの ingress プログラムが割り込まないため、egress プログラムから見た最新 seq は必ずそのコピーのフレームの seq になります。generic XDP は devmap プログラムへ metadata を渡さないため、この性質を利用します。

PREEMPT_RT カーネルは例外です。`CONFIG_PREEMPT_RT_NEEDS_BH_LOCK` がないと BH 無効区間同士が同一 CPU で入れ替わり得るため、この前提が成り立ちません。`bum_seq` の更新も同様の前提に依存するため、`/sys/kernel/realtime` が 1 のカーネルでは generic、native を問わず xdp モードの起動を拒否します。

フレーム識別に `ctx->data` のアドレスは使えません。[コピーがバッファを共有するカーネル](#コピーがバッファを共有するカーネル) の修正が入ったカーネルでは、egress プログラム付きコピーが個別のバッファに複製されます。アドレスが ingress 時と一致しないため、plan 照合には seq、送信元 AC、フレーム長の 3 つを使います。

### native XDP（`device_mode: driver`）

native XDP は redirect したフレームを CPU・出力デバイスごとの bulk queue にためます。devmap プログラムは NAPI poll 末尾の flush（`bq_enqueue` から `bq_xmit_all`）でまとめて実行されるため、その時点では最新 seq が後続フレームのものに変わっていることがあります。そこで ingress プログラムは broadcast 直前に、フレーム前方へ 16 バイトの `struct bum_xdp_meta` を書き込みます。中身はマーカー、送信元 AC、seq の 3 項目です。broadcast コピー（`xdpf_clone`）は headroom ごと複製されるため、全コピーが同じ metadata を運びます。egress プログラムはそこから seq と送信元 AC を読み、metadata を取り除いてから encap します。flush は同一 CPU の同一 poll 内で行われます。1 poll のフレーム数（NAPI budget）はリングの 1024 エントリより十分小さいため、plan は上書き前に消費されます。万一上書きされても seq 照合で `BUM_PLAN_STALE` になります。

各コピーが uplink 項目からどの slot を取るかは plan の `next_idx` で決まります。plan は CPU ごと、項目は uplink ごとの状態であり、同一 uplink のコピーは同じ bulk queue に入って同一 CPU で順に処理されます。

native XDP の bulk queue は、flush 後最初に入ったフレームの devmap プログラムを `bq_enqueue` で記録します。そして poll 終了までその queue の全フレームに同じプログラムを実行します。プログラムのないフレームが先に入ると、その poll の BUM コピーが egress プログラムを通らず、リモート向けコピーが未 encap のまま送出されてしまいます。逆にプログラムのある queue に入ったローカル向けコピーは、リモート向けコピーと区別できる必要があります。これを防ぐため、native XDP で xdp モードを動かす際は、BD の devmap が送るデバイスの queue で常に egress プログラムが動くようにします。

- 2 つの BD devmap（`bum_flood_map` と `bum_local_map`）では、ローカル AC を含む全エントリに egress プログラムを付けます。プログラムは BUM の metadata がないフレーム（decap 後 flood のコピー）をそのまま送出し、metadata があるコピーは plan で振り分けます。slot エントリのないデバイスへのコピーはローカル AC 向けのため、metadata を外してそのまま送ります。
- BD の devmap が送るデバイス（ローカル AC と slot の uplink）への redirect は、すべて `bum_tx_map`（ifindex から `{デバイス, bum_remote_egress}` へのマップ）を通します。メインプログラムの redirect はすべて `xdp_redirect_dev` を使い、`bum_tx_map` にある出力デバイスにはこの map で、それ以外には `bpf_redirect` で送ります。XDP redirect 非対応デバイスは、この map を引く前に tc へ渡すため queue に入りません。詳しくは [forwarding_model.md](forwarding_model.md#xdp-の-redirect-を受けない-device-への転送) を参照してください。egress プログラムは metadata のない unicast フレームをそのまま送ります。control plane は BD の devmap を入れる前に該当デバイスを `bum_tx_map` に加えます。一度加えたデバイスは取り除きませんが、どの BD も使わなくなったデバイスへのフレームが egress プログラムを 1 回通るだけです。
- 他ホストの native XDP から redirect されたフレームが metadata を持ったまま届くことがあるため、ingress プログラムは受信フレームの metadata を最初に 4 バイトの 0 で置き換えます。詳しくは [forwarding_model.md](forwarding_model.md) を参照してください。
- この仕組みにより、あるデバイスが AC と uplink を兼ねていても（同一 BD でも別 BD でも）、そのデバイスの queue に入るフレームはすべて egress プログラムを通ります。BD の組み立て順にかかわらず、プログラムのないコピーは混ざりません。
- 新しいデバイスを `bum_tx_map` に加えたときは、直前にプログラムなしで redirect した NAPI poll の完了を待つため、BD の devmap を入れる前に 10 ms 待ちます。全 BD を組み立て直すときは全デバイスを先に加えて 1 回だけ待ち、XDP プログラム attach 前の起動時組み立てでは待ちません。
- `bum_tx_map`（256 エントリ）にデバイスを加えられない BD には devmap を作らず、警告を出して tc モードで動かし、`BUM_XDP_FALLBACK` に数えます。

native XDP ではコピーごとに別バッファが確保されるため、次節の問題は起きず、起動時の確認も行いません。

### コピーがバッファを共有するカーネル

`bpf: Run generic devmap egress prog on private skb` の修正が入っていないカーネルでは、generic XDP の broadcast コピー（`skb_clone`）がすべて同じパケットバッファを共有します。egress プログラムがフレーム先頭に書いたヘッダが共有領域に入るため、送信待ちの全コピーが最後に書かれたヘッダを持ってしまいます。xdp モードはコピーごとに別 peer 宛てのヘッダを書くため、このようなカーネルでは使えません。

vinberod は起動時に次の手順で実機確認を行います。

1. 使い捨ての network namespace を作り、その中に veth ペアを置きます。
2. 片側に generic XDP プログラムを付け、受け取ったフレームを同じ veth を指す 2 つの devmap エントリへ broadcast させます。2 つのエントリの egress プログラムは、フレームにそれぞれ異なる値を 1 バイト書き込みます。
3. 反対側から通常の `AF_PACKET` ソケットで 3 フレームを送り、戻ってきたコピーの値を比べます。1 フレームの 2 コピーの値が異なれば、コピーは別々のバッファにあります。

所要時間は 40 ms ほどで、確認終了後に namespace と veth は削除します。

コピーがバッファを共有していた場合や、network namespace を作れないなど確認自体に失敗した場合は、xdp モード設定の BD を tc モードで動かします。理由付きの警告（`xdp BUM replication unavailable on this kernel`）をログに出し、その BD の BUM フレームを `BUM_XDP_FALLBACK` に数えます。ローカル flood と MAC 学習は tc モードと同じくカーネルの bridge が担います。

egress プログラム側でも念のため共有を検出します。コピーの `ctx->data` が plan に記録した ingress 時のアドレスと同じなら共有バッファとみなし、encap するのは最初の 1 コピーだけにして 2 つ目以降は破棄し、`BUM_SHARED_BUFFER` を数えます。

## 要件と制約

- generic XDP または native XDP（`internal.bpf.device_mode: generic` または `driver`）で動作し、offload は使えません。
- PREEMPT_RT カーネルでは使えず、起動時に拒否します。
- generic XDP では、broadcast コピーごとに個別バッファを割り当てるカーネルが必要です。未対応カーネルでは前節のとおり tc モードで動きます。
- native XDP では 2 つの条件が必要です。1 つ目は AC ドライバが XDP metadata を扱えること（tc モードの VNBU マーカーと同じ条件）です。非対応ドライバでは BUM フレームが tc モード経路へ回り、`BUM_XDP_META_FAIL` を数え、tc モードと同様にリモートコピーは作られず bridge のローカル flood のみとなります。2 つ目は redirect 先の全デバイスが XDP redirect を受けられること（ドライバが `ndo_xdp_xmit` を持ち、veth は対向側に XDP プログラムがあるか GRO が有効であること）です。BD の devmap は XDP のみで送出し、非対応デバイスを tc へ渡す仕組み（[forwarding_model.md](forwarding_model.md#xdp-の-redirect-を受けない-device-への転送)）は使いません。また、BD の devmap が送るデバイス（AC と uplink）への unicast redirect もすべて egress プログラムを 1 回通るため、その分わずかに遅くなります。
- native XDP では、同一ホスト上の vinbero 以外の XDP プログラムから、BD の devmap が送るデバイスへ `bpf_redirect` しないでください。`bum_tx_map` を通らない redirect は前述の bulk queue の前提を破ります。vinbero の plugin は読み込み時検査で `bpf_redirect` を拒否するため、この心配はありません。
- flood の対象は BD の HeadendL2 で登録した AC のみです。bridge のほかのポートや bridge 自身には届きません。
- AC の VLAN tag はローカルコピー、既知 unicast、リモートコピーのいずれでもそのまま運びます。BD の全 AC が同じ VLAN ID なら、ポートそのものをメンバーにした bridge と同じ結果になります。リモート PE からのフレームは AC の tag を持ったままのため、AC の VLAN デバイスを bridge メンバーにすると送出時に 2 つ目の tag が付いてしまいます。詳しくは [bridge_domain.md](bridge_domain.md#data-plane-が扱えない構成) を参照してください。この問題は xdp モードでは bridge へ fallback したフレーム（`BUM_XDP_FALLBACK`）のみ、tc モードでは bridge が flood する全 BUM と VLAN デバイスを指す FDB の既知 unicast で発生します。VLAN ID が混在する BD では、別の AC での tag の扱いが bridge 構成に依存します。同じポートの異なる VLAN 間も bridge を通って初めて通信できます。このため、その BD は tc モードで動かします。
- 上限は、devmap が 1 BD あたり 256 エントリ（ローカル AC デバイスとリモート slot 最大 32 個の合計）、flood slot の uplink が 1 BD あたり 8 個、xdp モードの BD が 4096 個までです。上限を超える BD は tc モードで動かします。
- メモリ使用量は `bum_plan_ring` が CPU ごとに 128 KiB（128 バイト × 1024）、CPU 数に依存しない `bum_slots_map` が 512 KiB、`bd_flood_slots_map` が 256 KiB です。
- egress プログラムは出力デバイスを変更できません。FIB の結果が devmap の uplink と異なるコピーは破棄して `BUM_UPLINK_MISMATCH` を数えます。uplink の決定方法と経路変化への追従は [ECMP の underlay](#ecmp-の-underlay) を参照してください。
- egress プログラムは、next hop の neighbour エントリが未解決のコピーをカーネルへ渡して解決させることができません。そこで control plane は devmap 組み立てのたびに、各 slot の uplink の next hop（経路の gateway、on-link なら peer 自身）を managed neighbour エントリ（`NTF_EXT_MANAGED`、`ip neigh` の `managed extern_learn`）として登録します。カーネルは通信がなくても解決を維持し、無応答時も定期的に解決を試みます。`extern_learn` は失敗中のエントリが GC で消えないようにするためのフラグです。permanent や noarp の静的エントリと、すでに `NTF_EXT_MANAGED` が付いたエントリは変更しません。BUM の処理で managed にしたエントリは protocol 241 を持ち（`ip neigh show proto 241`）、slot 未使用化や vinberod 停止後も残ります。未解決のコピーは破棄して `BUM_EGRESS_NO_NEIGH` を数えます。
- devmap の MTU 確認は encap 前の長さで行われるため、uplink の MTU は内側フレーム、外側 IPv6、SRH の合計以上にしてください。
- generic XDP の devmap broadcast は、カーネルが受け付けない最初のメンバー（`IFF_UP` のない down デバイス、またはフレームより MTU が小さいデバイス）で停止します。後続メンバーにはコピーが届かず、`BUM_XDP_FLOOD` だけは加算されたままになります。そこで generic XDP では、control plane が down した AC と slot の uplink を devmap から外し、device watch で up に戻った際に戻します。外した slot は uplink 解決不可時と同様にログへ出します。`graceful_restart` で vinberod 停止中は devmap を再構築しないため、停止中に up になったメンバーへの配送は次回起動後から、停止中に down になったメンバーは次回起動まで後続への broadcast を止めます。なお carrier 喪失だけでは停止しません。MTU はこの方法で扱えないため、BD の全 AC を同じ MTU にし、uplink はそれに encap 分を足した値以上にしてください。AC より MTU が小さいメンバーがあれば、両方を挙げた警告を 1 回ログに出します。native XDP は受け付けないメンバーを飛ばすため、影響はそのメンバーのみとなり、down したメンバーも devmap から外しません。
- native XDP では、1 BUM フレームのリモート向けコピー（slot 数分）が uplink の XDP 送信キューにまとめて入ります。カーネルは NAPI poll 末尾の flush で受信側を起こすため、1 poll で多数の BUM フレームを受けると送信先キューから溢れることがあります。veth の受信リングは 256 フレームで、slot 32 個の BD では BUM フレーム 8 つ分です。溢れたコピーはカーネルが破棄して送り側 veth の `ethtool -S` の `tx_queue_<n>_xdp_xmit_errors` に数えますが、vinbero の統計では encap 時点で `BUM_EGRESS_TX` に数えたままになります。
- BD の flood devmap はリモート slot に egress プログラムを持ち、egress プログラムは `bum_flood_map` を参照するため循環参照になります。devmap と map of maps には `PROG_ARRAY` のように最後のユーザ参照終了時に中身を空にする仕組みがないため、そのままでは vinberod 終了後も map とプログラム（CPU ごとの `bum_plan_ring` を含み 1 回あたり約 2 MB）が残ります。vinberod は停止時に `bum_flood_map` を空にして循環を切ります。`pin_maps` 有効時は flood devmap 作成前に load ごとの `bum_flood_map` を `<pin_maps.path>/links/progs/<id>/` に pin し、クラッシュした分も次回起動で空にして外します。pin に失敗した load は flood devmap を作らず tc 経路で複製し、`BUM_XDP_FALLBACK` に数えます。`pin_maps` 無効でクラッシュした場合はホスト再起動まで残ります。`graceful_restart` 時は停止中も attach したまま flood を続けるため空にせず、次回起動時にどのデバイスでもその load の program が動作しなくなった時点で空にします。program の差し替え後、`graceful_restart` を無効にした起動時、その load を使う pin 済み link がない起動時（前回の起動が途中で失敗した場合など）が該当します。空にできなかった pin は残し次回再試行します。詳しくは [persistence.md](persistence.md#xdp-program-の-attach) を参照してください。

## ECMP の underlay

peer への経路が複数 uplink に分かれる ECMP 環境でも、xdp モードは各 peer に 1 本の経路で 1 コピーずつ送ります。tc モードと同じく BUM の flow label は 0 であり、peer ごとの経路はフレーム単位では変わらず、uplink への分散は peer 単位になります。

カーネルの multipath は送信元、宛先、flowinfo、L4 ポートのハッシュで next hop を選びます。egress プログラムの `bpf_fib_lookup` が渡す引数は、送信元の encap アドレス、宛先の先頭セグメント、および他フィールドの 0 です。control plane も同じ引数で同じヘルパを呼ばなければ一致しません。宛先だけを使う `ip route get` ではハッシュ入力が異なるため一致しません。そこで uplink は次の手順で決定します。

- map を持たない XDP プログラム `bum_uplink_probe` を `BPF_PROG_TEST_RUN` で実行します。このプログラムは egress プログラムと同じ関数（`srv6_fib_lookup_v6_params`）で `bpf_fib_lookup` を呼びます。入力は `fib_params.ifindex` に BD の AC、`ipv6_src` に encap 送信元、`ipv6_dst` に先頭セグメントです。AC の `vrf_id` も front door と同じく `ingress_vrf_map` から読んで渡し、0 以外なら egress プログラムと同様に main table を直接引きます。詳しくは [vrf.md](vrf.md#encap-の外側の経路) を参照してください。
- 出力の `fib_params.ifindex` が uplink、`ipv6_dst` が next hop（経路に gateway がなければ宛先のまま）です。`BPF_FIB_LKUP_RET_NO_NEIGH` でも両値が取れるためそのまま使い、この next hop に対して managed neighbour エントリを作成します。同じ ECMP で別の next hop を選んだ peer が増えれば、その分のエントリも増えます。
- 同一 BD に複数 AC がある場合は AC ごとに実行します。ハッシュ自体は入力デバイスを使いませんが、table 選択（iif の ip rule や VRF）は AC に依存します。テナント VRF の AC は main table を直接引くため ip rule に左右されません。一部 AC のみ経路なしの場合を含め AC ごとに答えが割れる BD は 1 つの devmap で表せないため、devmap を作らず警告を出して tc モード経路で動かし、`BUM_XDP_FALLBACK` に数えます。tc モード経路ではフレームごとに該当 AC で FIB を引くため AC ごとの table どおりに送れ、未解決コピー破棄を防ぐため全 AC の next hop について neighbour エントリを管理します。組み立て直しで AC の答えが揃えば xdp モードへ戻ります。消えた AC デバイスは無視し、同一 uplink 上で AC ごとに別 next hop を選ぶ場合はそれぞれの neighbour エントリを管理します。

経路の watcher は次の契機で 200 ms の debounce を挟み、全 BD の devmap を組み立て直します。

- route 通知、nexthop object（`RTNLGRP_NEXTHOP`）通知、IPv6 ip rule（`RTNLGRP_IPV6_RULE`）通知を受けたときです。group メンバー削除や `nexthop_compat_mode=0` など route 通知が出ない変更を拾うためです。
- HMAC TLV 付き seg6 encap など netlink ライブラリが読めなかった route 通知を検出したときです。購読はその通知を飛ばして報告します。別プロセスが route group へ送ったメッセージは経路が変わらないため再構築しません。
- 1 秒ごとの確認で、egress プログラムが `BUM_UPLINK_MISMATCH`、`BUM_EGRESS_NO_NEIGH`、または FIB lookup 失敗による `BUM_EGRESS_DROP` を数えたときです。通知なしで next hop が変わる場合（`fib_multipath_hash_policy` 3 の hash field や seed 変更、hash-threshold nexthop group での gateway neighbour の FAILED/INCOMPLETE 遷移、carrier 変化、device down による nexthop 削除など）に備え、uplink・next hop・neighbour エントリを作り直します。carrier 変化などで neighbour が flush された場合も回復します。BD peer は encap next hop keeper の宛先でもあるため、同じ next hop のエントリは keeper も flush の約 200 ms 後に再作成し、carrier 復帰後すぐ解決し直します。詳しくは [vrf.md](vrf.md#encap-の-next-hop-の-neighbour) を参照してください。この監視（`bum_uplink_resync`）は `enable_stats` の設定に関係なく動作します。
- 30 秒ごとの再試行です。対象は uplink 未解決で外れた slot、AC の答えが割れて tc モード動作中の BD、組み立て失敗の BD、消えた AC や uplink、および managed 化に失敗した slot の next hop（成功するか 10 回連続の再構築で試行対象から外れるまで）のいずれかがあるときに限ります。これらはコピーを出さずカウンタで検知できないことが多く、AC の forwarding sysctl など通知の出ない原因解消を拾うためです。外れた slot のログは初回と原因変化時のみ警告とし、再試行中は debug レベルにします。

次の場合は 200 ms 待たずに組み立て直します。

- 起動時にこれら通知の購読を開始したときです。起動時組み立てから購読開始までの間の変化を取りこぼさないためです。
- front door の分類（`ingress_vrf_map` と `ingress_policy_map`）が変わったときです。AC の `vrf_id` が変わるとコピーの引き方が変わるためです。
- IRB gateway や policy の変更時にも全 BD が対象です。member の link 状態や MTU が変わったときは、影響を受ける BD だけが対象です。

BD の devmap 組み立てに失敗したときは、その BD の devmap を外して tc モード経路へ切り替えます。map 作成、メンバー追加、元 map や VRF map の読み込み、uplink probe、差し替えのいずれの失敗もこれに該当します。古い devmap には外れた AC や旧 peer 構成が残っている一方、tc モード経路はフレームごとに map を読むためです。失敗前に引けた slot の next hop はその場合も managed にし、外した BD は 30 秒ごとの再試行で再構築します。消えた device は devmap から外し、復帰時に再試行で戻します。
全 BD の再構築で `headend_l2_map`、IRB map、または devmap 外側 map を読めなかったときは、全 BD の devmap を外して同様に再試行します。

再構築しても devmap 内容が変わらず実エントリも残っている BD では、map 差し替えを行わず neighbour エントリの維持だけを行います。デバイス登録解除時にカーネルが devmap からエントリを消すため、存在確認は毎回行います。これにより、無応答 gateway などで破棄が続いても毎秒の再構築負荷は低く抑えられます。外した slot の再試行も同じ仕組みです。なお、組み立て直し前に落ちたコピーは戻らないため、経路変更直後は少数のフレームがカウンタに計上されて破棄されることがあります。

## xdp モードで失う bridge の機能

| 機能 | xdp モード | 理由 |
|---|---|---|
| STP / RSTP | 使えない | BPDU も devmap で flood され、bridge が受け取らない |
| IGMP / MLD snooping | 使えない | multicast はすべて BD 全体へ flood する |
| bridge netfilter（nftables bridge family、ebtables） | 効かない | フレームが bridge を通らない |
| `bridge fdb show` での可視化 | 見えない | 学習は `fdb_map` だけ（`vinbero fdb list` で確認する） |
| bridge に運用者が設定した IP | 使えない | 宛先がホストの BUM もホストに渡らない |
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

tc モードは、失ったコピーを 2 つのカウンタに数えます。`BUM_TC_CLONE_FAIL` は `bpf_clone_redirect` が作成または配送できなかった clone 数です。`BUM_TC_COPY_DROP` は tc が copy device 上または送信元 AC 上で破棄したコピー数です。

`BUM_TC_COPY_DROP` になる主な原因は次のとおりです。

- BD や slot の範囲外、または slot に peer がない場合です。
- `HEADEND_FLAG_FLOOD_EXCLUDE` や送信元 AC と同じ Ethernet Segment による flood 除外対象です。
- tc が受け取らなかったコピー（[fdb_vrf.md](fdb_vrf.md#bum転送)）、GSO パケット、または VLAN tag が 3 つ以上あるフレームです。
- 外側ヘッダ領域の不足、または外側ヘッダの経路・解決済み neighbour がない場合です。

tc モードの clone は 1 つずつカーネルの CPU ごとの backlog（`netif_rx`）を通ります。backlog はその CPU の全デバイス合計で `net.core.netdev_max_backlog` 個（既定 1000）まで保持できます。1 フレームが flood peer 数分の枠を使うため、peer 32 個の BD に 64 フレームがまとめて届くと 2048 枠が必要です。溢れた分はカーネルが破棄して `BUM_TC_CLONE_FAIL` に数えます。backlog が埋まっている間は、同一 CPU 上の他デバイス（veth や tun、RPS 使用 NIC）のフレームも失われ、`/proc/net/softnet_stat` の 2 列目に計上されます。flood peer が 16 以上ある環境では、`netdev_max_backlog` を増やすか xdp モードを使ってください。
