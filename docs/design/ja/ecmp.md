# ECMP path group と fast reroute

## 概要

このドキュメントは、headend の転送先を複数 path に分散する ECMP path group のデータプレーン設計を説明します。headend map のエントリは 1 つの segment list しか持てません。同一 VPN prefix を複数の PE が広告した場合、エントリが ECMP path group を参照することで、最大 8 path の重み付き集合へ分散します。あわせて、userspace の prober が 1 ワードの書き込みで path 単位の生死を反映できる仕組みを用意しています。

対象範囲はデータプレーン（eBPF map、XDP の選択ロジック、`pkg/bpf` の API）です。加えて BGP からの path 集約、EVPN aliasing、および path 単位の生死を検知する prober も扱います。

## map 構成

group の定義は 3 つの map に分かれます。書き手ごとに map を分けることで、それぞれの更新を原子的な値の差し替えとして扱えます。

| map | キー | 値 | writer |
|------|------|------|------|
| ecmp_group_map | group_id (u32) | num_paths + weight[8] + primary + flags | control plane |
| ecmp_path_map | {group_id, path_index} | headend_entry (path 1 本の完全な encap 定義) | control plane |
| ecmp_live_map | group_id (u32) | u64 liveness bitmap (bit i = path i up) | prober |
| ecmp_group_owner_map | group_id (u32) | owner tag | control plane (userspace のみ) |

`headend_entry` には `group_id` フィールドを追加しています。0 が sentinel で、従来どおり単一 path エントリとして動作します。非ゼロの場合は dispatcher が group を解決し、選んだ path の `headend_entry` を通常の tail call へ渡します。path 側エントリは書き込み時に `group_id` を 0 に強制するため、group が別の group を参照することはありません。

ECMP の各 member は、`headend_entry` に mode、`src_addr`、`policy_id`、および service SID の畳み込みに必要な情報を持ちます。経路を受け取った時点で SR Policy がなくてもこの情報を記録し、SID Structure の変更で値が変われば member と fallback エントリを書き直します。`resolve_sr_policy` は member を選んだあと、その policy の最後の [C-SID container](usid.md) に service SID が収まるかを判定します。policy を変更しても group や経路自体は書き換えません。probe の宛先は引き続き PE のアドレスのため、データパケットと probe で SRH の有無が異なることがあります。

NEXT container が 1 つだけの場合、service SID を畳み込むと外側の宛先アドレスが変わります。underlay 経路が on-link のときは、[neighbour 管理処理](vrf.md) がその宛先自体を隣接解決する必要があります。headend 書き込み時に policy があれば畳み込み後の宛先も通知します。後から policy が届いたり変わったりした場合は、30 秒ごとの全件再同期で新しい宛先を拾います。neighbour が解決するまでは L3 headend が `XDP_PASS` でカーネルへ渡し、カーネルが再同期を待たずに隣接解決して転送します。

## 選択ロジック

dispatcher（`process_headend_v4/v6`）は headend map に一致したパケットの inner flow を jhash で計算します。入力は通常 5-tuple ですが、fragment、未知プロトコル、および拡張ヘッダ付き IPv6 は `{src, dst, proto}` の 3-tuple に落とします。TCP、UDP、UDP-Lite、SCTP、DCCP は先頭 4 byte が `{sport, dport}` のため同じ手順で読み取れます。

[plugin の headend](cplane-plugin.md#headend-の経路の切り替え) では、XDP が生存 path の bitmap と tier 0 のマスク（`primary`）の論理積を取ります。生存する primary があればその中から、なければ生存する全 path から選びます。bitmap が未登録の場合は全 path を生存とみなします。全 path が停止した場合、`flags` の bit 0 が立っていればパケットを破棄し、立っていなければ両 tier の全 path を候補にします。通常の group では両フィールドとも 0 です。

XDP は flow hash を候補の weight 合計で割った余りを求め、weight の累積値と比べて path を選びます。候補や weight が変わると、生存している path のフローも別 path へ移ることがあります。

group ID は VPN が 1、plugin が `0x40000000`、EVPN が `0x80000000` から始まります。plugin の採番では、以前の VPN 用 ID、起動時に pin されていた group、owner 記録、headend に残る ID をすべて避けます。`0x7fffffff` に達すると、使用中と予約済みの ID を飛ばしながら再び `0x40000000` から探します。

group の解決は `ecmp_resolve_headend` に集約しています。`group_id` があっても `ecmp_group_map` や path slot が見つからない場合は、親エントリ自身の segment list に fallback します。親が segment を持たない純粋な group 参照であれば `NULL` を返し、呼び出し元が破棄します。この契約を resolver 側へ集約することで、EVPN aliasing などの呼び出し元での破棄漏れを防いでいます。

## outer flow label entropy

同じ PE ペア間の encap トラフィックは外側の `{src, dst}` が全フローで同一になるため、underlay の中継ノードの ECMP が 1 本の経路に偏ります。これを防ぐため、dispatcher が計算した inner flow hash を RFC 6437 に従い外側 IPv6 の flow label（20 bit）へ書き込みます。Linux の IPv6 multipath hash は既定で flow label を含むため、中継ノードは追加設定なしで分散できます。

flow hash は group の有無にかかわらず headend を通る全パケットで計算します。H.Encaps 系と GTP 系の headend が `headend_ctx_flow_label` 経由で flow label に反映します。GTP 系では TEID もハッシュへ混ぜます。GTP-U ポートが固定の運用では外側 5-tuple が eNB と UPF のペアごとに定数となり、セッション単位の entropy が失われるためです。tc と XDP のどちらも BUM 複製の flow label は 0 のままです。hash が非ゼロなら label も必ず非ゼロになるよう畳み込むため、中継ノードがラベル付きフローと未ラベルフローを混同することはありません。

service programming の復路も同じ理由で flow label を設定します。End.AS と End.AD の復路は proxy 回線の外側 `{src, dst}` が固定のため、`ecmp_flow_hash_l3` で inner flow から hash を再導出して label に載せます。End.AM の復路はパケット自身の外側ヘッダをそのまま転送するため再導出しません。Ethernet 回線は inner が L2 フレームであり hash を計算しないため label 0 のままです。詳細は [service programming](service_programming.md) を参照してください。

これはアップグレード時の wire 挙動の変更を伴います。従来は外側 flow label が常に 0 でしたが、L2（リモート宛ての既知 unicast と `bd_id=0` の回線）、L3、GTP の encap および End.AS と End.AD の復路は非ゼロの label を持つようになります。label のバイト一致を前提にした外部検査やテストは更新が必要です。

データプレーンが転送のために実行する IPv6 FIB lookup では、パケットの flow label を `flowinfo` として `bpf_fib_lookup` に渡します。これにより、カーネル自身の転送と同じく複数 next hop の経路でフローが分散します。対象は中継の lookup（End、End.X、End.T、uN、uA、uT）、encap 外側の lookup、および decap した IPv6 パケットの lookup です。encap 外側では上記の計算済み label を使いますが、H.Insert はパケット自身の label を使い、End.B6.Encaps は label 0 を設定します。アップグレード時は既存フローが multipath 経路の別メンバーへ 1 回だけ移ることがあります。

一方、BUM 複製の lookup では `flowinfo` を 0 のままにします。control plane の uplink probe と同じ条件で lookup し、同一 uplink を選ぶ必要があるためです。詳しくは [bum_mode.md](bum_mode.md) を参照してください。IRB ルーティングの VRF lookup も `flowinfo` を 0 のままにします。また Traffic Class は渡しません。渡すと ip rule の `dscp` や `tos` 条件と照合され、DSCP ルールによるルーティングテーブル選択が変わってしまうためです。

## 更新の atomicity

double buffer は使わず、書き込み順序の規約で更新中の不整合を吸収します。

- path 1 本の差し替えは `SetEcmpPath` による `ecmp_path_map` への 1 回の Put で行い、HASH map の値差し替えとして RCU で原子的に反映されます。
- group の拡張時は path を先に書いてから `ecmp_group_info` を更新します。新しい `num_paths` を見た reader が path を miss しないためです。
- group の縮小時は `ecmp_group_info` を先に更新してから余剰 path slot を削除します。
- 更新の隙間で path lookup が miss しても dispatcher が親エントリへ fallback するため、数パケットが fallback 経路を通るだけで済みます。
- liveness の反映は `ecmp_live_map` の 8 byte 値 1 つの差し替えであり、prober と control plane が同じ要素を書くことはありません。
- `PutEcmpGroup` で group を再定義すると liveness bitmap は削除され fail-open の既定に戻ります。旧 path 集合の bit 位置を残すと prober の次回書き込みまで新 path が使われないためです。prober は group 変更後に再登録します。
- group の削除は、参照元の headend エントリを先に削除するか group なしに書き換えてから行います。fallback segment のない純粋な group 参照は group 削除後に設計どおり破棄となり、この層では逆参照を追跡しません。

## 永続化と restart

`ecmp_group_map`、`ecmp_path_map`、`ecmp_group_owner_map` は pin 対象です。pin された headend map のエントリが `group_id` を参照し続けるため、group 定義もあわせて保持する必要があります。`ecmp_live_map` は意図的に pin しません。再起動前の古い生死判定が path を blackhole しないよう、prober の再登録までは miss を fail-open として扱います。

## pkg/bpf API

- `PutEcmpGroup(groupID, paths []EcmpPath, owner)` は group 全体の登録と更新を行います。`EcmpPath` が path の encap 定義と weight を 1 つの構造体で束ねるため、並行スライスによる index ずれが起きません。`group_id` 0 と、未使用 slot の印である weight 0 の path は拒否します。
- `SetEcmpPath(groupID, pathIndex, entry, owner)` は既存 group の path 1 本を原子的に差し替えます。`num_paths` の範囲外は拒否します。
- `SetEcmpLive(groupID, bitmap)`、`GetEcmpLive`、`DeleteEcmpLive` は prober の fast reroute 用で、owner 管理の対象外です。
- `DeleteEcmpGroup` は owner を検証したうえで group info、path、liveness、owner を順に削除します。`ForceDeleteEcmpGroup` は owner を無視して削除します。
- `GetEcmpGroup` と `ListEcmpGroups` は状態参照用です。

vinberod は最初の path を書く前に、group_id ごとに owner を記録します。
再起動時に owner の記録があって group info がなければ、残った path を消してから ID を解放します。
起動時の log には、削除した path のうち最初の 32 本は group ID と path index を、残りは本数を記録します。

## 容量設定

設定の `settings.entries.ecmp_group.capacity` が `ecmp_group_map`、`ecmp_group_owner_map`、`ecmp_live_map` の容量になり、`ecmp_path_map` はその 8 倍（path slot 分）になります。既定値はそれぞれ 1024 と 8192 です。
control plane plugin には別に、全 plugin 合計で node あたり 1,024 group の上限があります。plugin ごとの上限（`settings.cplane_plugins.quotas.max_ecmp_groups`）は既定で 256 group です。

## plugin との共有

plugin の shared map partition では、`ecmp_group_map`、`ecmp_path_map`、`ecmp_live_map` の 3 つとも read-only に分類しています。liveness は userspace の prober のみが書く control plane 所有の状態です。plugin に書き込みを許すと prober の意図しない reroute を強制できてしまうため、読み取り専用としています。将来 BPF 側（たとえば TX エラー起点）で liveness bit を落とす実装を入れる時点で、`ecmp_live_map` を read-write へ変更します。

ECMP の追加に伴う SDK v4 の plugin ABI 変更で `headend_entry` と `tailcall_ctx` のサイズが変わりました。SDK v3 以前のヘッダでコンパイルした plugin ELF は、`PluginRegister` の `MapReplacements` サイズ検査より前に共有 map の BTF 検査（古い `lpm_key_v4` など）で拒否されることがあります。plugin は現在のヘッダ（`VINBERO_SDK_VERSION` 8）で再コンパイルしてください。

## BGP path identity

データプレーンが複数 path を持てても、受信側が path を区別できなければ group を組めません。gobgp は同一 NLRI に対する複数 PE の path を個別に配送しますが、送信元情報を落としてしまうと 2 台目の広告が 1 台目の更新と区別できなくなります。

そこで `RouteEvent` に `PathSource{Peer, PathID}` を載せています。`Peer` は学習元 neighbor で、自ノード発の path ではゼロ値になります。`PathID` は RFC 7911 の ADD-PATH 識別子で、ADD-PATH 未交渉時は 0 です。`PathID` は peer 内でのみ一意なため、path の識別は必ず `PathSource` の 2 つ組で行います。

変換は `pathToRouteEvent` の 1 箇所に集約しており、live の購読と loc-rib snapshot の両方がここを通ります。したがって path identity は watch、`ListRoutes`、replay のすべてに一貫して反映されます。

peer 設定の `add_paths_receive` で ADD-PATH の受信を交渉します。route reflector は既定で prefix ごとに best path だけを転送します。そのため reflector 配下で複数 PE の path を受けるには、この設定が必須です。iBGP full mesh では各 PE が直接 path を送るため不要です。Vinbero は自 NLRI に対して複数 path を広告しないため、送信方向は有効にしません。

## L3VPN の path 集約

受信した VPN 経路は `{VRF, family, prefix}` 単位で 1 つの ECMP group に集約します。RD はキーに含めません。同じ prefix を広告する PE は各自の RD を使うため、RD をキーに含めると 2 台目の PE の経路が別エントリになり 1 台目を上書きしてしまうためです。

trigger の owner も RD に依存せず、`OwnerBGPVPN` に空の RD を記録します。これによりどの PE の path でも同じ trigger を更新でき、1 台の PE が withdraw しても残る PE の path で転送を継続できます。

group は `{VRF, family, prefix}` ごとに独立して作成します。受信経路を import する VRF が複数ある場合、同じ path 集合であっても VRF ごとに別の group と trigger を持ち共有しません。別 VRF に入る PE の path が 1 つの group に混ざることはありません。group ID はノード全体で一意に採番し、追跡する宛先の上限（4096）も全 VRF の合計です。

path の識別子は `{origin, rd, etag, mac, PathSource}` です。`origin` で L3VPN、EVPN RT5、symmetric IRB の dual-TLV EVPN RT2 host 経路を区別します。`PathSource` で peer と ADD-PATH ID を区別します。

`LLGR_STALE` のない path が 1 本でもあれば、古い path をすべて group から除きます。残りの member は SID で重複排除し、SID の文字列昇順に並べて先頭 8 本を採用します。並び順を固定するのは、データプレーンが member 数の剰余で path を選ぶためです。Go の map 反復順に依存すると、同じ path 集合でも reconcile のたびに分散先が変わってしまいます。
同じ SID の広告が複数あってもその SID への配分が増えないよう、member は SID ごとに 1 つにします。同じ SID の path でも Color や SID Structure が異なる場合があります。後述の順序で先頭に来る path の policy と encap mode を使います。

取り込んだ path のうち、有効な service SID を持つものが選択対象です。選んだ member の weight はすべて同じです。`LOCAL_PREF`、`AS_PATH` 長、MED など BGP の best path 選択基準は参照しません。これは [srv6_bgp.md](srv6_bgp.md) のほかの経路と同じ仕様です。

そのため、PE1（`LOCAL_PREF` 200）と PE2（`LOCAL_PREF` 50）が同じ prefix を別 RD で広告し両方の path が届くと、フローの約半分が PE2 へ流れます。また SID が 8 個を超えると文字列昇順の先頭 8 個を残すため、優先したい PE が外れることがあります。数値順と異なり文字列順で並べるため、`fc00:0:10::` は `fc00:0:9::` より前になります。主系 PE のみを使い、障害時だけ予備系 PE へ切り替える構成を取るには、主系 PE が生きている間に予備系の path がこのノードへ届かないようにする必要があります。

- PE が同じ RD を使い、このノードは ADD-PATH 送信を行わない route reflector から best path だけを受け取ります。route reflector が `LOCAL_PREF` で主系を選び、主系が withdraw したときに予備系を送ります。
- 予備系 PE は主系 PE が生きている間その prefix を広告しない構成にします。たとえば、主系の経路を import している間は自身の経路を withdraw します。

特定 PE を一切使わない場合は、import policy（`vinbero bgp policy`）でその PE の経路を reject してください。community で照合できるほか、直接 peer している PE なら neighbor アドレスでも照合できます。reject した経路は withdraw と同じ扱いになるため、ほかの PE がすべて withdraw しても使われません。受信済み経路を再評価するには `vinbero bgp policy assign set --soft-reset` を実行します。なお、BGP 属性の優先度で member を絞る機能はありません。

追跡上限は、宛先（`{VRF, family, prefix}`）がノード全体で 4096 個、1 宛先あたりの path が 32 本です。大量の path を送る peer から保護するための上限です。path 上限を超えた場合は、member 選択と同じ決定的な順序で先頭 32 本を残し、残りを捨てます。`LLGR_STALE` のない path を優先し、次に SID、origin、RD、Ethernet Tag、MAC、peer、ADD-PATH ID の順で比較します。

宛先上限を超えた prefix は保持せず破棄します。後から withdraw で枠が空いたときに、該当 family（L3VPN は `vpnv4` / `vpnv6`、EVPN RT5 と RT2 host 経路は `evpn`）の loc-rib を受け取り直して再取り込みします。詳しくは [書き込みに失敗したときの再試行](srv6_bgp.md#書き込みに失敗したときの再試行) を参照してください。受け取り直しをまとめるため、破棄した宛先を重複なしで最大 64 個まで記録します。withdraw で記録数分の空きができれば即座に loc-rib を受け取り直します。また、記録した宛先を UPDATE で取り込めた場合は記録から外しますが、withdraw では外しません。

記録が 64 個に達した後に破棄した別宛先は数えないため、破棄した全宛先が入る空きがなくても受け取り直す場合があります。なお、prefix の withdraw からの待機は最大 10 秒とし、10 秒経過時は表が再び埋まっていても loc-rib を受け取り直します。すでに登録済みの prefix に対して破棄していた path は枠を消費せず入るためです。この待機は次回の withdraw で再び開始されます。それまでは空きができても破棄済み prefix の自動再取り込みは行わず、新しい prefix が空き枠を取る場合があります。破棄ログは最初の 1 件だけを prefix 付きで出し、残りは loc-rib 受け取り直し時に件数だけを 1 行で記録します。

trigger エントリには `group_id` に加えて先頭 member の segments も書き込みます。データプレーンが group を解決できない場合、trigger 自身の segments へ fallback します。これにより reconcile 途中の隙間でも破棄にならず、単一 path 転送へ縮退します。起動時に前回の BGP trigger と BGP が所有する VPN group を削除します。ただし BGP と graceful restart がともに有効なら、同じ local ASN が所有するものを更新または掃除まで残します。詳しくは [vrf.md](vrf.md#起動時の-bgp-の-entry-の削除) を参照してください。

VPN の group ID は再起動時に割り当て直します。owner tag は 64 バイト上限のため IPv6 prefix を収められず、どの group がどの prefix に対応していたかを復元できないためです。起動時または graceful restart の掃除で自分が所有する group を削除して旧世代の孤立エントリを防ぎ、他 owner の group と衝突しないよう残存 ID の上から採番を再開します。削除に失敗した自 group の ID と、やり直し前に他 owner が引き継いだ ID は、その ID だけをスキップして範囲の枯渇を防ぎます。owner を問わず map に残る trigger が指す ID のうち、`0x40000000` 未満の ID より上から VPN group の採番を再開します。EVPN の segment group 範囲（`0x80000000` 以上）であれば segment group 採番をその上から開始します。graceful restart の掃除などで group が先に消えて trigger だけが残った場合に、別 prefix へ ID を再利用して誤配送するのを防ぐためです。

## kernel FIB の multipath

BGP で学習した IPv4 と IPv6 unicast 経路は `pkg/fib` からカーネル FIB に注入します。`Route` は複数の next hop を持て、2 本以上ある場合は netlink の `MultiPath` として渡します。なお、複数 peer が同じ prefix を広告しても BGP applier が書き込むのは 1 本です。詳しくは [srv6_bgp.md](srv6_bgp.md#ipv4-と-ipv6-unicast-の経路を複数の-peer-から受けた場合) を参照してください。

next hop が 1 本のときは multipath を使わず、通常の gateway 経路として書き込みます。カーネルは要素 1 つの multipath を通常経路に正規化して返すため、multipath で書くと round trip 後に同一経路と一致しなくなるためです。

weight は 1 始まりの自然な値で扱い、netlink の境界で変換します。wire 上の `rtnh_hops` は weight より 1 小さいため、そのまま渡すと全 next hop の重みが 1 ずつ増えてしまいます。境界で変換を吸収し、weight 0 は重みゼロの意図がないため 1 として扱います。

## VPN group の撤去

組み込み VPN の最後の path を撤去するときは、trigger の削除に成功してから group を削除し、両方の削除が成功した後に group ID を再利用します。trigger の削除に失敗した場合は group と管理情報を残し、古い trigger が別 prefix の group を参照することを防ぎます。group の削除に失敗した場合も ID は予約したままにします。

失敗した削除は、後続の同じ prefix の withdraw で再試行できます。同じ経路が再広告された場合は、以前の反映成功記録によって省略せず group と trigger を再構築します。

## 観測 API

`HeadendGroupService` で group の状態を参照できます。`vinbero headend-group list` が一覧を、`vinbero headend-group get <group-id>` が member の segment list、weight、policy、生死状態を返します。BGP と control plane plugin が作った group が対象です。この service に書き込み API はありません。

prefix は group 側に記録されていないため、`headend_v4_map` と `headend_v6_map` を全 VRF にわたって走査し、`group_id` が一致する trigger エントリから逆引きします。applier のメモリ状態に依存しないため、書き手や再起動の有無にかかわらず同じ結果が得られます。
trigger をまだ書き込んでいない group では、prefix が空のことがあります。
`bd_peer_map` だけが参照する EVPN aliasing group の prefix は空です。
表示形式は global VRF が prefix のみ、他 VRF が `10.2.0.0/24 vrf tenant-a` のように VRF 名付きです。該当 VRF が存在しない場合は `vrf_id=N` と表示します。

liveness は、prober の報告がまだ無い状態と、実際に全 path が生存している状態を区別して出力します。データプレーン上はどちらも全 path を使うため挙動は同じですが、トラフィック転送の根拠を切り分ける際に意味が異なるためです。

## SR Policy の weighted segment list

active な candidate の各 segment list に対し、RFC 9256 §2.11 に従って weight の比に応じたフロー振り分けを行います。たとえば weight が 1 と 3 なら、最初の list に約 4 分の 1 のフローが流れます。BGP の Weight sub-TLV を省略した場合は RFC 9256 §2.2 に従い weight 1 になります。RFC 9830 §2.4.4.1 では sub-TLV の省略は許されますが値 0 は無効です。一方、手動設定と plugin からの入力では 0 を既定値の 1 として扱います。

list が 1 本なら `--segments` を使えます。複数 list に weight を指定するには、次の例のように `--list` を繰り返します。この例では約 4 分の 3 のフローが transport SID を 2 つ通ります。

```sh
vinbero sr-policy create --color 100 --endpoint 2001:db8::7 \
  --list 1@fd00::1 --list 3@fd00::2+fd00::3
vinbero sr-policy list
```

`WEIGHT` と `INSTALLED` に、各 list の実際の weight と転送への採用有無が表示されます。BGP で受けた segment を解決できないなど list を使えない理由は `INVALID_LISTS` で確認できます。transport は list ごとに最大 9 エントリに詰め、末尾に service SID の分を空けます。使える list の先頭 16 本を採用し、上限を超えると警告を記録します。使える list が 1 本もない candidate は選びません。更新に失敗し現在のどの candidate も転送中の内容と一致しないときは、`retained` 行に継続使用中の転送列（圧縮後の値）と weight を表示します。なお `--list` と `--advertise` は併用できません。

XDP はまず VPN や headend の group で生存している member を選びます。hash の `sr_policy_map` には入力順で最初に採用した list を格納します。複数 list を示す印があるときだけ、policy ID の 32 bit 全体をキーとして trie の `sr_policy_lists_map` を引きます。trie にエントリがない場合や書き込みが拒否された場合でも先頭 list を使って転送を続け、残り list が再試行待ちである理由は CLI で確認できます。

list が複数ある場合は weight に応じて区間を分け、計算済みの inner flow hash が入る区間で list を選びます。採用した各 list には 0 以外の hash 値を少なくとも 1 つ割り当てます。古いカーネルでも設定上限件数で policy を差し替えられるよう、policy の trie には設定件数に加えて 1 件分の空きを確保しています。採用した list と weight が同じなら、入力順を変えても各フローは同じ list を通ります。list 長が異なる場合は、最長 list でカプセル化したパケットが収まるよう underlay の MTU を設定してください。PE への probe は入力順で最初に使える list だけを通し、ほかの list は個別に監視しません。

## EVPN RT1 の decode

EVPN RT1（Ethernet A-D）を decode します。1 つの NLRI 型が 2 種類の主張を運び、Ethernet Tag で区別します。

- per-ES（`tag = MAX-ET`）: segment 全体についての主張です。この withdraw が RFC 7432 §8.2 の mass withdraw の合図となり、MAC ごとの withdraw を待たずに障害リンクから収束できます。
- per-EVI（それ以外の tag）: 単一の broadcast domain についての主張です。この SRv6 SID により aliasing が可能になり、他 PE からしか学習していない MAC 宛てのトラフィックも分散できます。

Single-Active bit は per-ES 経路の ESI Label extended community から読みます。どの PE の経路でも 1 つでも立っていれば、segment 全体で aliasing を禁止します。Single-Active では DF だけが転送するため、複数 PE へ分散すると non-DF に届いた分が black-hole になるからです。mode 切り替え中などで PE ごとに Single-Active と All-Active が食い違う場合も aliasing しません。All-Active の PE だけで group を組むと、Single-Active PE の MAC まで転送していない PE へ流れてしまうためです。この場合、各 MAC は広告元 PE へ送ります。

transposition の取り出し元も 2 形式で異なります。per-EVI は RT2 と同じく NLRI の MPLS label から取ります。一方、per-ES は NLRI label を 0 にし、ESI Label extended community の 24 bit label へ Argument を載せます（RFC 9252）。gobgp は両者を 3 バイトの raw 値として decode するため単位は揃っています。

### advertise

手動で広告するには `vinbero bgp advertise-evpn-ad` を使います。Ethernet Tag が形式を選び、`MAX-ET` なら per-ES として ESI Label extended community（Single-Active bit は `--single-active`）を付けます。それ以外の tag なら per-EVI として自 PE の End.DT2U SID を SRv6 L2 Service TLV に載せます。
CLI では `--per-es` で MAX-ET を指定します。
`--sid` も指定すると、per-ES の広告にその SID を載せないことを CLI が警告します。
per-EVI には `--sid` が必要で、`--ethernet-tag` に数値を指定できます（既定は 0）。1 回の実行でどちらか一方を広告します。

受信側が aliasing を組むには同一 PE から両形式が必要なため、All-Active の PE は 2 本を対で広告します。per-EVI では transposition を使わず、label 0 とフル 128 bit SID で送出します。SID Structure には、SID を払い出した locator（記録がなければ最長一致の登録済み locator）の値を付けます。該当 locator が未登録なら付けません。全 argument を覆う End.DT2 の service prefix がその SID に完全一致で登録済みの場合だけ、Argument 長を残します。それ以外は 0 にします。

`es create --auto-esi-routes` で自動広告する per-ES RT1 には MAX-ET、NLRI の label 0、label が `0x000030` の all-active の ESI Label community、SID が `::` の End.DT2M L2 Service TLV を載せます。
各 domain の EVPN export RT を重複を除いて 256 個までまとめます。
上限を超えると RT4 を残し、A-D 経路を取り下げて再試行します。複数の RD に分けることはできません。
per-ES A-D 経路がその domain を再び対象に含めるまで、該当する MAC と MAC+IP の RT2 は ESI を 0 にして広告します。per-EVI 経路がなければその PE を介した aliasing は使えません。
per-EVI RT1 は tag 0 とその domain の export RT を使い、RT2 と同じ End.DT2U SID 全体と SID Structure を載せます。
この per-EVI RT1 と対応する RT2 では transposition を行わず、すべての label を `0x000030` にします。

### aliasing

per-EVI A-D が運ぶ SID を使い、multi-homed segment の転送先を PE 群の ECMP group にまとめます（RFC 7432 §8.4）。

group の配置には既存の `bd_peer` 機構を再利用します。`{bridge domain, ESI}` ごとに合成の ES peer を 1 つ作り、その `headend_entry` に `group_id` を持たせます。segment 上で学習した MAC の FDB エントリは、広告元 PE の `bd_peer` に代えてこの ES peer を指します。`l2_headend.c` の FDB hit 側は `ecmp_resolve_headend` を通してから tail call するだけなので、補助テーブルや新規 map は増えません。ES peer は flood slot（`0..MAX_BUM_NEXTHOPS-1`）の外である index 32〜63 に配置し、あわせて flood-exclude を立てるため BUM 複製からは構造的に見えません。index 範囲の詳細は [bum_mode.md](bum_mode.md#flood-slot-と-bd-の-node-数) を参照してください。MAC 学習もこの範囲を指す FDB エントリは上書きしません。

aliasing できる segment の上限は bridge domain ごとに 32 個、ノード全体で 1024 個です。入りきらない segment は PE ごとの転送のまま残り、待機を始めた時点で 1 回だけ記録します。同じ BD の別 segment が最後の member を失って index が空くと、待機中の segment を ESI 順に試します。空きを取らなかった最初の segment で走査を止めます。全体上限で断られた segment は、いずれかの segment が最後の member を失うか再試行待ちの枠を手放したときに、BD と ESI の順で試します。全体上限による待機分の走査では、BD ごとの範囲がすでに埋まった segment を飛ばして次に進みます。
RT1 の追跡には node 全体で per-EVI が 4,096 NLRI、per-ES が 8,192 NLRI という別の上限があります。同じ NLRI の path が増えても枠は増えません。
どちらかの表が満杯で新しい NLRI を取り込めなかった場合、Vinbero はその表に空きができると EVPN の loc-rib を読み直します。
1 件分の枠が空くのは、ある NLRI の最後の path がなくなったときです。
Vinbero は RT1 と MUP の再試行をまとめます。待ち時間中に何件空いても、EVPN の loc-rib を読み直すのは 1 回です。
最初の待ち時間は 10 秒です。読み直しても同じ表に収まらない経路があると、その表の次の待ち時間を 2 倍に延ばします。最長で 5 分です。すべて収まると 10 秒に戻します。
表が再び満杯になっても、その間に取り込んだ NLRI の別の path なら追加できます。

書き込み失敗や source locator 不在で一時的に group を外した segment は、その場で枠を譲らず自分の再試行で組み直します。ただし再試行より先に別 segment が抜けて試し直しが走った場合や、再試行前に最後の member を失った場合は、待機中の segment が空きを取ることがあります。待機中の segment が枠を取ったときも、空きが複数ある可能性があるため次の待機 segment を試します。

待機中は再試行待ち（pending）の場合を除き、経路が届いても `bd_peer_map` を読み直しません。ただし daemon が RPC の外で行う EVPN 経路 replay では探し直します。binding や bridge の変更後、source locator 登録後、再起動 sweep での旧 peer 削除後、他テーブルに空きができた後が契機です。再起動時の掃除で旧 ES peer が消えると、その後の replay で空いた index に segment を作ります。運用者が置いたこの範囲の peer を手動削除しても replay は走らないため、次の replay まで待機します。`bd_peer_map` 読み込み失敗や group ID 取得失敗時は書き込み失敗と同様に再試行します。

group の member には、per-ES A-D で segment に接続しつつ per-EVI A-D を広告している PE の per-EVI SID を採用します。segment の per-ES A-D のどれか 1 つでも Single-Active が立っていれば member は空になり aliasing しません。同じ per-EVI 経路を複数 neighbor から受けた場合は各 PE をすべて候補にします。member 集合は `eviAD` と `esAD` の台帳から reconcile のたびに導出します。L3VPN の `vpngroup` と同じく、SID 順に並べ、同一 SID を重複排除し、上限 8 本で打ち切ります。`group_id` には `0x80000000` 以上を使い、owner は `OwnerBGPEVPNGroup` として再起動時に旧世代を sweep したあと RIB replay で再構築します。

FDB が個別 PE を指さず segment を指す設計は、複数 PE による同一 MAC 広告時の withdraw 問題も解消します。All-Active では複数 PE が同じ MAC を各自の RD で広告しますが、データプレーンのキー `{bd, MAC}` は 1 つです。現在は `{bd, MAC}` ごとに contribution を数え、最後の contribution が消えたときだけ FDB を削除します。ESI ゼロや A-D 不在で aliasing がない場合、FDB を書いた contribution が消えると残存分の最新広告で FDB を再登録します。

L2 経路でも分散できるよう、`try_l2_headend` に `ecmp_flow_hash_l2` を追加しています。payload が IP のときは VLAN tag を最大 2 段剥がして inner 5-tuple を計算します。ARP などの非 IP フレームは MAC ペアと EtherType へ fallback します。この hash は path 選択と外側 flow label の両方に使うため、H.Encaps.L2 でも PE ペア間の underlay ECMP 分散が効きます。

### mass withdraw

per-ES A-D の withdraw は、RFC 7432 §8.2 に基づき segment 全体が該当 PE から失われたことを示します。数千の MAC を抱える segment で MAC ごとの withdraw を待つと長時間 black-hole が続くため、この合図で即座に収束させます。

aliasing が有効な segment では、withdraw によりまず group から該当 PE の member を外します。収束は group の 1 回の書き換えで完了し、生存 PE が転送を続けられるため MAC の FDB エントリは ES peer を指したまま維持します。ただし同一 NLRI の RT2 を別 PE を指す経路として他 neighbor からも受けていれば、その経路へ切り替わります。該当 PE の RT2 台帳は後続の RT2 withdraw で順次整理され、group が後から畳まれた場合は残存 MAC も撤去します。aliasing が組めていないか最後の PE だった場合は、`{ESI, PE}` の逆引き index を使って該当 PE が広告した MAC を一括撤去します。

実際の BGP withdraw は MP_UNREACH で NLRI（`{RD, ESI}`）だけを運び、next hop 属性を持ちません。そのため withdraw が指す PE は、その neighbor から受信していた per-ES 経路から逆引きします。受信履歴のない経路の withdraw で next hop が無い場合は何もしません。

PE の segment 接続状態は、`{ESI, PE}` を指す per-ES 経路の本数（`esAD`）で判定します。route reflector が 2 台ある場合や VRF ごとに別 RD で複数広告される場合は、最後の 1 本が消えるまで mass withdraw しません。Single-Active bit は、該当 segment の per-ES 経路 1 本にでも立っていれば aliasing を止めます。

single-homed の MAC（ESI 全ゼロ）は segment に属さないため逆引き index に載せません。per-EVI の withdraw は mass withdraw を起こさず、group から member を 1 つ外すだけです。member が尽きたら group と ES peer を畳み、FDB エントリを広告元 PE の `bd_peer` に戻します。

mass withdraw を受けると、Vinbero は接続を失った `{ESI, PE}` に印（`esWithdrawn`）を付けます。
印が残っている間は、遅れて届いた RT2 や loc-rib replay でその PE への直接転送を再開することはありません。
aliasing group ができると、その ESI で印が付いた PE のうち RT2 の path が残っているものを調べ、その MAC 宛てのフレームを group 経由で転送します。
per-ES 経路が戻ると、印を外し、RT2 の再広告を待たずに保持していた path から MAC を復元します。

RT2 の path が 1 本でも残っていれば、転送に使っていない予備の path だけでも印を残します。
RT2 の path がない印だけを、最後の path がなくなった順にキューに入れます。
初めから path がなければ、印を付けた時点でキューに入れます。
この履歴があれば、plugin が claim を手放して同じ RT2 が再び届いたときにも、直接転送を防げます。
最初の RT2 の path が届くと、印をキューから外して保護します。

印が合計 8,192 件以上あるときに新たに接続を失うと、キューの先頭にある最も古い印を 1 件削除します。
キューが空なら既存の印をすべて残したまま、新しい印を追加します。
合計が 8,192 件を超えている間は、最後の RT2 の path がなくなった時点でその印を削除します。
したがって、メモリ使用量は接続を失っても RT2 の path が残る組の数に応じて増えます。
合計が 8,192 件を超える場合、RT2 の path がない印は最大 1 件です。
印が削除された後に RT2 が遅れて届くと、per-ES 経路が戻る前に直接転送を再開することがあります。

## prober

`pkg/prober` が group member ごとの生死を検知し、`ecmp_live_map` へ 8 byte の bitmap を書き込みます。prober が高速なマスク、BGP withdraw が確実な状態収束を担う分担です。既定値（interval 100 ms、multiplier 3）では約 300 ms で検知でき、BGP hold time より 2 桁速く劣化 path を切り離せます。

probe には SRv6 self-probe を用います。member の transport segment 列を SRH に載せた ICMPv6 echo request を、広告元 PE の BGP next hop 宛てに送ります。対向側に必要なのはカーネルの ICMPv6 応答と、SRH を伴う場合の `seg6_enabled` だけであり、BFD のような専用実装は不要です。member 末尾の service SID は End と異なり Segments Left が残る SRH 付きパケットを破棄するため、probe 経路には含めません。また next hop を取得できない member は測定不能として常に up に固定し、情報不足による誤った reroute を防ぎます。

PE のアドレスより前に転送列のエントリが 1 つでもあれば probe に SRH が付きます。Linux は `net.ipv6.conf.all.seg6_enabled` と受信インターフェースの `seg6_enabled` の両方が有効でない限り、SRH 付きパケットを Segments Left 確認前に破棄します。probe の宛先は SID 以外の PE loopback のため、Vinbero PE でも probe はカーネルへ渡されます。既定の 0 のままだと、手前で PSP 付き End が SRH を外す場合を除き応答が返らず、prober が正常 path を down と判定します。seg6local を使わずカーネル自身の SRH 処理で転送する Linux ノードの素の waypoint アドレスも同様です。SR Policy 経由で probe される PE では、probe を受け得るインターフェースごとに `sysctl -w net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.<interface>.seg6_enabled=1` を設定し、今後のインターフェース向けに `net.ipv6.conf.default.seg6_enabled=1` も設定ファイルへ永続化してください。

送信は `IPPROTO_RAW` ソケットで IPv6、SRH、ICMPv6 を自前で組み立てます。チェックサムは RFC 8200 に従い最終宛先で計算します。受信は ICMPv6 raw ソケットに echo reply のみを通すカーネルフィルタを適用します。応答は送信元アドレスと probe ごとの乱数 cookie（echo payload）で照合します。これにより、無関係な ping や偽装応答が障害 path を up に保つのを防ぎます。判定は次回送信時に前回ラウンドの応答有無を畳み込む方式のため、RTT が 2 interval 未満の遅延応答も生存とみなします。multiplier 回連続の無応答で down、同回数の連続応答で up へ戻るヒステリシスを持ちます。

prober は起動時に `bgp.global.next_hop` を送信元に選びます。未指定のときだけ `bgp.global.source_locator` の base を使います。echo reply は通常の IPv6 で戻るため、選んだアドレスがローカルの interface に割り当てられていなければ prober は無効のままです。locator を別の prefix で登録し直しても送信元は変わりません。link-local の next hop は zone を運べないため測定不能として up に固定します。

applier は group 書き込みのたびに `Register(groupID, targets)` で member 集合を差し替え、group 撤去時に `Unregister` します。差し替え時は宛先と transport segments が一致する target の状態を引き継ぐため、メンバー変動で障害 path が誤って復帰することはありません。新規 path は up で登録し、以後は状態変化時だけ bitmap を更新します。L3VPN は `vpnPath` から、EVPN は per-EVI A-D の広告元 PE から next hop を取得します。next hop の変化も fingerprint に含めるため、SID が変わらなくても再登録されます。

設定は `prober: {enable, interval_ms, multiplier}` で行い、`--bgp-enabled` とローカルの probe 送信元 が前提です。状態は `ProberService` または `vinbero prober status` で path ごとの up/down、連続失敗回数、RTT を確認できます。

SR Policy の probe が確認するのは広告元 PE の loopback までの経路であり、PE 自身の SID 動作は確認しません。Linux では、PE 上の End や next-csid 付き End で自身の loopback へ転送しようとするとカーネルが echo request を破棄します。FRR が Linux に経路を設定した場合も同じです。そのため、どの SR Policy でも applier は最後の transport SID を除いて中継点を詰めます。SID が 1 つだけなら SRH なしで echo request を送ります。SID が複数ある場合、最後の container の中身は実通信と異なることがあります。たとえば uN が 2 つ並ぶと、probe は最初の uN を経由して PE の loopback へ向かいます。ICMPv6 チェックサムも宛先として PE アドレスを使い、SRH や flow label の違いにより途中 ECMP で実通信と別経路を通る場合があります。

applier は policy 変更時に 1 回だけ probe 用の中継列を詰め、その policy を使う全 group で共有します。次の probe から新しい列を使い、経路が変わった path は up から判定し直します。policy の書き込みに失敗した場合は以前の経路を使い続けます。interop 検証では `sr-policy-2site` の障害注入（waypoint End SID の削除で down、復元で up）で動作を確認しています。

probe の宛先は PE の loopback であり、locator 配下の service SID 自体ではありません。L3VPN と EVPN の member エントリは service SID が 1 個だけです。そのため、SR Policy で steer しない member の probe は通常の echo に縮退します。したがって underlay で loopback への経路は生きているのに locator prefix への経路だけが失われた障害は検知できません。loopback と locator が同じ underlay 経路を通る一般的な PE 設計ではこの前提が成り立ちます。意図的に経路を分離した網では検知範囲が狭まるため、locator 配下の到達可能アドレスを probe する拡張は今後の課題です。

## 制約と今後

- `mup_uplink_v4/v6_map` の値も `headend_entry` ですが、behavior プログラム内で直接 lookup されるため group 解決を通りません。`CreateMupUplinkV4/V6` が書き込み時に `group_id` を 0 に強制します。
- hash の seed は固定です。path 選択はノード内でフロー単位に安定していればよく、固定 seed により `BPF_PROG_TEST_RUN` のテスト再現性も保てます。
