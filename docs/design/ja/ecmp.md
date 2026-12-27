# ECMP path group と fast reroute

## 概要

このドキュメントは、headend の転送先を複数 path に分散する ECMP path group のデータプレーン設計を説明します。headend map の entry は 1 つの segment list しか持てません。同一 VPN prefix を複数の PE が広告したとき、entry が ECMP path group を指すことで、最大 8 path の weighted な集合に分散します。あわせて userspace の prober が path 単位の生死を 1 word の書き込みで反映できる仕組みを用意します。

この文書が対象にするのはデータプレーン (eBPF map と XDP の選択ロジック、`pkg/bpf` の API) と、その上に載る BGP からの path 集約、EVPN aliasing、そして path 単位の生死を検知する prober です。

## map 構成

group の定義は 3 つの map に分かれます。書き手ごとに map を分けることで、それぞれの更新が atomic な value 差し替えになります。

| map | キー | 値 | writer |
|------|------|------|------|
| ecmp_group_map | group_id (u32) | num_paths + weight[8] + primary + flags | control plane |
| ecmp_path_map | {group_id, path_index} | headend_entry (path 1 本の完全な encap 定義) | control plane |
| ecmp_live_map | group_id (u32) | u64 liveness bitmap (bit i = path i up) | prober |
| ecmp_group_owner_map | group_id (u32) | owner tag | control plane (userspace のみ) |

`headend_entry` には `group_id` フィールドが増えています。0 が sentinel で、従来どおりの単一 path エントリとして動きます。非ゼロなら dispatcher が group を解決し、選ばれた path の `headend_entry` を通常の tail call へ流します。path 側のエントリは書き込み時に `group_id` を 0 に強制するので、group が group を参照することはありません。

ECMP の各 member は `headend_entry` に mode、src_addr、policy_id と service SID の畳み込みに必要な情報を持ちます。
経路を受け取った時点で SR Policy がなくてもこの情報を記録し、SID Structure の変更で値が変われば member と fallback 用の entry を書き直します。
`resolve_sr_policy` は member を選んだ後で、その policy の最後の [C-SID container](usid.md) に service SID が入るかを調べます。
policy を変更しても group や経路は書き換えません。
probe の宛先は引き続き PE のアドレスなので、データと probe で SRH の有無が異なることがあります。

NEXT の container が 1 つだけなら、service SID を畳み込むと外側の宛先が変わります。
underlay の経路が on-link の場合、[neighbour の管理処理](vrf.md) はその宛先自体を隣接解決する必要があります。
headend を書くときに policy があれば、畳み込んだ宛先も通知します。
後から policy が届いたり変わったりすると、30 秒ごとの全件の再同期で新しい宛先を拾います。
neighbour が分かるまでは、L3 headend が `XDP_PASS` でパケットを kernel に渡します。
kernel は再同期を待たずに隣接解決して転送します。

## 選択ロジック

dispatcher (`process_headend_v4/v6`) は headend map に hit したパケットの inner flow を jhash で hash します。入力は 5-tuple で、fragment や未知の protocol、extension header 付きの IPv6 は {src, dst, proto} の 3-tuple に落とします。TCP、UDP、UDP-Lite、SCTP、DCCP は先頭 4 byte が {sport, dport} なので同じ読み方で済みます。

[plugin の headend](cplane-plugin.md#headend-の経路の切り替え) では、XDP は生きている path の bitmap と tier 0 の mask (`primary`) の論理積を取ります。
生きている primary があればその中から、なければ生きている全 path から選びます。
bitmap がない場合は全 path が生きているものとします。
全 path が停止した場合、`flags` の bit 0 が立っていれば plugin の headend は packet を捨てます。
立っていなければ両 tier の全 path を候補にします。
通常の group は両 field とも 0 です。

XDP は flow の hash を候補の weight の合計で割った余りを求め、weight の累積値と比べて path を選びます。
候補や weight が変わると、生きている path の flow も別の path に移ることがあります。
group ID は VPN が 1、plugin が `0x40000000`、EVPN が `0x80000000` から始まります。
plugin の採番では、以前の VPN が使った ID を含め、起動時に pin された group、owner の記録、headend に残る ID も避けます。
`0x7fffffff` まで進むと、使用中と予約済みの ID を飛ばしながら、再び `0x40000000` から探します。

group の解決は `ecmp_resolve_headend` に集約しています。group が解決できないとき (group_id はあるが `ecmp_group_map` に無い、または path slot が無い) は親エントリ自身の segment list に fallback し、親が segment を持たない純粋な group 参照であれば NULL を返して呼び出し元が drop します。この契約を resolver 側に持たせているので、後続の呼び出し元 (EVPN aliasing など) が drop 判定を書き忘れることはありません。

## outer flow label entropy

同じ PE ペア間の encap トラフィックは outer の {src, dst} が全フローで同一になるため、underlay の途中ノードの ECMP が 1 本の経路に張り付きます。これを避けるため、dispatcher が計算した inner flow hash を RFC 6437 に従って outer IPv6 の flow label (20 bit) に書き込みます。Linux の IPv6 multipath hash は既定で flow label を含むので、途中ノードは設定なしで分散します。

flow hash は group の有無に関わらず headend を通る全パケットで計算し、H.Encaps 系と GTP 系の headend が `headend_ctx_flow_label` を通して flow label に反映します。GTP 系は TEID も混ぜます。GTP-U の port が固定の運用では outer 5-tuple が eNB と UPF のペアごとに 1 つの定数になり per-session の entropy が消えるためです。TC の BUM 複製は hash を計算しないため label 0 のままです。hash が非ゼロなら label も必ず非ゼロになるよう折り畳むので、ラベル付きフローと未ラベルフローを途中ノードが混同することはありません。

service programming の復路も同じ理由で label を持ちます。End.AS と End.AD の復路は proxy circuit の outer が {src, dst} 固定なので、`ecmp_flow_hash_l3` で inner flow から hash を再導出して label に載せます。End.AM の復路はパケット自身の outer header をそのまま転送するため再導出しません。Ethernet circuit は inner が L2 フレームで hash を計算しないため label 0 のままです。詳細は [service programming](service_programming.md) を参照してください。

これはアップグレード時の wire 挙動の変更です。従来 outer flow label は常に 0 でしたが、この版から L3 と GTP の encap、および End.AS と End.AD の復路は非ゼロの label を持ちます。label のバイト一致を前提にした外部の検査やテストは更新が必要です。

データプレーンが転送するパケットのために自分で引く IPv6 の FIB lookup は、パケットの flow label を `flowinfo` として `bpf_fib_lookup` に渡します。そのため kernel の multipath hash は、kernel 自身が転送するパケットと同じく、next hop を複数持つ経路でフローを分散させます。対象は、中継の lookup (End、End.X、End.T、uN、uA、uT)、encap の外側の lookup (上で書いた label、H.Insert ではパケット自身の label を使います。End.B6.Encaps は label 0 を書きます)、decap した IPv6 パケットの lookup です。以前は 0 を渡していたので、Vinbero の中継ノードでは、label によらず同じ PE の組の全フローが同じ next hop を通っていました。アップグレード時には、既存のフローが multipath 経路の別の member へ 1 回だけ移ることがあります。BUM の複製の lookup は `flowinfo` を 0 のままにします。control plane の uplink probe が同じ lookup をして同じ uplink を選ぶ必要があるためです ([bum_mode.md](bum_mode.md))。Traffic Class はこれまでどおり渡しません。渡すと、kernel 自身の転送と同じくこれらの lookup が ip rule の `dscp` / `tos` の条件と照合され、DSCP の rule がパケットを送る table が変わるためです。IRB の routing の VRF lookup も `flowinfo` を 0 のままにします。

## 更新の atomicity

double buffer は使わず、書き込み順序の規約で更新中の不整合を吸収します。

- path 1 本の差し替えは `ecmp_path_map` への 1 回の Put で、HASH map の value 差し替えは RCU で atomic です (`SetEcmpPath`)。
- group の拡張は path を先に書いてから `ecmp_group_info` を更新します。新しい num_paths を見た reader が path を miss しないためです。
- group の縮小は `ecmp_group_info` を先に更新してから余った path slot を消します。
- 更新の隙間で path lookup が miss しても、dispatcher は親エントリへ fallback するので数パケットが fallback path を通るだけで済みます。
- liveness の反映は `ecmp_live_map` の 8 byte value 1 つの差し替えです。prober と control plane が同じ要素を書くことはありません。
- `PutEcmpGroup` で group を再定義すると liveness bitmap は削除され fail-open の既定に戻ります。bitmap の bit 位置は旧 path 集合を指しているので、残すと新しい path を prober の次の書き込みまで飢えさせます。prober は group 変更後に再登録します。
- group の削除は、その group を参照する headend エントリを先に消すか group 無しに書き換えてから行います。fallback segment を持たない純粋な group 参照は group が消えると設計どおり drop になり、この層は逆参照を追跡しません。

## 永続化と restart

`ecmp_group_map`、`ecmp_path_map`、`ecmp_group_owner_map` は pin 対象です。pin された headend map のエントリが group_id を参照し続けるため、group 定義も一緒に生き残る必要があります。`ecmp_live_map` は意図的に pin しません。restart 前の古い生死判定が path を blackhole しないよう、prober が再登録するまでは miss = fail open に倒します。

## pkg/bpf API

- `PutEcmpGroup(groupID, paths []EcmpPath, owner)` は group 全体の install と更新を行います。`EcmpPath` は path の encap 定義と weight を 1 つの構造体で束ねるので、並行する slice の index ずれが起きません。group_id 0 は拒否し、weight 0 の path も拒否します (0 は未使用 slot の印)。
- `SetEcmpPath(groupID, pathIndex, entry, owner)` は既存 group の path 1 本を atomic に差し替えます。num_paths の範囲外は拒否します。
- `SetEcmpLive(groupID, bitmap)` / `GetEcmpLive` / `DeleteEcmpLive` は prober の fast reroute 用で、owner 管理の対象外です。
- `DeleteEcmpGroup` は owner を検証して group info、path、liveness、owner を順に消します。`ForceDeleteEcmpGroup` は owner を無視します。
- `GetEcmpGroup` / `ListEcmpGroups` は introspection 用です。

owner tag は他の headend map と同じ仕組みで、group_id 単位に記録します。

## 容量設定

config の `settings.entries.ecmp_group.capacity` が `ecmp_group_map`、`ecmp_group_owner_map`、`ecmp_live_map` の容量になり、`ecmp_path_map` はその 8 倍 (path slot ぶん) になります。既定はそれぞれ 1024 と 8192 です。

## plugin との共有

plugin の shared map partition では `ecmp_group_map`、`ecmp_path_map`、`ecmp_live_map` の 3 つとも read-only に分類しています。liveness は userspace の prober だけが書く control plane 所有の状態で、plugin に書かせると prober が指示していない reroute を強制できてしまいます。将来 BPF 側 (たとえば TX エラー起点) で liveness bit を落とす実装が入る時点で `ecmp_live_map` を read-write へ再分類します。

ECMP の追加で `headend_entry` と `tailcall_ctx` のサイズが変わったため (SDK v4 での plugin ABI 変更)、SDK v3 以前のヘッダでコンパイルした plugin ELF は、`PluginRegister` の MapReplacements のサイズ検査より前に、共有 map の BTF 検査で拒否されることがあります (古い headend のキー型 `lpm_key_v4` などがここで弾かれます)。plugin は現在のヘッダ (`VINBERO_SDK_VERSION` 8) で再コンパイルしてください。

## BGP path identity

data plane が複数 path を持てても、受信側が path を区別できなければ group を組めません。gobgp は同一 NLRI に対する複数 PE の path をそれぞれ配送していますが、Vinbero の変換は送信元を捨てていたため、2 本目の PE の広告が 1 本目の更新と区別できませんでした。

そこで `RouteEvent` に `PathSource{Peer, PathID}` を載せます。`Peer` は学習元の neighbor で、自ノード発の path では zero 値になります。`PathID` は RFC 7911 の ADD-PATH 識別子で、ADD-PATH を negotiate していなければ 0 です。peer 内でのみ一意なので、path の識別は必ず 2 つ組で行い `PathID` 単体では行いません。

変換は `pathToRouteEvent` の 1 箇所に集約されていて、live の subscription と loc-rib snapshot の両方がここを通ります。したがって path identity は watch と `ListRoutes` と replay のすべてに同時に反映されます。

peer 設定の `add_paths_receive` で ADD-PATH の receive を negotiate します。route reflector 配下では必要です。reflector は既定で prefix ごとに best path だけを reflect するので、これを有効にしないと他の PE の path はそもそも届かず、受信側で何をしても復元できません。iBGP full mesh では各 PE が自分の path を直接送るため不要です。送信方向は有効にしません。Vinbero は自分の NLRI について複数 path を広告しないので、使わない capability を negotiate しないためです。

## L3VPN の path 集約

受信した VPN 経路は `{VRF, family, prefix}` 単位で 1 つの ECMP group に集約します。RD は key に含めません。同じ prefix を広告する PE はそれぞれ自分の RD を使うので、RD を key に入れると 2 台目の PE の経路が別エントリになり、1 台目を上書きしてしまうためです。

trigger の owner も RD に依存しません (`OwnerBGPVPN` に空の RD)。どの PE の path も同じ trigger を更新でき、1 台の PE が withdraw しても、残る PE の path で group が転送を続けます。

group は {VRF, family, prefix} ごとに 1 つです。受信経路を import する VRF が複数あれば、VRF ごとに別の group と trigger を持ち、同じ path 集合でも共有しません。別の VRF に入る PE の path が 1 つの group に混ざることはありません。group id はノード全体で一意で、VRF ごとに採番し直しません。追跡する宛先の上限 (4096) も、すべての VRF の合計です。

path の識別は `{rd, PathSource}` です。RD が PE を、`PathSource` が peer 内の path を区別するので、2 台の PE からの広告も、ADD-PATH で 1 peer から届く複数 path も、別々の path として保持できます。

program する member は SID で dedupe して SID 順に並べ、8 本で打ち切ります。並び順を固定するのは見た目のためではありません。data plane は member 数の剰余で path を選ぶので、Go の map 反復順に依存すると同じ path 集合でも reconcile のたびに flow の分散先が変わってしまいます。同じ SID に解決する path は転送結果が同じなので dedupe します。両方 program すると、その PE の取り分だけが黙って倍になります。

import され、使える service SID をもつ path はすべて member になり (上のとおり SID ごとに 1 つ)、どの member も同じ weight です。優先するのは、宛先の path に fresh なものが 1 本でもある間、LLGR で stale になった path を外すことだけです。LOCAL_PREF、AS_PATH の長さ、MED など、BGP の best path 選択の基準は見ません。[srv6_bgp.md](srv6_bgp.md) のほかの経路と同じです。PE1 が LOCAL_PREF 200、PE2 が LOCAL_PREF 50 で同じ prefix を別の RD で広告し、両方の path がこのノードに届くと、flow の約半分が PE2 へ送られます。SID が 8 個を超えると並べた順で先頭の 8 個を残すので、優先したい PE が group から外れることもあります。SID は数値でなく文字列として並べます (`fc00:0:10::` は `fc00:0:9::` より前です)。1 台の PE に送り、別の PE を予備に置く構成は、主の PE が生きている間に予備の path がこのノードに届かないときにだけ成り立ちます。

- PE が同じ RD を使い、このノードは best path だけを送る route reflector から経路を受け取る (このノードへの ADD-PATH の送信を使わない)。route reflector が LOCAL_PREF で選び、主の PE が withdraw すると予備の path を代わりに送ります。
- 予備の PE は、主の PE が生きている間その prefix を広告しない。たとえば、主の経路を import したら自分の経路を withdraw する構成です。

ある PE をまったく使わないなら、このノードの import policy (`vinbero bgp policy`) でその PE の経路を reject します。その PE が付ける community で、このノードと直接 peer している PE なら neighbor のアドレスでも照合できます。reject した経路は withdraw と同じに扱うので、その PE は、ほかの PE がすべて withdraw しても使いません。受信済みの経路を評価し直すのは soft reset (`vinbero bgp policy assign set --soft-reset`) の後です。

BGP の優先度で member を選ぶ機能はありません。

追跡するのは、宛先 (`{VRF, family, prefix}`) がノード全体で 4096 個まで、1 つの宛先の path が 32 本までです。どちらも、path を大量に送る peer への上限です。path の上限では、member を選ぶのと同じ順 (SID、同じ SID なら由来 (L3VPN / EVPN RT5)、RD、Ethernet Tag、peer、ADD-PATH の識別子の順) で先頭の 32 本を残し、それより後になる path を捨てます。どの path を残すかは到着順に依存しません。宛先の上限を超えた prefix は捨てます。捨てた経路は記録しないので、withdraw で枠が空いたときに、捨てた経路の family (L3VPN なら `vpnv4` / `vpnv6`、EVPN RT5 なら `evpn`) の loc-rib を受け取り直して ([書き込みに失敗したときの再試行](srv6_bgp.md#書き込みに失敗したときの再試行)) 改めて取り込みます。loc-rib の受け取り直しをまとめるため、上限を超えて捨てた経路の宛先を、重複を除いて最大 64 個まで記録します。withdraw で枠が空いたとき、記録に残っている宛先の数だけ空きがあれば、loc-rib を受け取り直します。記録した宛先を UPDATE で取り込めたら、その宛先を記録から外します。withdraw しても記録には残ります。記録が 64 個に達している間に捨てた別の宛先は数えないので、捨てた宛先すべてが入るだけの空きがなくても受け取り直すことがあります。ただし、prefix の withdraw から待つのは 10 秒までで、そのときには、その間に表が埋まり直していても loc-rib を受け取り直します。その間に書き込んだ prefix の捨てた path は、枠が無くても入るためです。この待ちを再び始めるのは、次の withdraw だけです。それまでは、枠が空いていても捨てた prefix は取り込みません (その間に新しい prefix が空いた枠を取ることはあります)。捨てた経路は最初の 1 つだけを prefix 付きで log に出し、残りは数だけを、loc-rib を受け取り直すときに 1 行で出します。受け取り直しで同じ prefix を捨て直しても、log は 1 行です。

trigger エントリには group_id に加えて先頭 member の segments も入れます。data plane は group を解決できないとき trigger 自身の segments に fallback するので、reconcile の途中の窓で drop でなく単一 path 転送に degrade します。前回の起動の trigger は、pin した map に残っていても起動時に消します ([vrf.md](vrf.md#起動時の-bgp-の-entry-の削除))。

VPN の group ID は再起動時に割り当て直します。owner tag は 64 バイトに収まる必要があり、prefix を入れると IPv6 で溢れるため、どの group がどの prefix のものだったかを記録できないからです。そこで起動時に自分が owner の group を sweep して世代ごとの orphan が積み上がるのを防ぎ、他の owner が持つ group と衝突しないよう、残っている id の上から採番を再開します。削除に失敗した自分の group の id と、やり直しの前に他の owner が引き継いだ group の id は、その id だけを飛ばします。高い id に古い group が 1 つ残っても範囲を使い切らないためです。map に残っている trigger が指す id も、誰の trigger でも避けて、その上からにします。EVPN の segment group の範囲 (`0x80000000` 以上) の id なら、segment group の採番をその上からにします。graceful restart の掃除などで group が先に消え、trigger だけが残っていることがあり、その id を別の prefix に割り当てると、trigger の通信がその prefix の SID に送られるためです。

## kernel FIB の multipath

BGP で学習した IPv6 unicast 経路は `pkg/fib` から kernel FIB に注入します。`Route` は next hop を複数持てるようになり、2 本以上あるとき netlink の `MultiPath` として渡します。複数の peer が同じ prefix を広告しても、BGP の applier が書くのは 1 本です ([srv6_bgp.md](srv6_bgp.md#ipv6-unicast-の経路を複数の-peer-から受けた場合))。

next hop が 1 本のときは multipath でなく通常の gateway 経路として書きます。kernel は要素 1 つの multipath を通常経路に正規化して返すので、multipath で書くと同じ経路が round trip 後に自分自身と一致しなくなるためです。

weight は 1 始まりの自然な値で扱い、netlink の境界で変換します。wire 上の `rtnh_hops` は weight より 1 小さいので、そのまま渡すと全 next hop の取り分が 1 つずつ増えてしまいます。境界で吸収しているので、上位のコードはこの差を意識しません。weight 0 は 1 と読みます。取り分ゼロの next hop を意図する呼び出し元は無いためです。

## VPN group の撤去

組み込み VPN の最後の path を撤去するときは、trigger の削除に成功してから
group を削除し、両方の削除が成功した後に group ID を再利用します。trigger の
削除失敗時は group と管理情報を残し、古い trigger が別 prefix の group を参照する
ことを防ぎます。group の削除失敗時も ID は予約したままです。
失敗した削除は後続の同じ prefix の withdraw で再試行できます。同じ経路が再広告
された場合は、以前の反映成功記録で省略せず group と trigger を再構築します。

## 観測 API

`HeadendGroupService` で group を読めます。`vinbero headend-group list` が group 一覧、`vinbero headend-group get <group-id>` が member の segment list と weight と policy と生死を返します。書き込み API はありません。group は BGP 受信経路が経路の到着に応じて書くので、operator が作るものではないためです。

prefix は group 側に記録されていないため、headend map を走査して `group_id` が一致する trigger エントリから引きます。applier の in-memory 状態に依存しないので、group を誰が書いたかに関わらず同じ答えになり、再起動で applier の状態が消えても引けます。逆に trigger がまだ書かれていない group では prefix が空になり得ます。走査はすべての VRF が対象です。global VRF の trigger は prefix だけを、それ以外の VRF の trigger は `10.2.0.0/24 vrf tenant-a` のように VRF 名を付けて表示します (VRF が存在しない vrf_id は `vrf_id=N` と表示します)。

liveness は「prober の報告がまだ無い」状態と「実際に全 path が生きている」状態を区別して出します。data plane はどちらも全 path を使うので挙動は同じですが、なぜトラフィックが動いたのかを調べるときに意味が違うためです。

## SR Policy の weighted segment list

active な candidate の各 segment list に、weight の比に応じて flow を振り分けます (RFC 9256 §2.11)。
例えば weight が 1 と 3 なら、最初の list に約 4 分の 1 の flow が流れます。
BGP の Weight sub-TLV を省略すると、weight は 1 になります (RFC 9256 §2.2)。
RFC 9830 §2.4.4.1 では、この sub-TLV は省略できますが、値に 0 を指定すると無効です。
手動設定と plugin からの入力では 0 を既定値の 1 として扱います。

list が 1 本なら `--segments` を使えます。
複数の list に weight を指定するには、次の例のように `--list` を繰り返します。
この例では約 4 分の 3 の flow が transport SID を 2 つ通ります。

```sh
vinbero sr-policy create --color 100 --endpoint 2001:db8::7 \
  --list 1@fd00::1 --list 3@fd00::2+fd00::3
vinbero sr-policy list
```

`WEIGHT` と `INSTALLED` に、各 list の実際の weight と転送に使うかどうかが表示されます。
BGP で受けた segment を解決できない場合など、list を使えない理由は `INVALID_LISTS` で確認できます。
transport は list ごとに最大 9 entry に詰め、末尾に service SID の分を空けます。
使える list の先頭 16 本を採用し、上限を超えると警告を記録します。
使える list が 1 本もない candidate は選びません。
更新に失敗し、現在のどの candidate も転送中の内容と一致しないときは、`retained` の行に引き続き使っている転送列と weight を表示します。転送列は詰めた後の値です。
`--list` と `--advertise` は併用できません。

XDP はまず VPN や headend の group で生きている member を選びます。
hash の `sr_policy_map` には、入力順で最初に採用した list が入ります。
複数の list を示す印があるときだけ、policy ID の 32 bit 全体を key にして trie の `sr_policy_lists_map` を引きます。
trie に entry がなければ hash の list を使います。trie が書き込みを拒んでも先頭の list は使えます。残りの list が再試行を待っている理由は CLI で確認できます。
list が複数あれば、weight に応じて区間を分け、計算済みの inner flow hash が入る区間で list を選びます。
採用した各 list には、0 以外の hash 値を少なくとも 1 つ割り当てます。
古い kernel でも設定件数の上限で policy を差し替えられるよう、policy の trie には設定件数に加えて 1 件分の空きを確保します。
採用した list と weight が同じなら、入力順を変えても各 flow は同じ list を通ります。
list の長さが異なる場合は、最も長い list でカプセル化したパケットが収まるように underlay の MTU を設定します。
PE への probe は入力順で最初に使える list を通ります。
ほかの list は個別に監視しません。

## EVPN RT1 の decode

RT1 Ethernet A-D を decode します。従来は decode 自体が無く、applier の default 分岐で捨てられていました。

1 つの NLRI 型が 2 つの異なる主張を運び、Ethernet Tag で区別します。per-ES (tag = MAX-ET) は segment 全体についての主張で、その withdraw が mass withdraw の signal になります。MAC を 1 つずつ withdraw するのを待たずに、障害リンクから収束できます (RFC 7432 8.2)。per-EVI (それ以外の tag) は 1 つの broadcast domain についての主張で、その SRv6 SID が aliasing を可能にします。他の PE からしか学習していない MAC 宛のトラフィックの送り先になるためです。

Single-Active bit は per-ES 経路の ESI Label extended community から読みます。どの PE の経路で立っていても、segment 全体で aliasing は禁止です。single-active では DF だけが転送するので、ES を広告している PE 群に分散させると non-DF に届いた分が black-hole します。PE によって mode が食い違う segment (mode の切り替え中などに、ある PE は Single-Active、別の PE は All-Active と言う) も aliasing しません。All-Active の PE だけで group を作ると、Single-Active の PE の MAC までその group へ向かい、segment を転送していないかもしれない PE に届くからです。各 MAC は、それを広告した PE へ送ります。

transposition の取り出し元も 2 形式で違います。per-EVI は RT2 と同じく NLRI の MPLS label から取りますが、per-ES はその label を 0 にして、ESI Label extended community の 24-bit label に Argument を載せます (RFC 9252)。per-ES で NLRI label を読むと transposed bits が落ち、まったく別の場所を指す SID を組み立てます。gobgp は両者とも 3 バイトの raw 値として decode するので単位は揃っています。

### advertise

送出側は `EVPNController` の `PushEVPNEthernetAD` / `WithdrawEVPNEthernetAD` で、RT2/RT3/RT4 と同じ operator-explicit の流儀です (`BgpRouteService` の `BgpAdvertiseEvpnAd`、`vinbero bgp advertise-evpn-ad`)。Ethernet Tag が形式を選び、MAX-ET なら per-ES として ESI Label extended community (Single-Active bit は `--single-active`) を付け、それ以外なら per-EVI として自 PE の End.DT2U SID を SRv6 L2 Service TLV に載せます。受信側が aliasing を組むには同一 PE から両形式が要るので、all-active の PE は 2 本を対で広告します。transposition は使わず label 0 + フル 128bit SID で出します (RT2/RT3 と同じ判断)。SID を払い出した locator (記録が無ければ SID を含む最も長い登録済みの locator) の SID Structure を付けます。払い出した locator がまだ登録されていなければ付けません。ローカル ES 状態からの自動送出は per-EVI に「この ESI がどの bd に属するか」の対応が要るため後続で、exporter にはまだ載せていません。

### aliasing

per-EVI A-D が運ぶ SID を使い、multi-homed segment への転送を PE 群への ECMP group にします (RFC 7432 8.4)。

group の置き場所は既存の bd_peer 機構を再利用します。`{bridge domain, ESI}` ごとに合成の ES peer を 1 つ作り、その `headend_entry` に group_id を持たせます。segment 上で学習した MAC の FDB エントリは、広告元 PE の bd_peer ではなくこの ES peer を指します。`l2_headend.c` の FDB hit 側は `ecmp_resolve_headend` を通してから tail_call するだけなので、side table も新規 map も増えません。ES peer は flood slot (`0..MAX_BUM_NEXTHOPS-1`) の外、Ethernet Segment の peer の範囲 (index 32〜63、[bum_mode.md](bum_mode.md#flood-slot-と-bd-の-node-数)) に置き、あわせて flood-exclude を立てるので、BUM 複製から構造的に見えません。MAC 学習もこの範囲を指す FDB エントリは書き換えません。

aliasing できる segment は bridge domain ごとに 32 個 (この範囲の大きさ)、全体で 1024 個までです。入りきらない segment は PE ごとの転送のまま残り、そのことを待ち始めたときに記録します (同じ理由で待つ間は記録し直しません)。同じ bridge domain の別の segment が最後の member を失って group を畳み、index が空くと、空きを待っていた segment を ESI の順に試し、空きを取らなかった最初の segment で止めます。全体の上限で断られた segment は、どこかの segment が最後の member を失ったとき、または再試行を待つ segment が取り直すはずだった枠を手放したときに、bridge domain と ESI の順に同じように試します。この試し直しは、断られた後に range が埋まった segment を飛ばして続けます。書き込みに失敗して group を外した segment や、source locator が無いために畳んだ segment は、その場で待っている segment に場所を渡さず、自分の再試行で組み直します。ただし、その前に別の segment が抜けて試し直しが走ると、空いていた場所を待っていた segment が取ることがあります。再試行より先に最後の member を失ったときは、その場所を待っている segment に渡します。待っていた segment が再試行などで場所を取ったときも、次に待っている segment を試します。空きが 1 つとは限らないためです。空きを待つ間は、再試行を待つ (pending の) とき以外、その segment の経路が届いても `bd_peer_map` を読み直しません。ただし、daemon が RPC の外で行う EVPN 経路の replay (binding や bridge の変更の後、source locator を登録した後、再起動の sweep が前の世代の peer を消した後、ほかの表に空きができた後) では探し直します。sweep が前の世代の ES peer を消したときは、その replay が空いた index に segment を組みます。operator が置いたこの範囲の peer を消しても replay は求めないので、その segment はそうした次の replay まで待ちます。`bd_peer_map` を読めずに index を探せなかったときと、group id を取れなかったときは、書き込みの失敗と同じく再試行します。

group の member は、per-EVI A-D を広告している PE のうち、per-ES A-D で segment に接続している PE の per-EVI SID です。segment の per-ES A-D のどれかが Single-Active と言っていれば、どの PE のものであっても member は無く、aliasing しません。同じ per-EVI の経路を複数の neighbor から受けたときは、それぞれが指す PE をすべて候補にします。member 集合は経路 state (`eviAD` / `esAD` の台帳) から reconcile のたびに導出し、SID で決定的に sort、同一 SID (anycast) は dedupe、データプレーンの上限 8 で cap します。L3VPN の `vpngroup` と同じ判断です。group_id は `0x80000000` 以上を EVPN 用に区切り、L3VPN 側の allocator と衝突しないようにします。owner は `OwnerBGPEVPNGroup` で、再起動時に前世代の group を sweep してから rib replay で再構築します。

FDB が特定の PE でなく segment を指すことは、multi-PE same-MAC の withdraw 欠陥の修正でもあります。all-active では複数 PE が同じ MAC を各自の RD で広告しますが、データプレーンの key `{bd, MAC}` は 1 つしかありません。従来は最初の 1 PE の withdraw が共有エントリごと消していました。今は contribution を `{bd, MAC}` ごとに数え、最後の contribution が消えたときだけ FDB を削除します。aliasing が無い形 (ESI ゼロや A-D 不在) で複数 PE が同じ MAC を広告していた場合、FDB を書いた contribution が消えたときは、生き残った contribution のうち、広告が最後に届いたもので FDB を再 install します。

L2 経路は従来 flow hash を計算していなかったので、`try_l2_headend` に `ecmp_flow_hash_l2` を足しました。payload が IP なら inner の 5-tuple を hash し (VLAN は 2 段まで剥いで L3 offset を出します)、ARP のような非 IP frame は MAC pair + ethertype に fallback します。この hash は path 選択と outer flow label の両方に使うため、H.Encaps.L2 の encap も outer flow label を刻むようになり、underlay の ECMP が PE ペア間で分散できます。

### mass withdraw

per-ES A-D の withdraw は segment 全体が当該 PE から失われたという主張です (RFC 7432 8.2)。MAC ごとの withdraw を待つと、segment が数千の MAC を抱えている間ずっと black-hole が続きます。この signal が存在する理由がそこにあります。

aliasing が効いている segment では、withdraw はまず group から当該 PE の member を外します。収束は group の 1 回の書き換えで済み、MAC の FDB エントリは ES peer を指したまま残ります。生存 PE がまだ転送できるからです。ただし、同じ NLRI の RT2 を、別の PE を指す経路として別の neighbor からも受けていれば、MAC はその経路に切り替わります。当該 PE の RT2 台帳は、後続の RT2 withdraw が到着するたびに contribution として drain されます。group が後から畳まれたときは、残っている当該 PE の MAC もそこで撤去します。group が残らない場合 (aliasing が組めていない、または最後の PE だった場合) は従来どおり、`{ESI, PE}` の逆引き index からその PE が教えた MAC をまとめて撤去します。

withdraw が名指しする PE は、その neighbor から受けていた per-ES の経路から引きます。実際の BGP withdraw は MP_UNREACH で NLRI (`{RD, ESI}`) だけを運び、next hop 属性を持たないためです。当初の実装は event の next hop に依存していて、unit test の合成 event (next hop 入り) では通るのに wire の withdraw は黙って落ちる、という形で evpn-multihoming の interop 検証が見つけた欠陥でした。受けた覚えの無い経路の withdraw は、next hop が無ければ no-op にします。

PE が segment に接続しているかどうかは、`{ESI, PE}` を指す per-ES の経路の数 (`esAD`) で決めます。route reflector が 2 台あるときや、PE が VRF ごとの RD で per-ES の経路を複数広告するときは、最後の 1 本が withdraw されるまで mass withdraw は働きません。Single-Active bit は、どの PE のものであれ segment の per-ES の経路 1 本にでも立っていれば、その segment を aliasing しません。

single-homed の MAC (ESI が全ゼロ) は index しません。属する segment が無いので、per-ES の withdraw がその MAC についての主張になり得ないためです。per-EVI の withdraw は mass withdraw として扱わず、group の member を 1 つ外すだけです。member が尽きたら group と ES peer を畳み、FDB エントリを広告元 PE の bd_peer に戻します。

mass withdraw の後も RT2 の経路は BGP に残っていて、loc-rib の replay で届き直します。そのため、withdraw された `{ESI, PE}` に印 (`esWithdrawn`) を付け、印がある間はその PE と segment を指す RT2 の経路を使いません (aliasing の group が覆っている MAC を除きます)。per-ES の経路が再広告されると印を外し、覚えていた RT2 の経路から MAC を戻します。gobgp は変わらない RT2 を送り直さないので、RT2 の再広告は待ちません。RT2 の経路がいったん無くなっても、PE が戻るまで印は残ります。plugin が claim していた RT2 を手放したときのように、同じ経路がもう一度届くことがあるためです。印の数には per-ES の経路と同じ上限があり、超えるときは RT2 の経路が無い印から消します。

## prober

`pkg/prober` が group member ごとの生死を検知し、`ecmp_live_map` へ 8 byte の bitmap を書きます。prober は速いマスク、BGP withdraw は遅い真実、という分担です。既定 (interval 100ms、multiplier 3) では検知まで約 300ms で、BGP の hold time より 2 桁速く劣化 path を外せます。

probe は SRv6 self-probe です。member の segment list の transport 部分を SRH に載せた ICMPv6 echo request を、広告元 PE の routable address (BGP next hop) を最終宛先として送ります。remote 側に必要なのは kernel の ICMPv6 応答と、probe が SRH を持つときの `seg6_enabled` (下に述べます) だけで、BFD のような相手側実装を要求しません。member の終端 segment は remote の service SID なので probe の経路に含めません。service SID は End ではないため、segments left が残った SRH 付き packet はそこで drop され、probe が成立しないからです。next hop が取れない member は unprobeable として常に up に固定します。probe できないことを理由に path を落とすと、単なる情報不足が reroute に化けるためです。

PE のアドレスより前に転送列の entry が 1 つでもあれば probe に SRH が付きます。
Linux は、`net.ipv6.conf.all` と packet が届いた interface の両方で `seg6_enabled` が有効でないかぎり、SRH 付きの packet を Segments Left を見る前に捨てます。probe の宛先は SID でなく PE の loopback なので、Vinbero の PE でも probe は kernel に渡ります。`seg6_enabled` が kernel の既定の 0 のままの PE では、こうした probe に応答がなく (PE の手前の segment が PSP 付きの End などで SRH を外す場合を除きます)、prober は正常な path を down にします。seg6local の route でなく kernel 自身の SRH 処理で扱う、Linux ノードの素のアドレスの waypoint も同じです。こうした SR Policy を通して probe される PE では、probe が届きうる interface ごとに `sysctl -w net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.<interface>.seg6_enabled=1` を設定し、後から作る interface のために `net.ipv6.conf.default.seg6_enabled=1` も設定してください。再起動後も残るよう、host の sysctl の設定ファイルに書いてください。

送信は IPPROTO_RAW socket で IPv6 + SRH + ICMPv6 を自前で組みます (checksum は RFC 8200 に従い最終宛先で計算)。受信は ICMPv6 raw socket に echo reply だけを通す kernel filter を掛けます。reply は送信元 address と、probe ごとの乱数 cookie (echo payload) の一致で照合するので、無関係な process の ping や偽装 reply が dead path を up に保てません。判定は送信時に前回 round の応答有無を畳む方式で、直前 round の probe への遅延応答も生存として数えるため、RTT が 2 interval 未満の path まで扱えます。multiplier 回連続の無応答で down、同じ回数の連続応答で up に戻るヒステリシスを持ちます。

probe の送信元は `bgp.global.next_hop` (PE の loopback) を優先します。echo reply は SRv6 を通らず素の IPv6 で戻るので、kernel が実際に所有して local 配達する address が要るためです。locator base (encap source) は通常どのインターフェースにも付与されないので fallback に留めます。probe の送信元は起動時に 1 回だけ決めるので、fallback で locator base を使っているときに source locator を別の prefix で登録し直しても、probe の送信元は変わりません。link-local の next hop は zone を運べないため unprobeable として up に固定します。

applier は group を書き込むたびに `Register(groupID, targets)` で member 集合を差し替え、group を畳むときに `Unregister` します。差し替えでは同じ target (宛先と transport segments が一致する path) の状態を引き継ぐので、membership の churn が dead path を蘇生させることはありません。新規 path は up で登録し、以後は状態変化のときだけ bitmap を書き換えます。L3VPN 側は next hop を `vpnPath` に載せて member から引き、EVPN 側は per-EVI A-D の広告元 PE を使います。next hop の変化は fingerprint に含めているので、SID が同じままでも再登録されます。

設定は `prober: {enable, interval_ms, multiplier}` で、BGP applier と encap source が前提です。状態は `ProberService` / `vinbero prober status` で per-path の up/down、miss streak、RTT を見られます。

SR Policy の probe で確認するのは広告元 PE の loopback までの経路です。PE 自身の SID の動作は確認しません。
Linux では、PE 上の End や next-csid 付きの End で自分の loopback に転送しようとすると、kernel が echo request を破棄します。FRR が Linux に経路を設定した場合も同じです。
このため、どの SR Policy でも applier は最後の transport SID を除いてから、probe が通る中継点を詰めます。
SID が 1 つだけなら、SRH を付けずに echo request を送ります。
SID が複数あると、最後の container の中身が実際の通信と異なることがあります。
たとえば uN が 2 つ並ぶ場合、probe は最初の uN を経由して PE の loopback に向かいます。
ICMPv6 の checksum の計算にも、宛先として PE のアドレスを使います。
SRH や flow label の違いで、途中の ECMP で実際の通信とは異なる path を通る場合があります。

applier は policy の変更時に 1 回だけ probe 用の列を詰め、その policy を使うすべての group で共有します。
次の probe から新しい列を使い、経路が変わった path は up から判定し直します。
policy の書き込みに失敗した場合は、以前の経路を使い続けます。

interop 検証は sr-policy-2site の failure-injection (waypoint End SID の削除で down、復元で up) が担います。

probe の宛先は PE の loopback であり、service SID (locator 配下) そのものではありません。L3VPN と EVPN の member entry は service SID 1 個なので、steer しない member の probe は素の echo に縮退します。したがって underlay で loopback への経路は生きているのに locator prefix への経路だけが失われる障害は検出できません。この shared-fate 前提 (loopback と locator は同じ underlay 経路を辿る) は一般的な PE 設計では成り立ちますが、意図的に分けている網では prober の保証が弱まります。locator 配下の routable address を probe する拡張は後続です。

## 制約と今後

- `mup_uplink_v4/v6_map` の値も `headend_entry` ですが、behavior プログラム内で lookup されるため group 解決を通りません。`CreateMupUplinkV4/V6` が書き込み時に `group_id` を 0 に強制します。
- hash の seed は固定です。path 選択はノード内で per-flow に安定していればよく、固定 seed は BPF_PROG_TEST_RUN のテストを再現可能にします。
