# 転送テーブルのメンタルモデル

## 概要

このドキュメントは、Vinbero がパケットを転送するときにどのテーブルをどの順で引き、各テーブルが何で分かれているかというメンタルモデルを整理します。個々の map の実装詳細より、テーブル同士の関係とスコープに焦点を当てます。関連する仕様は各ドキュメントを参照してください。

- SRv6 サービスを BGP で運ぶ仕組み: [srv6_bgp.md](./srv6_bgp.md)
- L2VPN と L3VPN のデータプレーン: [fdb_vrf.md](./fdb_vrf.md)
- headend の複数 path 分散: [ecmp.md](./ecmp.md)

押さえておきたい点は 2 つあります。1 つ目は、テーブルが control plane と data plane の 2 層に分かれることです。2 つ目は、転送テーブルの持ち主が kernel と eBPF の 2 つに分かれることです。

control plane は Go の in-memory テーブルとして動作し、何を install するかを決めます。BGP 経路や RPC を受けて方針を保持し、その結果を data plane の eBPF map と kernel FIB へ書き込みます。data plane は書き込まれた内容に従ってパケットを高速に転送します。

転送テーブルは kernel と eBPF が役割を分担して持ちます。kernel は L3 の per-VRF FIB を持ちます。eBPF は SRv6 service テーブル (local SID、headend、F-TEID) と、FDB などの L2 テーブルを持ちます。eBPF 側にある VRF ごとの表は、どの SID へ encap するかを決める headend と F-TEID の表です。End.DT4/DT6/DT46 で kernel VRF へ渡したあとや headend に一致しなかったパケットの L3 lookup は kernel に任せます。BGP で学んだ IPv6 unicast 経路も `pkg/fib` を通じて kernel FIB へ注入します。

## 転送の lookup chain

受信パケットは XDP で外側ヘッダにより分類され、テーブルを順に辿って転送先が決まります。

![eth1 の VLAN 100 に届いたパケットは、VRF 3 の group 7 をたどって fd00:2::4 へ向かいます。](packet-lookup.svg)

この図では、`eth1` の VLAN 100 に届いた `10.2.0.7` 宛てのパケットを追っています。入口の分類で VRF 3 が選ばれるため、VRF 0 にある `/32` は検索の対象に入りません。VRF 3 の中では `/8` と `/24` の両方が宛先に一致し、より長い `/24` から group 7 が選ばれます。group 7 が書き込まれるまでの順序は [VPN 経路の取り込み](srv6_bgp.md#vinbero-での実装) を参照してください。

パケットはまず ingress front door を通ります。`ingress_vrf_map` を `{ifindex, vlan}` で引いて `vrf_id` を決め、`tailcall_ctx.vrf_id` に載せて以降の段階へ渡します。front door が無効な場合は全パケットが global VRF、つまり `vrf_id` 0 の underlay になります。

default-deny (`vrfs.default_deny: true`) の下では、未分類の AC は `vrfs.deny_action` に従います。既定では `VRF_DENY_DROP` で drop し、`deny_action` が `pass` なら `XDP_PASS` で kernel へ渡します。default-deny が無効な場合、未分類の AC は `vrf_id` 0 になります。ただし untagged の AC が tenant VRF に属する port に、AC の無い VLAN tag が届いた場合だけは例外です。設定済みの service-return か L2 の回線に一致しなければ `VLAN_UNMAPPED_DROP` で drop します。この挙動は [vrf.md](vrf.md#ingress-facet) にまとめています。

続いて `{ifindex, vlan}` をキーとする回線の lookup が 2 段階で動きます。

End、End.X、End.T、End.AN、End.B6 が受信した SRH を進めるときは、次の segment が 11 番目以降にあっても転送できます。
次の segment の index が Last Entry 以下で、リストが Hdr Ext Len に収まり、受信フレームに次の segment が含まれることを確認します ([RFC 8986 §4.1](https://www.rfc-editor.org/rfc/rfc8986.html#section-4.1))。
この node で設定する policy、REPLACE-C-SID の container、service proxy にはそれぞれの上限があります。

End、End.T、End.AN、End.M.GTP6.D は、segment を進めた後の DA がこのノードの local SID なら、FIB を引かずにその SID の behavior へ tail call します。policy の最初の segment がこのノードの SID のときの End.B6 と、global VRF の IFACE-IN で受けた End.AS、End.AD、End.AM の復路も同じです ([service_programming.md](service_programming.md#このノードの次の-segment))。segment list が `[このノードの End, このノードの End.DT4]` のような場合です。自ノード宛ての DA を FIB で引くと、kernel に渡るか、経路に従ってノードの外へ出てしまい、次の SID の behavior が動かないためです。自ノードの PSP で SRH を取り除き、後ろに別の SRH が無ければ、次の SID には SRH の無いパケットとして渡します。その payload が IPv4、IPv6、Ethernet のいずれでもなく、次の SID が uSID でも REPLACE-C-SID でもなく、`segments` を持つ End.M.GTP6.D あての GTP-U でもなければ、behavior を動かさずに kernel へ渡します。behavior を動かす条件は SRH の無いパケットが外から届いたときと同じですが、外から届いたパケットと違い、headend の表は引きません。uN の shift と REPLACE-CSID の advance も同じように引き直します ([usid.md](usid.md))。End.X は adjacency へ送る behavior なので、次の segment が自ノードの SID でも引き直しません。こうして動かす SID ごとに tail call を 1 回使います。次の SID が撤去のため保持中のときや、引き渡しに失敗したとき (kernel が 1 パケットに許す tail call は 33 回まで、または slot に program が無い) はパケットを捨て、`LOCAL_HANDOFF_DROP` を数えます。uN の shift では `USID_DROP` を数えます。
- 第 1 段階では `try_service_return` が `service_ingress_map` を調べます。service proxy の `IFACE-IN` の復路は L2 と headend の段階より優先しますが、proxy に入るのは回線の payload の種類に一致するフレームだけです。IPv4 回線の ARP や LLDP など、それ以外のフレームは kernel へ渡します。L3 回線では IPv6 の Neighbor Discovery、link-local 宛て、multicast 宛て、IPv4 の `224.0.0.0` 以上の宛先も kernel へ渡します。service proxy の仕様は [service_programming.md](service_programming.md) を参照してください。
- 第 2 段階では `try_l2_headend` が `headend_l2_map` を調べます。`bd_id` が 0 の回線はフレームをそのまま直接 encap します。bridge domain の回線は送信元 MAC を BD の学習上限まで学習したうえで `fdb_map` を引きます。
- bridge domain のユニキャストフレームが EVPN IRB の anycast gateway MAC 宛てのときは、IRB の方式に応じて処理が分かれます。symmetric IRB は `vrf_id` を IRB の L3 VRF に切り替えて L3 headend の段階へ直接進みます。asymmetric IRB は VRF FIB で解決して出力 SVI から転送します。ただし FIB の結果が UNREACHABLE、BLACKHOLE、PROHIBIT のいずれかである場合や出力先に SVI の対応が無い場合は、同じく IRB の L3 VRF に切り替えて L3 headend の段階へ進み、一致する RT5 で encap できます。そのため、IRB の VRF に blackhole route を置いても、一致する RT5 があればパケットはリモートの PE へ送られます。

`sid_function_map` を引くのは、IRB を経由しない `vrf_id` 0 の IPv6 パケットだけです。tenant VRF の AC から入った IPv6 パケットや symmetric IRB のパケットは、宛先が自ノードの local SID でも SID の表を引きません。そのまま headend の lookup へ進みます。AC と local SID の関係は [vrf.md](vrf.md#local-sid-と-ac) で解説しています。

`/48` 以上の SID を削除すると、`settings.sid_hold_time_sec` のあいだ `sid_function_map` に保持状態の entry が残ります。既定の `0` では保持しません。保持中の entry に一致したパケットは、SID の behavior もそのアドレスを含む headend entry も動かさずに drop します。確認と解除には `vinbero sid hold list` と `vinbero sid hold release` を使います。運用手順は [troubleshooting.md](troubleshooting.md) を参照してください。

保持中でなければ `sid_function_map` で behavior を引き、追加パラメータが必要なときだけ `sid_aux_map` を引きます。各 behavior の転送先は次のとおりです。

- End.DT4/DT6/DT46 のような decap 系は、aux の `vrf_ifindex` が指す kernel VRF へ渡します。転送は kernel の per-VRF FIB が担います。挙動は [decap 後の転送](#decap-後の転送) で説明します。
- End.DT2 と End.DT2M は bridge domain へ向かいます。
- End、End.X、GTP behavior は global の next hop へ向かいます。
- uSID の `uN`、`uA`、`uT` も同じ `sid_function_map` に載ります。これらは `/128` の個別 entry ではなく locator prefix の entry として登録され、DA を書き換えながら転送します。プレフィックス長は F3216、F4816、F3232 の順に、`uN` と `uT` が `/48`、`/64`、`/64`、`uA` が `/64`、`/80`、`/96` です。uSID の設計は [usid.md](usid.md) を参照してください。

次の behavior は、segment を進めた後の DA がこのノードの local SID であれば FIB を引かずに次の SID へ tail call します。

- End、End.T、End.AN、End.M.GTP6.D
- policy の最初の segment がこのノードの SID であるときの End.B6
- global VRF の `IFACE-IN` で受けた End.AS、End.AD、End.AM の復路 ([service_programming.md](service_programming.md#このノードの次の-segment))

これは `[このノードの End, このノードの End.DT4]` のような segment list を処理するためです。自ノード宛ての DA を FIB で引くと、kernel に渡るか経路に従ってノードの外へ出てしまい、次の SID の behavior が動きません。自ノードの PSP で SRH を取り除き、後ろに別の SRH が無ければ、次の SID には SRH の無いパケットとして渡します。

SRH の無いパケットを受け継ぐとき、次のいずれにも当てはまらない場合は behavior を動かさずに kernel へ渡します。

- payload が IPv4、IPv6、Ethernet のいずれかである
- 次の SID が uSID または REPLACE-C-SID である
- `segments` を持つ End.M.GTP6.D 宛ての GTP-U パケットである

behavior を動かす条件は SRH の無いパケットが外から届いたときと同じですが、外から届いたパケットと違い、headend の表は引きません。`uN` の shift と REPLACE-CSID の advance も同じように引き直します。uSID の動作は [usid.md](usid.md) を参照してください。End.X は adjacency へ送る behavior なので、次の segment が自ノードの SID でも引き直しません。

こうして動かす SID ごとに tail call を 1 回使います。次の SID が撤去のため保持中のときや、引き渡しに失敗したときはパケットを捨て、`LOCAL_HANDOFF_DROP` を数えます。引き渡しの失敗は、kernel が 1 パケットに許す tail call 上限 33 回に達したときや slot に program が無いときに起きます。`uN` の shift で失敗した場合は `USID_DROP` を数えます。

L3 headend の段階に進んだパケットは、`vrf_id` を使って `headend_v4/v6_map` を `{vrf_id, prefix}` で引きます。ここで使う `vrf_id` は front door が決めた値、または symmetric IRB と asymmetric IRB の切り替え先となる IRB の L3 VRF です。tenant VRF のパケットはその VRF の entry だけに一致し、一致しなくても global VRF を引き直しません。AC の無い入口のパケットは global VRF (`vrf_id` 0) を引きます。

BGP applier は取り込んだ VPN 経路を各 import 先 VRF に書き込みます。RPC と plugin は指定した VRF に書き込み、省略時は global VRF になります。詳細は [vrf.md](vrf.md#headend-entry-の-vrf) を参照してください。このため同じ prefix でも VRF ごとに別の転送先を持てます。

一致した entry が ECMP group を参照している場合は、パケットの flow hash と重みから live な path を優先して 1 本選びます。group や path を解決できなくても、headend entry 自身に segment があればそれを使って転送します。参照だけの entry で解決できなければパケットを `ECMP_DEAD_DROP` で drop します。詳細は [ecmp.md](ecmp.md) を参照してください。headend の表自体に一致する entry がないパケットは kernel へ渡します。

一致した entry が H.Encaps なら service SID へ encap します。color が付いていれば、H.Encaps と H.Encaps.Red は `sr_policy_map` を `policy_id` で引きます。有効な policy が見つかり、合計が 10 segment 以内に収まるときだけ transport SID を前置します。それ以外は entry 自身の segment list を使います。

MUP の gate に一致した場合は、`mup_uplink_v4/v6_map` を `{vrf_id, endpoint, TEID}` で引いて direct SID を得ます。キーに `vrf_id` を含むため、複数の VRF が同じ N3 endpoint と TEID 空間を使っても衝突しません。

headend に一致しなかったパケットは `XDP_PASS` で kernel へ渡します。入口が VRF device に enslave されていれば kernel の VRF table が経路を引きます。Vinbero が管理する VRF の table は unreachable default で終わるため、table に無い宛先は main table へ進みません。ただし次のいずれかに当てはまるときは unreachable default が入らないため、main table へ進むことがあります。

- TBID が無効なとき
- VRF が unreachable default の追加から除外を選んだとき
- 起動時に L2 回線のために table を開いたとき

entry の mode に応じて、外側ヘッダは次の表のように決まります。

| 外側ヘッダ | 決め方 |
|---|---|
| 送信元アドレス | H.Encaps と H.Encaps.Red は entry の `src_addr`、H.Insert と H.Insert.Red はパケット自身の送信元、F-TEID の headend mode は session の送信元 |
| 宛先と segment list | entry の `segments` (F-TEID の gate は session のもの)。H.Insert と H.Insert.Red は IPv6 ヘッダの直後に新しい SRH を挿入。color が付いていれば、有効な policy が見つかり segment 数の上限に収まるときだけ `sr_policy_map` の transport list を前置 |
| next hop | 外側宛先を main table に対して引く FIB lookup (下の表) |

通常の GTP mode (H.M.GTP4.D、H.M.GTP6.D) は entry の送信元と segment を使います。一方、F-TEID の gate は entry 自身の送信元、segment、offset を使いません。API は `Headendv4` で `0`〜`15`、`Headendv6` で `0`〜`11` の offset を受け付けますが、実際の送信元と segment は `{vrf_id, endpoint, TEID}` で引く session の entry が供給します。その session が `MUP_ARGS_OFFSET_NONE` であれば引数を書き込みません。

外側の IPv6 ヘッダの next hop は、パケットの VRF と kernel の対応に応じて次のように main table を引きます。背景とコストの詳細は [encap の外側の経路](vrf.md#encap-の外側の経路) と [ip rule と FIB lookup のコスト](vrf.md#ip-rule-と-fib-lookup-のコスト) を参照してください。

| パケットの VRF と kernel の対応 | 外側 FIB lookup の引き方 |
|---|---|
| `vrf_id` 0 (global VRF) | 入口の interface で引く (`ip rule` 経由、`internal.bpf.fib_lookup_global: "auto"` で同じ答えになる間は直接) |
| tenant VRF (`BPF_FIB_LOOKUP_TBID` 対応 kernel) | `ip rule` を経由せず main table を直接引く |
| tenant VRF (`BPF_FIB_LOOKUP_TBID` 非対応、または `fib_lookup_tbid: "off"`) | 入口の interface で `ip rule` を通して引き、main 以外の table を選ぶことがある |

vinberod は、見つけられる encap の next hop を解決した状態に保とうとします。neighbour を managed の entry として保持し、link の flap で消えても作り直して carrier が戻ると解決し直します。詳細は [encap の next hop の neighbour](vrf.md#encap-の-next-hop-の-neighbour) を参照してください。PERMANENT と NOARP の neighbour は変更しません。nexthop object の後ろにある next hop は読めないことがあり、その場合は見つけられないことがあります。

headend は encap するパケットを入口の VRF で route します。組み込みの L3 encap (`H.Encaps`、`H.Encaps.Red`、`H.Insert`、`H.Insert.Red`) は、encap の前に TTL (IPv6 では Hop Limit) を 1 減らします。これは通常の IP ルータや MPLS VPN の PE と同じ動作です。Linux 自身の seg6 encap は入力段階で処理するため内側の TTL を減らしません。Vinbero では顧客パケットが PE の入口と出口でそれぞれ 1 hop を消費します。これにより、VPN を通した traceroute に両方の PE が現れます。出口での扱いは [decap 後の転送](#decap-後の転送) を参照してください。

TTL または Hop Limit の扱いの詳細は次のとおりです。

- H.Insert はパケット自身の値を減らします。SRH を挿入したパケットを kernel へ渡すときは、kernel がもう一度減らすため元の値に戻します。
- TTL か Hop Limit が 1 以下のパケットは encap しません。XDP は入口に対する kernel の table を先に引きます。VRF device に enslave された AC であれば、その VRF の table を引きます。この lookup のコストは寿命が尽きるパケットだけが払います。
- lookup で宛先への next hop がある経路が見つかれば、パケットをそのまま kernel へ渡します。kernel が ICMP Time Exceeded を返すため、traceroute にはこの PE が 1 hop として現れます。
- local のアドレス宛てのパケットも kernel へ渡し、kernel が受け取ります。table に経路がまったくないパケットも lookup では local のアドレスと見分けられないため、同じく kernel へ渡します。
- 経路が blackhole、unreachable、prohibit (VRF の unreachable default を含む) のときは、kernel が ICMP unreachable を返すと traceroute がこの PE で止まってしまうため、捨てて `HOP_LIMIT_DROP` に数えます。経路が encap するときも、kernel が TTL を確かめずに入力段階で encap することがあるため、同じく捨てて数えます。
- VLAN tag の付いたパケットは、この lookup をせずにそのまま kernel へ渡し、`HOP_LIMIT_KERNEL` に数えます。kernel は port の VLAN device で受け取りますが、port で引く lookup ではその device の table を指定できないためです。ただし VLAN device の無い `{port, vlan}` の AC では、kernel は他の host 宛てのフレームとして ICMP Time Exceeded を返さずに捨て、port の `rx_otherhost_dropped` にだけ数えます。
- IRB での転送時に TTL または Hop Limit が尽きた場合は、XDP がパケットを破棄して `HOP_LIMIT_DROP` に数えます。
- 値を減らすのはこれら組み込みの program なので、plugin の slot に登録したときや plugin からパケットを渡したときにも減ります。GTP-U の変換 (H.M.GTP4.D、H.M.GTP6.D) は減らしません。plugin の headend は自身で減らした分だけ減ります。

headend の表を引く前に、リンク内で扱うパケットやこのノードの kernel が受け取るべきパケットは `XDP_PASS` で kernel へ渡します。VRF に `::/0` や `0.0.0.0/0` の entry があっても、CE の Neighbor Solicitation や OSPF hello が対向 PE へ encap されません。global scope を含む multicast は kernel の multicast routing に委ねます。

| family | headend の lookup 前に kernel へ渡すパケット |
|---|---|
| IPv6 (service proxy の L3 復路回線でも同じ判定を使用、[service_programming.md](service_programming.md)) | 宛先が multicast (`ff00::/8`) または link-local (`fe80::/10`) のパケット、および宛先を問わず Neighbor Discovery メッセージ (ICMPv6 type 133〜137、ICMPv6 ヘッダの前に Hop-by-Hop または Destination Options ヘッダが 2 つまであるものを含む) |
| IPv4 | 宛先が multicast (`224.0.0.0/4`) または limited broadcast (`255.255.255.255`) のパケット |

一致した headend entry に `HEADEND_FLAG_COVERS_LOCAL` が立っていれば、XDP は `local_prefix_v4_map` か `local_prefix_v6_map` を引きます。照合するのは VRF に直結する subnet、ノード自身のアドレス、directed broadcast です。

長い prefix が優先されるため、operator の default route より直結 subnet が勝ちます。直結 subnet 内に remote host の host route があれば、さらにそちらが優先されます。同じ長さなら、operator や plugin の entry と MUP の gate、[local prefix](vrf.md#connected-prefix-と自分のアドレス)、BGP で取り込んだ経路の順です。local prefix が優先されると、XDP はパケットをそのまま kernel に渡します。CE への static route など、ほかの kernel 経路については従来どおり headend を先に引きます。

### local prefix 検索のコスト

local prefix を含まない経路では `HEADEND_FLAG_COVERS_LOCAL` が立たないため、`local_prefix_v4_map` や `local_prefix_v6_map` の検索自体を省けます。直結 subnet や自ノードアドレスと重ならない経路には追加の lookup コストがかかりません。

一方、default route のように同じ VRF・同じアドレスファミリの local prefix を含む経路では flag が立ちます。この場合は LPM trie 検索が 1 回加わり、登録された local prefix の数に応じてコストが増えます。ただし 10,000 件規模でも 1 パケットあたり数十〜約 100 ns 程度に収まります。

## スコープ軸

転送テーブルは次の 4 つの軸で分かれます。どの軸に属するかで、テーブルのキーに何が入るかと、誰が tenant を分けるかが決まります。

- global: ノード全体で 1 つだけ存在し、tenant の次元を持ちません。`sid_function_map` と `sr_policy_map` がこれに当たります。local SID 空間はノード共通であり、local SID は `vrf_id` 0 の入口から入り IRB を経由しないパケットだけが使えます。
- VRF (`vrf_id`): routing と forwarding instance の identity です。control plane では `pkg/vrf` の一級オブジェクトが name、数値の `vrf_id` (0 が global/underlay)、ingress membership (`{interface, VLAN}`) を持ちます。data plane では front door が ingress AC を `vrf_id` に分類します。headend の lookup (`headend_v4/v6_map`) と MUP F-TEID lookup (`mup_uplink_v4/v6_map`) が `vrf_id` をキーに含めるため、複数の VRF が同じ宛先 prefix や同じ N3 endpoint・TEID 空間を使っても衝突しません。BGP の RT policy (`vrfbgp`)、MUP、EVPN は name で VRF に紐付く facet です。オブジェクト全体の設計は [vrf.md](vrf.md) を参照してください。
- kernel VRF: VRF の L3 facet です。End.DT4/DT6/DT46 は aux の `vrf_ifindex` で kernel VRF へ渡し、per-VRF の L3 FIB は kernel が持ちます。eBPF 側はどの VRF へ渡すかだけを決めます。この kernel device は `vrf.Manager` が lifecycle を持ち、1 つの VRF が `vrf_id`、`table_id`、`ifindex` を併せ持ちます。作成と削除は `vinbero vrf create`、`vinbero vrf delete`、または config の `vrfs.entries[].table_id` で行います。netlink 操作と JSON state への永続化は `pkg/netresource` が担います。data plane の lookup キーは kernel の要求により ifindex です。
- bridge domain (`bd`): L2 の tenant です。`fdb_map` を `{bd, MAC}` で引き、BUM は bd 単位で flood します。

kernel VRF の削除と routing table には次のルールがあります。

- config は加算的に扱うため、config から entry を消しても device は消えません。削除には明示的な `vinbero vrf delete` が必要です。
- 次のいずれかが残っている間は削除を拒否します。対象は ingress AC、vrf-bgp binding、bridge facet、この VRF に付いた IRB facet またはこの L3 VRF を参照する IRB facet、その `vrf_id` の headend entry (headend の値が無い RPC や plugin の所有者記録を含む)、SID 参照、plugin の decap-VRF grant です。詳細は [vrf.md](vrf.md#削除) を参照してください。
- Vinbero が作成または adopt した device の table には unreachable default を追加します。ただし TBID が無効なとき、VRF が除外を選んだとき、起動時に L2 回線のために table を開いたときは追加しません。unreachable default があるときは、per-VRF の lookup で table に無い宛先が main table へ進みません。End.DT4/DT6/DT46 が decap したパケットも、VRF table に無い宛先なら drop します。

## decap 後の転送

decap した後、Vinbero は内側のパケットの宛先を `bpf_fib_lookup` で引きます。aux に VRF があれば VRF device で VRF の table を引き、無ければ入口の interface で引きます。End.DT4/DT6/DT46、nexthop 無しの End.DX4/DX6、USD flavor はいずれも次の表のとおりに扱います。service proxy の FIB mode だけは扱いが違い、後で説明します。

| lookup の結果 | 入口の interface で引いたとき | VRF device で引いたとき |
|---|---|---|
| 成功 | XDP で出口へ redirect (XDP の redirect を受けない device へは [tc を通して](#xdp-の-redirect-を受けない-device-への転送)) | 同じ |
| blackhole、unreachable、prohibit の経路 (VRF の unreachable default を含む) | drop | 同じ |
| neighbour が未解決 | kernel へ渡す | lookup の答えを付けて tc へ渡す |
| 転送しない宛先 (local address、経路が無い、broadcast など)、IP forwarding が無効、LWT の経路 | kernel へ渡す | drop |
| lookup の error (VRF device が無いなど) | drop | 同じ |

入口の interface で引いた lookup は、kernel がそのパケットを受け取って引く lookup と同じです。そのため XDP で扱わない結果は `XDP_PASS` で kernel へ渡し、kernel が経路を引き直して neighbour を解決するか ICMP を返します。

内側の宛先が multicast、IPv4 の limited broadcast (`255.255.255.255`)、loopback (`127.0.0.0/8`、`::1`)、未指定アドレス (`0.0.0.0`、`::`) でも、unicast の lookup が default gateway を返すことがあります。
こうした宛先に next hop が見つかっても、Vinbero は neighbour の解決状況にかかわらず `NOT_FWDED` として扱います。
TTL や Hop Limit は減らさず、入口で引いた場合は kernel に渡し (`DECAP_KERNEL`)、VRF device で引いた場合と FIB mode の service proxy では drop します (`DECAP_NOT_HANDED`)。
この判定は内側の宛先で経路を引く場合に限ります。adjacency を指定した場合は、その指定に従います。

VRF device で引いた lookup は、kernel には引き直せません。入口の interface は VRF に属さないので、kernel は main table を引いてしまいます。neighbour が未解決のときは、lookup が答えた出口の device と next hop を XDP の metadata に書いて XDP_PASS し、TCX ingress の `vinbero_tc_ingress` がそれを読んで `bpf_redirect_neigh` で出口へ送ります。kernel が neighbour を解決するまで、パケットは neighbour の queue で待ちます。解決した後のパケットは XDP の redirect で送ります。GRO は metadata が同じパケットだけをまとめるので、まとめた skb もそのまま出口へ送れます。
VRF device で引いた lookup は、kernel には引き直せません。入口の interface は VRF に属さないため、kernel にそのまま渡すと main table を引いてしまいます。そこで neighbour が未解決のときは、出口の device と next hop を XDP の metadata に書いて `XDP_PASS` します。TCX ingress の `vinbero_tc_ingress` がその metadata を読み、`bpf_redirect_neigh` で出口へ送ります。kernel が neighbour を解決するまでパケットは neighbour の queue で待ち、解決した後のパケットは XDP の redirect で送ります。GRO は metadata が同じパケットだけをまとめるため、まとめた skb もそのまま出口へ送れます。

metadata の混同を防ぐため、`vinbero_main` は処理を始める前に、パケットに付いてきた metadata を自分の 4 bytes の 0 に置き換えます。これは tc が hand-over として読むには短すぎる長さです。native XDP では、これでほかの XDP program から redirect されてきたフレームの metadata が消えます。generic XDP と veth の skb 経路では、veth へ redirect されたフレームなどに付く metadata の長さを program から見られません。program が自分の metadata を残さない限り kernel はその長さを残しますが、この 4 bytes がそれを上書きします。

この 4 bytes はパケットの先頭とともに動き、plugin を含むすべての tail call の先を通ります。hand-over や BUM の marker を書くときは、この 4 bytes を置き換えます。そのため、tc が外部の metadata や decap で取り除いた外側のヘッダを、Vinbero の書いた答えと取り違えることはありません。後続の plugin も metadata の長さを変えられず、`bpf_xdp_adjust_meta` を呼ぶ plugin は登録時に拒否します。plugin がその 4 bytes に書き込めても、tc が読むには短すぎます。ただし、ほかの tc program が `BPF_F_INGRESS` で入口へ redirect したフレームは `vinbero_main` を通らないため、付いてきた metadata が残ります。こうしたフレームを送れるのは特権を持つ BPF program だけであり、その program 自身が直接 `bpf_redirect_neigh` を呼べます。

service proxy (End.AS と End.AD) の FIB mode は、payload を service へ向けてだけ送ります。neighbour が未解決なら kernel へ渡して解決させ、ほかの結果はすべて drop します。kernel へ渡すと local の socket に届いたり別の経路で送られたりするのを防ぐためです。

次の 2 つの場合はパケットを drop します。

- VRF device で引いた結果が、転送しない宛先、IP forwarding が無効、LWT の経路のいずれかになったパケットは drop します。kernel なら VRF の中で受け取るか転送するパケットですが、kernel へ渡すにはパケットを VRF device の入口へ redirect する仕組みと、宛先 MAC を VRF device の MAC に書き換えるための VRF ごとの MAC map が必要になるためです。
- native XDP で metadata の領域を持たない driver 上で、VRF device で引いて neighbour が未解決になったパケットは drop します。veth の native XDP では metadata を書けることを確認済みですが、mlx5 では確認していません。

decap 後の lookup にはパケットの長さを渡さないため、XDP の redirect と tc からの `bpf_redirect_neigh` は出口の MTU を確かめません。出口の MTU を超える内側パケットでも、分割や fragmentation needed・Packet Too Big の ICMP 返却は行いません。kernel へ渡したパケットは、kernel が通常どおり MTU を確かめます。

内側のパケットはこのノードが転送するため、kernel の転送と同じく寿命を 1 hop 使います。XDP の redirect や tc から送るパケットは、XDP 側で TTL (IPv6 では Hop Limit) を 1 減らします。kernel へ渡したパケットは kernel が減らします。service proxy の FIB mode は、service へ送るときには減らしません。

TTL か Hop Limit が 1 以下のパケットは転送しません。入口の interface で引いた場合はそのまま kernel へ渡し、kernel が ICMP Time Exceeded (IPv6 は ICMPv6) を返します。そのため VPN を通した traceroute には、Linux の PE と同じくこの PE が 1 hop として現れます。一方、SID を結び付けた VRF device などの別 device で引いた場合は kernel が引き直せないため、パケットを捨てて `HOP_LIMIT_DROP` に数えます。このとき traceroute では、この PE は応答の無い hop (`* * *`) になります。

`enable_stats: true` のとき、`vinbero stats show` に次のカウンタが加わります。

| カウンタ | 意味 |
|---|---|
| `DECAP_REDIRECT` | decap した後、出口へ redirect した。XDP の redirect を受けない device へは tc を通した |
| `DECAP_FIB_DROP` | 経路が blackhole、unreachable、prohibit で drop した |
| `DECAP_KERNEL` | kernel へ渡した (VRF device で引いて tc へ渡したパケットを含む) |
| `DECAP_NOT_HANDED` | kernel にも tc にも渡せない結果で drop した |
| `DECAP_META_FAIL` | driver が metadata を書かせず drop した |
| `DECAP_TC_NEIGH` | tc が lookup の答えを読んで `bpf_redirect_neigh` へ渡した (GRO がまとめた skb は 1 つと数えます) |

## adjacency への転送

次の behavior は、SID の aux に設定した nexthop (adjacency) へパケットを送ります。

- `uA` と `End.X(REP)`
- End.X 系の USD (`End.X`、`uA`、`End.X(REP)` の USD flavor)
- nexthop を指定した `End.DX4` と `End.DX6`

Vinbero は nexthop のアドレスを入口の interface で `bpf_fib_lookup` により引きます。送信元アドレスには、End.DX4 の IPv4 nexthop なら内側の IPv4 送信元を、ほかは内側の IPv6 送信元があればそれを使います。結果は次の表のとおりに扱います。

| lookup の結果 | 扱い |
|---|---|
| 成功 | XDP で出口へ redirect (XDP の redirect を受けない device へは [tc を通して](#xdp-の-redirect-を受けない-device-への転送)) |
| neighbour が未解決 | lookup の答えを付けて tc へ渡す |
| それ以外 (経路が無い、ノード自身のアドレス、blackhole、unreachable、prohibit、IP forwarding が無効、LWT の経路) | drop |

neighbour が未解決のパケットを `XDP_PASS` で kernel に渡しても、adjacency へは届きません。kernel はパケットの宛先で経路を引くためです。uA や End.X(REP) では書き換えた DA の経路で、USD では decap した内側宛先の経路で送ってしまいます。そこで decap 後の転送と同じ仕組みを使います。出口の device と next hop (adjacency、またはその経路の gateway) を XDP metadata に書いて `XDP_PASS` し、`vinbero_tc_ingress` が `bpf_redirect_neigh` で送ります。kernel が neighbour を解決するまでパケットは neighbour の queue で待ち、解決した後のパケットは XDP の redirect で送ります。metadata の扱い、GRO、出口の MTU については [decap 後の転送](#decap-後の転送) と同じです。

tc へ渡すパケットは、redirect するパケットと同じ処理を済ませています。uA と End.X(REP) は DA を進めて hop limit を 1 減らします。USD は decap したうえで、内側パケットの hop limit (IPv4 では TTL) を 1 減らします。`bpf_redirect_neigh` は kernel の転送経路を通らないため、hop limit はそれ以上減りません。

link-local の nexthop (`fe80::/10`) は `bpf_fib_lookup` が引けません。kernel は link-local の宛先に必ず `BPF_FIB_LKUP_RET_NOT_FWDED` を返すためです。link-local の nexthop と解決不能な nexthop の扱いは次のとおりです。

- link-local の nexthop には出口の interface を指定します。`nexthop: "fe80::1%eth0"` のように zone で書くか、`oif` にその ifindex を指定します。両方書くときは同じ interface を指す必要があります。作成の時点で interface の実在を確かめ、ifindex を aux に nexthop と並べて保存します。
- この adjacency へのパケットは、End.X、uA、End.X(REP)、それぞれの USD、End.DX6 のいずれでも FIB lookup を行わず、毎回その interface と nexthop を付けて tc へ渡します。`bpf_redirect_neigh` が neighbour を解決して送るため、Linux の seg6local で `nh6 fe80::1 oif eth0` を指定した End.X と同じ adjacency に届きます。
- パケットごとに kernel の skb を作って tc を通るため、XDP の redirect より重い経路になります。作成後に interface を消すと、tc は送れずにパケットを捨てます。XDP に metadata の領域を与えない driver では、最初のパケットだけでなくこの adjacency 宛てのパケットをすべて `ADJ_META_FAIL` で drop します。
- interface の無い link-local、multicast、loopback のように lookup が答えない nexthop は、従来どおり警告を log に残して受け付けます。このとき、End.X と container の最後の uSID で End.X を実行する uA は、次の classic End.X の扱いで DA の経路により届けます。shift する uA、End.X(REP)、USD flavor は drop します。End.DX4 と End.DX6 はそのような nexthop を保存せず、内側のパケットを入口の interface で引きます。global の nexthop に付けた `oif` は従来どおり使いません。

SRH の segment を進めて adjacency へ送る classic End.X は扱いが違います。nexthop を引けなかったパケットは、neighbour が未解決の場合も含めて hop limit を戻して kernel へ渡します。drop するのは blackhole、unreachable、prohibit の経路だけです。kernel は次の segment である DA で経路を引きます。そのため DA に経路があれば adjacency の代わりに DA の経路で届き、経路が無ければ ICMPv6 unreachable が返ります。adjacency の neighbour は解決されません。Linux の seg6local の End.X は adjacency へ送るか drop するため、ここは Linux と違う既知の制約です。DA の経路で届いている既存の通信を止めないためにこの扱いを残しています。

`enable_stats: true` のとき、`vinbero stats show` に次のカウンタが加わります。classic End.X のパケットは、link-local の adjacency へ送るものだけを数えます。

| カウンタ | 意味 |
|---|---|
| `ADJ_HANDED` | adjacency の neighbour が未解決で、lookup の答えを付けて tc へ渡した。link-local の adjacency では、出口の interface と nexthop を付けて毎回渡す |
| `ADJ_DROP` | neighbour の未解決以外の理由で adjacency を引けず、drop した |
| `ADJ_META_FAIL` | adjacency の neighbour が未解決だが、driver が metadata を書かせず drop した |
| `ADJ_TC_NEIGH` | tc が adjacency の答えを読んで `bpf_redirect_neigh` へ渡した (GRO がまとめた skb は 1 つと数えます) |

## End.M.GTP4.E と End.M.GTP6.E の GTP-U パケットの送信

End.M.GTP4.E と End.M.GTP6.E は、受け取ったパケットの外側 IPv6 ヘッダと SRH を取り除きます。その代わりに、gNB 宛ての IP (IPv4 または IPv6)、UDP、GTP-U の各ヘッダを付与します。先頭の Ethernet ヘッダは、新しい外側ヘッダの lookup がネクストホップのアドレスを返すまで、受け取ったフレームのアドレスのままです。lookup は入口のインタフェースで行い、結果は次の表のとおりに扱います。

| lookup の結果 | 扱い |
|---|---|
| 成功 | XDP で出口へ redirect する (XDP の redirect を受けない device へは [tc を経由](#xdp-の-redirect-を受けない-device-への転送)) |
| 隣接が未解決 | [adjacency への転送](#adjacency-への転送) と同じく、lookup の答えを付けて tc へ引き継ぐ |
| blackhole、unreachable、prohibit | drop する |
| それ以外 (経路が無い、ノード自身のアドレス、IP forwarding が無効) | 受け取ったフレームの MAC アドレスのまま (自ノード宛て)、VLAN の tag は付けずに `XDP_PASS` で kernel へ渡す |

隣接が未解決のパケットは kernel も送れません。送信元はたいてい自ノードのアドレスであり、IPv4 の転送はそのようなパケットを martian として捨てるためです。そこで `vinbero_tc_ingress` が `bpf_redirect_neigh` で送り、ARP または NDP で隣接を解決させます。カウンタは、tc へ引き継いだときが `ENCAP_NO_NEIGH_PASS`、ドライバが metadata の書き込みを許さなかったときが `GTP_DROP`、tc が送ったときが `DECAP_TC_NEIGH` です。

## XDP の redirect を受けない device への転送

native XDP は、redirect したフレームを出口 device の `ndo_xdp_xmit` で送ります。しかし仮想 device (bridge、VLAN device、macvlan など) はこれを持ちません。相手側に XDP program も GRO もない veth も同様です。これらの device は `xdp_features` に `NETDEV_XDP_ACT_NDO_XMIT` を持たないため、kernel が redirect されたフレームを破棄します。次の場面で問題になります。

- End.DT2M や End.DT2 が宛先 MAC 不明のフレームを BD の bridge へ送るとき
- End.DX2 が bridge や VLAN device へ送るとき
- decap 後の lookup が VRF に属する VLAN device を返したとき

vinberod は、こうした device の集合を `redirect_tc_dev_map` に ifindex ごとに 1 bit で保持します。集合は netdev generic netlink family から作成します。起動時と 1 分ごとに全 device を dump し、その間は通知に従うため、相手側に XDP program が載った veth は集合から外れます。1 分ごとの dump は通知の量にかかわらず実行します。dump の失敗、kernel による中断、map 書き込みの失敗、family の lookup 失敗が起きた場合はやり直します。

native XDP (`driver`) で attach したポートは `redirect_native_in_map` に記録します。これらのポートから集合内の device へ redirect するときは、XDP が出口 device を XDP metadata に書いて `XDP_PASS` します。続いて `vinbero_tc_ingress` がフレームを `bpf_redirect` でその device の送信に渡します。渡すフレームは XDP が redirect するはずだったものであり、MAC は書き換え済みで入口の tag は外してあります。

この仕組みには次の制約と特性があります。

- generic XDP のポートは、これまでどおりこれらの device へ自分で送ります。kernel は tc が redirect した skb に対して veth 相手側の generic XDP program をスキップするため、veth でつないだ generic XDP ノードの連なりを維持できます。generic XDP では、NIC が入口フレームから外した tag は redirect 後も `skb->vlan_tci` に残ります。
- ifindex が `2^20` 以上の device は集合に入らず、vinberod は一度だけ警告を出します。ifindex が `2^20` 以上の native XDP ポートも `redirect_native_in_map` に入らず、attach 時に警告を出します。そのポートからの redirect はそのまま XDP を通ります。netdev family のない kernel (6.3 より前) では集合は空のままで、警告を出します。
- metadata 領域を持たない driver や、長い encap が headroom を使い切ったときなど、XDP の metadata 領域がない場合は従来どおり XDP で redirect します。このとき native XDP ではフレームが破棄され、`REDIRECT_TC_META_FAIL` に数えます。
- ほかの tc 引き渡しと同じく、入口ポートで `vinbero_tc_ingress` が動く必要があります。その前に chain を終える TCX program があるときや、`legacy-rx` の ixgbe のように XDP metadata 領域を持つのに skb へ移さない driver では、フレームは入口ポートの stack に渡ります。
- tc へ渡したフレームは、action ごとのカウンタでは `PASS` に数えます。
- tc はフレームを送る前に受け渡しの印を消します。消さないと metadata が veth の相手側まで残り、generic XDP program が動かない相手側で tc program が受け渡しを二重に処理してしまうためです。tc が `bpf_redirect_neigh` で送るパケットも同じです。
- RX VLAN offload により NIC が入口フレームから外した VLAN tag は `skb->vlan_tci` にあり、XDP はこれを見ていません。tc はこの tag を外して出口に付けずに送りますが、フレーム自身の tag は 4 つまで区別して残します。xdp モードの BD の既知ローカル unicast は届いたままのフレームを送るため、generic XDP の redirect と同じく `skb->vlan_tci` の tag を残します。`bpf_redirect_neigh` で送るパケットは Ethernet ヘッダを作り直すため、tc は `skb->vlan_tci` の tag を外します。
- native XDP の xdp モードの BUM では `bum_tx_map` より先に bit を調べるため、XDP の redirect を受けない BD 内 device への unicast も tc を通ります。BD の devmap がそうした device へ送るコピーは従来どおり破棄されます。詳細は [bum_mode.md](bum_mode.md) を参照してください。
- コストとして、XDP の redirect のたびに array map の 1 entry を引いて 1 bit を調べます。集合にある device への redirect では、入口ポートについてもう 1 entry を引きます。従来は破棄されていた対象 device への転送には、skb 化、GRO、tag 判別のため EtherType を最大 4 つ読む tc program といった XDP から tc への受け渡しコストがかかります。

| カウンタ | 意味 |
|---|---|
| `REDIRECT_TC_HANDED` | XDP の redirect を受けない device への redirect を tc へ渡した |
| `REDIRECT_TC_META_FAIL` | driver が metadata を書かせず、tc へ渡せなかった。XDP で redirect した |
| `REDIRECT_TC_TX` | tc が引き継いだ redirect を `bpf_redirect` で送った (GRO がまとめた skb は 1 つと数えます) |

## 入口の VLAN tag 処理

入口のリンクが 802.1Q や QinQ の VLAN tag 付きフレームを受け取っても、Vinbero は tag の内側の IPv6 や IPv4 ヘッダを処理します。tag は入口リンクのものなので、XDP で出口へ redirect するフレームからは tag を取り除きます。出口リンクに合わせて tag を付け直すことはしません。ただし L2 の回線の tag は例外で、最後の項目で説明します。

- decap する behavior (End.DT4/DT6/DT46、End.DX4/DX6、USD flavor) は、外側のヘッダと一緒に tag を取り除きます。Ethernet ヘッダの EtherType は内側のパケットに合わせて IPv4 なら `0x0800`、IPv6 なら `0x86DD` にします。tc へ渡すフレームも同じです。
- パケットを書き換えて送る behavior (End、End.T、End.AN、End.X、uN と uA の shift、REPLACE-CSID) は、出口へ redirect する前に tag を取り除きます。uA と End.X(REP) が adjacency の neighbour を解決できずに tc へ渡すフレーム、H.Insert と End.B6 の SRH 挿入、End.AM の service への転送と復路も同じです。
- パケットを書き換えて送る behavior が、経路が無いなどの理由で FIB lookup 後に kernel へ渡すフレームは、tag を付けたまま渡します。kernel は入口の VLAN device でフレームを受け取ります。decap した後のフレームと tc へ渡すフレームには tag がありません。
- service からの戻りの L3 回線は、tag が 1 つまでのフレームを処理します。QinQ のフレームが届くと、payload の型が合わないフレームとして kernel に渡します。
- GTP-U を外す headend (H.M.GTP4.D、H.M.GTP6.D) は、H.Encaps と同じく外側の IP、UDP、GTP-U ヘッダと一緒に tag を取り除きます。変換したフレームを kernel へ渡すときも tag はありません。End.M.GTP6.D は、SRH の後ろの GTP-U については redirect する前に tag を取り除き、kernel へ渡すときは tag を付けたまま渡します。SRH の無い GTP-U は H.M.GTP6.D と同じく外側のヘッダと一緒に tag を取り除きます。End.M.GTP4.E と End.M.GTP6.E は外側の IPv6 ヘッダと一緒に tag を取り除くため、組み立てた GTP-U フレームには tc や kernel へ渡すときも tag がありません。kernel はそのフレームを入口の VLAN device ではなく親の device で受け取ります。
- フレーム全体を運ぶ L2 headend と Ethernet 型の service 戻り回線は対象外であり、tag もフレームの一部として運びます。
- End.DT2U と FDB に当たったときの End.DT2M は、tag の無いフレームに宛先 MAC がいる `{port, VLAN}` 回線の 802.1Q tag を付けます。tag の付いたフレームはそのまま送ります。詳細は [コアから届くフレームに回線の tag を付ける](bridge_domain.md#コアから届くフレームに回線の-tag-を付ける) を参照してください。非対称 IRB で route したフレームは入口の PE を tag 無しで出て、届ける PE が回線の tag を付けます。

## default と explicit の共通パターン

どのスコープ軸にも、設定不要の default fallback と、明示的に tenant を切る explicit 形があります。default は設定が無いときの挙動であり、instance 化や VRF 化をする前と同じ動きになります。

- kernel routing: main table が default、named VRF が explicit です。
- VRF 分類: global VRF (`vrf_id` 0) が default、`vinbero vrf ac-add` で access circuit を宣言した named VRF が explicit です。default-deny が無効のとき、どの VRF にも分類されない AC は `vrf_id` 0 になります。ただし untagged の AC が tenant VRF に属する port に届いた AC の無い VLAN tag は、設定済みの回線に一致しなければ drop します。default-deny の下では未分類の AC は `vrfs.deny_action` に従い、既定で drop、`pass` なら kernel へ渡します。default-deny 下で underlay や control 用の interface を通したいときは、予約名 `global` の VRF に AC を足して明示的に `vrf_id` 0 へ分類します。`global` は予約名のため tenant VRF には使えず、id も常に 0 です。
- SR Policy steering: color 0 が default で service SID へ直行し、color が付くと SR Policy へ steering します。
- RT import: binding が無い family は default の挙動をとり、L3VPN と MUP は default-allow、EVPN は bd が要るため drop します。binding を宣言すると explicit に import を絞ります。L3VPN と MUP では binding の変更で import が変わると受信済みの経路を評価し直すため、default-allow で global VRF に入った経路も最初の binding で import 先 VRF へ移ります。

このパターンを意識すると、新しいサービスを足すときに default をどう定義するか、explicit な tenant を何で分類するかという 2 点を決めればよいと見通せます。

## テーブル早見表

転送先を決める主なテーブルを以下にまとめます。owner は kernel か eBPF かを、writer は control plane の誰が書き込むかを表します。

| テーブル | キー | 値 | スコープ | owner | writer |
|------|------|------|------|------|------|
| `sid_function_map` | IPv6 SID prefix (LPM) | behavior + aux_index | global | eBPF | SidFunctionService / BGP exporter (service SID) / control-plane plugin |
| `sid_aux_map` | aux_index | behavior パラメータ (vrf_ifindex / bd / GTP args ほか) | global | eBPF | SidFunctionService / PluginAuxService / BGP exporter / control-plane plugin |
| `headend_v4/v6_map` | `{vrf_id, IP prefix}` (LPM、`vrf_id` は完全一致) | H.Encaps エントリ / gate / policy_id / group_id | VRF | eBPF | Headend*Service / BGP applier / control-plane plugin |
| `ecmp_group_map` / `ecmp_path_map` | `group_id` / `{group_id, path_index}` | weight 付き path 集合 (`headend_entry`) | global | eBPF | BGP applier (ECMP group) |
| `ecmp_live_map` | `group_id` | liveness bitmap | global | eBPF | prober |
| `sr_policy_map` | `policy_id` | transport SID list | global | eBPF | SrPolicyService / BGP applier |
| `ingress_vrf_map` | `{ifindex, vlan}` | `vrf_id` | VRF (`vrf_id`) | eBPF | VrfService / config (`vrf.Manager`) |
| `mup_uplink_v4/v6_map` | `{vrf_id, endpoint, TEID prefix}` (LPM) | direct SID | VRF (`vrf_id`) | eBPF | BGP applier (MUP T2ST。v4 と v6) / control-plane plugin (v4 のみ) |
| `headend_l2_map` | `{ifindex, vlan}` | H.Encaps.L2 エントリ (bd、direct encap の segment) | port | eBPF | HeadendL2Service (state ファイルに保存し、再起動時に戻す) |
| `fdb_map` | `{bd, MAC}` | `fdb_entry` (is_remote 0: ローカルの oif とその回線の VLAN、1: peer_index) | bridge domain | eBPF | FdbService / BGP applier (EVPN RT2) / FDBWatcher (bridge FDB) / XDP 学習 / control-plane plugin |
| `bd_peer_map` ほか | bd / peer | End.DT2U/DT2M peer、flood、DF | bridge domain | eBPF | BdPeerService / BGP applier (EVPN) / control-plane plugin |
| kernel VRF FIB | inner dst | next hop | kernel VRF | kernel | kernel (decap 後) + `pkg/fib` (BGP IPv6 unicast) |

control plane 側の in-memory テーブルが上の data plane を populate します。主な管理コンポーネントは次のとおりです。

- `vrf.Manager`: VRF の identity (name、`vrf_id`、ingress membership、global default-deny policy) を保持します。`ingress_vrf_map` の唯一の writer です。
- `vrfbgp.Manager`: VRF と RT の binding を管理します。family ごとの RT policy、RD、MUP の source prefix を保持し、VRF object を Ensure する facet として動作します。EVPN の bridge domain は VRF の bridge facet から導出します。
- SR Policy table: `{color, endpoint}` を鍵に SR Policy を保持します。
- `locator.Manager`: locator プールを管理します。
- applier 内テーブル: MUP の segment discovery とセッションを保持します。

## 補助テーブル

次の map は転送先を決めない補助テーブルであり、転送テーブルと区別して扱います。

- owner_map 系 (`sid_function_owner_map`、`headend_v4/v6_owner_map`、`aux_owner_map` ほか): エントリの所有者を記録し、同じ owner の経路だけを正確に withdraw するために使います。
- `*_progs` (PROG_ARRAY): tail call の dispatch に使います。
- `scratch_map` と `tailcall_ctx_map`: per-CPU の作業領域と tail call 間の受け渡しに使います。
- `stats_map` と `slot_stats_*`: カウンタの記録に使います。
