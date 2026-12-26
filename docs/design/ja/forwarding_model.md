# 転送テーブルのメンタルモデル

## 概要

このドキュメントは、Vinbero がパケットを転送するときにどのテーブルをどの順で引き、それぞれのテーブルが何で分かれているか、というメンタルモデルを整理します。個々の map の実装詳細ではなく、テーブル同士の関係とスコープに焦点を当てます。SRv6 サービスを BGP でどう運ぶかは [srv6_bgp.md](./srv6_bgp.md)、L2VPN/L3VPN のデータプレーンは [fdb_vrf.md](./fdb_vrf.md)、headend の複数 path 分散は [ecmp.md](./ecmp.md) を参照してください。

まず押さえたいことが 2 つあります。テーブルは control plane と data plane の 2 層に分かれること、そして転送テーブルの持ち主が kernel と eBPF の 2 つに分かれることです。

control plane (Go、in-memory) は何を install するかを決め、data plane (eBPF map と kernel FIB) がそれを高速に実行します。control plane のテーブルは BGP 経路や RPC を受けて方針を保持し、その結果を data plane のテーブルへ書き込みます。

転送テーブルの持ち主は 2 つです。kernel が L3 の per-VRF FIB を持ち、eBPF が SRv6 service テーブル (local SID、headend、F-TEID) と L2 テーブル (FDB、bridge domain) を持ちます。eBPF 側の VRF ごとの表は、どの SID へ encap するかを決める headend と F-TEID の表です。VRF の中の宛先へ届ける L3 lookup (End.DT4/DT6/DT46 で kernel VRF へ渡したあとと、headend に一致しなかったパケット) は kernel に任せます。BGP で学んだ IPv6 unicast 経路も kernel FIB へ注入します (`pkg/fib`)。

## 転送の lookup chain

受信パケットは XDP で外側ヘッダにより分類され、テーブルを順に辿って転送先が決まります。

```mermaid
flowchart TD
    PKT["受信パケット (XDP)"]
    FD["ingress front door<br/>ingress_vrf_map {ifindex, vlan} → vrf_id<br/>(tailcall_ctx.vrf_id に保持)"]
    SR["service-return front door<br/>service_ingress_map {ifindex, vlan}"]
    L2["L2 回線の lookup<br/>headend_l2_map {ifindex, vlan}"]
    Q{"L3 ヘッダで分類"}
    PKT --> FD
    FD --> SR
    SR -->|"miss"| L2
    L2 -->|"BD / P2P"| L2F["fdb_map {bd, MAC} / bd_peer_map / encap"]
    L2 -->|"IRB gateway MAC<br/>(symmetric と asymmetric の切り替え: vrf_id = IRB VRF)"| Q
    L2 -->|"回線なし"| Q
    Q -->|"IPv6、vrf_id 0、非 IRB"| SIDT["sid_function_map (LPM)<br/>SID prefix → behavior + aux_index / held"]
    Q -->|"IPv4、または SID に該当しない IPv6"| HE["headend_v4/v6_map (LPM)<br/>{vrf_id, prefix} → H.Encaps エントリ / gate"]

    SIDT -->|"保持中の SID"| HDROP["XDP_DROP"]
    SIDT --> AUX["sid_aux_map (aux_index)<br/>behavior ごとのパラメータ"]
    AUX --> BHV{"behavior"}
    BHV -->|"End.DT4/6/46"| KVRF["kernel VRF (vrf_ifindex)<br/>per-VRF FIB lookup"]
    BHV -->|"End.DT2 / DT2M"| BD["fdb_map {bd, MAC} / flood"]
    BHV -->|"End / End.X / GTP*.E"| GLOB["global next hop / GTP 再 encap"]

    HE --> HEK{"entry mode"}
    HEK -->|"H.Encaps (color 付き)"| SRP["sr_policy_map (policy_id)<br/>transport SID を合成"]
    HEK -->|"MUP gate"| FTE["mup_uplink_v4/v6_map<br/>{vrf_id, endpoint, TEID} → direct SID"]
```

パケットはまず ingress front door を通ります。`ingress_vrf_map` を `{ifindex, vlan}` で引いて `vrf_id` を決め、`tailcall_ctx.vrf_id` に載せて以降の段階へ渡します。front door が無効なら全パケットが global VRF (`vrf_id` 0、underlay) になります。default-deny (`vrfs.default_deny: true`) の下では、未分類の AC は `vrfs.deny_action` に従い、既定では drop (`VRF_DENY_DROP`)、`deny_action` が `pass` なら kernel へ渡します (`XDP_PASS`)。default-deny が無効なら、未分類の AC は `vrf_id` 0 になります。ただし untagged の AC が tenant VRF に属する port に AC の無い VLAN tag が届いた場合だけは、設定済みの service-return か L2 の回線に一致しなければ drop します (`VLAN_UNMAPPED_DROP`、[vrf.md](vrf.md#ingress-facet))。

続いて `{ifindex, vlan}` をキーとする回線の lookup が 2 段走ります。まず `try_service_return` が `service_ingress_map` を調べます。service proxy の `IFACE-IN` の復路は L2 と headend の段階より優先しますが、proxy に入るのは回線の payload の種類に一致するフレームだけです。それ以外のフレーム (IPv4 回線の ARP、LLDP など) は kernel へ渡し、L3 回線ではさらに IPv6 の Neighbor Discovery、link-local 宛て、multicast 宛て、IPv4 の 224.0.0.0 以上の宛先も kernel へ渡します ([service_programming.md](service_programming.md))。次に `try_l2_headend` が `headend_l2_map` を調べます。`bd_id` 0 の回線はフレームをそのまま直接 encap し、bridge domain の回線は送信元 MAC を学習し (BD の学習上限まで)、`fdb_map` を引きます。bridge domain のユニキャストフレームが EVPN IRB の anycast gateway MAC 宛てのときは、symmetric IRB が `vrf_id` を IRB の L3 VRF に切り替えて L3 headend の段階へ直接進みます。asymmetric IRB は VRF FIB で解決して出力 SVI から転送しますが、FIB の結果が UNREACHABLE、BLACKHOLE、PROHIBIT のどれかである場合や出力先に SVI の対応が無い場合は、同じく IRB の L3 VRF に切り替えて L3 headend の段階へ進み、一致する RT5 が encap できます。IRB の VRF に blackhole route を置いても、一致する RT5 があればパケットはリモートの PE へ送られます。

`sid_function_map` を引くのは、IRB を経由しない `vrf_id` 0 の IPv6 パケットだけです。tenant VRF の AC から入った IPv6 パケットや symmetric IRB で転送するパケットは、宛先がこのノードの local SID でも SID の表を引かずに headend の lookup へ進みます ([vrf.md](vrf.md#local-sid-と-ac))。`/48` 以上の SID を削除すると `settings.sid_hold_time_sec` のあいだ `sid_function_map` に保持状態の entry が残り (既定の `0` では保持しません)、一致したパケットは behavior も覆う headend も動かさずに drop します (`vinbero sid hold list` / `release`、[troubleshooting.md](troubleshooting.md))。保持中でなければ `sid_function_map` で behavior を引き、`sid_aux_map` のパラメータで配送先が決まります。decap 系 (End.DT4/DT6/DT46) は aux の `vrf_ifindex` が指す kernel VRF へ渡し、kernel の per-VRF FIB が転送します ([decap 後の転送](#decap-後の転送))。End.DT2/DT2M は bridge domain へ、End や End.X や GTP behavior は global の next hop へ向かいます。uSID の `uN`、`uA`、`uT` も同じ `sid_function_map` に `/128` でなく locator prefix の entry として載り、DA を書き換えながら転送します。F3216、F4816、F3232 の順に、`uN` / `uT` は `/48`、`/64`、`/64`、`uA` は `/64`、`/80`、`/96` を使います ([usid.md](usid.md))。

End、End.T、End.AN、End.M.GTP6.D は、segment を進めた後の DA がこのノードの local SID なら、FIB を引かずにその SID の behavior へ tail call します。policy の最初の segment がこのノードの SID のときの End.B6 と、global VRF の IFACE-IN で受けた End.AS、End.AD、End.AM の復路も同じです ([service_programming.md](service_programming.md#このノードの次の-segment))。segment list が `[このノードの End, このノードの End.DT4]` のような場合です。自ノード宛ての DA を FIB で引くと、kernel に渡るか、経路に従ってノードの外へ出てしまい、次の SID の behavior が動かないためです。自ノードの PSP で SRH を取り除き、後ろに別の SRH が無ければ、次の SID には SRH の無いパケットとして渡します。その payload が IPv4、IPv6、Ethernet のいずれでもなく、次の SID が uSID でも REPLACE-C-SID でもなければ、behavior を動かさずに kernel へ渡します。behavior を動かす条件は SRH の無いパケットが外から届いたときと同じですが、外から届いたパケットと違い、headend の表は引きません。uN の shift と REPLACE-CSID の advance も同じように引き直します ([usid.md](usid.md))。End.X は adjacency へ送る behavior なので、次の segment が自ノードの SID でも引き直しません。こうして動かす SID ごとに tail call を 1 回使います。次の SID が撤去のため保持中のときや、引き渡しに失敗したとき (kernel が 1 パケットに許す tail call は 33 回まで、または slot に program が無い) はパケットを捨て、`LOCAL_HANDOFF_DROP` を数えます。uN の shift では `USID_DROP` を数えます。

L3 headend の段階に進んだパケットは、front door が決めた `vrf_id` (symmetric IRB と、asymmetric IRB から切り替わった場合の IRB の L3 VRF) を使って `headend_v4/v6_map` を `{vrf_id, prefix}` で引きます。tenant VRF のパケットはその VRF の entry だけに一致し、一致しなくても global VRF を引き直しません。AC の無い入口のパケットは global VRF (`vrf_id` 0) を引きます。BGP applier は取り込んだ VPN 経路を各 import 先 VRF に書き、RPC と plugin は指定した VRF (省略時は global VRF、[vrf.md](vrf.md#headend-entry-の-vrf)) に書くため、同じ prefix でも VRF ごとに別の転送先を持てます。一致した entry が ECMP group への参照のこともあります。パケットの flow hash が live な path を優先して重み付きで 1 本選び、フォールバックの segments を持たない参照が解決できないときはパケットを drop します (`ECMP_DEAD_DROP`、[ecmp.md](ecmp.md))。

一致した entry が H.Encaps なら service SID へ encap します。color が付いていれば、H.Encaps と H.Encaps.Red は `sr_policy_map` を `policy_id` で引き、有効な policy が見つかり、合計が 10 segment 以内に収まるときだけ transport SID を前置します。それ以外は entry 自身の segment list を使います。MUP の gate なら `mup_uplink_v4/v6_map` を `{vrf_id, endpoint, TEID}` で引いて direct SID を得るため、複数の VRF が同じ N3 endpoint と TEID 空間を使っても衝突しません。headend に一致しなかったパケットは kernel へ渡し (`XDP_PASS`)、入口が VRF device に enslave されていれば kernel の VRF table が引きます。Vinbero が管理する VRF の table は unreachable default で終わるので、table に無い宛先は main table へ進みません。ただし TBID が無効なとき、VRF が除外を選んだとき、起動時に L2 回線のために table を開いたときは、その default が無いため main table へ進むことがあります。

entry の mode が外側ヘッダを次のように決めます。

| 外側ヘッダ | 決め方 |
|---|---|
| 送信元アドレス | entry の `src_addr` (H.Encaps、H.Encaps.Red)、パケット自身の送信元 (H.Insert、H.Insert.Red)、session の送信元 (F-TEID の headend mode) |
| 宛先と segment list | entry の `segments` (F-TEID の gate は session のもの)。H.Insert と H.Insert.Red は IPv6 ヘッダの直後に新しい SRH を挿入します。color が付いていれば、有効な policy が見つかり segment 数の上限に収まるときだけ `sr_policy_map` の transport list を前置 |
| next hop | 外側宛先を main table に対して引く FIB lookup (下の表) |

通常の GTP mode (H.M.GTP4.D、H.M.GTP6.D) は entry の送信元と segment を使います。F-TEID の gate は自身の送信元、segment、offset を使いません (API は `Headendv4` で `0`〜`15`、`Headendv6` で `0`〜`11` を受け付けます)。送信元と segment は `{vrf_id, endpoint, TEID}` で引く session の entry が供給し、その session が `MUP_ARGS_OFFSET_NONE` なら引数を書き込みません。

外側の IPv6 ヘッダの next hop は、パケットの VRF と kernel の対応に応じて次のように main table を引きます ([vrf.md](vrf.md#encap-の外側の経路)、[vrf.md](vrf.md#ip-rule-と-fib-lookup-のコスト))。

| パケットの VRF と kernel の対応 | 外側 FIB lookup の引き方 |
|---|---|
| `vrf_id` 0 (global VRF) | 入口の interface で引く (`ip rule` 経由、`internal.bpf.fib_lookup_global: "auto"` で同じ答えになる間は直接) |
| tenant VRF (`BPF_FIB_LOOKUP_TBID` 対応 kernel) | `ip rule` を経由せず main table を直接引く |
| tenant VRF (`BPF_FIB_LOOKUP_TBID` 非対応、または `fib_lookup_tbid: "off"`) | 入口の interface で `ip rule` を通して引き、main 以外の table を選ぶことがある |

vinberod は、見つけられる encap の next hop を解決した状態に保とうとします。neighbour を managed の entry として保持し、link の flap で消えても作り直して carrier が戻ると解決し直します ([vrf.md](vrf.md#encap-の-next-hop-の-neighbour))。PERMANENT と NOARP の neighbour は変更しません。nexthop object の後ろにある next hop は読めないことがあり、その場合は見つけられないことがあります。

headend は encap するパケットを入口の VRF で route するので、組み込みの L3 encap (H.Encaps、H.Encaps.Red、H.Insert、H.Insert.Red) は、IP のルータがパケットを転送するときや MPLS VPN の PE が label を積む前と同じく、encap の前にパケットの TTL (IPv6 では Hop Limit) を 1 減らします。Linux 自身の seg6 の encap の経路は減らしません。kernel の転送より前の入力の段階で encap し、内側の TTL はそのままにします。そのため顧客のパケットは、PE の入口で 1 hop、出口で 1 hop ([decap 後の転送](#decap-後の転送)) を使い、VPN を通した traceroute には両方の PE が現れます。H.Insert はパケットそのものを減らし、SRH を挿入したパケットを kernel へ渡すときは、kernel がもう一度減らすので元に戻します。TTL か Hop Limit が 1 以下のパケットは encap しません。kernel が TTL を確かめる前に経路を引くのに合わせて、先に入口に対する kernel の table (VRF device に enslave された AC なら VRF の table) を引きます。その table に宛先への next hop のある経路があれば、パケットをそのまま kernel へ渡し、kernel が ICMP Time Exceeded を返すので、traceroute にはこの PE が 1 hop として現れます。local のアドレス宛てのパケットも kernel へ渡し、kernel が受け取ります。table に経路がまったく無いパケットも、lookup では local のアドレスと見分けられないので、同じく渡します。経路が blackhole、unreachable、prohibit (VRF の unreachable default など) のときは、kernel の ICMP unreachable では traceroute がこの PE で終わってしまうので、捨てて `HOP_LIMIT_DROP` に数えます。経路が encap するときも、kernel が TTL を確かめずに入力の段階で encap することがあるので、同じく捨てて数えます。この lookup の費用は、寿命が尽きるパケットだけが払います。VLAN tag の付いたパケットは、この lookup をせずにそのまま kernel へ渡します。kernel はそれを port の VLAN device で受け取りますが、port で引く lookup ではその device の table を指定できないためです。このパケットは `HOP_LIMIT_KERNEL` に数えます。VLAN device の無い `{port, vlan}` の AC では、kernel はそれを他の host あてのフレームとして ICMP Time Exceeded も返さずに捨て、port の `rx_otherhost_dropped` にしか数えないからです。IRB での転送時に TTL または Hop Limit が尽きた場合は、XDP がパケットを破棄して `HOP_LIMIT_DROP` に数えます。減らすのはこれらの組み込みの program なので、plugin の slot に登録したときや、plugin がパケットをそれに渡したときにも減らします。GTP-U の変換 (H.M.GTP4.D、H.M.GTP6.D) は減らさず、plugin の headend は自分で減らした分だけ減ります。

headend の表を引く前に、リンク内で扱うパケットや multicast・limited broadcast のようにこのノードの kernel が受け取るべきパケットは kernel へ渡します (`XDP_PASS`)。そのため VRF に `::/0` や `0.0.0.0/0` の entry があっても、CE の Neighbor Solicitation や multicast の OSPF hello は対向 PE へ encap されません。global scope を含む multicast は kernel の multicast routing に委ねます。

| family | headend の lookup 前に kernel へ渡すパケット |
|---|---|
| IPv6 (service proxy の L3 復路回線でも同じ判定を使用、[service_programming.md](service_programming.md)) | 宛先が multicast (`ff00::/8`) または link-local (`fe80::/10`) のパケット、および宛先を問わず Neighbor Discovery メッセージ (ICMPv6 type 133〜137、ICMPv6 ヘッダの前に Hop-by-Hop または Destination Options ヘッダが 2 つまであるものを含む) |
| IPv4 | 宛先が multicast (`224.0.0.0/4`) または limited broadcast (`255.255.255.255`) のパケット |

一致した headend entry に `HEADEND_FLAG_COVERS_LOCAL` が立っていれば、XDP は `local_prefix_v4_map` か `local_prefix_v6_map` を引きます。
照合するのは VRF に直結する subnet、ノード自身のアドレス、directed broadcast です。
長い prefix を優先するため、operator が設定した default route より直結する subnet が優先され、その中に remote host の host route があればそちらを使います。
同じ長さなら、operator や plugin の entry と MUP の gate、[local prefix](vrf.md#connected-prefix-と自分のアドレス)、BGP で取り込んだ経路の順です。
local prefix が優先されると、XDP はパケットをそのまま kernel に渡します。
CE への static route など、ほかの kernel の経路については従来どおり headend を先に引きます。

### local prefix の検索にかかる時間

local prefix を含まない経路では、flag が立っていなければ検索を省けます。
default route は、その VRF でアドレスファミリが同じ local prefix をすべて含みます。
表は、直結する 2 つの subnet の間にある経路と default route について、H.Encaps のパケット 1 個を処理する時間を ns で示したものです。
それぞれ、local prefix の map を導入する前の `f81c074c7` と、flag で検索の要否を判定する場合を比べました。

`BenchmarkXDPHeadendLocalPrefixes` では、global VRF で local prefix に一致しない宛先のパケットを `vinbero_main` に渡します。
local prefix の半数は偶数番の IPv4 `/24` または IPv6 `/64` の subnet で、残り半数はその中の host アドレスです。
宛先 (`10.0.1.1` または `2001:db8:0:1::1`) は最初の隙間にあるため、検索すると trie を深くたどってから不一致と分かります。
AMD EPYC 7282 で 1 パケットずつ `BPF_PROG_TEST_RUN` を 10 万回呼び、kernel が返す実行時間の平均を求めました。
両者を交互に 5 回ずつ測り、中央値を載せています。

| 種別 | local prefix 数 | 含まない経路 (導入前) | 同 (flag あり) | default route (導入前) | 同 (flag あり) |
|---|---:|---:|---:|---:|---:|
| IPv4 | 0 | 340.4 | 334.3 | 340.4 | 334.4 |
| IPv4 | 10 | 340.9 | 333.1 | 336.9 | 351.1 |
| IPv4 | 1,000 | 338.1 | 336.4 | 342.3 | 396.9 |
| IPv4 | 10,000 | 338.2 | 339.0 | 337.8 | 431.1 |
| IPv6 | 0 | 380.1 | 374.3 | 379.8 | 371.8 |
| IPv6 | 10 | 381.3 | 371.7 | 375.8 | 398.5 |
| IPv6 | 1,000 | 387.0 | 375.8 | 375.9 | 449.0 |
| IPv6 | 10,000 | 378.7 | 375.2 | 376.3 | 489.6 |

## スコープ軸

転送テーブルは次の軸で分かれます。どの軸に属するかで、テーブルのキーに何が入るかと、誰が tenant を分けるかが決まります。

- global: ノード全体で 1 つ。tenant の次元を持ちません。`sid_function_map`、`sr_policy_map` がこれです。local SID 空間はノード共通です。local SID は `vrf_id` 0 の入口から入り IRB を経由しないパケットだけが使えます。
- VRF (vrf_id): routing/forwarding instance の identity です。control plane では `pkg/vrf` の一級オブジェクトが name と数値 vrf_id (0 = global/underlay) と ingress membership ({interface, VLAN}) を持ちます。data plane では front door が ingress access circuit を vrf_id に分類し、headend の lookup (`headend_v4/v6_map`) と MUP F-TEID lookup (`mup_uplink_v4/v6_map`) がその vrf_id をキーに含めるので、同じ宛先 prefix や同じ N3 endpoint と TEID 空間を複数の VRF が使っても衝突しません。BGP の RT policy (`vrfbgp`)、MUP、EVPN は name で VRF に紐付く facet です。オブジェクト全体の設計は [vrf.md](vrf.md) を参照してください。
- kernel VRF: VRF の L3 facet です。End.DT4/DT6/DT46 が aux の vrf_ifindex で kernel VRF へ渡し、per-VRF の L3 FIB は kernel が持ちます。eBPF 側はどの VRF へ渡すかだけを決めます。この kernel device は VRF object の facet として `vrf.Manager` が lifecycle を持ち、1 つの VRF が vrf_id と table_id と ifindex を併せ持ちます。作成と削除は `vinbero vrf create` / `vinbero vrf delete` または config の `vrfs.entries[].table_id` で、netlink 操作と JSON state への永続化は `pkg/netresource` が機構レイヤとして担います。削除は ingress AC、vrf-bgp binding、bridge facet、この VRF に付いた IRB facet またはこの L3 VRF を参照する IRB facet、その `vrf_id` の headend entry (headend の値が無い RPC / plugin の所有者記録も含む)、SID 参照、plugin の decap-VRF grant のいずれかが残っている間は拒否します ([vrf.md](vrf.md#削除))。config から entry を消しても device は消えません (config は加算的で、削除は明示的な `vinbero vrf delete` です)。data plane の lookup キーは ifindex です (kernel の要求)。Vinbero が作るか adopt した device の table には unreachable default を足します。ただし TBID が無効なとき、VRF が除外を選んだとき、起動時に L2 回線のために table を開いたときは足しません。default があるときは、per-VRF の lookup は table に無い宛先で main table へ進みません。End.DT4/DT6/DT46 が decap したパケットも、VRF table に無い宛先なら drop します。
- bridge domain (bd): L2 の tenant です。`fdb_map` を {bd, MAC} で引き、BUM は bd 単位で flood します。

## decap 後の転送

decap した後、Vinbero は内側のパケットの宛先を `bpf_fib_lookup` で引きます。aux に VRF があれば VRF device で (VRF の table を)、無ければ入口の interface で引きます。End.DT4/DT6/DT46、nexthop の無い End.DX4/DX6、USD flavor のように、decap してから FIB を引く behavior はどれも次の表のとおりに扱います。service proxy の FIB mode だけは扱いが違い、後で説明します。

| lookup の結果 | 入口の interface で引いたとき | VRF device で引いたとき |
|---|---|---|
| 成功 | XDP で出口へ redirect (XDP の redirect を受けない device へは[tc を通して](#xdp-の-redirect-を受けない-device-への転送)) | 同じ |
| blackhole、unreachable、prohibit の経路 (VRF の unreachable default を含む) | drop | 同じ |
| neighbour が未解決 | kernel へ渡す | lookup の答えを付けて tc へ渡す |
| 転送しない宛先 (local address、経路が無い、broadcast など)、IP forwarding が無効、LWT の経路 | kernel へ渡す | drop |
| lookup の error (VRF device が無いなど) | drop | 同じ |

入口の interface で引いた lookup は、kernel がそのパケットを受け取って引く lookup と同じです。そのため XDP で扱わない結果は XDP_PASS で kernel へ渡し、kernel が経路を引き直して neighbour を解決するか、ICMP を返します。

VRF device で引いた lookup は、kernel には引き直せません。入口の interface は VRF に属さないので、kernel は main table を引いてしまいます。neighbour が未解決のときは、lookup が答えた出口の device と next hop を XDP の metadata に書いて XDP_PASS し、TCX ingress の `vinbero_tc_ingress` がそれを読んで `bpf_redirect_neigh` で出口へ送ります。kernel が neighbour を解決するまで、パケットは neighbour の queue で待ちます。解決した後のパケットは XDP の redirect で送ります。GRO は metadata が同じパケットだけをまとめるので、まとめた skb もそのまま出口へ送れます。

`vinbero_main` は、パケットを処理する前に、パケットに付いてきた metadata を自分の 4 bytes の 0 に置き換えます。tc が hand-over として読むには短すぎる長さです。native XDP では、これでほかの XDP program から redirect されてきたフレームの metadata が消えます。generic XDP と veth の skb の経路では、skb がすでに持っている metadata の長さは program から見えません。たとえば同じ host のほかの XDP program が veth へ redirect したフレームの長さです。program が自分の metadata を残さない限り、kernel はその長さを残しますが、この 4 bytes がそれを置き換えます。4 bytes はパケットの先頭とともに動き、plugin を含むすべての tail call の先を通ります。hand-over や BUM の marker を書くときは、それがこの 4 bytes を置き換えます。そのため、tc がよそから来た metadata や、decap で取り除いた外側のヘッダーを、Vinbero の書いた答えと取り違えることはありません。その後に動く plugin も metadata の長さを変えられません (`bpf_xdp_adjust_meta` を呼ぶ plugin は登録で拒否します)。plugin がその 4 bytes に書き込めても、読まれるには短すぎます。ただし、ほかの tc program が `BPF_F_INGRESS` で入口へ redirect したフレームは `vinbero_main` を通らないので、付いてきた metadata が残ります。そうしたフレームを送れるのは特権を持つ BPF program だけで、その program は自分で `bpf_redirect_neigh` を呼べます。

service proxy (End.AS/End.AD) の FIB mode は、payload を service へ向けてだけ送ります。neighbour が未解決なら kernel へ渡して解決させ、ほかの結果はすべて drop します。kernel へ渡すと、local の socket に届いたり別の経路で送られたりするためです。

次の場合は drop します。

- VRF device で引いて、転送しない宛先、IP forwarding が無効、LWT の経路のいずれかになったパケット。kernel なら VRF の中で受け取るか転送するパケットです。kernel へ渡すには、パケットを VRF device の入口へ redirect する仕組みと、宛先 MAC を VRF device の MAC に書き換えるための、VRF ごとの MAC の map が要ります
- native XDP で metadata の領域を持たない driver で、VRF device で引いて neighbour が未解決になったパケット。veth の native XDP では metadata を書けることを確かめています。mlx5 では確かめていません

decap 後の lookup にはパケットの長さを渡さないので、XDP の redirect と tc からの `bpf_redirect_neigh` は出口の MTU を確かめません。出口の MTU を超える内側のパケットに対して、kernel の転送のように分割したり ICMP (fragmentation needed、Packet Too Big) を返したりはしません。kernel へ渡したパケットは、kernel がいつもどおり MTU を確かめます。

内側のパケットはこのノードが転送するので、kernel の転送と同じく寿命を 1 hop 使います。XDP の redirect や tc から出ていくパケットは、XDP で TTL (IPv6 では Hop Limit) を 1 減らします。kernel へ渡したパケットは kernel が減らします。TTL か Hop Limit が 1 以下のパケットは転送しません。入口の interface で引いた場合はそのまま kernel へ渡し、kernel が ICMP Time Exceeded (IPv6 では ICMPv6 の Time Exceeded) を返すので、VPN を通した traceroute には Linux の PE と同じくこの PE が 1 hop として現れます。ほかの device (SID を結び付けた VRF device などの device) で引いた場合は kernel が引き直せないので、パケットを捨てて `HOP_LIMIT_DROP` に数えます。このとき traceroute では、この PE は応答の無い hop (`* * *`) になります。service proxy の FIB mode は、service へ送るときには減らしません。

`vinbero stats show`（`enable_stats: true` のとき）に次のカウンタが加わります。

| カウンタ | 意味 |
|---|---|
| `DECAP_REDIRECT` | decap した後、出口へ redirect した。XDP の redirect を受けない device へは tc を通した |
| `DECAP_FIB_DROP` | 経路が blackhole、unreachable、prohibit で drop した |
| `DECAP_KERNEL` | kernel へ渡した (VRF device で引いて tc へ渡したパケットを含む) |
| `DECAP_NOT_HANDED` | kernel にも tc にも渡せない結果で drop した |
| `DECAP_META_FAIL` | driver が metadata を書かせず drop した |
| `DECAP_TC_NEIGH` | tc が lookup の答えを読んで `bpf_redirect_neigh` へ渡した (GRO がまとめた skb は 1 つと数えます) |

## adjacency への転送

uA、End.X(REP)、End.X 系の USD (End.X、uA、End.X(REP) の USD flavor)、nexthop を指定した End.DX4 と End.DX6 は、SID の aux に設定した nexthop (adjacency) へパケットを送ります。Vinbero は nexthop のアドレスを入口の interface で `bpf_fib_lookup` で引き (End.DX4 の IPv4 の nexthop は内側の IPv4 の送信元で、ほかは内側の IPv6 の送信元があればそれで)、結果を次のとおりに扱います。

| lookup の結果 | 扱い |
|---|---|
| 成功 | XDP で出口へ redirect (XDP の redirect を受けない device へは[tc を通して](#xdp-の-redirect-を受けない-device-への転送)) |
| neighbour が未解決 | lookup の答えを付けて tc へ渡す |
| それ以外 (経路が無い、ノード自身のアドレス、blackhole、unreachable、prohibit、IP forwarding が無効、LWT の経路) | drop |

neighbour が未解決のパケットを XDP_PASS で kernel に渡しても、adjacency へは届きません。kernel はパケットの宛先で経路を引くので、uA や End.X(REP) なら書き換えた DA の経路で、USD なら decap した内側のパケットの宛先の経路で送ってしまいます。そこで decap 後の転送と同じ仕組みを使います。lookup が答えた出口の device と next hop (adjacency、または adjacency への経路の gateway) を XDP の metadata に書いて XDP_PASS し、`vinbero_tc_ingress` が `bpf_redirect_neigh` で出口へ送ります。kernel が neighbour を解決するまで、パケットは neighbour の queue で待ちます。解決した後のパケットは XDP の redirect で送ります。metadata の扱い、GRO、出口の MTU については [decap 後の転送](#decap-後の転送) と同じです。

tc へ渡すパケットは、redirect するパケットと同じ処理を済ませています。uA と End.X(REP) は DA を進めて hop limit を 1 減らし、USD は decap して内側のパケットの hop limit (IPv4 では TTL) を 1 減らします。`bpf_redirect_neigh` は kernel の転送経路を通らないので、hop limit はそれ以上減りません。

link-local の nexthop (`fe80::/10`) は、`bpf_fib_lookup` が引けません。kernel は link-local の宛先に必ず `BPF_FIB_LKUP_RET_NOT_FWDED` を返すからです。そこで link-local の nexthop には出口の interface を指定します。`nexthop: "fe80::1%eth0"` のように zone で書くか、`oif` にその ifindex を書きます (両方書くときは同じ interface を指します)。作成の時点で interface が実在することを確かめ、その ifindex を aux に nexthop と並べて置きます。この adjacency へのパケットは、End.X、uA、End.X(REP)、それぞれの USD、End.DX6 のどれでも lookup を引かず、毎回その interface と nexthop を付けて tc へ渡します。`bpf_redirect_neigh` が neighbour を解決して送るので、Linux の seg6local で `nh6 fe80::1 oif eth0` を指定した End.X と同じ adjacency に届きます。パケットごとに kernel の skb を作って tc を通るので、XDP の redirect より重い経路です。後で interface を消すと、tc はそのパケットを送れずに捨てます。XDP に metadata の場所を与えない driver では、neighbour の未解決のときのように最初のパケットだけでなく、このパケットをすべて drop します (`ADJ_META_FAIL`)。lookup が答えない nexthop、つまり interface の無い link-local のものと multicast と loopback のものは、従来どおり警告を log に残して受け付けます。End.X と、container の最後の uSID で End.X を実行する uA は、次の段落の classic End.X の扱いでそのパケットを DA の経路で届けます。shift する uA、End.X(REP)、USD flavor はそれを drop します。End.DX4 と End.DX6 はそのような nexthop を保存せず、内側のパケットを入口の interface で引きます。global の nexthop に付けた `oif` は、従来どおり使いません。

classic End.X (SRH の segment を進めて adjacency へ送る End.X) は扱いが違います。nexthop を引けなかったパケットは、neighbour が未解決の場合も含めて hop limit を戻して kernel へ渡します。drop するのは blackhole、unreachable、prohibit の経路だけです。kernel は DA (次の segment) で経路を引くので、DA に経路があればパケットは adjacency ではなく DA の経路で届き、無ければ ICMPv6 unreachable が返ります。adjacency の neighbour は解決されません。Linux の seg6local の End.X は adjacency へ送るか drop するので、ここは Linux と違う既知の制約です。DA の経路で届いている通信を止めないために、この扱いを残しています。

`vinbero stats show`（`enable_stats: true` のとき）に次のカウンタが加わります。classic End.X のパケットは、link-local の adjacency へ送るものだけを数えます。

| カウンタ | 意味 |
|---|---|
| `ADJ_HANDED` | adjacency の neighbour が未解決で、lookup の答えを付けて tc へ渡した。link-local の adjacency では、出口の interface と nexthop を付けて毎回渡す |
| `ADJ_DROP` | neighbour の未解決以外の理由で adjacency を引けず、drop した |
| `ADJ_META_FAIL` | adjacency の neighbour が未解決だが、driver が metadata を書かせず drop した |
| `ADJ_TC_NEIGH` | tc が adjacency の答えを読んで `bpf_redirect_neigh` へ渡した (GRO がまとめた skb は 1 つと数えます) |

## End.M.GTP4.E と End.M.GTP6.E の GTP-U パケットの送信

End.M.GTP4.E と End.M.GTP6.E は、受け取ったパケットの外側 IPv6 ヘッダ (と SRH) を、gNB 宛ての IPv4 または IPv6 ヘッダ、UDP、GTP-U に置き換えます。前に付く Ethernet ヘッダは、新しい外側ヘッダの lookup がネクストホップのアドレスを返すまで、受け取ったフレームのアドレスのままです。lookup は入口のインタフェースで行い、結果は次のように扱います。

| lookup の結果 | 扱い |
|---|---|
| 成功 | XDP で出口へ redirect する (XDP の redirect を受けない device へは [tc を経由](#xdp-の-redirect-を受けない-device-への転送)) |
| 隣接が未解決 | [adjacency への転送](#adjacency-への転送) と同じく、lookup の答えを付けて tc へ引き継ぐ |
| blackhole、unreachable、prohibit | drop する |
| それ以外 (経路が無い、ノード自身のアドレス、IP forwarding が無効) | 受け取ったフレームの MAC アドレスのまま (つまり自ノード宛てで)、VLAN の tag は付けずに、XDP_PASS で kernel へ渡す |

隣接が未解決のパケットは kernel も送れません。送信元はたいてい自ノードのアドレスで、IPv4 の転送はそのようなパケットを martian として捨てます。そこで `vinbero_tc_ingress` が `bpf_redirect_neigh` で送り、ARP または NDP で隣接を解決させます。カウンタは、tc へ引き継いだときが `ENCAP_NO_NEIGH_PASS`、ドライバが metadata の書き込みを許さなかったときが `GTP_DROP`、tc が送ったときが `DECAP_TC_NEIGH` です。

## XDP の redirect を受けない device への転送

native XDP は、redirect したフレームを出口の device の `ndo_xdp_xmit` で送ります。bridge、VLAN device、macvlan などの仮想 device はこれを持たず、相手側に XDP の program も GRO もない veth も持ちません。これらの device の `xdp_features` には `NETDEV_XDP_ACT_NDO_XMIT` がなく、kernel は redirect されたフレームを破棄します。たとえば、End.DT2M や End.DT2 が宛先 MAC の分からないフレームを BD の bridge へ送るとき、End.DX2 が bridge や VLAN device へ送るとき、decap 後の lookup が VRF に属する VLAN device を答えたときに起きます。

vinberod は、こうした device の集合を `redirect_tc_dev_map` に ifindex ごとに 1 bit で持ちます。集合は netdev generic netlink family から作ります。起動時と 1 分ごとに全 device を dump し、その間は通知に従うので、相手側に XDP の program が載った veth は集合から外れます。1 分ごとの dump は、通知がいくら来ても行います。失敗した dump、kernel が中断の印を付けた dump、map への書き込みが失敗した dump はやり直し、family の lookup の失敗もやり直します。native XDP (`driver`) で attach したポート (`redirect_native_in_map` に持ちます) から、集合にある device への redirect は tc へ渡します。XDP は出口の device を XDP の metadata に書いて XDP_PASS し、`vinbero_tc_ingress` がフレームを `bpf_redirect` で device 自身の送信に渡します。フレームは XDP が redirect するはずだったもので、MAC は書き換え済み、入口の tag は外してあります。

- generic XDP のポートは、これまでどおりこれらの device へ自分で送ります。tc が redirect したフレームは、veth の相手側で動く generic XDP の program を通りません (kernel は redirect された skb を飛ばします)。そのため、veth でつないだ generic XDP のノードの連なりはこれまでどおり動きます。generic XDP では、NIC が入口のフレームから外した tag は、redirect でもこれまでどおり `skb->vlan_tci` に残ります
- ifindex が 2^20 以上の device は集合に入らず、vinberod は一度だけ警告を出します。ifindex が 2^20 以上の native XDP のポートも `redirect_native_in_map` に入らず、attach のときに警告を出します。そのポートからの redirect は XDP を通ります。netdev family のない kernel (6.3 より前) では集合は空のままで、警告を出します
- XDP の metadata の領域がないとき (領域を持たない driver や、長い encap が使い切った headroom) は、これまでどおり XDP で redirect し、native XDP ではフレームが破棄されます。`REDIRECT_TC_META_FAIL` が数えます
- tc へのほかの受け渡しと同じく、入口のポートで `vinbero_tc_ingress` が動く必要があります。その前に chain を終える TCX の program があるときや、XDP の metadata の領域を持つのに skb へ移さない driver (たとえば `legacy-rx` の ixgbe) では、フレームは入口のポートの stack に渡ります
- tc へ渡したフレームは、action ごとのカウンタでは `PASS` に数えます
- tc はフレームを送る前に、受け渡しの印を消します。消さないと、metadata がフレームと一緒に veth の相手側まで残ることがあります。generic XDP の program は tc が redirect したフレームでは動かないので、相手側の tc の program が受け渡しをもう一度受け取ります。tc が `bpf_redirect_neigh` で送るパケットも同じです
- NIC が入口のフレームから外した VLAN の tag (RX VLAN offload) は `skb->vlan_tci` にあり、XDP はこの tag を見ていません。tc はこの tag を外し、出口に付けて送りません。フレーム自身の tag は残します (tag が 4 つまでのフレームで区別します)。xdp モードの BD の既知のローカル unicast は、届いたままのフレームを送るので、generic XDP の redirect と同じく `skb->vlan_tci` の tag を残します。`bpf_redirect_neigh` で送るパケットでは Ethernet ヘッダを作り直すので、tc は `skb->vlan_tci` の tag を外します
- native XDP の xdp モードの BUM では、`bum_tx_map` より先に bit を調べるので、xdp モードの BD の device で XDP の redirect を受けないものへの unicast も tc を通ります。BD の devmap がそうした device へ送るコピーは、これまでどおり破棄されます ([bum_mode.md](bum_mode.md))
- コスト: XDP の redirect のたびに array map の 1 entry を引き、1 bit を調べます。集合にある device への redirect は、入口のポートについてもう 1 entry を引きます。集合にある device への redirect は、これまで破棄されていたところで、XDP から tc への受け渡し (skb、GRO、tag のために EtherType を 4 つまで読む tc の program) の分を払います

| カウンタ | 意味 |
|---|---|
| `REDIRECT_TC_HANDED` | XDP の redirect を受けない device への redirect を tc へ渡した |
| `REDIRECT_TC_META_FAIL` | driver が metadata を書かせず、tc へ渡せなかった。XDP で redirect した |
| `REDIRECT_TC_TX` | tc が引き継いだ redirect を `bpf_redirect` で送った (GRO がまとめた skb は 1 つと数えます) |

## VLAN の tag が付いた入口

入口のリンクが VLAN の tag (802.1Q、QinQ) を付けたフレームを受け取っても、Vinbero は tag の内側の IPv6 や IPv4 のヘッダを処理します。tag は入口のリンクのものなので、XDP で出口へ redirect するフレームからは tag を取り除きます。出口のリンクに合わせて tag を付けることはしません。tag を付けるのは、route した先の bridge domain の tag をフレームに付ける asymmetric IRB だけです (下記)。

- decap する behavior (End.DT4/DT6/DT46、End.DX4/DX6、USD flavor) は、外側のヘッダと一緒に tag を取り除き、Ethernet ヘッダの EtherType を内側のパケットのもの (IPv4 なら 0x0800、IPv6 なら 0x86DD) にします。tc へ渡すフレームも同じです。
- パケットを書き換えて送る behavior (End、End.T、End.AN、End.X、uN と uA の shift、REPLACE-CSID) は、出口へ redirect する前に tag を取り除きます。uA と End.X(REP) が adjacency の neighbour を解決できずに tc へ渡すフレーム、H.Insert と End.B6 の SRH の挿入、End.AM の service への転送と service からの戻りも同じです。
- パケットを書き換えて送る behavior が、経路が無いなどの理由で FIB の lookup の後に kernel へ渡すフレームは、tag を付けたまま渡します。kernel は入口の VLAN の device でフレームを受け取ります。decap した後のフレームと、tc へ渡すフレームには tag がありません。
- service からの戻りの L3 の回線は、tag が 1 つまでのフレームを処理します。QinQ のフレームが届くと、payload の型が合わないフレームとして kernel に渡します。
- GTP-U を外す headend (H.M.GTP4.D、H.M.GTP6.D) は、H.Encaps と同じく、外側の IP、UDP、GTP-U のヘッダと一緒に tag を取り除きます。変換したフレームを kernel へ渡すときも tag はありません。End.M.GTP6.D は、SRH の後ろの GTP-U については、パケットを書き換えて送るほかの behavior と同じく、redirect する前に tag を取り除き、kernel へ渡すフレームには tag を付けたまま渡します。SRH の無い GTP-U は H.M.GTP6.D と同じく変換し、外側のヘッダと一緒に tag を取り除きます。End.M.GTP4.E と End.M.GTP6.E は外側の IPv6 ヘッダと一緒に tag を取り除くので、組み立てた GTP-U のフレームには tc や kernel へ渡すときも tag がありません。kernel はそのフレームを、入口の VLAN の device ではなく親の device で受け取ります。
- フレーム全体を運ぶ L2 の headend と Ethernet 型の service の戻りの回線は対象外で、tag もフレームの一部として運びます。
- anycast gateway MAC 宛てのフレームを別の bridge domain へ route して remote PE へ送る asymmetric IRB は、入口の tag を取り除き、宛先の bridge domain の 802.1Q の tag を priority 0 で付けます。VLAN ID は、この node にある宛先の bridge domain の回線がすべて持つ同じ値です。remote の End.DT2U はフレームをそのまま届けるので、フレームはそれらの回線から switch したフレームと同じ tag で届きます。これが成り立つのは、回線のフレームが 802.1Q の tag を 1 つ持つときです。回線から switch したフレームは 802.1ad の tag や 2 つの tag もそのまま運びますが、route したフレームに付くのは 802.1Q の tag 1 つです。宛先の bridge domain の回線がこの node に無いときや、回線の VLAN ID が揃っていないときは、tag を付けずに送ります。

## default と explicit という共通パターン

どのスコープ軸にも、設定不要の default fallback と、明示的に tenant を切る explicit 形があります。default は設定が無いときの挙動で、instance 化や VRF 化をする前と同じ動きになります。

- kernel routing: main table が default、named VRF が explicit です。
- VRF 分類: global VRF (`vrf_id` 0) が default、`vinbero vrf ac-add` で access circuit を宣言した named VRF が explicit です。default-deny が無効のとき、どの VRF にも分類されない access circuit は `vrf_id` 0 になります (ただし untagged の AC が tenant VRF に属する port に届いた AC の無い VLAN tag は、設定済みの回線に一致しなければ drop します)。default-deny の下では、未分類の AC は `vrfs.deny_action` に従います (既定は drop、`deny_action` が `pass` なら kernel へ渡します)。default-deny 下で underlay や control 用の interface を通したいときは、予約名 `global` の VRF に AC を足して明示的に `vrf_id` 0 へ分類します。`global` は予約名で、tenant VRF には使えず id も常に 0 です。
- SR Policy steering: color 0 が default で service SID へ直行し、color が付くと SR Policy へ steering します。
- RT import: binding が無い family は default の挙動 (L3VPN と MUP は default-allow、EVPN は bd が要るので drop)、binding を宣言すると explicit に import を絞ります。L3VPN と MUP では binding の変更で import が変わると受信済みの経路を評価し直すので、default-allow で global VRF に入った経路も最初の binding で import する VRF へ移ります。

このパターンを意識すると、新しいサービスを足すときに default をどう定義するか、explicit な tenant を何で分類するかの 2 点を決めればよい、と見通せます。

## テーブル早見表

転送先を決める主なテーブルです。owner は kernel か eBPF か、writer は control plane の誰がそれを書くかを表します。

| テーブル | キー | 値 | スコープ | owner | writer |
|------|------|------|------|------|------|
| sid_function_map | IPv6 SID prefix (LPM) | behavior + aux_index | global | eBPF | SidFunctionService / BGP exporter (service SID) / control-plane plugin |
| sid_aux_map | aux_index | behavior パラメータ (vrf_ifindex / bd / GTP args ほか) | global | eBPF | SidFunctionService / PluginAuxService / BGP exporter / control-plane plugin |
| headend_v4/v6_map | {vrf_id, IP prefix} (LPM、vrf_id は完全一致) | H.Encaps エントリ / gate / policy_id / group_id | VRF | eBPF | Headend*Service / BGP applier / control-plane plugin |
| ecmp_group_map / ecmp_path_map | group_id / {group_id, path_index} | weight 付き path 集合 (headend_entry) | global | eBPF | BGP applier (ECMP group) |
| ecmp_live_map | group_id | liveness bitmap | global | eBPF | prober |
| sr_policy_map | policy_id | transport SID list | global | eBPF | SrPolicyService / BGP applier |
| ingress_vrf_map | {ifindex, vlan} | vrf_id | VRF (vrf_id) | eBPF | VrfService / config (`vrf.Manager`) |
| mup_uplink_v4/v6_map | {vrf_id, endpoint, TEID prefix} (LPM) | direct SID | VRF (vrf_id) | eBPF | BGP applier (MUP T2ST。v4 と v6) / control-plane plugin (v4 のみ) |
| headend_l2_map | {ifindex, vlan} | H.Encaps.L2 エントリ (bd、direct encap の segment) | port | eBPF | HeadendL2Service (state ファイルに保存し、再起動時に戻す) |
| fdb_map | {bd, MAC} | `fdb_entry` (is_remote 0: ローカルの oif、1: peer_index) | bridge domain | eBPF | FdbService / BGP applier (EVPN RT2) / FDBWatcher (bridge FDB) / XDP 学習 / control-plane plugin |
| bd_peer_map ほか | bd / peer | End.DT2U/DT2M peer、flood、DF | bridge domain | eBPF | BdPeerService / BGP applier (EVPN) / control-plane plugin |
| kernel VRF FIB | inner dst | next hop | kernel VRF | kernel | kernel (decap 後) + `pkg/fib` (BGP IPv6 unicast) |

control plane 側の in-memory テーブルが上の data plane を populate します。VRF の identity (name、vrf_id、ingress membership、global default-deny policy) は `vrf.Manager` が持ち、`ingress_vrf_map` の唯一の writer です。VRF↔RT の binding は `vrfbgp.Manager` (family ごとの RT policy と RD、MUP の source prefix を保持し、VRF object を Ensure する facet。EVPN の bridge domain は VRF の bridge facet から導出)、SR Policy は {color, endpoint} を鍵にした table、locator プールは `locator.Manager`、MUP の segment discovery とセッションは applier 内のテーブルが持ちます。

## 転送決定ではない補助テーブル

次の map は転送先を決めません。混同しないよう分けて書きます。owner_map 系 (`sid_function_owner_map`、`headend_v4/v6_owner_map`、`aux_owner_map` ほか) はエントリの所有者を記録し、同じ owner の経路だけを正確に withdraw するために使います。`*_progs` (PROG_ARRAY) は tail call の dispatch、`scratch_map` と `tailcall_ctx_map` は per-CPU の作業領域と tail call 間の受け渡し、`stats_map` と `slot_stats_*` はカウンタです。
