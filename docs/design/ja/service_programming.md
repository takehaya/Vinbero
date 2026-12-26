# SRv6 Service Programming

## 概要

このドキュメントは SR-unaware / SR-aware なサービスを SRv6 chain に組み込む service programming の設計を説明します。仕様は draft-ietf-spring-srv6-service-programming で、Vinbero は 4 つの behavior を実装します。

| behavior | 種別 | 往路の処理 | 復路の処理 |
|---|---|---|---|
| End.AS | 静的 proxy | SR encap を剥がして service へ | 静的設定の CACHE で再 encap |
| End.AD | 動的 proxy | SR encap を剥がして service へ、outer を cache | cache した outer を前置 |
| End.AM | masquerading proxy | DA を最終 segment に偽装、SRH は残す | in-packet の SRH から DA を復元 |
| End.AN | SR-aware native | End と同一 (service が SRH を理解する) | なし |

SR-unaware なサービスは SRv6 を理解しないため、proxy behavior は 1 つの SID を 2 方向に分解します。往路は SID 宛の SRv6 パケットを受けてサービスへ渡し、復路はサービスから戻ってきた素のパケットを SRv6 に復元して次 segment へ送ります。

## 往路と復路の分離

往路は既存の `sid_endpoint_progs` dispatch に乗ります。SID 宛パケットは endpoint slot (AS=14, AM=15, AD=24, AN=25) の tail call target で処理され、decap または DA 書き換えのあと IFACE-OUT からサービスへ redirect します。

復路は `vinbero_main` の front door に置いた `try_service_return` が入口です。`resolve_ingress_vrf` の後、`try_l2_headend` の前に呼ばれ、`service_ingress_map` を `{ifindex, vlan}` で引きます。hit したら専用の PROG_ARRAY `service_return_progs` へ tail call します。miss は -1 を返して既存 pipeline へ素通しするので、非 proxy トラフィックのコストは hash lookup 1 回です。

`service_return_progs` への `bpf_tail_call` は `try_service_return` 内の 1 箇所だけに保ちます。同一 PROG_ARRAY への lexical site が 2 つ以上あると XDP_REDIRECT が silent drop する既知の問題があるためです。この不変条件は behavior を追加するときも守ります。

proxy とその service を 1 回通るごとに、パケットが運び続ける寿命をそれぞれ 1 hop 使います。End.AD と End.AM は往路で segment list を進めるので、End と同じくそこで外側の Hop Limit を確かめて 1 減らします。Hop Limit が 1 以下のパケットは捨てて `HOP_LIMIT_DROP` に数えます。End.AD は減らしたヘッダを cache し、End.AM は減らしたパケットを service へ送ります。End.AM の復路は service が返したヘッダのまま転送し、パケットを kernel へ渡すときは、kernel がもう一度減らすので 1 戻します。End.AS と End.AD の復路は service が返したパケットを encap するので、headend と同じくその TTL (IPv6 では Hop Limit) を 1 減らします ([forwarding_model.md](forwarding_model.md))。TTL か Hop Limit が 1 以下のパケットは、IFACE-IN が専用の回線なので kernel へは渡さず、捨てて `HOP_LIMIT_DROP` に数えます。End.AS は復路のたびに Hop Limit 64 の外側ヘッダを新しく作り、End.AD は cache した hop limit を update-skip の margin に収まる間は使い続けるので、この減算が無いと、同じ proxy へ戻ってくる誤った chain では、service が TTL を変えない限りパケットが回り続けます。Ethernet の回線のフレームには IP の寿命が無いので、そのままにします。往路で service へ送る payload は、static MAC mode でも FIB mode でも減らしません。FIB mode で service 側の neighbour が未解決のために kernel へ渡した payload は kernel が減らすので、neighbour が解決するまで、そのパケットは 2 hop を使います。

## IFACE-IN circuit

IFACE-IN はサービスからの戻りを受ける attachment circuit で、1 proxy segment 専用です。draft のとおり control plane が 1:1 を enforce します。`service_ingress_map` の bind は `CreateServiceIngress` が `UpdateNoExist` で行い、kernel 側の atomic な存在検査で二重 bind を弾きます。同一 SID の再 bind だけは update として許し、rollback 用に旧値を返します。bind が指す SID がもうその circuit の proxy SID でなければ、次にその circuit を bind する proxy SID が同じように引き継ぎ、End.AD の cache の行は消します。このような bind は、bind と SID の書き込みの間に vinberod が止まったときや、削除または移動した SID の unbind が失敗したとき (log に出すだけ) に残ります。`service_ingress_map` は pin するので、引き継がなければその circuit はずっと拒否されます。

proxy SID の trigger_prefix を別 circuit に付け替えたり非 proxy action に作り替えたりしたときは、`createOneSidFunction` が旧 circuit を unbind します。front door は `try_l2_headend` より前段なので、放置すると旧 binding が orphan になり、そのポートが恒久的に black-hole になります。`SidFunctionServer` は create / delete / flush を mutation mutex で直列化し、capture-then-delete の順序が並行 unbind と race しないようにします。

flush は per-prefix の owner-scoped delete で回します。全 owner の SID から circuit を集めて一括 unbind すると、生きている BGP-owned proxy SID の circuit を奪ってしまい、decap 済みの平文が front door の miss で kernel に漏れます。

## map 構成

| map | キー | 値 | writer |
|---|---|---|---|
| service_ingress_map | {ifindex, vlan} | behavior + inner type mask + 所有 SID + End.AS 静的 CACHE | control plane |
| ad_cache_map | {ifindex, vlan} | End.AD の動的 outer cache (seqlock 付き) | data plane (往路) |
| service_return_progs | SVC_RET_* | 復路 tail call target | control plane |

`service_ingress_map` は control plane が書き data plane が読むため read-only partition、`ad_cache_map` は往路の BPF が書くため read-write partition に登録します。`service_return_progs` は plugin から tail call させないため `ValidTailCallMaps` には含めません。容量は `settings.entries.service_ingress.capacity` で両 map まとめて設定します。

`service_ingress_map` は pin します。`ad_cache_map` は pin しません。再起動後の stale な cache header を、変更後の chain に replay しないためです。同じ理由で、proxy SID を作り直すときは、新しい SID の entry を書き込んだあとにその circuit の行を消します。ただし、置き換えた entry が同じ action、同じ circuit、同じ inner type だったときは消しません。行はその entry が受けた往路の packet から学習したものだからです。binding ではなく置き換えた entry で判断するので、前の作成が bind と SID の書き込みの間で止まり、新しい binding と古い entry が残ったときも同じ扱いになります。内容が同じ再適用では行を消しません。End.AD は行を学習し直すまで復路の packet を drop するからです。作成が失敗したときも消しません。古い binding を戻すので、古い entry が行とともに使われ続けます。

## End.AS 静的 proxy

往路は SR encap を剥がして IFACE-OUT へ redirect します。decap は SL == 0 を要求しません。chain の状態は CACHE 側にあり、proxy は chain の途中に置かれるためです。inner type は IPv4 / IPv6 / Ethernet の 3 種に対応します。Ethernet の回線の End.AS は H.Encaps.L2 の形でフレームを送り返すので、その CACHE が受け付ける segment は、H.Encaps.L2 の回線と同じく 9 個までです ([bridge_domain.md](bridge_domain.md))。End.AD は cache した header を付け直します。Ethernet の回線で、cache した SRH に segment のアドレスが 10 個あると、外側の Ethernet header と IPv6 header を合わせて 222 byte 必要です。XDP で使える headroom が 216 byte の場合、End.AD は復路のフレームをすべて破棄し、`SERVICE_PROXY_DROP` に数えます。H.Encaps.L2.Red なら segment が 10 個でも SRH に入るアドレスは 9 個なので、206 byte に収まります。

サービスへの配送は 2 モードです。`service_mac` を設定すると静的 MAC 書き換え (source MAC は create 時に oif デバイスから解決)、省略すると inner destination の FIB lookup です。

復路は `service_ingress_entry.encap` に直埋めした `headend_entry` (outer src + segment list) で再 encap します。1 lookup で `tailcall_ctx_write_headend` に渡せます。outer IPv6 の payload_len はサービスの申告値ではなく on-wire の L3 長から作ります。IFACE-IN のサービスは信頼境界の外側なので、過大申告を許すと malformed な SR パケットをドメインに注入するためです。

## End.AD 動的 proxy

End.AS と同じ構造ですが、CACHE を静的設定でなく往路のパケットから学習します。往路は endpoint の標準処理 (SL 減算、DA 更新) を outer に行ったあと、前置できる完成形の outer IPv6 + SRH を `ad_cache_map` に IFACE-IN circuit 単位で保存します。復路は cache を前置して payload_len を再計算するだけです。

SL == 0 と reduced encap (SRH 無し) は drop します。次 segment が無い、または DA が proxy SID 自身になるため、有効な return 状態を構成できないためです。SRH は segments-only に限ります。`hdrlen == (first_segment + 1) * 2` で検証し、TLV や padding を含む SRH は cache を触る前に drop します。TLV 付き SRH を range 検査だけで通すと、cache row を無効化したまま copy に失敗して復路を恒久停止させる 1 パケット DoS になります。SRH の Next Header が SID の扱う payload の種類 (IPv4 は 4、IPv6 は 41、Ethernet は 143) でないパケットも、cache を触る前に drop します。どのみち decap で drop されるパケットであり、そのヘッダが cache に入ると、復路はその Next Header に合わないサービスのパケットを、正しい往路のパケットが cache を書き直すまで drop するためです。復路も、cache した SRH の Next Header に合わないパケットを drop します。L3 の回線では、front door が EtherType しか確かめないので、IP の version がその Next Header の示すものでないパケットを、Ethernet の回線では、Next Header が Ethernet (143) でなければどのフレームも drop します。

### update-skip

安定した chain の cache line を毎パケット書き換えないため、outer IPv6 + SRH の全バイトが一致し hop limit の差が margin 以内なら更新をスキップします。比較から除外するのは per-packet で変わる payload_len と Traffic Class と flow label です。DA が同じでも深い segment が変わった chain 変更は cache を refresh します。

### seqlock

往路 (writer) と復路 (reader) は別 CPU に乗り得るうえ、208 バイトの header copy は atomic ではありません。torn read を検知するため `ad_cache_val` に seq を持たせます。seq は偶数が安定、奇数が writer 更新中です。

`ad_cache_map` は通常の HASH なので往路が複数 CPU から同一 row を同時更新し得ます。writer は 64bit の compare-and-swap で seq を偶数から奇数に翻す形で row を claim します。CAS に勝った 1 者だけが更新し、負けた writer はスキップします。BPF v1 ISA は 32bit atomic を持たないので seq は u64 です。CAS の対象を自然整列させるため `ad_cache_val` は packed にしていません。フィールド順が 8 バイトの header にちょうど収まるので layout は変わりません。

reader は copy の前に seq を読み、奇数なら drop、copy のあと seq を読み直して変化していれば drop します。compiler barrier で store 順序を固定します。BPF は最古サポート kernel に portable な release/acquire fence を持たないので、weakly-ordered CPU での保証は torn read を検知して drop することであり、torn read を観測しないことではありません。

## 復路の flow label 再導出

proxy circuit の outer は {src, dst} が固定です。復路の outer flow label を 0 のままにすると、下流の transit router が flow label でしか経路を分散できないため、その circuit が返す全フローが単一の ECMP 経路に潰れます。これを避けるため、復路でサービスの出力パケットの inner flow から entropy を再導出し、headend の encap と同じ jhash と RFC 6437 の 20 bit fold で outer flow label に載せます。共通の helper は `core/srv6_ecmp.h` の `ecmp_flow_hash_l3` です。

再導出の目的は underlay での分散であり、往路と復路で同じ経路を通す symmetry ではありません。jhash は src と dst について対称ではないので、同一の通信でも往路と復路は別の値になります。

再導出は L3 circuit だけを対象にします。Ethernet circuit や、hash が inner を読めない場合は 0 のままにし、転送するパケットは unlabeled になります (L3 circuit では、End.AS は正しい IPv4 / IPv6 でない inner を drop します)。inner の読み取りは encap で headroom を伸ばす前に行います。AD は復路 target で folding して前置後の outer に書きます。cache した outer header を自分で前置するため、headend の encap 経路を通らないからです。AS は共有の headend encap が読む `tctx->flow_hash` に seed します。End.AM はパケット自身の outer header を label ごとそのまま転送するので再導出しません。

inner はサービス由来で信頼境界の外側です。この変更前は label が常に 0 だったので、サービスは自分の復路の underlay 経路に影響を与えられませんでした。再導出後は自分の 5-tuple で自分の復路経路を選べます。これは headend 配下の利用者トラフィックと同じ立場であり、影響範囲は自分のトラフィックだけなので許容します。読み取り自体は ECMP entropy の計算だけで、bounds check は hash helper が行います。

## End.AM masquerading proxy

往路は SL を減算して DA を Segment List[0] (最終 segment) に書き換え、SRH を残したままサービスへ渡します。inner は L3 のみです。配送は静的 MAC 必須です。masquerade 後の DA は chain の最終宛先を指すため、FIB lookup するとサービスを素通りするためです。

復路は in-packet の SRH から DA を Segment List[SL] に復元して FIB へ渡します。SL は変更しません。復元後の DA はパケットごとに SRH から決まり、どの map にもありません。そのため vinberod は、この DA の underlay の next hop を managed の neighbour にできません ([vrf.md](vrf.md#encap-の-next-hop-の-neighbour))。IFACE-IN が閉じた VRF table の VRF device に enslave されていると、neighbour が未解決のパケットは kernel に渡っても VRF table で止まります。その next hop の neighbour は、ほかの通信で解決されている必要があります。書き換え前に DA が Segment List[0] であることを確認します。往路の masquerade が必ず DA = Segment List[0] を書くので、それ以外の DA を持つパケットはこの proxy を通っていません。この検証は masquerade の形でないパケットを断るだけで、サービスに対する防御にはなりません。比べる 2 つの値はどちらもサービスが書くので、DA = Segment List[0] = V、SL 0 (あるいは好きな segment list) で送るサービスは検証を通り、パケットは SR domain の Segment List[SL] (別の tenant の SID を含みます) へ転送されます。そのため End.AM は、復元する DA についてサービスを信頼します。サービスを信頼できないときは、復路で segment list をパケットではなく SID の設定や cache から取る End.AS か End.AD を使うか、回線のパケットが届いてよい SID を filter で絞ってください。

## fail-closed 方針

復路の各 target は !ctx / bounds 失敗 / slot 未実装 / ctx write 失敗ですべて XDP_DROP です。front door の tail call 失敗も drop に落とします。IFACE-IN は専用線なので、raw フレームを通常 pipeline に漏らさないためです。

FIB miss の扱いは AS / AD と AM で分けます。AS と AD は復路で新しい outer encapsulation を組み立てるため、FIB miss を XDP_DROP に統一します。組み立て済みの SR パケットを service 側の kernel stack に渡すのは意図した経路ではないためです。AM は service 由来の well-formed な SRv6 パケットの DA を書き換えるだけで新規に組み立てないため、FIB miss 時に kernel へ渡して routing させるのは妥当です。

## このノードの次の segment

proxy の次の segment が同じノードの SID のことがあります。たとえば egress PE で VPN の decap の前に firewall を置く `[End.AS, End.DT4]` です。この SID を FIB で引くと、パケットを捨てるか (経路が無い、ノードのアドレス、blackhole)、encap したままノードの外へ送ってしまいます (SID を含む経路がある)。そこで復路は FIB を引く前に新しい DA を `sid_function_map` で引き、見つかればその SID の behavior を同じ処理の中で動かします。End と同じです ([forwarding_model.md](forwarding_model.md#転送の-lookup-chain))。End.AS と End.AD は先に outer header を組み立て、End.AM は先に DA を戻します。その先のパケットの扱いは次の SID の behavior が決め、その SID 自身の FIB miss の扱いもそれに従います。AS と AD の復路は FIB miss で捨てますが、End はそのようなパケットを kernel へ渡します。次の SID が撤去のため保持中のときや、引き渡しに失敗したとき (kernel の tail call の上限、または program の無い slot) は、パケットを捨てて `LOCAL_HANDOFF_DROP` を数えます。

これは global VRF の IFACE-IN だけです。tenant の VRF の AC である IFACE-IN では、復路はこれまでどおり次の segment を FIB で引くので、tenant の回線はこの経路で local SID に届きません ([vrf.md](vrf.md#local-sid-と-ac))。そのような chain の次の segment は別のノードに置いてください。global VRF では、End.AS は次の segment を operator が設定した静的な CACHE から、End.AD は SR domain から proxy SID に届いた SRv6 パケットから cache した header から取ります。End.AM は service が返すパケットの SRH から取ります。その SRH を書くのは service で、DA の確認が縛るのは service 自身も書く Segment List[0] だけなので、service はこのノードの SID を含めてどの SID でも指定できます。これは global VRF が proxy の回線ではないどの port にも与える範囲です。そのような port では local SID が動くためです。この範囲を持たせてはいけない service は、tenant の VRF の AC に置いてください。

front door は、circuit の payload 型に合わないフレーム (IPv4 circuit の ARP など) を kernel に渡します。L3 circuit では、payload 型に合っていても次のパケットを kernel に渡します。Neighbor Discovery や link-local と multicast 宛てのパケットを drop したり proxy へ encap したりすると、circuit の neighbour 状態や routing protocol を維持できないためです。予約済みの IPv4 の 240.0.0.0/4 も、unicast の宛先としては使わないので kernel に渡します。

- IPv6: Neighbor Discovery のメッセージ (ICMPv6 の type 133 から 137。gateway の global アドレスへの unicast の Neighbor Solicitation も含みます)、multicast (ff00::/8) と link-local (fe80::/10) 宛て。判定は headend の lookup と同じです ([forwarding_model.md](forwarding_model.md))
- IPv4: 224.0.0.0 以上の宛て (multicast、予約済みの 240.0.0.0/4、limited broadcast)

IPv4 の link-local (169.254.0.0/16) 宛てと subnet の directed broadcast 宛ては、ほかの unicast と同じく proxy に入ります。

## 信頼境界

IFACE-IN のサービスは信頼境界の外側として扱います。復路の length clamp はこの前提に基づき、IP の version はサービスが書くので、End.AD が復路の payload を cache した Next Header と照らす検査も同じです。AM の DA 検証はこの前提には基づかず、End.AM は復元する DA についてサービスを信頼します ([End.AM](#endam-masquerading-proxy))。加えて proxy SID は SR domain 内からのみ到達できる前提です。End.AD は往路のパケットから outer を丸ごと cache するため、domain 外から proxy SID 宛のパケットを届けられると cache を任意の segment list で上書きできます。RFC 8754 のドメイン境界 filtering で SID prefix 宛の外部トラフィックを落とす運用が前提になります。

## End.AN SR-aware native

SR-aware なサービスは SRH を自分で理解するため、パケット処理は End と同一です。専用 slot 25 は per-SID の統計と、将来の service liveness 連動の anchor として置きます。aux には NF catalog の metadata (`service_name`、printable ASCII 63 文字まで) を持たせ、SidFunctionList / Get を NF discovery の service registration point にします。往復の circuit も proxy 状態も持ちません。

## 復路 slot 統計

復路の behavior 別呼び出し回数は `slot_stats_service_return` PERCPU_ARRAY に記録します。index は復路 slot 番号 (`SVC_RET_AS`=0 / `SVC_RET_AD`=1 / `SVC_RET_AM`=2) で、tail call の epilogue が `DISPATCH_SERVICE_RETURN` を検出したときに 1 加算します。endpoint / headend の per-slot 統計と同じく `enable_stats` で gate し、無効時は verifier が加算コードを削ります。`vinbero stats slot show --type service_return` で behavior 名つきに整形して表示し、`vinbero stats slot reset --type service_return` で clear します。service_return は builtin slot 専用なので plugin の `--type` 候補には出しません。

## テスト

BPF_PROG_TEST_RUN は ingress_ifindex を loopback (1) に固定するので、往路の SRv6 パケットが front door に吸われないよう、circuit は VLAN で分離してテストします。往路は decap / DA 書き換えの byte 検証、復路は encap 出力の byte 検証を行います。負系は inner type 不一致、AD cache 未 seed、AD の TLV / 奇数 hdrlen、AD の odd seq、AM の SL=0 / SRH 無し / foreign DA、AS の過大申告長を drop で確認します。server は circuit lifecycle (orphan cleanup、owner-scoped flush、delete unbind) と field scope の検証を live map で行います。E2E は `examples/end-{as,ad,am,an}/` にあり、SR-unaware なサービス役を netns で立てて chain を通します。
