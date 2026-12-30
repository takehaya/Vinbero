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

往路は既存の `sid_endpoint_progs` dispatch を使います。SID 宛てのパケットは各 endpoint slot（AS=14、AM=15、AD=24、AN=25）へ tail call されます。そこで decap または DA 書き換えを行ったあと、IFACE-OUT からサービスへ redirect します。

復路の入口は、`vinbero_main` の front door に置いた `try_service_return` です。`resolve_ingress_vrf` の後かつ `try_l2_headend` の前に呼ばれ、`service_ingress_map` を `{ifindex, vlan}` で検索します。一致すると専用の PROG_ARRAY である `service_return_progs` へ tail call します。不一致なら -1 を返して既存パイプラインへ進めるため、非 proxy トラフィックの負荷は hash lookup 1 回にとどまります。

`service_return_progs` への `bpf_tail_call` は `try_service_return` 内の 1 箇所だけに限定します。同一 PROG_ARRAY への呼び出し箇所が 2 つ以上あると `XDP_REDIRECT` が黙って破棄される既知の問題があるためです。この制約は behavior を追加するときも守る必要があります。

proxy とサービスを 1 回通過するごとに、パケットの寿命を 1 hop ずつ消費します。End.AD と End.AM は往路で segment list を進めるため、End と同じく外側の Hop Limit を確認して 1 減らします。Hop Limit が 1 以下のパケットは破棄し、`HOP_LIMIT_DROP` に数えます。End.AD は減算後のヘッダを cache し、End.AM は減算後のパケットをサービスへ送ります。End.AM の復路はサービスが返したヘッダのまま転送し、カーネルへ渡す場合だけはカーネル側で再度減算されるため 1 戻します。

End.AS と End.AD の復路では、サービスが返したパケットを encap する際に headend と同じく TTL（IPv6 は Hop Limit）を 1 減らします。詳しくは [forwarding_model.md](forwarding_model.md) を参照してください。TTL または Hop Limit が 1 以下のパケットは、IFACE-IN が専用回線であるためカーネルへ渡さず破棄し、`HOP_LIMIT_DROP` に数えます。End.AS は復路のたびに Hop Limit 64 の外側ヘッダを新規作成します。End.AD も update-skip の許容範囲内では cache した Hop Limit を使い続けます。この減算がないと、同じ proxy へ戻る誤った chain でサービスが TTL を変えない限りパケットが循環してしまいます。

Ethernet 回線のフレームには IP の寿命がないため、そのまま転送します。また、往路でサービスへ送る payload は、static MAC モードでも FIB モードでも減算しません。FIB モードでサービス側の neighbour が未解決のためカーネルへ渡した場合はカーネルが減算するため、neighbour 解決までは 2 hop を消費します。

## IFACE-IN circuit

IFACE-IN はサービスからの戻りを受ける attachment circuit であり、1 つの proxy segment 専用です。仕様どおり control plane が 1 対 1 の対応を強制します。`service_ingress_map` への bind は `CreateServiceIngress` が `UpdateNoExist` で実行し、カーネル側の原子的な存在検査で二重 bind を防ぎます。同一 SID の再 bind だけは更新として許可し、rollback 用に旧値を返します。

bind が指す SID がすでにその回線の proxy SID でない場合、次にその回線を bind する proxy SID が引き継ぎます。あわせて End.AD の cache 行を削除します。こうした孤立 bind は、bind と SID 書き込みの間に vinberod が停止した場合に残ります。削除や移動した SID の unbind に失敗した場合（ログ出力のみ）も同様です。`service_ingress_map` は pin するため、引き継ぎを行わないとその回線は永続的に拒否されてしまいます。

proxy SID の `trigger_prefix` を別回線へ付け替えたり非 proxy action へ変更したりすると、`createOneSidFunction` が旧回線を unbind します。front door は `try_l2_headend` より前段にあるため、旧 binding を放置するとそのポートが恒久的な black-hole になります。`SidFunctionServer` は作成・削除・flush の各操作を mutation mutex で直列化し、状態取得と削除の順序が並行 unbind と競合しないようにしています。

flush は prefix ごとの owner 限定削除で行います。全 owner の SID から回線を集めて一括 unbind すると、稼働中の BGP 所有 proxy SID から回線を奪ってしまいます。その結果、decap 済み平文が front door の不一致でカーネルに漏れてしまいます。

## map 構成

| map | キー | 値 | writer |
|---|---|---|---|
| service_ingress_map | {ifindex, vlan} | behavior + inner type mask + 所有 SID + End.AS 静的 CACHE | control plane |
| ad_cache_map | {ifindex, vlan} | End.AD の動的 outer cache (seqlock 付き) | data plane (往路) |
| service_return_progs | SVC_RET_* | 復路 tail call target | control plane |

`service_ingress_map` は control plane が書き data plane が読むため read-only partition に登録します。`ad_cache_map` は往路の BPF が書くため read-write partition に登録します。`service_return_progs` は plugin から tail call させないよう `ValidTailCallMaps` に含めません。両 map の容量は `settings.entries.service_ingress.capacity` でまとめて設定します。

`service_ingress_map` は pin しますが、`ad_cache_map` は pin しません。再起動後に古い cache ヘッダが変更後の chain へ使われるのを防ぐためです。同じ理由で、proxy SID を作り直すときは新しい SID エントリを書き込んだ後にその回線の cache 行を削除します。

ただし、置き換えたエントリが同じ action、同じ回線、同じ inner type であれば cache 行を残します。その行は既存エントリが受けた往路パケットから学習したものだからです。判断には binding の状態ではなく置き換えたエントリ自身を使うため、直前の作成が bind と SID 書き込みの間で止まった場合も一貫して扱えます。内容が同じ再適用で cache 行を消すと、End.AD が再学習するまで復路パケットを破棄してしまうためです。作成に失敗した場合も、古い binding を戻すため cache 行は残します。

## End.AS 静的 proxy

往路は SR encap を剥がして IFACE-OUT へ redirect します。chain の状態は CACHE 側にあり、proxy は chain の途中に置かれるため、decap に `SL == 0` は要求しません。inner type は IPv4、IPv6、Ethernet の 3 種類に対応します。

Ethernet 回線の End.AS は H.Encaps.L2 形式でフレームを返送します。そのため、CACHE に指定できる segment は H.Encaps.L2 回線と同じく 9 個までです。詳しくは [bridge_domain.md](bridge_domain.md) を参照してください。一方、End.AD は cache したヘッダを付け直します。Ethernet 回線で cache した SRH に 10 個の segment があると、外側 Ethernet と IPv6 を合わせて 222 byte 必要です。XDP の headroom が 216 byte の場合、End.AD は復路フレームをすべて破棄し、`SERVICE_PROXY_DROP` に数えます。H.Encaps.L2.Red なら segment が 10 個でも SRH に入るアドレスは 9 個のため、206 byte に収まります。

サービスへの配送は 2 モードあります。`service_mac` を指定すると静的 MAC 書き換えを行い、送信元 MAC は作成時に oif デバイスから解決します。省略すると inner 宛先の FIB lookup で配送します。

復路は `service_ingress_entry.encap` に直埋めした `headend_entry`（外側送信元と segment list）で再 encap します。1 回の lookup で `tailcall_ctx_write_headend` へ渡せます。外側 IPv6 の `payload_len` には、サービスが申告した値を使わず on-wire の L3 長を用います。IFACE-IN 側のサービスは信頼境界の外側にあるため、過大な長さの申告による不正な SR パケットの注入を防ぐためです。

## End.AD 動的 proxy

End.AD は End.AS と同じ構造を持ちますが、CACHE を静的に設定せず往路パケットから学習します。往路では外側に endpoint の標準処理（SL 減算と DA 更新）を行います。そのあと完成形の外側 IPv6 ヘッダと SRH を IFACE-IN 回線単位で `ad_cache_map` に保存します。復路は cache を前置して `payload_len` を再計算するだけです。

`SL == 0` のパケットと reduced encap（SRH なし）は破棄します。次の segment が無いか、DA が proxy SID 自身になるため、有効な復路状態を作れないからです。また、SRH は segment のみの形式に限り、`hdrlen == (first_segment + 1) * 2` を検証します。TLV やパディングを含む SRH は cache に触れる前に破棄します。範囲検査だけで通すと、cache 行を無効化したままコピーに失敗して復路を恒久停止させる 1 パケット DoS になるためです。

SRH の Next Header が対象 payload と異なるパケットも、cache に触れる前に破棄します。対象は IPv4（4）、IPv6（41）、Ethernet（143）です。このパケットはどのみち decap で破棄されます。そのヘッダを cache に入れると、正しい往路パケットで上書きされるまで復路が正常パケットを破棄し続けてしまいます。復路でも、cache した SRH の Next Header に合わないパケットは破棄します。L3 回線では front door が EtherType しか確認しないため、IP version が Next Header と一致しないパケットを破棄します。Ethernet 回線では Next Header が 143 でなければ全フレームを破棄します。

### update-skip

安定した chain で毎パケット cache line を書き換えないよう、更新をスキップする条件を設けています。外側 IPv6 ヘッダと SRH の全バイトが一致し、Hop Limit の差が margin 以内であれば更新しません。比較対象からは、パケットごとに変わる `payload_len`、Traffic Class、flow label を除外します。DA が同じでも、後続 segment が変化した chain 変更時は cache を更新します。

### seqlock

往路（writer）と復路（reader）は別 CPU で並行動作し得るうえ、208 バイトのヘッダコピーは原子的ではありません。torn read を検知するため、`ad_cache_val` に `seq` を持たせます。`seq` は偶数が安定状態、奇数が writer 更新中を表します。

`ad_cache_map` は通常の HASH map のため、複数 CPU の往路が同じ行を同時に更新する可能性があります。writer は 64 bit の compare-and-swap で `seq` を偶数から奇数へ変えて行を獲得し、成功した 1 者だけが更新します。失敗した writer は更新をスキップします。BPF v1 ISA には 32 bit atomic がないため、`seq` は u64 とします。CAS 対象を自然整列させるため `ad_cache_val` は packed にしませんが、先頭フィールドが 8 バイトに収まるためレイアウトは変わりません。

reader はコピー前に `seq` を読み、奇数なら破棄します。コピー後にも `seq` を読み直し、値が変わっていれば破棄します。ストア順序は compiler barrier で固定します。最古の対応カーネルでは BPF に移植性のある release/acquire fence がありません。そのため weakly-ordered CPU では、torn read 自体を防ぐのではなく検知して破棄することで安全性を保ちます。

## 復路の flow label 再導出

proxy 回線の外側ヘッダは `{src, dst}` が固定です。復路の外側 flow label を 0 のままにすると、下流の中継ルータが flow label ベースで経路分散できず、全フローが単一の ECMP 経路に偏ります。そこで復路では、サービス出力パケットの inner flow から entropy を再導出します。計算には headend encap と同じ jhash と RFC 6437 の 20 bit fold を使い、外側 flow label に設定します。共通ヘルパは `core/srv6_ecmp.h` の `ecmp_flow_hash_l3` です。

再導出の目的は underlay での分散であり、往路と復路で同じ経路を通す対称性ではありません。jhash は送信元と宛先について非対称なため、同一通信でも往路と復路で値は異なります。

再導出の対象は L3 回線のみです。Ethernet 回線や、inner を読み取れない場合は 0 のままにし、unlabeled として転送します。なお、L3 回線の End.AS は正しい IPv4 または IPv6 でない inner を破棄します。inner の読み取りは encap で headroom を広げる前に行います。End.AD は headend の encap 経路を通らず自前で cache ヘッダを前置するため、復路 target 内で fold して外側へ書き込みます。End.AS は共有の headend encap が参照する `tctx->flow_hash` に値を渡します。End.AM はパケット自身の外側ヘッダを label ごと転送するため再導出しません。

inner パケットはサービス由来であり信頼境界の外側にあります。以前は label が常に 0 だったため、サービスが自身の復路の underlay 経路を変えられる余地はありませんでした。再導出後は自身の 5-tuple で復路経路が変わり得ますが、これは headend 配下の利用者トラフィックと同じ立場であり、影響範囲も自身の通信に限られるため許容します。読み取り処理は ECMP entropy の計算のみで、境界検査は hash helper が行います。

## End.AM masquerading proxy

往路は SL を減算して DA を `Segment List[0]`（最終 segment）に書き換え、SRH を残したままサービスへ渡します。inner は L3 のみに対応します。masquerade 後の DA は chain の最終宛先を指し、FIB lookup するとサービスを素通りしてしまうため、配送には静的 MAC が必須です。

復路はパケット内の SRH から DA を `Segment List[SL]` へ復元して FIB に渡します。SL は変更しません。復元後の DA はパケットごとの SRH で決まり、どの map にも記録されません。そのため vinberod は、この DA に対する underlay の next hop を managed neighbour にできません。詳しくは [vrf.md](vrf.md#encap-の-next-hop-の-neighbour) を参照してください。IFACE-IN が閉じた VRF table の VRF デバイスに enslave されていると、neighbour 未解決パケットはカーネルに渡っても VRF table で止まります。該当 next hop の neighbour は別の通信で事前に解決しておく必要があります。

書き換え前には DA が `Segment List[0]` と一致することを確認します。往路の masquerade は必ず `DA = Segment List[0]` とするため、一致しないパケットはこの proxy を通っていないと判断できます。ただし、比較する 2 値はどちらもサービス側が書けるため、この検査はサービスに対する防御にはなりません。サービスが任意の `Segment List` と `DA = Segment List[0]` を組んで送れば検査を通り、別テナントの SID を含め SR ドメイン内の `Segment List[SL]` へ転送されます。

したがって End.AM は、復元する DA についてサービスを信頼する前提です。サービスを信頼できない場合は、SID 設定や cache から復路の segment list を取る End.AS や End.AD を使ってください。あるいは、回線から到達可能な SID をフィルタで制限してください。

## fail-closed 方針

復路の各 target は、`!ctx`、境界検査の失敗、slot 未実装、ctx 書き込み失敗のいずれでも `XDP_DROP` とします。IFACE-IN は専用回線のため、生のフレームが通常パイプラインへ漏れないよう front door の tail call 失敗も破棄します。

FIB miss の扱いは End.AS / End.AD と End.AM で異なります。End.AS と End.AD は復路で新しい外側ヘッダを組み立てるため、組み立て済みの SR パケットがサービス側カーネルスタックへ渡らないよう `XDP_DROP` に統一します。一方、End.AM はサービス由来の正当な SRv6 パケットの DA を戻すだけのため、FIB miss 時はカーネルへ渡してルーティングさせます。

## このノードの次の segment

proxy の次の segment が自ノードの SID である構成があります。たとえば egress PE で VPN decap の前に firewall を挟む `[End.AS, End.DT4]` です。この SID を FIB で引くと、経路なし・ローカルアドレス・blackhole により破棄されるか、SID を含む経路で encap したままノード外へ送出されてしまいます。

そこで復路では、FIB を引く前に新しい DA を `sid_function_map` で検索し、一致すればその SID の behavior を同一処理内で実行します。End の動作と同じ仕組みです。詳しくは [forwarding_model.md](forwarding_model.md#転送の-lookup-chain) を参照してください。End.AS と End.AD は先に外側ヘッダを組み立て、End.AM は先に DA を復元してから引き継ぎます。引き継ぎ後のパケット処理や FIB miss の扱いは次の SID の behavior に従います。たとえば End.AS と End.AD の復路は FIB miss で破棄しますが、End はカーネルへ渡します。次の SID が撤去のため保持中の場合や、カーネルの tail call 上限・未登録 slot により引き渡しに失敗した場合は、パケットを破棄して `LOCAL_HANDOFF_DROP` を数えます。

この自ノード引き継ぎは、global VRF の IFACE-IN だけで動作します。テナント VRF の AC である IFACE-IN の復路は従来どおり FIB を引くため、テナント回線からこの経路で local SID へは届きません。詳しくは [vrf.md](vrf.md#local-sid-と-ac) を参照してください。そのような chain では次の segment を別ノードに配置してください。

global VRF では、次の segment の取得元が behavior ごとに異なります。End.AS は運用者が設定した静的 CACHE から、End.AD は SR ドメインから proxy SID へ届いたパケットの cache ヘッダから取得します。一方、End.AM はサービスが返したパケットの SRH から取得します。DA 検査が制約するのはサービス自身が書ける `Segment List[0]` だけのため、End.AM 配下のサービスは自ノードの SID を含め任意の SID を指定できます。これは global VRF が非 proxy ポートにも与えている到達範囲と同じです。この権限を与えてはいけないサービスは、テナント VRF の AC に配置してください。

front door は、回線の payload 種別に合わないフレーム（IPv4 回線の ARP など）をカーネルに渡します。L3 回線では payload 種別が一致していても、制御通信を維持するため次のパケットをカーネルへ渡します。Neighbor Discovery や link-local、multicast を破棄または encap すると、回線の neighbour 状態やルーティングが壊れるためです。予約済みの IPv4 `240.0.0.0/4` も unicast 宛先として使わないためカーネルに渡します。

- IPv6: Neighbor Discovery メッセージ（ICMPv6 type 133〜137、gateway の global アドレス宛て unicast Neighbor Solicitation を含む）、multicast（`ff00::/8`）、link-local（`fe80::/10`）宛てのパケットを渡します。判定は headend lookup と同じです。詳細は [forwarding_model.md](forwarding_model.md) を参照してください。
- IPv4: `224.0.0.0` 以上（multicast、予約済みの `240.0.0.0/4`、limited broadcast）宛てのパケットを渡します。

IPv4 の link-local（`169.254.0.0/16`）宛てとサブネットの directed broadcast 宛ては、ほかの unicast と同じく proxy に入ります。

## 信頼境界

IFACE-IN のサービスは信頼境界の外側として扱います。復路の payload 長補正はこの前提に基づきます。IP version もサービス側が書くため、End.AD が復路 payload を cache 済み Next Header と照合する検査も同様です。一方、End.AM の DA 検証はこの前提には基づかず、復元する DA についてサービスを信頼します。詳しくは [End.AM](#endam-masquerading-proxy) を参照してください。

加えて、proxy SID は SR ドメイン内からのみ到達できる運用が前提です。End.AD は往路パケットの外側ヘッダを丸ごと cache します。ドメイン外から proxy SID 宛てのパケットが届くと、任意の segment list で cache を上書きされてしまいます。RFC 8754 に従い、ドメイン境界のフィルタリングで SID prefix 宛ての外部トラフィックを遮断してください。

## End.AN SR-aware native

SR-aware なサービスは SRH を自ら処理するため、パケット処理は End と同一です。専用 slot 25 は SID 単位の統計と、将来の service liveness 連動の起点として用意しています。aux には NF カタログ用の metadata（`service_name`、印字可能 ASCII 63 文字まで）を保持でき、`SidFunctionList` と `SidFunctionGet` を NF discovery の登録点として利用できます。往復の回線も proxy 状態も持ちません。

## 復路 slot 統計

復路の behavior 別呼び出し回数は `slot_stats_service_return`（`PERCPU_ARRAY`）に記録します。index は復路 slot 番号（`SVC_RET_AS`=0、`SVC_RET_AD`=1、`SVC_RET_AM`=2）で、tail call の終了処理が `DISPATCH_SERVICE_RETURN` を検出すると 1 加算します。endpoint や headend の slot 統計と同じく `enable_stats` で制御し、無効時は verifier が加算コードを除去します。`vinbero stats slot show --type service_return` で behavior 名付きで表示でき、`vinbero stats slot reset --type service_return` で初期化します。`service_return` は組み込み slot 専用のため、plugin の `--type` 候補には表示しません。

## テスト

`BPF_PROG_TEST_RUN` は `ingress_ifindex` を loopback（1）に固定するため、往路の SRv6 パケットが front door に吸われないよう、回線を VLAN で分離してテストします。往路は decap や DA 書き換えを、復路は encap 出力をバイト単位で検証します。

異常系テストでは、次の不正パケットがいずれも破棄されることを確認します。

- inner type 不一致、および End.AS の過大な申告長
- End.AD の cache 未学習、TLV 付き SRH、奇数 `hdrlen`、奇数 `seq`
- End.AM の `SL=0`、SRH なし、および外部 DA

server テストでは live map 上でフィールド検査と回線ライフサイクルを確認します。ライフサイクルの対象は孤立 bind 回収、owner 限定 flush、削除時の unbind です。E2E テストは `examples/end-{as,ad,am,an}/` にあり、SR-unaware サービス役を netns で起動して chain を通します。
