# SRv6 over BGP 設計

## 概要

このドキュメントでは、Vinbero が BGP control plane 上で SRv6 サービスを実現する仕組みと、そのメンタルモデルを説明します。実装の細部よりも、概念とデータの関係や、Vinbero 内部の役割分担に焦点を当てます。

BGP でシグナルする SRv6 サービスは複数あり、この資料ではそれらを 1 つの枠組みで整理します。現在カバーするサービスは次の 4 つです。

- L3VPN (VPNv4/VPNv6): RD/RT で経路を区別してインストールします。
- color steering: 経路に付く color を SR Policy の path に紐付けて転送します。
- EVPN (L2VPN): MAC を RD/RT で配布し、SRv6 service SID で拠点をブリッジします。multi-homing にも対応します。
- SRv6 MUP (mobile user plane): モバイルの GTP-U セッションを BGP で配布し、SRv6 の GTP behavior へ反映します。

RD/RT による区別とインストールというメンタルモデルは、これらすべてに共通します。MUP ではさらに、セッション経路 (T1ST/T2ST) が segment discovery 経路 (ISD/DSD) から SID を解決する仕組みを持ちます。詳細は [SRv6 MUP (mobile user plane)](#srv6-mup-mobile-user-plane) を参照してください。

実装のシーケンスは [api_sequence.md](./api_sequence.md)、interop の検証構成は `examples/interop-clab/scenarios/` を参照してください。

## L3VPN (VPNv4/VPNv6) の概要

VPNv4/VPNv6 は、1 つの物理網の上で複数の顧客の閉じた IP 網を同時に運ぶ仕組みです。顧客ごとに prefix が重複してもよく、経路の配り先も顧客ごとに分離できます。これを成り立たせるために、次の要素があります。

- VRF: 顧客ごとに独立したルーティングテーブルです。
- RD (route distinguisher): 共有 BGP テーブル上で重複 prefix を一意にする名前空間です。どの VRF に入れるかは決めません。
- RT (route target): 経路の所属を表すタグです。VRF は import RT に一致した経路だけを取り込み、full mesh や hub-spoke といった配り方を決めます。
- service SID: SRv6 L3VPN では egress PE の VRF を service SID (End.DT4/DT6) で指します。ingress PE は service SID 宛に encap し、egress PE が decap して VRF へ渡します。

## VPNv4/v6 をどう実現するか

Vinbero は in-process の BGP speaker を持ち、PE 同士で VPNv4/VPNv6 の経路を交換します。受信した 1 つの VPN 経路を、どう区別してどう data plane に落とすかが、L3VPN 実現の中心です。

### 受信経路の区別とインストール

1. 共有の BGP テーブルに同じ prefix が並んでも、RD で別の経路として区別します。withdraw に RT がなくても、family、prefix、RD、送り元の組で path を特定できます。
2. 取り込み先はアドレス family ごとに RT で決めます。その family の RT を持つ binding がない間は global VRF 0 に取り込みますが、export 専用であっても RT が 1 つ設定されるとこの既定動作は終わります。それ以降は、import RT が一致するすべての VRF のうち、plugin が引き継いだ VRF を除いて取り込みます。その family の経路を取り込む binding が 1 つもなければ、applier はその family で受信した VPN 経路をすべて破棄します。
3. 取り込み先の VRF ごとに、applier が service SID (End.DT4 または End.DT6) へ向かう path を作ります。再広告で一致する取り込み先がなくなったり SID が使えなくなったりした場合は元の path を撤去しますが、同じ prefix 宛てのほかの path は転送を続けられます。

### RD と RT の書き方

RD と RT は、どちらも `管理者:番号` の形で書きます。config、API、CNI の network configuration で書き方は同じです。

| 形 | 例 | wire の型 | 番号の範囲 |
|---|---|---|---|
| AS 番号が 65535 以下 | `65000:100` | 2-octet AS | 0〜4294967295 |
| AS 番号が 65536 以上 | `70000:100` | 4-octet AS | 0〜65535 |
| 点で区切った AS 番号 (RFC 5396) | `1.4464:100` | 4-octet AS | 0〜65535 |
| IPv4 address | `192.0.2.1:100` | IPv4 address | 0〜65535 |

範囲外の値は切り詰めずにエラーにします。config の `bgp.vrf_bindings` に不正な値があれば vinberod は起動を止め、API は要求を拒否します。どの経路にも一致しない import RT でも、binding がその family を宣言した扱いになり、その family の経路をすべて破棄するためです。

値の正規化と検証の規則は次のとおりです。

- binding の RT では、`65000:01` のような先頭の余分な 0 もエラーにします。
- RD や binding 以外で書く RT (経路の広報や plugin の grant) では、AS 番号と番号の先頭の余分な 0 を除いて読み込みます。
- IPv4 address の余分な 0 (`192.00.2.1`) は、どの箇所でもエラーにします。
- 点区切りの AS 番号は入力として受け付け、binding には 10 進形式で保持します。`1.4464:100` と `70000:100` は同じ値であり、一覧にはどちらも `70000:100` と表示します。
- 受信経路の RD と RT も同じ 10 進形式で表示し、import RT との照合もこの形式で行います。

例外は、4-octet AS の型に 65535 以下の AS 番号を入れた値です。2-octet AS の型である `65000:100` とは wire 上で別の値になるため、`0.65000:100` と表示して区別します。この値を送る peer の経路を取り込む場合は、import RT にも `0.65000:100` の形式で指定します。

route policy の `ext_community` defined set の entry と `ext_community` action の値は、`rt:` または `soo:` に続けて上記の形式で指定します。たとえば `rt:70000:100` のように記述します。GoBGP は set の entry と `remove` の値を正規表現として扱い、値を文字列化した結果と照合します。この文字列では、4-octet AS が点区切り (`1.4464:100`) で表現されます。Vinbero における照合と検証の仕様は次のとおりです。

- 単一の値を表す有効な entry: Vinbero が前後を固定し、点をエスケープしてから GoBGP に渡すため、その値だけに一致します。`rt:70000:100` と `rt:1.4464:100` は同じ route target に一致し、`rt:1.1:200` は `101:200` に一致しません。
- 正規表現の entry: GoBGP がコミュニティを文字列にした結果と照合します。IPv6 の route target は別の属性で運ばれるため、一致しません。正規表現内で 4-octet AS を書く場合は、`rt:^1\.4464:.*$` のように点区切りにして点をエスケープします。
- 数値のみの entry (`rt:70000`): GoBGP の 32 bit community 形式として扱い、2-octet AS と番号の `1:4464` に分けて読み込みます。
- 点を含むが無効な単一値形式の entry: 正規表現のまま GoBGP に渡され、点が任意の 1 文字に一致します。たとえば `rt:1.2.3:100` は `10203:100` に一致します。
- 点を含まず一致しえない entry と `remove` の値: API はエラーとして拒否します。数字とコロン 1 つで構成される無効値 (範囲外の `rt:70000:70000` や余分な 0 を含む `rt:065000:1`) や、32 bit に収まらない数値のみの値 (`rt:4294967296`) が該当します。config や `state.json` にこれらが含まれる場合、vinberod は記述どおり読み込み、起動時に set または policy ごとに 1 件の警告を出します。
- `add` と `replace` の値: 文字列照合を行わず値そのものを表すため、binding 以外で書く RT と同様に余分な 0 を除いて読み込みます。一覧には記述した形式のまま表示します。

以前の版の vinberod は、65535 を超える AS を 10 進で書いた `add` / `replace` の値 (`rt:70000:100`) を受け付けず、その値を含む `state.json` からは起動できません。また、set の entry である `rt:70000:100` もどの値にも一致しません。旧版へ戻す前に、これらの値を点区切り (`rt:1.4464:100`) に書き換えてください。

`ext_community` の set による照合と `remove` による削除は、どちらも transitive な拡張コミュニティだけを対象にします。経路の origin validation の結果など、non-transitive な拡張コミュニティは残ります。

GoBGP は non-transitive な拡張コミュニティを eBGP neighbor に送りません。export policy で付けた `valid` なども、policy の適用後に取り除きます。iBGP neighbor には送ります。

`add` と `replace` の `lb:` の値は、transitive な link bandwidth コミュニティ (type `0x00`) になり、eBGP neighbor にも届きます。non-transitive の形式 (type `0x40`) だけを読む neighbor は、この値を無視します。set の entry と `remove` に書いた `lb:` は、transitive の形式だけに一致します。

v0.2.1 から更新すると、中継する経路の内容も変わります。
GoBGP は Color の Color-Only bit、Tunnel Color の flag、EVPN の Layer 2 Attributes、Multicast Flags、ARP/ND community の flag を保持します。
未知の transitive 属性には Partial bit を立て、EVPN RT5 と MUP の prefix では host 部の bit を 0 にします。T2ST の TEID でも prefix 長より後ろの bit を 0 にします。

### Vinbero での実装

この区別とインストールを、Vinbero は次の役割分担で組んでいます。

- BGP speaker: default では gobgp を in-process で動かして実現します。gobgp が peer と VPNv4/VPNv6 を交換し、受信した経路を route handler へ渡します。BGP speaker は差し替え可能な interface で、gobgp はその default 実装です。
- route handler (applier): 受信経路ごとに RD・prefix・service SID・RT・next hop を取り出します。
- VRF と RT の対応: VRF ごとの RT は config か RPC で事前に登録し、VRF 名を鍵にした map で保持します。RPC で登録した binding は state file にも保存し、再起動時は BGP session の起動より前に復元します。詳細は [persistence.md](persistence.md#vrf-の-bgp-binding) を参照してください。binding は family (`vpnv4` / `vpnv6` / `evpn` / `mup_ipv4` / `mup_ipv6`) ごとに RT と import/export の方向を持てます。
- headend entry: applier は VRF、family、prefix ごとに path をまとめ、VRF と prefix をキーに LPM の表へ書き込みます。REPLACE-C-SID 以外の behavior で、広告された SID Structure が次の条件を満たすと H.Encaps.Red を使います。
  block 長と node 長の組が `32/16`、`48/16`、`32/32` のいずれかで、function 長は 0 または node 長と同じ、argument 長は 0 です。
  `32/16/16/0` で広告する classic locator も該当します。ほかの service SID には H.Encaps を使います。withdraw 時にすべての取り込み先から外せるよう、path ごとに取り込んだ VRF を記録しておきます。data plane は入口の AC が分類した VRF の entry だけを引くため、tenant の CE 側ポートはその VRF の access circuit として登録します。詳細は [vrf.md](vrf.md#access-circuit-の無い-binding) を参照してください。
- encap source: outer の送信元 IPv6 は、設定したローカル locator の prefix から取ります。`vinbero locator create` で登録した locator も state file に保存し、再起動時は binding の適用と BGP session の起動より前に復元します。そのため、`bgp.global.source_locator` と binding の `default_locator` は、最初に届いた経路と最初の auto-advertise の時点で解決できます。詳細は [persistence.md](persistence.md#locator) を参照してください。auto-advertise の service SID (End.DT4 / DT6 / DT2 / DT2M) は state file の `service_sids` に保存し、再起動後も同じ VRF / bridge domain と locator で再利用します。詳細は [persistence.md](persistence.md#auto-advertise-の-service-sid) を参照してください。

BGP の UPDATE は属性全体の暗黙の置換であるため、追跡済み NLRI の再広告が使えない内容になった場合も、applier は withdraw と同じ撤去を行います。

- service SID が使えなくなった再広告: 空 (decode 時の検証で不正と判定された場合を含みます) や、remote PE に届かないアドレス (`::`、loopback、link-local、multicast、IPv4-mapped) の SID が届いた場合です。対象は L3VPN の headend エントリ、EVPN RT2 の FDB と bd_peer、RT3 の flood bd_peer、per-EVI A-D の aliasing 寄与、および MUP ISD/DSD です。applier はその neighbor から受けた path を撤去してから読み飛ばします。MUP の discovery が使う path が変わると、そこから SID を解決していたセッションを再解決し、最後の path が消えると discovery 自体も削除します。
- 複数 neighbor からの置換: EVPN の RT1/RT2/RT3 と MUP では、再広告が置き換えるのは同じ neighbor から受けた前の経路だけです。next hop が以前と異なっていても置き換え、ほかの neighbor から受けた経路が残っていればそちらへ切り替えます。詳細は後述の EVPN 経路を複数の neighbor から受け取る節、および SRv6 MUP の route type と方向の節を参照してください。
- RT がどの import filter にも一致しなくなった再広告: import filter を持つ経路種別 (L3VPN、EVPN RT2/RT3、bridge-domain binding に一致しない per-EVI A-D、MUP の T1ST/T2ST) に対して撤去を行います。一方、MUP の discovery route (ISD/DSD) は cross-VRF 解決のために import-RT filter を意図的に迂回するため、RT 不一致による撤去は行いません。

![RT 65000:200 で VRF 3 が選ばれ、applier が path 0、group 7、それを参照する prefix の順に書き込みます。](vpn-route.svg)

applier は path が 1 本だけでも ECMP group を作り、path、group、prefix の順に書き込みます。headend の entry には group ID とあわせて、service SID や steering 情報を含む先頭 path の写しも格納します。owner は別の `headend_v4_owner_map` に記録します。最後に書く prefix の登録で失敗した場合、再試行の時点ですでに group が存在していることがあります。転送時の [10.2.0.7 宛てのパケット](forwarding_model.md#転送の-lookup-chain) は、書き込みとは逆の順でこれらの map を引きます。

広報方向も同じ BGP speaker を使い、ローカル prefix を service SID 付きで経路として出します。受信と広報で同じ data model を共有します。

XDP の data plane では、受信側が headend エントリを引いて H.Encaps を行います。egress 側は service SID (End.DT4/DT6) で decap し、VRF の table へ渡します。BGP が何を install するかを決め、XDP がそれを高速に実行する役割分担です。

### binding と locator の変更による再評価

受信経路の取り込み可否は、届いた時点で 1 度だけ判定します。gobgp の watch は同じ経路を送り直しません。判定の材料が後から変わったときは、applier が gobgp の loc-rib から受信済みの VPN 経路を受け取り直して再評価します。結果は新しく届いた場合と同じになり、取り込みと撤去の両方が起きます。

- binding の変更では、import 判定が変わった family の loc-rib を評価し直します。
  - vpnv4 / vpnv6 の RT をどちらの方向にも持つ binding が 1 つもない family は、受信した経路をすべて取り込む default-allow 状態です。binding の作成・更新・削除や RT / family の追加・削除でその family の import 判定が変わると、評価し直します。
  - import RT が増えると、それまで破棄していた経路を取り込みます。RT や binding が減ると、どの VRF も import しなくなった経路を data plane から削除します。最初の binding を作ると default-allow は終了し、global VRF に入っていた経路は該当する VRF へ移ります。
  - import の有無が変わらなくても、どの VRF が import するかが変わる変更 (別の VRF がすでに import している RT を追加する場合や、RT を別の VRF へ移す場合) でも評価し直します。経路は import しなくなった VRF から外れ、新しく import する VRF に入ります。同じ内容で bind し直すなど、判定が変わらない変更では評価し直しません。
  - MUP の family (`mup_ipv4` / `mup_ipv6`) の変更も同様に MUP の loc-rib を評価し直します。EVPN の family の変更は EVPN の loc-rib を評価し直し、どの VRF の bridge domain にも入らなくなった RT2、RT3、per-EVI の Ethernet A-D のエントリを撤去します。
  - bridge の detach でも同様に評価し直します。詳細は [vrf.md](vrf.md#bridge-facet) を参照してください。bridge facet を持つ VRF に EVPN の import RT を追加したときも、EVPN の loc-rib を受信経路に適用し直します。
  - この評価し直しは非同期であり、RPC は取り消しの完了を待ちません。import RT を外した直後は、後述の再試行で消えるまで外した VRF に経路が残ることがあります。
- source locator の登録では、待機していた経路をその RPC 内で書き込みます。
  - headend エントリの送信元は `bgp.global.source_locator` の locator から取得するため、この locator がない間に届いた経路は取り込んでも書き込めません。例外は `mup_gtp4_source_prefix` で送信元を埋め込む GTP4 の T1ST で、こちらは locator なしでも書き込みます。書き込めなかった場合は L3VPN で prefix ごと、MUP でセッションごとに 1 回 warning を出します。
  - `vinbero locator create` でこの locator を登録すると、その RPC の中で追跡中の L3VPN 経路と MUP セッション経路 (T1ST/T2ST) を書き込みます。EVPN については続けて loc-rib を受け取り直して書き込みます。書き込みに失敗した経路があれば log に残し、locator の登録自体は成功させたうえで後述の再試行に任せます。
- source locator を別の prefix で登録し直したときは、既存エントリの送信元も RPC 内で書き換えます。
  - peer から経路を送り直す必要はありません。対象は L3VPN の ECMP group と trigger、EVPN の RT2 (unicast) と RT3 (BUM) の bd_peer、EVPN aliasing の group と ES peer、および MUP の T1ST と T2ST です。
  - EVPN の bd_peer は同じ index のまま書き換えるため、FDB エントリと BUM の flood slot は変わりません。MUP T2ST の gate は送信元を持たないため書き換えません。ECMP group を書き換えると liveness の bitmap は初期化されますが、prober は登録し直す時点の down 判定を引き継ぎます。
  - 書き換えに失敗したエントリは後述の再試行で書き直します。完了するまで、bd_peer は元の送信元のままとなり、aliasing の segment は PE ごとの転送に戻ります。
  - bd_peer の書き換えは bridge domain ごとにまとめ、BUM の flood 状態はその BD について 1 回だけ作り直します。`bd_peer_reverse_map` のエントリは相手 PE の送信元を鍵に index と ESI を持つだけであり、自 PE の送信元に依存しないため書き換えません。
  - 同じ prefix で登録し直した場合は何も書き換えません。`mup_gtp4_source_prefix` で VRF ごとの送信元を埋め込む GTP4 の T1ST は locator を使わないため元の送信元のままです。plugin が `src_addr` を省略して宣言した headend エントリも、宣言時の送信元のままとなり、plugin が宣言し直すまで変わりません。
- source locator の削除では、既存エントリの転送を維持しつつ新規書き込みだけを保留します。
  - 書き込み済みのエントリは、保持している送信元のまま転送を続けます。削除時には warning を 1 回出します。届いた経路の初回書き込みは、送信元を埋め込む GTP4 の T1ST を除き、locator を登録し直すまで保留します。
  - 書き込み済みのエントリへの変更は保留せず、そのエントリが持つ送信元で書き込みます。その間に埋め込みがなくなった GTP4 の T1ST は、最後に参照した locator のアドレスを使い、一度も参照していなければ既存の送信元を使います。
  - ECMP や aliasing の group から抜けた member は即座に外し、MUP の SID 再解決や、書き込み済みの PE 配下で新しく学習した MAC もそのまま反映します。送信元が記録されていない aliasing の segment は PE ごとの転送に戻します。経路がなくなったエントリの撤去も、locator なしで行います。

> binding を減らすときの注意です。`vinbero vrf-bgp unbind`、`vrf-bgp rt remove`、`vrf-bgp family remove` などで、vpnv4 / vpnv6 の RT を持つ binding が 1 つもなくなると、その family は default-allow に戻ります。その結果、binding がないノードを起動したときと同様に、受信済みの経路がすべて data plane に入ります。このとき vinberod は warning を 1 回出します。EVPN の L3 経路も、EVPN の RT を持つ最後の binding がなくなると同じ動作になります。詳細は [受信した L3 経路のインストール](#受信した-l3-経路のインストール-rt5--rt2-の-host-route) を参照してください。ある tenant の経路だけを外したい場合は、最後の binding を消す代わりに、残したい側の import RT を持つ binding を残してください。

binding の変更による評価し直しは、RPC とは別の goroutine で非同期に行い、RPC は完了を待ちません。変更はどの経路で行われても binding の管理側が 1 回ずつ検出するため、後の変更で元に戻った変更も評価し直されます。実行中に届いた要求は次の 1 回にまとめます。

評価し直しや後述の loc-rib 受け取り直しで破棄した経路は、経路ごとに出力せず、件数を 1 行にまとめて log に出します。どの VRF も取り込まない VPN と EVPN RT5 の経路で 1 行を出力します。どの bridge domain も取り込まない EVPN RT1、RT2、RT3 の経路については、別の 1 行を出力します。

#### 書き込みに失敗したときの再試行

受け取り直し、locator の登録、受信経路の処理で data plane への書き込みや撤去に失敗した場合は、同じ goroutine が再試行します。unicast の kernel 経路だけは別の goroutine が再試行します。再試行の対象は、失敗の復旧に必要な処理だけです。

- 追跡している状態の再書き込みと撤去: L3VPN の ECMP group、MUP のセッション、EVPN の bd_peer 書き換えと aliasing segment、`esi_peer_map` の Ethernet Segment member、`sr_policy_map` の SR Policy entry が対象です。受信経路の処理で起きた失敗も含め、loc-rib を読み直さずに追跡状態の書き直しだけを行います。graceful restart の掃除で消せなかった前回の VPN trigger / ECMP group の撤去や、graceful restart なし起動で消せなかった前回の ECMP group の撤去もここでやり直します。
  - 同じ失敗を繰り返す書き込みや撤去は、entry (L3VPN prefix、SR Policy、MUP セッション、残存 MUP uplink) ごとに error を 1 回だけ log に出します。初回失敗時、エラー内容が変わったとき、または一度成功した後に再び失敗したときに出力します。その間の再試行では debug とし、失敗が残る再試行ごとに未完了の書き込み件数を 1 行出力します。
  - この daemon が持つ未削除の MUP uplink (前回起動の残存分や、別 VRF へ移ったセッションの残存分) は、この再試行と VRF binding 変更時にだけ消し直します。MUP 経路の受信や control-plane plugin の batch ごとには実行しません。
- IPv4 と IPv6 unicast prefix: kernel への書き込みや撤去に失敗すると書き直し待ちになり、unicast の kernel 経路だけを書き直す処理で再試行します。初回書き込みや、IPv6 unicast 経路を claim していた plugin が経路を手放した後の書き込みも同じです。再試行の時点で広告中の peer があればその経路を書き込み、なければ撤去します。書き直し待ちは成功するまで続きます。一時的な失敗で優先度の低い経路を書き込んだ prefix ([IPv4 と IPv6 unicast の経路を複数の peer から受けた場合](#ipv4-と-ipv6-unicast-の経路を複数の-peer-から受けた場合) を参照) では、より優先する経路を書き込めるか、再試行しない理由で失敗するまで続きます。
  - 書き込めない間も、kernel に既存の経路があれば消しません。gobgp は変化のない経路を送り直さないため、消すと広告中の prefix の経路が失われ得ます。graceful restart で前回起動が残した経路も、受け直した prefix については書き込めるまで維持します。
  - 再試行の回数、間隔、停止後の 5 分間はほかの family と別に数えます。next hop に到達できない経路は peer が広告する限り失敗し続けるため、合算すると L3VPN・MUP・EVPN の再試行まで止まってしまうからです。binding 変更や locator 登録では unicast 経路を書き直しません。
  - 書き直しに失敗しても prefix ごとには出力せず、1 回の処理につき 1 行の error に失敗件数と最後のエラー内容を出します。
- EVPN の RT2 と RT3: 設置・切り替え・撤去のどれに失敗しても、追跡状態の書き直し処理でやり直します。gobgp は次の更新を送らないためです。撤去できていない bd_peer は index を確保したままにし、同じ SID の経路が再到達すれば書き直して再利用します。bd_peer を書き終えた PE の RT2 が再到達しても、中身 (source、encap mode、ESI、相手 PE の source) が変わるときと前回書き込みに失敗していたときだけ書き直します。1 回の書き込みが共有 lock 下での十数回の map 操作になるためです。
  - 書き込みに失敗した bd_peer は追跡状態の書き直し処理でも書き直すため、次の RT2 を待ちません。ここで更新するのは bd_peer と `bd_peer_l2_ext_map` のエントリです。`bd_peer_reverse_map` は PE のエントリを決め直す処理が更新し、互いの完了を待ちません。どちらも送信元は現在の source locator から取得するため、locator 移行時に失敗した bd_peer を旧送信元で上書きすることはありません。失敗で消えた bd_peer がある場合、それを指していた `bd_peer_reverse_map` も消えているため合わせて書き直します。
- loc-rib の読み取り失敗: loc-rib を読めなかった場合は、受け取り直し全体をやり直します。

再試行の間隔と上限は次のルールで制御します。

- 間隔と回数: 1 秒から倍々に延ばし、最大 30 秒とします。1 回の失敗につき最大 6 回 (1、2、4、8、16、30 秒後で合計約 1 分) です。受信経路の処理で失敗した書き込み・撤去は、その前に待たず 1 回やり直します。それでも失敗が残る場合は未完了の書き込み件数を error で 1 行出力して一時停止します。flood list 上限に達した bridge domain、別 owner のエントリ、満杯の map など、待機しても解消しない失敗で loc-rib を読み続けないためです。
- 新しい要求と休止期間: binding 変更や locator 登録の要求は待ち時間を待たずに即実行し、待機中の再試行も合流させて回数と間隔を最初から数え直します。受信経路の処理での失敗は数え直さず、進行中の再試行にそのまま含めます。再試行停止後の 5 分間は失敗による要求を即実行せず、受信更新のたびに再試行を繰り返さないようにします。失敗が残っているか 5 分以内に新たな失敗があれば、5 分経過時点で追跡状態の書き直しを再試行します。withdraw 済み経路の未完了撤去もこの時点で行います。binding 変更や locator 登録があれば、unicast の kernel 経路を除き 5 分を待たずに再試行します。

リソースに空きができたときの即時再開と上限超過時の受け取り直しは、次のように動作します。

- L3VPN の ECMP group や trigger を削除すると、`ecmp_group_map`、`headend_v4_map`、`headend_v6_map` の空きを待っていた書き込みをすぐに再試行します。
  EVPN RT5 と Dual-TLV の RT2 host route も対象です。SR Policy の削除時も同様に、`sr_policy_map` や `sr_policy_lists_map` の空きを待っていた書き込みを再試行します。source locator 待ち、組み立て不能、および別 owner の存在 (同じ VRF と prefix の `hv4 create` で trigger が拒まれた場合など) による失敗は空きができても書けないため対象外とし、通常の再試行で扱います。
- 別 owner の trigger と group 削除: trigger を最初から別 owner が持つ prefix では、最後の経路が withdraw されると group だけを削除し、別 owner の entry は残します。group 削除は最後の経路の withdraw と graceful restart の掃除で行います。削除失敗時も途中まで消している場合があるため同様に再試行を促しますが、書き込み済み entry に対する即時再開は初回失敗時の 1 回だけです。別 owner の entry で何も消していない場合は行わず、書き直し処理中の失敗は通常の再試行に任せます。
- 追跡上限による loc-rib 受け取り直し: 追跡上限 ([ecmp.md](ecmp.md#l3vpn-の-path-集約)) や EVPN RT5 の GW-IP 解決テーブル上限で経路を破棄した状態で枠が空くと、対象 family (L3VPN なら `vpnv4` / `vpnv6`、EVPN RT5 なら `evpn`) の loc-rib を即座に受け取り直します。破棄した経路は記録しないためです。宛先上限の場合は、破棄分がすべて収まるか、64 個分の枠が空くか、withdraw から 10 秒経過した時点で受け取り直します。
- EVPN RT5 の GW-IP 解決テーブル: gateway IP を持つ RT5 を最大 4096 本、いずれかの VRF が取り込む有効な L3 SID 付き RT2 path を最大 8192 本保持します。RT5 から参照されていない RT2 も、将来の RT5 に備えて空きがある間は保持します。満杯時は RT5 が参照する RT2 が未参照 RT2 を追い出します。追い出された RT2 や満杯時に届いた未参照 RT2 は、大規模 fabric で host withdraw のたびに loc-rib を読み直さないよう破棄します。破棄した RT2 の IP を RT5 が待ち始めたら EVPN の loc-rib を受け取り直します。破棄した IP が 8192 件を超えた後は、どの gateway IP でも受け取り直します。
- GW-IP テーブルの満杯通知と枠の開放: RT5 が参照する RT2 を拒否するのは、テーブル内の全 path が参照中のときだけです。withdraw や RT5 の参照先変更で枠が空くと受け取り直します。RT5 や参照中 RT2 を拒否した事実は、枠が空くまで 1 回だけ log に出します。
- 空き検知時のタイマー扱い: 再試行中なら待ち時間を飛ばして次の再試行を実行し、回数はそのまま数えます。停止後の 5 分間でも追跡状態の書き直しを 1 回実行し、失敗すればそこから 5 分を数え直します。空きができて loc-rib を読み直すときは、読み取りに失敗すれば再試行します。停止中でも読み直しに合わせて追跡状態を書き直しますが、書き込みに失敗しても、次に試すのは当初の 5 分が過ぎたときです。読み取りに失敗し続けた family もそのときに読み直します。
- EVPN RT1 と MUP はタイマーを共有します。最初に空きができた表の待ち時間を使い、その間の再試行を 1 回にまとめます。どの表も最初は 10 秒待ちます。読み直しても同じ表に収まらない経路があると、その表の次の待ち時間を 2 倍に延ばします。最長で 5 分です。すべて収まると 10 秒に戻します。待ち時間中に別の理由で読み直した family は、再試行の対象から外します。上限を超えて取り込めなかった経路の件数は、読み直すたびに 1 行にまとめて記録します。

### IPv4 と IPv6 unicast の経路を複数の peer から受けた場合

IPv4 と IPv6 unicast の経路は kernel の FIB に入れます。経路は peer ごと (ADD-PATH では path ごと) に覚え、prefix ごとに 1 本を選んで書き込みます。複数の peer の経路を multipath にはしません。

- `LLGR_STALE` のない path を優先します。同順位ならpeer のアドレスの小さい順、同じ peer なら ADD-PATH の path id の小さい順です。到着順には依存せず、LOCAL_PREF、AS_PATH、MED は見ません。
- 選んだ経路の next hop を kernel が受け付けない場合は、次の経路を試します。次の経路を書き込めたときは warning を出します。より優先する経路の書き込みが一時的な理由 (socket buffer や kernel メモリの不足、要求の中断や timeout、kernel の busy) で失敗した場合は、代替経路を維持しつつ書き直し待ちにします。kernel 経路の変化を待っても再試行の機会が来ないため、unicast の kernel 経路だけを再試行する処理で優先経路を再び試します。それ以外のエラーでは再試行しません。前回と同じ経路・同じエラーが続く間は warning を繰り返さず、再試行処理の error 行に最後のエラー内容を出します。
- 使用中の経路が withdraw されると、残りの経路へ切り替えます。kernel 経路を消すのは最後の経路が withdraw されたときだけです。withdraw 後も最優先の経路が変わらなければ、書き直し待ちの prefix を除き kernel へは書き込みません。
- plugin が経路の 1 つを claim すると、同じ prefix の他 peer 経路も applier には渡らず、kernel 経路は消えます。claim された経路がなくなると、残りの経路を書き込みます。

### unicast の next hop と kernel の経路

kernel は直結 network 上のアドレスだけを gateway として受け付けます。router を挟んだ iBGP peer の loopback など、BGP の next hop が別経路の先にある場合、vinberod は next hop を解決します。main table から vinberod 自身の経路 (protocol `bgp`、metric 986) を除いて next hop を引き、一致した経路の gateway と interface を使って書き込みます。一致した経路が複数の next hop を持つ場合は、すべてを使う multipath 経路にします。これにより、経路が自分自身や別の BGP 経路を通じて再帰解決されることはありません。

- 解決に使う経路の条件: 最長一致する prefix のうち metric が最小のものを選び、kernel の選択規則に合わせます。次の経路は解決に使いません。
  - default route、および転送しない経路 (`blackhole`、`unreachable`、`prohibit` など)
  - encapsulation や `onlink` の next hop を持つ経路
  - kernel が next hop を出力しない nexthop object を通る経路 (`net.ipv4.nexthop_compat_mode` が 0 のとき)
  - multipath 経路のうち、いずれかの next hop が上記に該当するもの
  - source prefix や TOS を持つ経路、および kernel が dead とマークした next hop
  - link-local、zone 付き、または IPv4-mapped の next hop
- 直結 network にある next hop: 従来どおりそのまま gateway にするため、kernel が受け付けていた経路は同じ形式で書き込みます。
- next hop が解決できない間: next hop をそのまま kernel に渡し、kernel が拒否します。この間、他 peer の経路を書き込めればそちらを使い、書き込めなければ書き直し待ちになります。解決できるようになると書き込み、既存の経路はそれまで維持します。
- main table の写しの保持と初回読み込みは次の規則で行います。
  - vinberod が main table の family (IPv4 または IPv6) の写しを持つのは、その family で解決対象の next hop (link-local、zone 付き、IPv4-mapped 以外) を持つ path がある間だけです。該当する path が最後になくなってから 5 分後に写しを破棄します。その間に session が復帰すれば table を読み直さずに済みます。
  - メモリ使用量は main table の該当 family 経路 1 本あたり約 230 byte で、100 万経路では約 220 MiB です。
  - 写しの作成時にその family を 1 度読み込みます。完了前に届いた初回経路は未解決のまま書き込み、読み込み完了後に書き直します。この間の kernel 拒否では error ログを出さず、書き直し待ちの再試行も開始しません。
  - 読み込み完了後の書き直し結果は 1 行のログにまとめます。ここでも拒否された経路は prefix ごとにログ出力し、通常の書き直し待ちと同様に再試行します。その間に代替経路を書き込んでいた prefix は、優先経路がここでも拒否された時点で warning を出します。一時的な失敗の場合は直ちに warning を出し、[IPv4 と IPv6 unicast の経路を複数の peer から受けた場合](#ipv4-と-ipv6-unicast-の経路を複数の-peer-から受けた場合) の規則どおり書き直し待ちにします。
- main table の写しの更新と再読み込みは次の規則で行います。
  - 写しは main table の route event で更新します。ある network への経路が変わると、その network 上の next hop のうち解決先 gateway が変わった prefix だけを書き直します。
  - 写しに経路を持つ interface が up/down、carrier 変化、または削除された場合、その family を読み直し、1 秒後にもう一度読み直します。down または削除された interface を通る経路が写しに残る間は、最大 10 秒まで 1 秒ごとに読み直します。kernel が通知なしに経路を消したり戻したりすることがあるためです。
  - 読み込み中に main table の経路 (vinberod 自身の経路を含みます) が消えると、kernel の dump が他経路を飛ばす場合があるため読み直します。消失が続く間は待ち時間を 1 秒から 30 秒まで延ばし、変化が絶えない環境でも最大 30 秒間隔での再読み込みに抑えます。
  - IPv4 の interface が最後のアドレスを失うと、kernel は通知なしにその interface 経由の IPv4 経路を消し、multipath の該当 next hop を dead にします。アドレス追加時は通知なしに復活させます。kernel の版によっては、消えたアドレスを preferred source にする IPv4 経路も通知なしに消します。なお IPv6 ではアドレス削除で経路は消えません。
  - そのため、次のいずれかが起きた場合は IPv4 family を読み直し、1 秒後にもう一度読み直します。読み込み中に消えたアドレスは 1 回の読み込みでまとめて処理し、VRF の別 table に属するアドレス削除では読み直しません。
    - 写しの経路 (kernel が通知付きで消す connected 経路を除きます) が preferred source にしている IPv4 アドレスが消えたとき、または初回読み込み完了前に IPv4 アドレスが消えたとき
    - 写しに経路がある interface から IPv4 アドレスが消え、その interface に IPv4 アドレスが残っていないとき (連続削除は interface ごとに 1 回確認するため、自アドレスを持つ uplink から VIP を外しただけでは読み直しません)
    - 写しが dead な next hop を持つ interface に IPv4 アドレスが追加されたとき、または上記のアドレス削除後に確認前もしくは残存ありと確認してから 10 秒以内に IPv4 アドレスが追加されたとき (確認時に見つけたアドレスが追加直後のアドレスだった可能性があるためです。DHCP client の lifetime 更新もアドレス追加と同じ通知になるため同様に扱います)
    - IPv4 アドレスが消えた interface 経由の IPv4 経路を 10 秒以内に写しへ取り込んだとき (ただしアドレス残存を確認済みで追加がなければ読み直しません)
  - 既知の kernel 挙動による一時的な差異: nexthop object 削除で kernel が無通知に消した経路は、置換または再読み込みまで写しに残ります。`ip route replace` で同じ prefix・metric の後方経路と同じ nexthop object へ置き換えた場合 (IPv4 では MTU 等の route metric のみ異なる場合)、kernel は先頭経路を置き換えますが写しは object 経由の経路を置き換え、その差異は再読み込みまで残ります。IPv6 で同一 metric の ECMP 経路の途中に on-link 経路などを追加すると、kernel の dump がその経路を飛ばし、event 到達または ECMP 消失後の再読み込みまで写しに載りません。その間、該当 prefix 内の next hop は ECMP の gateway で解決されます。
- 表示とログ: `ip route show proto bgp metric 986` (IPv6 では `ip -6`) に表示されるのは解決後の gateway であり、BGP の next hop ではありません。ログの `unicast route installed` には両方を記録します。

interface が down になると、kernel はその interface を通る経路を消します。BGP session が別 interface で維持されていると peer は経路を送り直しません。そのため vinberod は BGP が有効な間 main table の変化を監視して書き直します。実行中に `BgpPeerService` で追加・更新した neighbor から `ipv6_unicast` を受ける場合も対象です。

- kernel から vinberod の経路 (protocol `bgp`、metric 986) が消えると、すぐに書き直します。ほかの peer の経路に届く next hop があれば、その経路に切り替わります。どれも書き込めなければ、書き直し待ちになります。ほかのプログラムが消した場合も同じです。別の metric の BGP 経路の削除は無視します。
- gateway を持たない経路 (address を付けたときの connected の経路など、protocol は問いません) が main table に加わると、その中に next hop がある prefix のうち、優先する経路が kernel に無いものを書き込みます。5 分の待ちの間でも、すぐに書き込みます。別の経路に切り替わっていた prefix は、優先する経路に戻ります。
- 変化の監視が途切れて (受信 buffer の溢れなど) 再開したときは、すべての prefix を kernel の経路と比べ、無いものを書き込みます。main table の写しを保つ監視が途切れたときは、その family を読み直し、経路の変わった network の先にある prefix だけを調べます。
- `net.ipv6.route.skip_notify_on_dev_down` が 1 だと、interface が down になって消えた経路を kernel が知らせません。IPv4 の経路では、常に知らせません。next hop をそのまま gateway にした prefix は、別の peer の経路へは切り替わらず、network が直結に戻ったときに書き直します。next hop を解決した prefix は、interface が down になった後の読み直しで next hop が解決できなくなったと分かれば、別の peer の経路へ切り替わります。書き込んだ gateway の network が直結に戻ったときか、読み直しで next hop の解決先が変わったときに書き直します。
- carrier だけが落ちた場合は、kernel は経路を消しません。`ignore_routes_with_linkdown` を設定していれば、その interface を通る経路で解決した next hop は、kernel が次に使う経路で解決し直します。
- graceful restart で前回の起動が残した経路が、peer が経路を送り直す前に消えた場合は、送り直されるまで書き込みません。

### service SID の transposition

service SID は RFC 9252 §4 の transposition で届くことがあり、そのときは SID の一部が MPLS label フィールドに転置されています。Vinbero は転置せずに 128 bit の SID 全体を広告します。segment の自動広告で Implicit NULL を使う経路を除き、label は 0 です ([Ethernet A-D](ecmp.md) を参照)。Vinbero は受信時に transposition を戻し、full SID を組み立ててから install します。これにより、egress PE がどんな割り当てで service SID を出しても、ingress 側は正しい full SID へ encap できます。

転置された bit は label フィールドの上位 bit に入ります。RFC 9252 §3.2.1、§5、§6 のとおり、label フィールドの幅は経路の種類によって異なります。

- VPNv4 / VPNv6: NLRI の 20 bit の label を使用します。
- EVPN: 24 bit のフィールド全体を使用します。RT2 (L2 Service TLV は Label1、L3 Service TLV は Label2)、per-EVI の RT1、RT5 は NLRI の MPLS Label、RT3 は PMSI Tunnel attribute の label、per-ES の RT1 は ESI Label extended community の label を使います。

transposition の検証規則は次のとおりです。

- transposition length が label フィールド幅を超える SID や、転置が locator (block と node) の途中から始まる SID は無効とします。転置対象は function または argument であり、locator 内を書き換えると EVPN で受信側が導く送信元アドレスまで変わるためです。
- SID Structure は `LBL + LNL + FL + AL ≤ 128` と `TO + TL ≤ 128` を満たす必要があります。TO は転置の開始位置、TL は転置する bit 数です。TL が 0 なら TO も 0 とし、L3 Service TLV では TL を FL 以下にします。label から SID を復元するときは、書き戻す範囲の bit が受信した SID ですべて 0 かどうかも調べます。
- label フィールドを持たない経路 (ISD 以外の MUP、opaque の NLRI、PMSI Tunnel attribute のない RT3、ESI Label のない per-ES の RT1、Label2 のない RT2 の L3 Service TLV) で transposition を示す SID は無効とします (RFC 9252 §7)。転置 bit を運ぶ場所がなく、SID を復元できないためです。
- SID Structure に locator 長がない EVPN の SID は、送信元を導くときと同様に locator を /48 とみなして判定します。
- MUP の ISD では SID Structure の検査を通った転置済み SID を、label から復元せず受信したまま保持します。後述のとおり、セッションの install には使わず、より短い ISD への切り替えを防ぐためです。

Prefix-SID attribute に経路種別に対応する Service TLV が複数あるときは、RFC 9252 §7 に従い先頭の 1 つだけを参照します。L3 Service TLV を使うのは VPN・MUP・EVPN RT5 と EVPN RT2 の L3 SID で、それ以外の EVPN は L2 Service TLV を使います。先頭の TLV に有効な SID がなければ後続 TLV は使わず、SID を持たない経路として扱います。endpoint behavior と custom の Sub-Sub-TLV も、SID と同じ Information Sub-TLV から取得します。

argument を持つ SID (SID Structure の argument 長が 0 以外) の扱いは次のとおりです (RFC 9252 §3.2.1)。

- 未知の endpoint behavior: argument の配置や意味が判断できないため、その SID は使いません。applier は SID のない経路と同様に扱い、同じ経路が以前に登録したエントリを取り除きます。
- 既知の behavior: Vinbero 自身の behavior (plugin が claim できない codepoint) と、uSID の PE が広告する NEXT-CSID の service behavior である uDX6 (`0x003C`) から uDT2M (`0x0044`) までが該当します。後者は End.DX6 から End.DT2M と同様に扱います。plugin が claim した behavior の経路は applier に届かず plugin へ渡ります。
- IRB の RT2 L3 Service SID: 独自の behavior を持ちますが経路の行き先はそれで決まらないため、plugin が claim した codepoint を applier は未知の behavior として扱います。後から claim や解放を行っても、影響するのは再広告や EVPN の replay で経路が再び届いたときだけです。
- EVPN の argument と split-horizon: Vinbero は広告された argument bit をそのまま送り、ESI filtering の argument は挿入しません。後述のとおり Vinbero 自身の split-horizon は Local Bias で行うため、同じ Ethernet Segment の相手 PE が argument でフィルタする場合も Vinbero からは argument を受け取りません。
- 例外: behavior が 0 (通知なし) または Opaque (`0xFFFF`) の場合、および argument のない SID はこの規則の対象外です。MUP の ISD と T1ST 自身の SID も対象外です。後述のとおり、downlink の引数位置を導く段階で End.M.GTP4.E / End.M.GTP6.E (および 0、Opaque) 以外の behavior をすでに拒否しており、拒否した ISD によって短い ISD への切り替えを止めているためです。

### 広報と取り消し

逆方向に、Vinbero はローカルの顧客 prefix を service SID 付きの VPN 経路として広報できます。広報した経路は family・prefix・RD の組で識別し、取り消し (withdraw) もこの識別で行います。VPNv4 と VPNv6 は family が違うだけで、同じ仕組みです。

VPN 経路と IPv6 unicast 経路は、BGP に渡す前に値を検査します。条件に外れる経路は広報せず、RPC ではその経路だけのエラーになります。

- VPN 経路の family は `vpnv4` か `vpnv6` だけです。
- prefix は family と同じ address family で書きます。VPNv4 は IPv4、VPNv6 と IPv6 unicast は IPv6 で、IPv4-mapped 表記 (`::ffff:10.0.0.0/120` など) は受け付けません。NLRI には address family を示す情報がないので、食い違った prefix は peer で別の prefix として読まれるか、UPDATE の解釈に失敗して session が切れます。取り消しの鍵の prefix も同じように検査し、合わなければエラーにします。
- 経路に付ける service SID は global scope の IPv6 unicast address です。IPv4、IPv4-mapped 表記、`::`、loopback、link-local、multicast は受け付けません。zone は wire に載らないので、zone を除いて検査します。MUP の経路と opaque family の経路の SID にも同じ検査をします。
- next hop: 受信側が受け付けない値だけを拒否します。
  - 拒否対象は、空の値、multicast、`0.0.0.0` を除く `0.0.0.0/8` と `240.0.0.0/4` の IPv4 アドレス (受信側が不正な next hop として経路を破棄します)、および zone 付きの `::` と `::ffff:0.0.0.0` (GoBGP が session アドレスへ置換せず未指定アドレスのまま送信します) です。
  - IPv4-mapped 表記は IPv4 アドレスとして検査し、wire に載らない zone は除いて検査します。IPv4、loopback、link-local の next hop は受け付け、`::` と `0.0.0.0` は GoBGP が session ごとの local address に置換します。MUP 経路にも同じ検査を適用します。
  - auto-advertise、`MupService`、SR Policy の next hop は従来どおり global scope の IPv6 unicast アドレスに限ります。`bgp advertise-evpn-*` や plugin が渡す EVPN 経路の next hop は、IPv4-mapped でも `::` でもない IPv6 アドレスが必要です。peer が送れない loopback、link-local、multicast の next hop はそのまま広報し、vinberod は route type とアドレスごとに多くても 1 回 warning を出します。
- EVPN RT5 (`vinbero bgp advertise-evpn-prefix`):
  - 0 でない ESI と GW IP address を同時に持つ経路は受け付けません。どちらも prefix の解決に使う overlay index を示すため、RFC 9136 §3.2 は両方の同時指定を禁じており、受信側は withdraw として扱うためです。
  - Vinbero も ESI と GW IP address を両方持つ RT5 を受信すると、data plane と plugin には withdraw として渡します。同じ peer から同じ NLRI (ADD-PATH ではその path) で前に受けた経路を取り消し、経路ごとに warning を 1 行出力します。GoBGP の RIB にはその経路が残るため、best path に選ばれれば他 peer へは広報されます。
  - IPv4-mapped 表記の prefix (`::ffff:10.0.0.0/120` など) も VPNv6 と同様に拒否します。IPv6 prefix として広報されると、Vinbero 受信側でアドレスを IPv4 に戻した際に長さが合わず読めないためです。mask すると IPv4-mapped でなくなる prefix (`::ffff:10.0.0.1/0` は `::/0` になります) も mask 前の形で検査します。
  - IPv4-mapped prefix を鍵にした取り消しは、旧版が保存して起動時に広報しなかった記録を消すだけで BGP 経路には触れず、記録がなければ拒否します。旧版が保存した手動 RT5 のうち現在拒否されるものは、起動時に広報せず warning を出して state file に残します。

広報は VRF ごとに行います。auto-advertise は binding の VRF にある kernel table を参照し、その VRF の RD と export RT、および End.DT4/DT6 SID で経路を出します。2 つの VRF が同じ prefix を持っていても、RD が違えば別の経路として広報され、受信側では RT で別々の VRF に入ります。一方、2 つの VRF に同じ RD を付けると、同じ prefix の経路は BGP 上で 1 つに統合されるため、VRF ごとに別の RD を使ってください。

REPLACE-CSID locator では、exporter が service SID の prefix を登録してから経路を広告します。取り消すときは逆に、経路を取り消してから prefix を消します。

- 対象となる SID: VPNv4、VPNv6、EVPN RT5、対称 IRB の RT2 に載せる 2 つの SID、および RT2 と RT3 の End.DT2U・End.DT2M です。
- prefix 長と argument 長: prefix 長は `LBL + LNL + FL` です。[RFC 9800 §6.1](https://www.rfc-editor.org/rfc/rfc9800.html#section-6.1) の圧縮条件に従い、128 からこの和を引いた値を argument 長として広告します。NEXT-CSID と classic の service SID は従来どおり `/128` で登録し、argument 長は 0 です。

運用者が手動で経路を広告しても、service SID 自体は登録されません。広告の前に function までの prefix を明示して対応する End.DT エントリを登録してください。広告時と再広告時には function までの prefix と、container index が取り得る 4 通りまたは 8 通りの宛先を確認します。別 service に届く宛先があれば argument 長を 0 にします。再起動時には exporter も pin 済みの prefix を引き継ぐ前に同じ確認を行い、argument 0 の宛先が別エントリに一致するときは別の SID を割り当てます。詳細は [更新と旧版への切り戻し](persistence.md#auto-advertise-の-service-sid) を参照してください。

運用者が広告した経路は state file に保存され、起動時に再広告されます。vinberod は service SID を登録してから運用者の経路を復元します。`auto_esi_routes` が有効な segment の RT1 とその回線で学習した RT2 では、保存済みの運用者の経路を優先します。それ以外の経路で同じ NLRI の経路を exporter がすでに広告している場合、保存済みの経路は warning を出して未復元のまま残り、広告されません。VPN、unicast、BD の RT2/RT3、ES の RT4、VRF の RT5 がこの対象です。`bgp withdraw` (EVPN 経路なら `bgp withdraw-evpn-*`) で取り消すか、exporter がその key を手放した後に広告し直してください。

binding の `redistribute` は、指定した kernel の protocol の経路だけを広報します。

| キーワード | kernel の protocol |
|---|---|
| `connected` | kernel: VRF の port と VRF device の address に合わせて kernel が table に入れる経路 |
| `static` | static: operator か controller が `ip route add ... proto static` で入れた経路 |

これらの経路のうち、どれを広報するかは次の表のとおりです。同じ除き方を、main table の IPv6 prefix を出す underlay の広報 (`bgp.global.underlay_redistribute`) と、plugin の SID で出す VRF の広報にもします。

| 経路 | 広報するか | 理由 |
|---|---|---|
| address の subnet の経路 (`10.1.1.0/24`、`2001:db8:1::/64` など) と、address 自身の local の経路 (`10.1.1.1/32`、`2001:db8:1::1/128` など)。protocol は kernel | する | 上の `connected` の対象です |
| VRF device や loopback 用の dummy device に付けた IPv4 の /32 | する | local の経路しか持たないため、その経路で広報します |
| type が broadcast、anycast、multicast の経路: IPv4 の subnet の broadcast address、forwarding が有効な host で kernel が入れる IPv6 の subnet-router anycast address、`ff00::/8` | しない | subnet の経路に含まれるか、multicast であるためです |
| IPv6 の link-local の範囲 (`fe80::/10`) に収まる prefix。type と protocol によらず、kernel が port ごとに入れる `fe80::/64` と link-local address の local の経路も含みます | しない | 受信側の Vinbero はこれらの宛先のパケットを headend の表を引く前に自分の kernel へ渡します ([forwarding_model.md](forwarding_model.md) を参照) |
| multicast の範囲 (`224.0.0.0/4`、`ff00::/8`) に収まる prefix | しない | link-local と同じく headend の表を引かずに処理するためです |
| IPv4-mapped address の範囲 (`::ffff:0:0/96`) に収まる IPv6 の prefix | しない | kernel は IPv6 の長さを持つ IPv4 address として返すため、有効な prefix になりません |
| IPv4 の link-local unicast (`169.254.0.0/16`)。たとえば `169.254.169.254/32` への static 経路や直結の `169.254.10.0/30` | する | 通常の unicast と同じ扱いです。受信側では [local prefix](vrf.md#connected-prefix-と自分のアドレス) が、それを含む BGP の取り込み経路に優先します。prefix 長が同じ場合も同様です |
| static の blackhole の経路 | する | ほかで届く prefix やここで落とす prefix を operator が広報するためです |
| static の default 経路 (`0.0.0.0/0`、`::/0`) | する | PE が VPN のほかの PE に default を送れます。underlay の広報は `::/0` を出しません |
| Vinbero が VRF の table に足す `unreachable default` | しない | [vrf.md](vrf.md#kernel-device-facet) のとおり protocol が `boot` であるためです |
| protocol を指定せずに `ip route add` で追加した経路 | しない | 既定の protocol は `boot` です。手動追加経路を `static` で再配布するには `proto static` を指定します |

1 つの prefix に複数の経路があるときは、対象の経路が 1 つでも残っている間はその prefix を広報します。IPv6 の multipath 経路は、leg の protocol をそろえてください。kernel はこの経路を 1 つの protocol で列挙するため、leg ごとに protocol が異なると `redistribute` で指定した protocol の leg を見落とします。

binding の RT は family と方向ごとに管理します。`vinbero vrf-bgp update` はフラグで指定した family と方向だけを置き換え、残りは保存済みの値を維持します。一方、`vrf-bgp bind` は binding 全体を置き換えるため、一部だけを変更するときは `update` を使ってください。

- CLI フラグの扱い: `--import-rts` は vpnv4 と vpnv6 の import、`--export-rts` は同じ 2 つの family の export、`--rt FAMILY:RT[:DIRECTION]` は指定した family と方向 (省略時は両方向) を置き換えます。`--import-rts ""` のように空値を渡すとその方向の RT を削除します。`--rt` と `--import-rts` / `--export-rts` は併用できません。
- API での整合性チェック: `families` と食い違う `import_rts` / `export_rts` を持つ要求は、一覧側が黙って捨てられないよう拒否します。`VrfBgpList` で読んだ binding は両方を持ちますが、`families` だけを書き換えてそのまま `UpdateBinding` へ送れます。ただし、読んだままの一覧が受け付けられるのはサーバー上の値と一致する間だけです。`families` を変えた要求を再送するときは binding を読み直すか、`import_rts` / `export_rts` を空にしてください。また、`families` が空だと残した一覧が vpnv4 / vpnv6 の RT として展開されるため、family をすべて消すときは `import_rts` / `export_rts` も空にします。
- 並行更新の注意: `update` は保存済みの binding を読んで全体を再送信するため、その間に他操作が行った変更を上書きします。並行変更があり得る場合は `vrf-bgp rt add` / `rt remove` を使ってください。

広報中の VRF に対する `bind` や `update` の挙動は次のとおりです。

- 再有効化を伴う変更: RD、VRF ID、`default_locator` (plugin の `endpoint_behavior` を持たない VRF)、export RT、`redistribute` (空でない別の組への変更)、`max_prefixes`、`endpoint_behavior`、`evpn_rt5`、または VRF の device を変えると、新しい binding で VRF を有効にし直します。経路はいったん取り消してから再広報します。
- `default_locator` の再登録: `--force` で削除し、同じ名前で別の prefix や layout で登録し直した後に同じ内容で bind した場合も同様に再有効化します。既存の End.DT4/DT6/DT46 SID は新しい locator に属さないため削除し、現在の locator から割り当て直します。bind するまでは旧 locator の SID Structure と behavior のままです。同じ prefix と layout で登録し直した locator は install 済み SID を引き継ぐため、同じ bind でその SID を使い続けます。`redistribute` のない L3 VRF を bridge domain の symmetric IRB が MAC+IP RT2 のために使っている場合も、次の IRB 同期時に同じように割り当て直します。
- `redistribute` を外す変更: VRF の経路を取り消します。ただし、bridge domain の symmetric IRB がその VRF を L3 VRF として使っており、VRF ID、`default_locator` (省略可)、L3 export RT、VRF device が変わらず SID も同じ locator に属する間は、End.DT4/DT6 (`evpn_rt5.use_dt46` なら End.DT46 も) の SID を維持します。MAC+IP の RT2 はその SID を指し続け、`redistribute` を戻せば同じ SID で再広報します。それ以外では SID と保存済み記録を削除し、bind 後の IRB 同期で新しい SID を割り当てます。
- 事前検証とロールバック: 事前に検出できる不正な変更は、経路を取り消す前に拒否して現在の binding と SID のまま広報を継続します。該当する理由は、RD の欠落、`default_locator` の欠落や未登録 (plugin の `endpoint_behavior` を持たない場合)、`evpn_rt5` と plugin の `endpoint_behavior` の併用、`redistribute` の未知の語、VRF device の解決不能、予約済みまたは他 VRF 使用中の routing table、および後述の plugin codepoint 規則に反する RD です。実行して初めて判明する失敗 (SID の割り当て・書き込み失敗、table の読み取り失敗) は取り消し後に発生するため、直前の binding を保存済み SID で有効にし直します。

binding の `max_prefixes` は L3 VRF から自動広報するローカル prefix の数を制限します。
同じ prefix を L3VPN と EVPN RT5 の両方で広報しても 1 件です。
上限に収まる prefix は到着順で決まります。上限超過で出せなかった prefix は保持しておき、広報済み経路の取り消しで枠が空くと、prefix の小さい順に広報します。main table の IPv6 prefix を IPv6 unicast で出す underlay の広報でも、`bgp.global.underlay_max_prefixes` を同じ規則で扱います。

bridge domain の `max_prefixes` は、自動広報する RT2 経路の数を別に制限します。
MAC 単独の経路と MAC/IP の各経路を 1 件ずつ数えます。同じ MAC を単独、IPv4 付き、IPv6 付きで広報すると 3 枠を使います。

広報や取り消しに失敗した prefix は timer で再試行します。同じ経路を `vinbero bgp advertise-vpn` (underlay では `advertise-unicast`) や plugin など別の出し手が広報している間は、BGP 経路を 1 本しか持てないため広報を拒否されます。相手が取り消した後の再試行で広報します。拒否された事実は経路ごとに 1 回だけ warning を出し、以降の再試行では debug レベルで記録します。VPN 経路と EVPN RT5 経路は、同じ prefix でも別々に数えます。広報成功、table からの消失、または他理由の失敗が発生すると、次に拒否された際に再び warning を出します。他理由の失敗は毎回 error で記録します。

この再試行仕様は VPN、EVPN RT5、underlay 経路すべてに共通です。間隔は 200 ms から始まり、失敗が続くたびに倍増して最大 10 秒まで延ばし、残りがなくなると 200 ms に戻します。table から消えた prefix は再試行で広報しません。unbind や再 bind 時に取り消せなかった経路も、成功するまで再試行します。

binding の `endpoint_behavior` は、auto-advertise が経路に付ける service SID の出所を決めます。既定の 0 は上記のとおり `default_locator` から割り当てた End.DT4 / End.DT6 の SID です。`0x8000` から `0xFFFE` は control plane plugin が claim する behavior codepoint であり、その VRF の経路を plugin の SID で広報します。詳細は [cplane-plugin.md](cplane-plugin.md#vrf-の-auto-advertise-を-plugin-の-sid-で出す) を参照してください。範囲外の値や小数は、config 読み込み、`vinbero vrf-bgp bind`、state file 復元のすべてで拒否します。config には 10 進または `0x` 付きの整数で記述します。

- exporter は End.DT4 / End.DT6 の SID を割り当てません。`default_locator` は不要で、記述があっても無視します。`rd` は必須です。
- `rd` は auto-advertise を有効にした他 VRF と重複させられません。同じ RD の VRF があると後から有効にする側を拒否します。`vinbero vrf-bgp bind` はその VRF のエラーを返し、config の binding は起動を止めます。同じ prefix の経路が 1 つの key で別々の SID を指すことになり、一方の VRF が SID を失ったときの取り消しで他方の経路も消えるためです。plugin の codepoint を使わない binding 同士は同じ RD でも有効にできますが、上記のとおり経路は BGP 上で 1 つになります。
- 使用する service SID は、対象 codepoint を claim している plugin が `decap_vrf` にその VRF を指定し、`argument_len` が 0 の local SID として確保して data plane に登録済みのものです。SID の dispatch 先 endpoint slot に plugin の XDP program が入っていることも条件です。Prefix-SID の endpoint behavior は binding の codepoint、SID structure は plugin の SID が属する locator の構成を使います。VPNv4 と VPNv6 のどちらも同じ SID で広報します。export RT を持つ family だけを出すため、plugin の data plane が decap する family にのみ export RT を設定してください。
- 該当する SID がない間は、その VRF の経路を 1 本も広報しません。codepoint を claim する plugin がない場合、plugin が VRF 向け SID を未確保の場合、再起動後に plugin が再宣言していない場合、または該当 SID が 2 つ以上ある場合がこれに当たります。広報済みの経路はすべて取り消し、built-in の SID には切り替えません。その間も VRF の kernel table は監視し続け、SID が利用可能になった時点で table の経路をまとめて広報します。auto-advertise 有効化時に SID がなければ info、広報中に SID を失えば warning を 1 行出力します。
- SID が別の値に変わると、広報済みの経路を新しい SID で出し直します。plugin が SID を手放すとき (宣言からの除外、plugin 解除、scope を狭める upgrade) や endpoint slot の XDP program を外すときは、dispatch や program を撤去する前に経路を取り消します。取り消しに失敗すると撤去を中止してエラーを返し、SID と program を残します。claim を手放す upgrade も同様に中止し、既存の plugin を継続します。
  - plugin の解除や scope を狭めて SID を減らす upgrade で取り消しに失敗すると操作はエラーとなり、他の後片付け失敗と同様に plugin は停止状態のまま残ります。停止した plugin の SID では広報しないため経路は再試行で取り消され、同じ操作を再実行すると完了します。
  - endpoint slot の program を別 program へ置き換える場合は slot が空にならないため経路を取り消しません。
  - map の直接書き換えなど、vinberod の SID 管理を通らずに dispatch が消えた場合は事前取り消しや撤去の中止はできません。次の見直し契機で dispatch の不在を検出して経路を取り消し (失敗すれば再試行)、それまで経路が残ります。
- 見直し契機は、plugin の SID の data plane 登録完了、SID の dispatch 喪失直前、endpoint slot への XDP program 登録と削除直前、codepoint claim の変化 (plugin の登録・解除・upgrade)、および kernel 経路 event の受信です。binding と plugin の準備順は問いません。
- 広報や取り消しに失敗した VRF、SID 確認時の map 読み出しに失敗した VRF (この場合は取り消します)、および auto-advertise 無効化で取り消せなかった経路は timer で再試行します。間隔は 200 ms から倍増して最大 10 秒とし、残りがなくなると 200 ms に戻します。未撤去の経路が残る間は、上記のとおりその VRF の SID 撤去も中止します。
- `redistribute`、export RT、取り消しの識別 (family・prefix・RD)、`max_prefixes` の扱いは built-in の SID と同じです。SID が利用可能になりまとめて広報するときは、prefix の小さい順に上限まで広報します。
- `endpoint_behavior` を変更した binding は、auto-advertise を一度無効にしてから再有効化します。広報済みの経路は取り消され、新しい behavior の SID で広報し直します。

受信側では、この codepoint を持つ経路は claim している plugin に配られ、built-in の applier は install しません。詳細は [cplane-plugin.md](cplane-plugin.md#behavior-の-claim) を参照してください。

### auto-advertise で kernel table に追従する

auto-advertise は経路の event を購読してから、監視対象の kernel の経路表を読みます。
経路の追加は event が届き次第、`max_prefixes` と後述の carrier の条件に従って処理します。
一覧の読み込み中に届いた event は、読み終えてから処理します。

| 変化 | Vinbero が確認する範囲 |
|---|---|
| 経路が削除されたか、広報対象外の経路に置き換わった | 待ち行列の event を処理してから、その table で該当するアドレス family の経路を一覧で読みます。撤回を検討するのは該当する prefix だけです。同じ prefix に広報対象の経路がほかに残っていれば広報を続けます。 |
| device が down になった、削除された、または carrier を失った | その link を通る prefix を広報している table を読み直します。kernel が経路の event を送らずに経路を消すことがあるためです。 |
| IPv4 アドレスか nexthop object が削除された、または link、アドレス、nexthop のいずれかの購読を再開した | 監視中の table のうち、prefix を広報しているものをすべて読み直します。 |
| event を取りこぼした | 毎分、タイマーが監視対象の全 table について経路の消失と広報漏れの確認を要求します。 |

上の確認を伴う link、アドレス、nexthop の event では、1〜2 秒後にも再確認を要求します。
IPv4 の削除通知は経路が消える前に届くことがあるため、削除対象の prefix がまだ見えるときも再確認を予約します。

event とタイマーが要求した確認は、まとめて行うことがあります。
通常は全 table を通じて、前回の確認にかかった時間の 4 倍 (最大 10 秒) 待ってから次の確認を始めます。
再購読、一覧の読み込みの再試行、新しい binding の同期に進む前には、待たずに保留中の確認を済ませます。
待ち時間は、前回の確認が経路表を読み終えてから数えます。そのため大きな table では、撤回が上の数字より遅れることがあります。

見つからない prefix があれば、IPv4 と IPv6 の両方を読み直します。
2 回とも見つからなかった prefix だけを撤回します。
読み込みに失敗した table からは何も撤回せず、[間隔を空けて再試行](vrf.md#encap-の-next-hop-の-neighbour)します。
netlink の strict filtering が使えないと、1 つの table の確認でも全 table を読むことがあります。

経路の購読が切れたら再購読し、監視対象の全 table を読み直します。
経路の event を decode できないときは、全件の再通知と、時間を置いた撤回の確認を要求します。
ほかのプロセスが経路の group に送った message はどの table も変えないので、それでは読み直しません。
実行中に `redistribute` を指定した binding を追加すると、その table の読み込みがバックグラウンドで始まります。
広報条件が変わらない再 bind では、進行中の読み込み結果をそのまま使います。

carrier が落ちたときは、転送できる next hop がなくても kernel に経路が残ることがあります。
Vinbero は link の event を追い、起動時と再購読時には全 link を読みます。
up の port は、IPv4 では `IFF_RUNNING` か `IFF_LOWER_UP`、IPv6 では `IFF_RUNNING` があれば転送できます。
どの next hop もその経路のアドレス family を転送できないときは、その経路の新規広報を控えます。
すでに広報している prefix は少なくとも 1 秒間維持します。
その後の確認で広報対象の経路が残っていなければ、prefix を撤回します。
転送が再開すると、該当する table を読み直し、その間に追加された経路も含めて広報します。
device が down になって kernel が削除した static 経路は、追加し直す必要があります。

次の経路は carrier の確認対象から除きます。

- local 経路と scope が host の経路
- next hop の device がない経路
- bridge を通る経路 (ローカル port がすべて転送不能でも IRB でリモート host に届くため)

underlay の IPv6 経路や plugin の SID で広報する経路にも同じ条件を適用します。

### VPNv4 の経路と Extended Next Hop Encoding

auto-advertise の VPNv4 経路は、IPv6 アドレスである `bgp.global.next_hop` を next hop にします。API で広報する経路は指定した next hop をそのまま使います。`::` と `0.0.0.0` を指定すると GoBGP が session の local address に置き換え、IPv6 session では IPv6 アドレスになります。

RFC 8950 Section 4 では、VPNv4 を含む IPv4 family の経路を IPv6 next hop で送る条件が定められています。OPEN の Extended Next Hop Encoding capability (capability code 5) にその family と next hop AFI IPv6 の組を含めた peer にだけ送信できます。GoBGP はこの組を広告しなかった peer には該当経路を送りません。その結果、session は Established になり VPNv6 経路も届きますが、IPv6 next hop を持つ VPNv4 経路だけは peer に届きません。

peer 側でこの capability を送るよう設定してください。

- Vinbero と GoBGP: 設定した IPv4 family (`ipv4_unicast` と `vpnv4`) ごとにこの組を必ず送信します。
- FRR: interface を指定した unnumbered neighbor と、`neighbor <peer> capability extended-nexthop` を設定した neighbor に対してのみ、IPv6 session 上で IPv4 unicast、IPv4 labeled unicast、VPNv4 の組を送ります。global アドレス指定の IPv6 neighbor には既定で送らず、IPv4 session では設定にかかわらず送りません。IPv6 next hop の VPNv4 経路を FRR へ送るには、IPv6 で session を張ってください。

session が Established になると、vinberod は交換対象のうち peer がこの組を送らなかった family を 1 行の warning にまとめます。

- ログ形式: `BGP peer did not advertise the Extended Next Hop Encoding capability (RFC 8950) for these families` で始まり、`peer` に相手アドレス (unnumbered では interface 名とアドレス)、`families` に family 名を出力します。session が Established になるたびに 1 回だけ出力し、経路ごとには出しません。
- 判定対象: 全 session の VPNv4 (IPv4 session で全 VPNv4 経路が IPv4 next hop を持ち送信されている場合も含みます) と、IPv6 session の IPv4 unicast です。GoBGP が eBGP 送信経路や next hop 未指定経路に session の IPv4 アドレスを入れるため、IPv4 session の IPv4 unicast は対象外です。ただし、global な IPv6 next hop で受けた経路を iBGP の IPv4 session へそのまま渡す場合や、export policy で IPv6 next hop を付けた場合は、送信されないにもかかわらず warning は出ません。
- カウント: 送らなかった経路は `vinbero --json bgp peer get --neighbor <peer>` の `family_counts` 内にある `advertised` に数えません。

## IPv4 と IPv6 unicast の経路

`vinberod` は受信した `ipv4_unicast` と `ipv6_unicast` の経路を kernel の main table に書きます。
どちらも path の選択、next hop の再帰的な解決、再試行、掃除の規則は同じです。
plugin による claim と自 node からの unicast 経路の広報は IPv6 に限ります。data plane は encap の外側の IPv6 next hop を kernel の FIB で引きます。

書く経路には protocol `bgp` と metric 986 を付けます。`ip -6 route show proto bgp metric 986` で一覧できます。main table の metric 986 は vinberod 専用で、これで自分の経路を見分けます。FRR のような別の BGP daemon も protocol `bgp` を使うため、protocol だけでは見分けられません。kernel は同じ prefix でも metric ごとに別々の経路を保持します。そのため別の daemon や operator が metric 986 以外で入れた経路は、vinberod が書き換えても消しても残ります。

- 同じ prefix に経路が複数あるとき、kernel は metric の小さいものを使います。metric を指定せずに入れた IPv6 の経路は 1024 なので、BGP の経路が優先します。BGP の経路を withdraw すると、残っている経路に戻ります。metric が 986 より小さい経路があれば、そちらが優先します。
- main table の metric 986 を、ほかのプログラムの経路に使わないでください。IPv4 でも IPv6 でも、protocol が `bgp` でなくても同じです。vinberod は、protocol `bgp` の経路を自分の経路と見なして消します。それ以外の protocol の経路も、同じ prefix の経路を書くときに置き換えることがあります。
- `graceful_restart` を使わないときは、停止で自分の経路を消します。
  HMAC 付きの seg6 encapsulation など netlink library が decode できない他プログラムの経路があっても、main table の一覧は取得できます。
  ほかのプログラムが table を変更している間は経路を取りこぼすことがあるため、未削除の自経路が残らなくなるまで一覧を取り直します。
  一覧の取得は最大 5 回で、kernel が中断の印を付けた dump はやり直すため、1 回の取得につき最大 5 回、合計で最大 25 回 dump します。
  この実行で記録した経路 (書いた経路と、書き直し待ちや撤去待ちの経路) は、どの一覧にも載っていなくても削除を試みます。
  削除を試みるのは各 prefix につき 1 回で、最後の一覧の取得に失敗したときは warning を log に出します。
  一覧からの取りこぼしや crash、撤去の失敗で残った経路は、次に BGP を有効にして起動したときに、経路を受け取る前に削除を試みます。
  `graceful_restart` での扱いは [persistence.md](persistence.md#graceful-restart) にあります。
- metric 986 を付ける前の版が書いた IPv6 の経路は、metric が 1024 です。別のプログラムの経路と見分けられないので、この版は消しません。残っていると、同じ prefix の BGP の経路を withdraw した後に使われます。前の版は、crash したとき、停止で撤去しきれなかったとき、`graceful_restart` を使っていたときに経路を残します。撤去しきれなかったことが log に出ない場合もあるので、前の版から更新したときは必ず `ip -6 route show proto bgp metric 1024` で確かめ、前の版が書いた経路を手で消してください。
- `ipv4_unicast` または `ipv6_unicast` を受信する vinberod と同じ netns で、BGP を有効にした別の vinberod を動かす構成には対応しません。どちらの vinberod の経路かは見分けられず、一方の起動や停止で他方の経路が消えるためです。別の vinberod が `ipv4_unicast` または `ipv6_unicast` を受信しなくても同じです。

## color で通す経路の意図を付ける

color extended community (RFC 9012) は、経路に特定の path を通す意図を示す 32 bit のタグです。VPN 経路に color が付いていると、その宛先トラフィックを bare な service SID へ直行させる代わりに、指定した path 上へ乗せる意図を表します。

color はどの path グループを使うかという意図であり、path の中身そのものは SR Policy が保持します。color が 0 の経路は steering されず、service SID へ直行します。color extended community を複数持つ経路では、最大の color だけで steering を試みます。その color と経路の next hop に一致する SR Policy がない場合、より小さい color に policy があっても service SID へ直行します。なお RFC 9256 Section 8.4.1 では、有効な policy を持つ color のうち最大のものを選ぶ仕様です。

## SR Policy

### モデル

SR Policy は path の定義であり、`{color, endpoint}` で識別します (RFC 9256)。endpoint は steering の到達点で、L3VPN では egress PE に当たります。color と endpoint の組が、color 付き経路と SR Policy を結ぶ鍵になります。

1 つの SR Policy は複数の candidate path を束ね、active を 1 つ選びます。candidate path は次の要素を持ちます。

- preference: 大きいほど優先されます。未指定の場合は 100 です。
- origin: preference が同じ場合、`LOCAL`、`BGP`、`PCEP`、`PLUGIN` の順に優先されます。
- segment list: 通すべき transport segment (SRv6 SID) の並びです。

BGP で運ぶ candidate は RFC 9830 (SAFI 73) に従い、NLRI `{distinguisher, color, endpoint}` と Tunnel Encapsulation 属性で表します。distinguisher は同じ `{color, endpoint}` に対する複数の出し手を区別します。

BGP で受けた candidate は複数の Segment List を持てます。Segment List の検証と採用規則は次のとおりです。

- 有効な list の条件: すべての segment が Type B (SRv6 SID) であり、各 SID が global scope の IPv6 unicast アドレスである list だけを使います。IPv4 の SID、`::`、loopback、link-local、multicast、IPv4-mapped は不可です。weight が 0 の list や segment を含まない list も invalid です。
- 非対応 segment を含む list の扱い: Type B 以外の segment を 1 つでも含む list は、list ごと invalid にします (RFC 9256 §5.1)。残りの segment だけへ縮めて使うと、たとえば `<P1, adjacency, PE>` が `<P1, PE>` となり送り手の意図する経路を外れるためです。Type A および Type C〜H は SR-MPLS 用であり、node や adjacency に SR-MPLS SID が付く場合があります。Type I〜K は RFC 9831 の IPv6 node / adjacency 用 segment であり、SRv6 SID が付く場合もありますが、SID がなければ topology database が必要になります。
- GoBGP と Vinbero での保持: GoBGP は各 segment の長さを検査し、Type C〜K や未割り当て type の segment がある場合は list 全体をバイト列として保持します。Vinbero はその list (Type I〜K に SRv6 SID が付いている場合を含みます) を使いません。他の有効な list や preference はそのまま利用でき、BGP session も維持されます。有効な list が 1 つも残らない candidate は選ばれず、次点の preference の candidate が選ばれます。
- 確認とログ: `SrPolicyList` は各 candidate の元経路について、使わない list を理由付きで `invalid_segment_lists` に返します。`vinbero sr-policy list` では `INVALID_LISTS` 列に表示します。vinberod はこの headend 宛ての受信経路に無効 list が含まれる場合、初回受信時と内容変化時にログを出力します。graceful restart なしで peer が落ちた後など、withdraw 後に再広告されたときも出力します。segment の V-flag (SID 検証要求) には従わず、Type B のみの list は従来どおり使います。

### active の選び方

同一の `{color, endpoint}` では、preference を比べる前に、`LLGR_STALE` が付いた BGP candidate よりも fresh な candidate を優先します (RFC 9494 §4.4)。どちらも fresh またはどちらも stale なら、RFC 9256 §2.9 に従い次の優先順で active を 1 つ選びます。

1. preference の高い順
2. origin の強い順
3. originator の小さい順
4. distinguisher の大きい順

segment list が空または長すぎて転送に乗せられない candidate と、別 headend 宛ての candidate は選びません。詳細は [宛先の headend](#宛先の-headend-route-target-と-no_advertise) を参照してください。
candidate ごとに最大 16 本の list を install し、各 list には圧縮後の 128 bit の transport entry が 1～9 個入ります。
plugin の candidate で使える list は、C-SID metadata を持たない SID 1～9 個からなります。

originator は candidate を出した node であり、AS 番号とアドレスの組を AS 番号、アドレスの順に比較します。BGP で学習した candidate の AS 番号は AS_PATH の最後の AS です。最後が AS_SET ならその最小 AS、confederation の segment を除いて AS がなければ peer の AS を使います。アドレスは RFC 9830 §2.1 に従い、次の順で最初に見つかったものを使います。

1. IPv4 アドレス形式の Route Origin community (複数ある場合は最小のアドレス)
2. ORIGINATOR_ID
3. peer の Router ID

operator、BGP、[plugin](cplane-plugin.md) の candidate は node 全体で同じ table を使います。plugin は `{color, endpoint}` ごとに 1 つの candidate を宣言できます。host は plugin ごとに distinguisher を割り当てて再起動後も引き継ぎます。plugin 同士で preference が同じ場合は distinguisher が大きい方を選びます。active な candidate を撤去すると、applier は残った候補から次の経路を選びます。plugin の変更に失敗すると host が再試行し、`self` に通知します。plugin が宣言した candidate は BGP で広告しません。

複数の peer (冗長な route reflector など) が同じ NLRI を広告しても、candidate は 1 つです。経路は peer ごと、ADD-PATH 有効時は path ごとに保持します。その中から 1 本を選び、candidate の preference と segment list として使います。

- 選ぶ順は、この headend 宛てで転送に乗せられる segment list を持つ経路を最優先とし、次に `LLGR_STALE` のない path を優先します。同順位なら originator の小さい順、peer アドレスの小さい順、同じ peer なら ADD-PATH の path id の小さい順です。到着順には依存せず、LOCAL_PREF、AS_PATH の長さ、MED は見ません。
- 使用中の経路が withdraw されるか、peer との session 切断で取り除かれると、残りの経路へ切り替えます。candidate が消えるのは最後の経路がなくなったときだけです。

### 宛先の headend (route target と NO_ADVERTISE)

SR Policy の広報は、どの headend に宛てたものかを示します (RFC 9830 §4.1)。Vinbero は次の 2 つの形のどちらかで広報します。

- route target を指定したとき: `vinbero bgp advertise-sr-policy` と `vinbero sr-policy create` / `update` の `--route-target`、または `BgpSrPolicy` と `SrPolicyDef` の `route_targets` で指定します。値ごとに宛先 headend の BGP Identifier を、IPv4 アドレス形式の Route Target extended community (Local Administrator は 0) として付けます。route reflector はこの policy を宛先の headend まで運びます。headend ごとにオプションを繰り返して指定してください。
  1 つの policy に指定できる宛先 headend の route target は 128 個までです。
- route target がないとき: `NO_ADVERTISE` community を付けます。Vinbero が直接送る peer 宛ての広報となり、受け取った側は他へ渡さないため route reflector を通りません。

RFC 9830 §4.2.1 に従う受信側は、どちらも持たない SR Policy を malformed として扱います。以前のリリースはどちらも付けずに広報していたため、route reflector 経由で配る構成では宛先 headend を route target で明示する必要があります。upgrade 後は以前のリリースが保存した policy も `NO_ADVERTISE` 付きで再広報されるため、route reflector は他へ転送しません。local policy (`SrPolicyDef`) の route target は広報時の指定であり `advertise` が必要です。ただし自 node 自身は、route target の有無にかかわらず local candidate を使用します。
route target を指定する local policy には `--segments` を使います。重み付きの list（`--list`、`SrPolicyDef.lists`）は自 node の転送専用で、`--advertise` も `--route-target` も指定できません。

受信した candidate path が Route Target を持つ場合、宛先は IPv4 アドレス形式の Route Target が指す headend です。他形式の Route Target はどの headend も指しません。Route Target を持ち、そのいずれも自 node の BGP Identifier (`bgp.global.router_id`) と一致しない candidate は別 headend 宛てとみなします。その candidate は保持し、`SrPolicyList` (`vinbero --json sr-policy list`) で `route_targets` と `not_for_this_headend` を返します。ただし RFC 9830 §4.2.2 に従い active にはせず、`vinbero sr-policy list` の表でも非 active として表示します。なお、route target も `NO_ADVERTISE` もない candidate は RFC 9830 では malformed ですが、以前のリリースを送る送信側との互換性のため利用します。

## color 紐付け (auto-steering) のメンタルモデル

[srpce plugin](../../../sdk/examples/cplane-srpce/README.ja.md) は `ls` (SAFI 71) で受け取った topology から最短経路を求めます。
起点を 16 進数で渡すと、最短経路木を log に出すだけです。
JSON で intent を渡して `sr_policy` を許可すると、指定した administrative group の link を除き、IGP または TE の metric で経路を求めます。求めた経路に基づき、color と endpoint の組ごとに候補を 1 つ宣言します。
その経路を指定できる segment list がなければ候補を宣言から外します。
ほかに有効な候補がなければ、パケットは service SID に直接向かいます。

### 経路と SR Policy を結ぶ

受信経路に 0 以外の color と IPv6 の next hop があれば、`{color, endpoint}` をキーにして SR Policy を特定します。SR Policy の endpoint は経路の next hop と一致していなければなりません。color が 0 の場合や、next hop が不正か IPv6 でない場合でも、path はそのまま service SID へ直接転送できます。

### policy_id という間接参照

経路と SR Policy を直結させず、間に `policy_id` という不透明な番号を置きます。`{color, endpoint}` ごとに `policy_id` を 1 つ割り当て、それを経路側 (encap エントリ) に書き込みます。transport segment の並びは `policy_id` を鍵にした eBPF の hash (`sr_policy_map`) に格納します。`{color, endpoint}` と `policy_id` の対応や candidate の集合は、in-process の SR Policy table (`{color, endpoint}` を鍵にした in-memory の map) で管理します。

hash の `sr_policy_map` には、入力順で最初に採用した list が入ります。list が複数あるときは、未使用の 10 番目の slot の先頭 1 byte に印を付けます。
[weight による選択](ecmp.md#sr-policy-の-weighted-segment-list) に使う list は、印を付ける前にすべて `sr_policy_lists_map` にまとめて書き込みます。
この LPM trie の key はすべて /32 です。パケットごとに同じ node から weight と SID と詰め方の情報を読み取ります。
この trie に入る policy は `settings.entries.sr_policy.capacity` 件までです（既定は 1,024 件）。loader は差し替え用にもう 1 枠確保します。
trie が書き込みを拒むと、先頭の list を印なしで登録し、残りを後で再試行します。
1 本に戻すときや撤去するときは、hash の entry を更新または削除してから trie の entry を削除します。経路側の policy ID は変わりません。
pin を有効にすると、両方の map を pin します。旧版で pin した hash は空の trie と組み合わせてそのまま使えます。旧版は印を読み飛ばします。
旧版の vinberod は `lists` を含む `state.json` を読み込めません。旧版に戻す前に、運用者が `lists` で設定した policy を list が 1 本の形式に直してください。

```mermaid
flowchart TD
    K["color 100 · PE2"] -->|ID| N["policy_id N"]
    N -->|VPN| H["S · policy_id N"]
    N -->|SR Policy| T["N → T1, T2"]
```

経路と SR Policy の到着順は問いません。経路が先なら policy_id を予約し、その時点ではテーブルが空なので転送は service SID へ fallback します。後から SR Policy が来れば同じ policy_id に transport が入り、経路を書き換えずに steering が始まります。逆順でも同じ番号に収束します。

`policy_id` は、それを指す経路の数で参照を数えます。経路も candidate もなくなった `{color, endpoint}` は table から外し、空いた番号は free list (slice) に戻して再利用します。

applier は書き込みや撤去が途中で止まると、再広告を待たずに再試行します。
hash の書き込みに失敗すると、以前の entry で転送を続けます。entry がなければ service SID に直行します。
以前の entry に印があり、trie の更新が済んでいれば、hash の更新に失敗しても新しい list で転送します。
印や hash の entry を消した後で trie の削除に失敗しても、残った entry は転送に使いません。次の更新や撤去、再起動後の掃除で削除します。
`SrPolicyCreate` は書き込み待ちの local policy も受け付けます。転送に使っている list は `vinbero sr-policy list` で確認できます。
graceful restart では、掃除が済むまで active と表示する candidate がなくても、前回の entry で転送を続ける場合があります。

### 転送時の合成

転送時に policy_id で transport を引き、その末尾に経路の service SID をつなげます (RFC 9252 §8)。
最後の [C-SID container](usid.md) に service SID が収まる場合は、両者を 1 つの entry に詰めます。
pin した map に畳み込みの情報がない経路や policy が残っていれば、従来どおり別々の entry を使います。
旧版に戻すと、旧版は追加の情報を読み飛ばします。

service SID を畳み込む余地のある policy には、未使用の 10 番目の slot の先頭から 4〜11 byte 目 (0 起点) に通し番号を記録します。
hash の転送列を使い、畳み込める候補に限り、XDP はコピーの前後に計 2 回、同じ policy を引いて通し番号を確かめます。
classic End の SID も NEXT の container と同じ位置が 0 になりうるので、詰め方の情報と転送列が同じ書き込みのものかを確かめるためです。
通し番号がないか途中で変わった場合や、コピーした block や空き領域が条件を満たさない場合は、転送列の後ろに service SID を独立した entry として追加します。
policy 自体が見つからない場合は、従来どおり service SID に直接送ります。

更新後も `vinbero sr-policy list` には元の SID が並びます。
パケット上では [C-SID の詰め方](usid.md) が変わり、転送列の 1 entry に入る SID が増える場合があります。
各転送列は最後の container の空き位置と一緒に書き込みます。
経路の書き直しはありません。
予約済みの 3 byte は古い版では読み飛ばし、書くときは 0 を入れます。
死活監視への影響は [ECMP](ecmp.md) を参照してください。

たとえば transport SID が `T1, T2`、service SID が `S` なら、パケットは `T1 → T2 → S` の順に転送されます。送出時の外側宛先は T1 で、終端の S が decap して VRF に渡します。対応する policy がない場合や、合成後のリストが長すぎる場合は、headend から S へ直接送ります。

## EVPN (L2VPN) over SRv6

### 概要

EVPN (RFC 7432) は、複数拠点の L2 セグメントを 1 つの broadcast domain として束ねる L2VPN です。Vinbero は EVPN を SRv6 で運び (RFC 9252 §6)、顧客の MAC を BGP で配って拠点間のフレームを SRv6 でブリッジします。コントローラも別の signaling もなく、PE 同士が iBGP で MAC と flood 宛先と Ethernet Segment を交換します。

L3VPN と同じく RD で経路を一意にし、RT で取り込み先を決めます。
L2 の転送には bridge domain (BD) に取り込む経路を、[IRB によるルーティング](#rt5-と-irb-で-subnet-間をルーティングする) には L3 VRF に取り込む経路を使います。
AFI/SAFI は L2VPN-EVPN (25/70) です。
service SID は Prefix-SID の L2 または L3 Service TLV に載せ、受信時に transposition を戻します。

auto-advertise を有効にする bridge domain には、RFC 7432 §7.9 に従い MAC-VRF ごとに別の RD を設定します。RT3 の鍵は RD と Ethernet Tag 0 だけです。2 つの bridge domain に同じ RD を付けると、後から有効にした側の RT3 が先の RT3 を置き換えます。その結果、remote PE が先の bridge domain へ BUM を送らなくなります。

片方を無効化するか別 RD に移すと、その RT3 の取り消しでもう一方の RT3 も消えるため、vinberod はもう一方の RT3 を広告し直します。同一 MAC の RT2 も 1 つの鍵になり、こちらは広告し直しません。vinberod はこの bind を拒否せず両方を有効にしたまま、RD が重なる bridge domain を warning (`EVPN bridge domains share an RD`) で出力します。

### route type と service SID

EVPN は経路の種類 (route type) で役割が分かれます。Vinbero が扱うのは次の 5 つです。

- RT1 (Ethernet A-D): multi-homed segment についての集合的な主張を配布します。per-ES 形式 (`Ethernet Tag = MAX-ET`) は mass withdraw の signal と Single-Active bit を、per-EVI 形式は aliasing の着地先になる End.DT2U SID を運びます。詳細は [ecmp.md](./ecmp.md) の EVPN RT1 の節を参照してください。all-active の segment で `--auto-esi-routes` を指定するか、`vinbero bgp advertise-evpn-ad` で両方を広告します。`vinbero bgp advertise-evpn-ad` は 1 回に RT1 を 1 本広報します。両方を出すには、per-ES 用に `--per-es` を付けて 1 回、per-EVI 用に `--per-es` を外して `--sid` を指定し、もう 1 回実行します。
- RT2 (MAC/IP advertisement): 1 つの顧客 MAC の所在を配布します。End.DT2U service SID に紐付け、その MAC 宛ての unicast フレームを SID へ encap します。
- RT3 (Inclusive Multicast): BUM (broadcast / unknown-unicast / multicast) の flood 宛先を配布します。End.DT2M SID に紐付け、PMSI 属性で Ingress Replication を示します。10.7 より前の FRR は Ingress Replication で 4 byte の tunnel identifier しか受け付けないため、Vinbero は IPv4 の BGP router ID を入れます。NLRI の originating router address は IPv6 のままです。RFC 7432 §11.2 は到達可能な PE アドレスを求めていますが、IPv6 のみの網で router ID への経路がなくても、Vinbero は転送先に End.DT2M SID を使い、FRR master は RT3 NLRI から remote VTEP アドレスを得るため flooding に影響しません。
- RT4 (Ethernet Segment): multi-homing で、1 つの顧客が複数 PE に接続していることを配布します。service SID は載せず、ES-Import RT で同じ segment に接続する PE 同士を結びます。
- RT5 (IP Prefix): VRF の prefix を L3 経路として広報します。再配布対象の prefix を RT5 で自動広報するには、binding の `evpn_rt5.enabled` を有効にし、EVPN の export RT を 1 つ以上設定します。自動広報ではアドレス family に応じて End.DT4 または End.DT6 の SID を載せ、`evpn_rt5.use_dt46` が有効で End.DT46 の SID が install 済みならそちらを使います。router MAC は `evpn_rt5.router_mac` を設定したときだけ載せます。`vinbero bgp advertise-evpn-prefix` の手動広報では、`--sid` の代わりに `--gw-ip` で非ゼロの gateway IP を指定でき、router MAC は省略可能です。gateway IP が非ゼロなら受信側は RT5 の SID を無視します。gateway の解決には、RT5 を取り込む VRF ごとに、その IP と有効な L3 service SID を持つ RT2 を取り込む必要があります。
  gateway の解決には EVPN import RT または既定の許可規則だけを使います。symmetric IRB で `vpnv4` や `vpnv6` の import RT も使えるのは host route の場合だけです。詳細は [受信した L3 経路のインストール](#受信した-l3-経路のインストール-rt5--rt2-の-host-route) を参照してください。

受信側は RT2 の SID から広報元 PE の outer source を導き、remote MAC 学習 (`bd_peer_reverse_map`) の鍵にします。outer source は SID を locator 長で切ったアドレスです。locator 長は SID Structure Sub-Sub-TLV の locator block と locator node の合計長を使い、未設定時は `/48` とします。そのため Vinbero は RT2 だけでなく、SID を運ぶ RT1 (per-EVI) と RT3 にも同じ SID Structure を付けて広報します。

- SID Structure の取得元: auto-advertise では binding の `default_locator` から、RPC 広報 (`vinbero bgp`) では SID を払い出した locator (記録がなければ SID を含む最長一致の登録済み locator) から block、node、function 長を取得します。End.DT2U と End.DT2M の argument 長は classic と NEXT-C-SID では 0 です。REPLACE-C-SID では対応する function prefix の entry が container index の衝突なしに install されていれば `128 − (LBL + LNL + FL)` です。
- outer source 不一致の警告: Vinbero が実際に送出する outer source は `bgp.global.source_locator` の prefix です。これが `default_locator` の locator 部分と異なると受信側が導く送信元と一致しなくなるため、bridge domain を有効化する際に warning を出します。

### RT5 と IRB で subnet 間をルーティングする

IRB (Integrated Routing and Bridging) では、bridge domain の host が最寄りの PE を gateway にして別 subnet と通信します。RT5 で subnet を広報すると、対向 PE は host の MAC を学習する前からその subnet への経路を持てます。

#### 2 台の PE で subnet を 1 つずつ収容する

[EVPN の設定例](getting_started.md#bgp-による-l3vpn--evpn-のセットアップ例) に従い、underlay、EVPN session、bridge、L2 headend 回線を用意します。
PE 1 は `evi-100` を使い、下の `bind` で binding を置き換えます。
PE 2 は `evi-100` の代わりに `evi-200` (bridge `br200`) を作り、`bridge-attach` と `hl2 create` に `--bd-id 200` を指定します。
`--src-addr` は PE 2 の IPv6 address にし、`bind` は下の例を使います。

各 PE の `bgp.global` で `source_locator` は自 PE の classic locator `LOC1`、`next_hop` は対向から届く自 PE の IPv6 address にします。
`auto_advertise` と `evpn_auto_advertise` を有効にします。
両 PE の L3 VRF `blue` で EVPN route target (RT) `65000:500` を共用します。
RT は BD ごとに、RD は binding ごとに変えます。

PE 1 側の host `10.1.0.10/24` の gateway を `10.1.0.1` にします。

```bash
vinbero vrf create --name blue --table-id 500 --enable-l3mdev-rule
vinbero vrf-bgp bind --vrf blue --rd 65000:501 --default-locator LOC1 \
  --rt evpn:65000:500:both --redistribute connected --evpn-rt5
vinbero vrf-bgp bind --vrf evi-100 --rd 65000:101 --default-locator LOC1 \
  --rt evpn:65000:100:both
vinbero vrf irb-attach --vrf evi-100 --l3-vrf blue \
  --anycast-mac 02:00:00:00:01:01 --anycast-ipv4 10.1.0.1/24
```

PE 2 側の host `10.2.0.20/24` の gateway を `10.2.0.1` にします。

```bash
vinbero vrf create --name blue --table-id 500 --enable-l3mdev-rule
vinbero vrf-bgp bind --vrf blue --rd 65000:502 --default-locator LOC1 \
  --rt evpn:65000:500:both --redistribute connected --evpn-rt5
vinbero vrf-bgp bind --vrf evi-200 --rd 65000:201 --default-locator LOC1 \
  --rt evpn:65000:200:both
vinbero vrf irb-attach --vrf evi-200 --l3-vrf blue \
  --anycast-mac 02:00:00:00:02:01 --anycast-ipv4 10.2.0.1/24
```

各 host から gateway に ping を送り、両 PE で確認します。

```bash
vinbero vrf irb-list
vinbero sid list
vinbero headend-v4 list --vrf blue
```

- `irb-list` で `L3_VRF` が `blue`、`MODE` が既定の `symmetric` か確認します。
- `sid list` で自分の `blue` の End.DT4 SID を調べます。
- `headend-v4 list` で相手の End.DT4 SID が `SEGMENTS` にある経路を見ます。PE 1 には RT5 の `10.2.0.0/24` と gateway の `10.2.0.1/32` が入り、PE 2 が host を学習すると `10.2.0.20/32` (RT2) も入ります。PE 2 では `10.1.0.0/24`、`10.1.0.1/32`、`10.1.0.10/32` を確認します。

最後に `10.1.0.10` から `10.2.0.20` への ping で往復を確認します。

相互接続ラボの [evpn-rt5-irb-2site](../../../examples/interop-clab/scenarios/evpn-rt5-irb-2site/README.ja.md) は、これらのコマンドを 2 台の PE で実行して検証します。host 学習前、`vinberod` 再起動後、および PE 1 の非対称 IRB 構成でも一覧表示と ping を確かめます。

#### Prefix と host の広報

`--evpn-rt5` ([`evpn_rt5.enabled`](configuration.md#bgpvrf_bindings)) を指定すると、`redistribute` で選んだ経路を RT5 で広報します。
PE 2 の `connected` には gateway 自身の `10.2.0.1/32` も含まれます。
[広報と取り消し](#広報と取り消し) の条件は RT5 にも適用します。
IRB を使わない VRF でも RT5 を広報できます。

L3 VRF に接続した bridge が SVI (Switched Virtual Interface) になります。
SVI で host の MAC と IP を学習すると、`evpn_auto_advertise` がその組を RT2 で広報します。
対称 IRB では、BD の End.DT2U と RT に加え、L3 VRF の service SID と RT を載せます。
L3 VRF で `--evpn-rt5` に `--evpn-rt5-dt46` を加えると End.DT46、既定では IPv4 に End.DT4、IPv6 に End.DT6 を使います。
Router's MAC は BD の `anycast_mac` です。
RT5 の `router_mac` は別の設定で、この例の RT5 には載りません。

対称 IRB で host を広報するには `bgp.global.auto_advertise` も有効にします。L3 VRF に binding と export RT があれば、`redistribute` が空でも host を広報できます。ただしこの場合 RT5 は出力されません。受信側は RT2 の IP を IPv4 なら `/32`、IPv6 なら `/128` として取り込みます。[VPN の RT を使える条件](#受信した-l3-経路のインストール-rt5--rt2-の-host-route) も参照してください。

#### 再起動と制約

`vinberod` は再起動時に [IRB の記録](persistence.md#runtime-の-bgp-peerpolicyirb) を使って gateway を戻します。
同じ VRF では、設定ファイルの binding が [CLI の binding](persistence.md#vrf-の-bgp-binding) に優先します。
BGP と両方の自動広報を有効にして起動すると、VRF の経路と SVI の neighbour を読み直して広報します。
service SID は保存したものを優先し、使えなければ割り当て直します。

- `irb-attach` の `--vrf` には bridge を持つ VRF、`--l3-vrf` には kernel の VRF device を持つ VRF を指定します。両方を兼ねる VRF なら `--l3-vrf` を省略できます。どちらにも `global` は使えません。
- gateway には 0 以外の 48 bit の unicast MAC と、IPv4、IPv6 の少なくとも一方の host address を prefix 長付きで指定します。[node の IP stack への経路を閉じた bridge](vrf.md#bridge-facet) には設定できません。
- plugin の `endpoint_behavior` を指定した L3 VRF では RT5 の自動広報を有効にできず、対称 IRB の RT2 に載せる L3 SID も用意できません。
- 非対称 IRB (`--mode asymmetric`) の MAC+IP の RT2 には BD の SID と RT だけを載せます。宛先 BD を入口の PE にも用意する理由は [IRB の転送](fdb_vrf.md#irb-の転送) で説明します。

### 受信経路のインストール (RT2 / RT3)

受信した RT2 と RT3 は、L3VPN と同じ流れで bd へ落とします。

1. RD で区別します。同じ MAC でも RD が違えば別経路として共存します。
2. RT で取り込み先の VRF を決め、その VRF の bridge facet から bd を得ます。経路の RT が binding の import RT に一致し、かつその VRF に bridge facet が付いている場合だけ取り込みます。facet のない binding は fail-closed で一致しません。一致する bridge facet 付き VRF が複数ある場合は、L3VPN と異なり VRF 名が最小の VRF の bridge domain にだけ取り込みます。
3. service SID へ向かう転送先として install します。RT2 なら相手の End.DT2U SID を segment に持つ bd_peer を作り、`fdb_map[bd, MAC]` をその peer へ向けます。以後その MAC 宛ての L2 フレームは XDP headend が SID へ H.Encaps.L2 で送ります。RT3 なら相手の End.DT2M SID への flood 用 bd_peer を作り、BUM をそこへ複製します。

RT2 の台帳の鍵は NLRI と同じ `{RD, Ethernet Tag, MAC, IP}` です。MAC だけの RT2 と同じ MAC に host IP を付けた RT2 は別経路として管理し、片方が withdraw されても他方が残っていれば `fdb_map[bd, MAC]` を維持します。`fdb_map[bd, MAC]` には、その MAC の行き先を変更する広告が最後に届いた経路を反映します。別の経路が withdraw されてもエントリは書き換えず、採用中の経路が withdraw された場合に残存経路のうち最新の広告へ切り替えます。

RT3 の台帳の鍵は `{RD, Ethernet Tag, originating router の IP}` です。複数 PE が同じ RD を使っていても flood 用 bd_peer は PE ごとに管理します。同じ bd で同じ End.DT2M SID を指す RT3 が複数あるときは 1 つの flood 用 bd_peer を共有し、最後の RT3 が消えた時点で撤去します。PE が originating router IP を変えて再広告し旧経路が残っていても、BUM は 1 部だけ複製します。

RT と VRF の対応は config または RPC で事前に登録し、bd はその VRF の bridge facet (`vrf bridge-attach`) が唯一の出所です。import 面がそろう前に届いて破棄された経路は、`VrfBridgeAttach` や `vrf-bgp bind` で面が広がると gobgp loc-rib の snapshot から再適用されます。なお自 node が広告した経路は local-origin として飛ばします。この再適用は [binding と locator の変更による再評価](#binding-と-locator-の変更による再評価) と同様に非同期で実行します。広報方向でも同じ data model を使い、ローカルの顧客 MAC を End.DT2U SID 付きの RT2 として、flood 宛先を End.DT2M SID 付きの RT3 として広報します。

### 受信した L3 経路のインストール (RT5 / RT2 の host route)

RT5 (IP Prefix) と、symmetric IRB 向けの Dual-TLV RT2 (IP アドレスと L3 service SID を持つ host route) は L3 経路です。L3VPN 経路と同様に VRF の headend エントリとして install し、bridge facet は不要です。

bridge facet を持ち kernel device も AC も持たない VRF には host route を入れません。この判定は経路受信時と EVPN loc-rib の再評価時に行います。ただし RT5 は取り込みます。その時点ではパケットを引きませんが、device や AC が後から付いた時点で、再評価なしに RT5 を転送できるようにするためです。

- default-allow の境界と解除は次の規則で動作します。
  - EVPN の RT を持つ binding が 1 つもない間は、L3VPN と同様に受信した RT5 と host route をすべて global VRF に install します。EVPN の RT を持つ最初の binding が作られるとこの既定動作は終了します。bridge facet のみの L2 EVI binding や、EVPN の export RT のみの binding でも終了します。EVPN を bridge するだけの PE が border leaf の default route 含め全 tenant の RT5 と host route を global VRF へ入れてしまうのを防ぐためです。
  - 後述の vpnv4 / vpnv6 import RT で host route を取り込む symmetric IRB の L3 VRF だけでは、この既定動作は終了しません。
  - 既定が終了すると、global VRF にあった経路は対象 VRF へ移り、残りは撤去されます。EVPN の RT を持つ最後の binding を unbind すると global VRF へ戻ります。どちらの変化でも EVPN loc-rib を評価し直し、vinberod は warning を出します。
  - 既定終了後、EVPN import RT を持つ VRF がすべて bridge facet のみの構成になっている場合、RT5 はそれらの VRF に入りますが device か AC が付くまで使われません。warning にはその旨と該当 VRF 名を出力します。既定が有効な間は、global VRF に install する最初の経路でも既定開始ごとに 1 回 warning を出します。
- RT5 の取り込み先: 経路の RT のいずれかを EVPN import RT に持つ binding の VRF すべてに取り込みます。
- host route の取り込み先は次の規則で決まります。
  - RT5 と同じ VRF に加え、EVPN import RT を持たない binding の VRF が symmetric IRB の L3 VRF であれば、IPv4 host route を vpnv4 import RT、IPv6 host route を vpnv6 import RT で取り込みます。これは auto-advertise が symmetric IRB 配下 host の RT2 に付ける RT の規則 (BD の EVPN export RT に加え、L3 VRF の EVPN export RT、それがなければ vpnv4 / vpnv6 の export RT) に対応します。
  - L3 VRF を同じ形で bind した Vinbero PE 同士は、EVPN RT でも vpnv4 / vpnv6 RT だけでも、bind した family の host route を相互に install します。vpnv6 RT だけで bind した L3 VRF は IPv4 host route を取り込みません。EVPN import RT も symmetric IRB facet も持たない VRF は、vpnv4 / vpnv6 RT で EVPN 経路を取り込みません。FRR の L3 VNI RT のように別の RT を付ける PE から取り込む場合は、その RT を L3 VRF の EVPN import RT に指定してください。
- 再評価と警告の扱いは次のとおりです。
  - symmetric IRB facet の attach / detach、および該当 L3 VRF の vpnv4 / vpnv6 import RT 変更時は、その L3 VRF が vpnv4 / vpnv6 import RT で host route を取り込む構成であれば EVPN loc-rib を再評価します。
  - L3 SID を持つにもかかわらずどの VRF にも host route が入らない RT2 については、経路ごとではなく RT の組ごとに 1 回 (EVPN loc-rib の再評価ごとに再度 1 回) warning を出します。bridge facet のみの VRF で RT2 を取り込み symmetric IRB を持たない PE は警告を出しません。

### EVPN 経路を複数の neighbor から受け取る

route reflector を 2 台置くと、同じ NLRI の経路が neighbor の数だけ届きます。applier は RT1 (per-ES と per-EVI) と RT2、RT3 の各経路を neighbor ごとに保持し、ADD-PATH 有効時は path ごとに保持します。RT4 も neighbor ごとに数えます。

- RT2 と RT3 は NLRI ごとに 1 本を選んで data plane に反映します。
- RT1 は追跡中の全経路を数えます。追跡する NLRI は per-ES が 8,192 件、per-EVI が 4,096 件までです。上限に達して新しい NLRI を取り込めなかった場合、その表に空きができると Vinbero は EVPN の loc-rib を読み直します。MUP の再試行とまとめて読み直します。per-ES 経路が 1 本でも PE を指している間はその PE を segment に接続中とみなし、per-EVI 経路が指す接続中 PE を aliasing の member にします。ただし、いずれかの PE の per-ES 経路に Single-Active が立っていれば aliasing を行いません。詳細は [ecmp.md](./ecmp.md) を参照してください。

選択と切り替え、およびリソース解放の規則は次のとおりです。

- `LLGR_STALE` のない path を優先します。後述のとおり、接続を失った PE の RT2 は別に扱い、その中でも同じ順で選びます。同順位なら neighbor アドレスの小さい順、同一 neighbor なら ADD-PATH の path id の小さい順で選びます。到着順には依存せず、LOCAL_PREF、AS_PATH、MED は見ません。
- 切り替えと bd_peer の置換: 採用中の経路が withdraw されると残りの経路へ切り替えます。新しい bd_peer を用意し、RT2 なら FDB エントリを書き換えてから古い bd_peer を外します。bd_peer index が満杯などで用意できない間は次点の経路を試し、どれも用意できなければ古い bd_peer を外して index を空けてから再試行します。ただし RT2 が旧 bd_peer と同じ SID を指して書き直しに失敗した場合は、source locator 不在時に MAC を失わないよう旧状態を残し、追跡状態の書き直し処理で再試行します。FDB エントリ、flood 用 bd_peer、aliasing member の撤去は最後の経路が withdraw されたときだけです。gobgp は残存経路を送り直さないため applier が保持します。
  BD ごとに flood 用に 32 枠（0～31）、ES aliasing 用に 32 枠（32～63）、unicast 用に 64 枠（64～127）の index があります。
- bd_peer 削除時の remote MAC 掃除: unicast (RT2) の bd_peer (`bd_peer_reverse_map` を持つもの) を外す際は、index を他へ再利用する前にその bd_peer 配下で学習した remote MAC を削除します。flood 用 RT3 bd_peer や ES peer では FDB を読みません。1 つの経路 event や再試行処理で外す複数 peer の掃除は末尾で FDB を 1 回だけ読み込み、途中で空き index を確保する場合だけ先に読み込みます。掃除完了まで共有 allocator はその index を留保し、削除失敗時は再試行が成功するまで applier にも plugin にも渡しません。空きが留保中 index のみの場合は満杯とみなし、解放時点で EVPN 経路を再生します。plugin は保留中の宣言を独自に再試行します。
- 無効経路の扱い: RT 不一致や SID 無効など使えない経路は保持せず、その neighbor から受けた以前の経路も破棄します。import 面が広がったときは loc-rib の snapshot から全経路を受け直します。
- 同じ BD の同じ MAC に対して異なる NLRI の RT2 がある場合、Vinbero はまず `LLGR_STALE` の付いていない経路を優先します。
  stale な経路の sequence number のほうが大きくても、この優先順位は変わりません。
  次に MAC Mobility sequence number が大きい経路を優先します。
  community がなければ 0 として扱います。
  ここまでで差がなければ、同じ BD でこの MAC の転送先の候補になっているすべての RT2 の ESI を調べます。
  `LLGR_STALE` が付いていたり sequence number が小さかったりして選ばれなかった経路も含めます。
  ESI がすべて同じ場合（すべて 0 の場合を含む）は、最後に届いた広告を選びます。
  ESI が 1 つでも異なる場合は、route reflector のアドレスにかかわらず、同順位の経路のうち PE の next hop が数値で最も小さい経路を選びます。
  たとえば、ESI が 0 で `LLGR_STALE` のない 2 本が同順位のときに、ESI が 0 でない 3 本目が加わったとします。
  3 本目の sequence number が小さくても、`LLGR_STALE` が付いていても、先の 2 本のうち next hop が小さい方を選びます。
  そのため path の選び直しで next hop が変わると、`fdb_map[bd, MAC]` が変わることがあります。
  異なる ESI の経路がすべてなくなると、再び広告の到着順で決めます。
  next hop が同じ場合も到着順で決め、import の変更で BD が変わっても順番を引き継ぎます。
  書き込みの完了や再試行の順番、別の neighbor からの同じ内容の受信ではこの順番は変わりません。
  最後の広告が別の BD 向けだった経路は、別の path で残った BD において最後尾に並びます。その中では `{RD, Ethernet Tag, IP}` が最小の経路を選びます。
  非採用の neighbor の RT が変わっても順番と BD は変わりません。
  ただし sequence number と sticky flag は全 neighbor から集計します。詳細は後述の MAC Mobility を参照してください。
- per-ES A-D の mass withdraw: その PE と segment を指す per-ES 経路が RD や neighbor を問わず 1 本もなくなったときに発動します。mass withdraw の印が残っている間は、その PE と segment を指す RT2 は、BD と segment に有効な aliasing group がある場合だけ使います。接続中の PE の path を優先し、この RT2 を使うときも残った PE 経由で転送します。詳細は [ecmp.md](./ecmp.md) の mass withdraw の節を参照してください。

### MAC Mobility

別の PE から自 PE の port へ移った host は、RFC 7432 §15 に従い、その PE が広告した RT2 に代わって local になります。

symmetric IRB では、PE は MAC+IP 経路に bridge domain の L2 RT と L3 VRF の RT の両方を付けて広告します。
GoBGP は MAC の移動を判定するとき、MAC と Ethernet Tag が一致し、自 PE の bridge domain の L2 RT を含む経路だけを相手の広告から選んで比較します。
受信した経路からは各 RT の用途が分からないため、自 PE で L2 と L3 の両方に使う RT も L2 RT として扱います。
同じ L3 VRF に属する 2 つの VLAN で、別々の segment で同じ VRRP の MAC を使う場合は、VLAN ごとに異なる L2 RT を割り当て、L3 VRF の RT とも分けてください。
片方の VLAN でホストが移動しても、もう片方の経路と sequence number は変わりません。

これらの経路を広告するすべての PE を、GoBGP fork の tag `v4.12.1-mup-draft01.3.g463bc5ff` 以降を使う Vinbero に更新してください。
更新前の PE は共有する L3 RT でも経路を照合するため、順次更新している間に自 PE の MAC+IP 経路を取り下げることがあります。
今回の `go.mod` の変更で native control-plane plugin の識別子も変わります。
`vinberod` を再起動したら、各 native plugin を元のフラグで登録し直してください。

- tc モードで bridge の学習通知を受けて remote FDB entry を引き継ぐとき、local entry の書き込みに失敗すると、applier は元の entry を書き戻します。
  移動時には、受信した値と自 PE が以前に使った値の最大値に 1 を足した sequence number を使います。
  GoBGP も広告時に同じ MAC、tag、VPN の経路を確認します。
  通常の port では、引き継ぎ後に初めて MAC だけの RT2 を広告しようとしたときに限り、GoBGP が sequence number を引き上げられます。
  自 PE はその学習が続く間、移動回数を増やさずに引き上げ後の値を使います。
  一時的なエラーや bridge domain の `max_prefixes` の上限で初回の広告ができなかった場合、自 PE は通常の経路追加として再試行します。
  再試行までに別の PE が sequence number を引き上げると、GoBGP は経路の追加を拒否するため、自 PE は次の引き継ぎまで MAC だけの RT2 を広告できません。
  その間も他の PE は MAC+IP 経路または flooding でホストに到達できます。
  segment の自動広告を有効にした PE 同士が同じ 0 以外の ESI を使う場合は最大値を引き継ぎ、どの経路にも community がなければ付けません。
  双方の ESI が 0 でも、別の回線からの広告である可能性があります。
  - resubscribe や bind 後の bridge FDB 再読み込みだけでは、すでに移動済みのエントリが残っている可能性があるため MAC を引き継ぎません。
- ほかの PE から新しい経路を受信してから自 PE が適用するまでに、neighbour entry の追加や IRB の設定変更で経路を広告すると、受信した経路より大きい sequence number が付くことがあります。
  この場合、通常の port では両方の PE が経路を取り下げ、自動広告が有効な segment では自 PE が MAC+IP 経路の広告を続けます。
  どちらもホストから次のフレームが届くまで続きます。
- ホストが元の port に戻ると、Linux は bridge の entry を通知なしで更新することがあります。
  他の PE 宛ての既知の unicast は bridge を通らないこともあります。
  tc モード（tc への fallback を含みます）では、送信元 MAC に静的な remote entry があると、どの Ethernet Segment にも属さない AC と、以下の条件を満たす segment の AC で XDP が通知します。
  - watcher がこの通知を使うには、AC の port 自体を BD の bridge に所属させてください。たとえば AC が `{eth0, 100}` なら `eth0` を bridge に入れます。`eth0.100` を bridge に入れる構成は非対応です。
  - watcher は AC が今もその BD に属し、bridge port が稼働中で学習有効・転送状態・非ロックであり該当 VLAN を通すことを確認します。bridge 自身や各 port の MAC、および permanent・static・sticky・外部学習のエントリは対象外です。
  - applier が引き継ぐのは、自 AS の EVPN が受信した RT2 が通知先 peer 宛ての静的 remote エントリを現在も保持している場合だけです。
- 自 PE の Ethernet Segment では、`--auto-esi-routes` を有効にしていて、静的な remote entry の ESI が回線の 0 以外の ESI と一致するときだけ、XDP がその RT2 に対する tc モードの通知を送ります。
  watcher は通知にある port と VLAN を記録します。VLAN が 0 以外なら、同じ BD の回線が 1 つの port に複数あっても回線を特定できます。
  タグなしの回線では VLAN に 0 を記録するため、後述の port しか分からない場合の規則に従います。
  設定が無効な場合や ESI が 0 または別の値の場合は、これまでどおり bridge が学習を通知したときだけその segment で RT2 から MAC を引き継ぎます。
- xdp モードの BD では、ローカル port から届いたフレームの送信元 MAC を受信 RT2 が保持していると、XDP が通知します。applier は bridge の学習通知と同じ条件で引き継ぎを判断します。sticky RT2 や運用者が設定した entry はそのまま残します。
- 送信元 MAC を core から動的に学習していた場合、segment に属さない回線では xdp モードで、`--auto-esi-routes` が有効な segment ではどちらのモードでも XDP が通知します。
  この設定が有効な segment では、watcher が回線を再確認して port と VLAN を記録します。tc モードでは前述の bridge の条件も確認します。
  通知された peer 宛てで所有者のいない動的な remote entry なら、通知後に同じ peer からのフレームで学習時刻が更新されても置き換えます。
  別の peer 宛ての entry、local entry、受信 RT2 が設定した entry は残します。
  通知を処理するまでに同じ回線の segment が変わっても、元の通知が有効な場合があります。静的な entry に対する tc の通知では、同じ peer の別の RT2 に差し替わった後でも引き継ぐことがあります。
- 目標収束時間とレート制限: 通常負荷では条件を満たす最初のフレーム受信から 1 秒以内の引き継ぎを目標とします。どちらのモードも通知上限は同一 BD・同一 MAC ごとに 1 回/秒、CPU ごとに 64 回/秒です。制限や ring buffer 不足で届かなかった場合は、次の該当フレームか bridge 学習通知で再試行します。照合だけでは取りこぼしを検出できません。
- アクセス網の前提: ループがないことが前提です。All-Active segment では CE から各 PE へのリンクを 1 つの LAG にまとめ、両 PE の該当 circuit に同じ ESI を設定してください。未設定だと両 PE がフレームを移動と数えて重複扱いになります。また、転送状態の AC にフレームが回り込むと戻ったホストと区別できず移動と誤認することがあります。
- 下記の共有 segment の場合を除き、受信 RT2 が sticky の場合や sequence number が自 PE の値より大きい場合は local FDB entry を上書きします。
  sequence number が同じで受信 RT2 が sticky でなければ、相手の PE のアドレスが小さくても、local で学習した MAC を残します。
  それ以外の経路は、bridge からの削除、ageing、core 側での再学習により local entry が失われたことを検出するまで台帳に残します。
  FDB の照合間隔は `fdb_aging_seconds` 秒で、既定は 300 秒、0 の場合は 30 秒です。[bridge_domain.md](bridge_domain.md) を参照してください。
- いずれかの neighbor から sticky の RT2 を受けていると、local port はその MAC を引き継ぎません。
  自 PE が接続する segment の RT2 を受けても local MAC を上書きせず、同じ segment での引き継ぎは移動に数えません。
- 重複 MAC の検出: RFC 7432 §15.1 に従い、180 秒間に local port と別 PE の間を 5 回移動した MAC は重複とみなして警告を記録します。移動は FDB エントリ書き込み成功時だけ数えます。5 回目の移動となる local 観測時は引き継がずに重複へ遷移し、local エントリが消えるか同 MAC の RT2 が 0 本になるまで受信 RT2 が FDB エントリを保持し続けます。RT2 が別 SID で届き直しても解除されません。解除後も直近 180 秒の移動履歴は残るため、期間内に再移動すると直ちに重複へ戻ります。
- core 学習エントリの置換と再起動: core からのフレームで data plane が学習した remote エントリは、bridge が port 学習を通知した MAC で置き換えます。bridge FDB 再読み込み時は置き換えません。applier が bd_peer 削除時に配下の学習 MAC を消す際も、一覧取得後に local MAC へ置き換わったエントリは残します。sequence number は vinberod 再起動をまたいで保存しないため、再起動後の local MAC は未引き継ぎと同様に sequence number なしで広告し、受信 RT2 は sequence number が 0 より大きいか sticky の場合にその MAC を取得します。
  再起動後、bridge domain に segment の回線がまだなければ、その回線が追加されるまで、segment のホストが ESI 0 で広告されることがあります。通信は回線が追加されてから戻してください。

**sequence number が同じときの自 PE の広告**

[RFC 7432 §15](https://www.rfc-editor.org/rfc/rfc7432.html#section-15) では、異なる segment で同順位になった場合、IP アドレスが最も小さい PE を選び、選ばれなかった PE は自分の経路を取り下げると定めています。
Vinbero は、ESI や PE のアドレスにかかわらず、sequence number が並んだだけでは自 PE の RT2 を取り下げません。
双方に MAC Mobility community がない場合も、双方が同じ sequence number を広告した場合も同様です。
同じ MAC で自 PE の別の経路と他 PE の経路が最大値で並ぶと、通常の広告で sequence number を省いたときに GoBGP は必ずその値を使います。
これは、その MAC の local な FDB entry が自 PE にある場合の動作です。通信していないホストの entry が期限切れになった後、ほかの PE の経路が FDB entry になると、自 PE はそのホストの MAC+IP 経路を取り下げます。詳細と例外は [multi-homing](#multi-homing-rt4--df-election--split-horizon) を参照してください。
ESI が異なるとき、GoBGP は相手の送信元アドレスと local path の送信元アドレスを比較します。
local path の送信元アドレスは未設定で、どの相手のアドレスよりも小さい値として扱われます。

たとえば、2 台の Vinbero PE がそれぞれ同じ MAC を local で学習し、異なる RD で同じ sequence number の RT2 を広告したとします。
どちらにも `LLGR_STALE` と sticky flag は付いていません。
両 PE は広告を続け、それぞれ local に転送します。
3 台目の Vinbero PE はこの MAC を local で学習しておらず、受信した RT2 はこの 2 本だけです。
next hop が `2001:db8::9` の経路が先に届き、次に `2001:db8::10` の経路が届きます。
ESI が異なれば、next hop が小さい `2001:db8::9` を選びます。
ESI がどちらも 0 なら、後から届いた `2001:db8::10` を選びます。

**FRR 10.4.1 のソースコードに見る RT2 の選び方**

ここでは [FRR 10.4.1 の `bgp_path_info_cmp`](https://github.com/FRRouting/frr/blob/frr-10.4.1/bgpd/bgp_route.c#L848-L996) を読んで比較しました。
この比較では FRR 10.4.1 を実行していません。
FRR 10.4.1 は [RT2 の Prefix-SID 属性に End.DT2U の SID を載せて広告する処理](https://github.com/FRRouting/frr/blob/frr-10.4.1/bgpd/bgp_attr.c#L5243-L5294)がないため、SRv6 EVPN の type 2 を扱う PE としては使えません。

先ほどの ESI がどちらも 0 の例に FRR 10.4.1 の比較処理を当てはめると、[IPv6 の next hop が小さい方](https://github.com/FRRouting/frr/blob/frr-10.4.1/bgpd/bgp_mpath.c#L110-L131)の `2001:db8::9` が選ばれます。
0 以外の同じ ESI を持つ 2 本の経路については、FRR 10.4.1 のコードでは sequence number を比べる前に local の経路を優先します。
自 PE が接続する segment でここまでに差が付かなければ、FRR 10.4.1 は next hop を比べる前に proxy flag を調べ、proxy でない経路を優先します。

### multi-homing (RT4 / DF election / split-horizon)

1 つの顧客を 2 台の PE に収容する multi-homing 構成では、BUM が両 PE から二重配送される問題が生じます。また、片方が受けた BUM が他方経由で顧客へ戻りループすることもあります。これらを防ぐ仕組みが Designated Forwarder (DF) と split-horizon です。

**回線が停止したときの DF の交代**

EVPN auto-advertise を有効にし、segment に `--local-attached` と `--rd` を指定します。
各 bridge 回線にも同じ ESI を設定してください。
稼働中の最後の bridge 回線が停止すると、vinberod は直ちに RT4 を取り下げます。
ほかの PE は取り下げを受信すると、残った member から DF を選び直します。
選出済みの `rfc7432` の PE は、segment 内の各 service の担当を計算し直します。
自 PE しかいなければ交代先はありません。
最初の回線が稼働すると、直ちに RT4 を再広告します。
Ethernet A-D 経路の自動広告を使わない場合も同じです。

segment ごとに `vinbero es create --df-link-tracking` で動作を選べます。
更新時に省略すると現在の設定を維持します。

| 設定 | vinberod が RT4 を広告する条件 |
|---|---|
| `auto` (更新前からある segment も含めた既定値) | 把握している bridge 回線のうち 1 つ以上が稼働中であること。bridge 回線がなければ設定だけで広告します。ただし `--auto-esi-routes` が有効で回線が 1 つもない場合は、最初の回線を待ちます。 |
| `on` | 設定中も含めて、bridge 回線が 1 つ以上稼働している間だけ広告します。 |
| `off` | 回線の状態にかかわらず設定どおり広告します。`--auto-esi-routes` とは併用できません。 |

point-to-point 回線 (BD 0) は bridge 回線に数えません。
point-to-point 回線だけの segment では、`auto` は回線が停止しても RT4 を維持します。
最後の bridge 回線を削除したり、その interface を破棄したりすると、`auto` では RT4 が再び広告され、切断された PE にトラフィックが戻ることがあります。
回線を削除したときも候補から外すには `on` を指定してください。
segment に `--rd` を指定せずに手動で広告した RT4 では、回線が停止しても DF は自動で交代しません。

vinberod は回線に指定した device の Linux の `IFF_RUNNING` を確認します。
VLAN device を指定した場合はその device の状態を使い、同じ device 上のタグはすべて同じ状態として扱います。
管理操作で停止したときや carrier を失ったときはこのフラグが落ちます。
bridge の転送状態や VLAN への所属は判定に使いません。

link の通知を取りこぼした場合に備え、vinberod は EVPN が回線の更新を受け取っている間、毎秒最大 64 個の interface を順に確認します。
ESI を設定した bridge 回線がある interface を VLAN 数にかかわらず 1 個と数え、対象がなくなるとこの確認を止めます。
対象が N 個で変わらず、状態の読み取りに成功し、監視処理に遅れがなければ、停止や復旧を検出するまでの目安は最長で約 `ceil(N / 64)` 秒です。
たとえば 65 個なら 2 秒で一巡します。
状態を確認できなければ前の判定を維持します。読み取りに失敗し続ける場合、検出までの時間に上限はありません。
名前や MAC アドレスの変更通知を取りこぼしても、XDP link で同じ device だと確認できれば、新しい値で監視を続けます。確認できなければ全 link の確認を待ちます。
削除済みの interface の回線を消せなかった場合は、1 分ごとの確認時に再試行します。
従来どおり、1 分ごとに、また通知の購読を再開したときにも全 link を確認します。

link の状態変化に伴う RT4 の広告や取り下げに失敗した場合、vinberod は 100 ms 後にまだ必要な操作を 1 回再試行します。
その後は 1 秒ごとに、また FDB の照合時にも再試行します。
ほかの PE への伝播と DF の選出には別途時間がかかります。

初回の回線一覧や回線の稼働状態を読み取れない場合は設定どおりに RT4 を広告し、ログと `vinbero es list` に理由を表示します。
一覧の取得は 1 秒ごとに再試行します。
追跡の有無、理由、稼働回線数は `TRACKED`、`REASON`、`RUNNING/TOTAL` で、広告の状態は `RT4_ADVERTISED` と `RT4_PENDING` で確認できます。

**DF の待ち時間の決め方**

`bgp.global.evpn_df_wait` は vinberod が管理するすべての `rfc7432` の segment に適用します。既定値は `3s` です。
全 member に同じ正の時間を指定してください。たとえば `200ms` と書きます。`100ms` 未満でも設定できますが、vinberod が警告を出します。
`100ms` を下限の目安とし、route reflector を経由する場合も含め、最も遅い PE が RT4 を受信して反映するまでの時間を見込んでください。

回線が停止している間も、PE はほかの PE の origin を学習し続けます。復旧時に必要なのは、再広告した RT4 が伝わるまでの待ち時間だけです。
すでに DF 選出を終えた PE は、RT4 を反映した時点で復旧した PE に担当を戻します。
待ち時間を W、RT4 が伝わって反映されるまでの時間を d とすると、W が d より長ければ、担当が戻る service では約 W − d の間 DF が不在になります。W が d より短ければ、約 d − W の間 DF が 2 台になるおそれがあります。
W より短い間隔で停止と復旧を繰り返すと、その service に BUM が届かない状態が続くことがあります。Vinbero は Service Carving Time (RFC 9722) に対応していません。
BGP には相手が RT4 を反映したことを知らせる仕組みがありません。`legacy` では RT4 が伝わるまで両方の PE が転送することがあります。その間に broadcast が CE に 2 回届いたり、CE が復旧した PE に送った broadcast が 1 回戻ってきたりします。

回線の復旧時に待ち時間を省けるのは、停止直前の DF 選出で自 PE だけが member だった場合です。
さらに、RT4 の取り下げに成功し、再広告の時点でもその segment に自 PE 以外の RT4 origin がないことが条件です。
自 PE の広告が反射されて戻っても、同じ origin は 1 回だけ数えます。
各 PE で最後に回線が停止したときに相手の回線がすでに停止していた場合は、両方の PE がこの条件を満たすことがあります。
同時に復旧すると、互いの RT4 を受信して直ちに順位を計算し直すまで、両方の PE が転送するおそれがあります。

segment の作成時、起動時、運用者による差し替え時、graceful restart 時に新たに選出する場合は、ほかの member を把握するために設定した時間だけ待ちます。graceful restart 中は前回の状態の保持が終わるまで待つ必要もあります。

**制限**

- 1 つでも bridge 回線が稼働していれば segment 全体の RT4 が残ります。ある VLAN や BD の DF でその service の回線がすべて停止すると、その service 宛てのリモート BUM は届きません。`vinbero es list` の `RUNNING/TOTAL` で稼働状況を確認できます。Vinbero は AC の状態を考慮する DF 選出をほかの PE とネゴシエーションする機能を持ちません。
- BD 全体に 1 つの DF 判定が適用される場合があります。ESI を持つ回線が停止して自 PE が DF から外れると、ほかの port で通信が続いていても、そこにリモート BUM が届かなくなります。回線を登録していない bridge member や、流れているフレームと VLAN が異なる AC も対象です。
- `legacy` では回線が停止しても自 PE を DF と表示することがあります。復旧後、RT4 が伝わるまでの間に BUM が重複したり CE に戻ったりすることがあります。
- `legacy` では、回線の状態に応じて自分の RT4 を取り下げたり再広報したりしたときに `esi_map` の読み書きに失敗すると、1 秒ごとに DF 選出を再試行します。
  `vinberod` は ESI ごとに、再試行を始めるときに警告を 1 回、選出に成功したときか再試行を取り消したときに結果を info レベルで 1 回記録します。
  他の PE の RT4 を受信したときの選出に失敗した場合は、次の選出の機会まで待ちます。手動指定した DF によっては、読み書きが復旧するまで DF が不在になります。回線が復旧した PE が RT4 の広報に失敗すると、1 秒ごとの再試行で広報に成功するまで、2 台の PE が BUM を転送することがあります。
- `legacy` では、いずれかの PE が回線の停止や復旧に伴って RT4 を取り下げたり再広報したりすると、手動指定した DF が変わることがあります。回線の状態が変わっても手動指定を維持するには、全 PE で `--df-link-tracking off` を指定するか、全 PE で `--rd` を省略して RT4 を使わずに運用します。どちらの場合も回線の停止に応じた DF の自動交代は行いません。
- v0.2.1 の PE は自分の回線が停止しても RT4 を取り下げません。DF になり得るすべての PE を更新してください。

**all-active の segment での自動広告**

`bgp.global.evpn_auto_advertise` を有効にし、予約値以外の ESI と Type 1 の RD (IPv4 アドレスと番号) を指定して、自 PE が接続する segment を作ります。
同じ segment でも PE ごとに異なる RD を指定します。
例えば locator が `2001:db8:1::/48` で `bgp.global.next_hop = 2001:db8:ffff::1` の場合は `vinbero es create --esi 03:02:00:00:00:00:01:00:00:01 --local-attached --local-pe 2001:db8:1:: --rd 10.0.0.1:7 --mode ALL_ACTIVE --auto-esi-routes` を実行します。
各 AC にも同じ ESI を指定し (`hl2 create --esi`)、広告する bridge domain ごとに異なる RD を使ってください。
既定では無効です。更新時に指定を省くと設定が残り、`--auto-esi-routes=false` で無効に戻せます。

有効、無効のどちらを指定しても、CLI は vinberod がこの設定に対応していることを確認してから要求を送ります。
起動時に回線一覧を取得できなくても、この設定の有無にかかわらず vinberod は警告を記録して起動を続けます。
一覧を取得するまでは設定どおりに RT4 を広告し、学習した MAC を ESI 0 で広告することがあります。
1 秒ごとに取得を再試行し、成功したら経路を照合し直します。
稼働中にこの設定を有効にするときも一覧の取得を再試行し、取得できなければ要求を拒否します。
自動広告を無効にして起動を拒否された場合は、[Ethernet Segment の永続化](persistence.md#ethernet-segment) を参照してください。
同一 segment での EVI の RD の重複、257 種類以上の export RT、ほかの producer との key の競合は、有効にする前に検査して拒否します。
後から RD が重複するか RT 数の上限を超えると、解消するまで segment 全体で RT2 の ESI を 0 に戻します。

point-to-point 回線 (BD 0) の RT1 は広告しません。
稼働中の回線がある広告対象の bridge domain については、MAC を学習する前に、まず segment 全体の per-ES RT1 を 1 本、次に domain ごとの per-EVI RT1 を 1 本ずつ広告します。
非 DF の PE も unicast 用にこれらの経路を広告します。
自 PE の RT4 と、対象 domain の RT を含む per-ES RT1 が local RIB に入ると、MAC と MAC+IP の RT2 に学習した回線の ESI を載せます。
per-EVI RT1 が欠けていると、この PE を経由する aliasing は使えませんが、直接転送する RT2 には segment の ESI を載せられます。
per-ES RT1 が対象に含めていない domain では ESI を 0 にします。
自動広告に失敗すると、vinberod は 1 度だけ警告し、`vinbero es list` の `AUTO_ESI_ROUTES` 列に理由を表示します。
RT1 の広告や RT2 の書き換えに失敗した場合は、回線の状態が変わったときと FDB の照合時に再試行します。
照合間隔は既定で 300 秒、aging を 0 に設定すると 30 秒です。
5 秒おきの確認で行うのは、消えた MAC 経路の復旧と、通信していないホストの処理だけです。後者では、再起動後に同じ segment のほかの PE へ譲り、ほかの PE が広告していたホストを再確認し、remote の FDB entry が残り続けるホストの経路を取り下げます (後述)。
回線が稼働するまでは同じ欄に `no running circuit` と表示します。
segment を作成できた場合、`es create` は標準エラー出力に警告を出して正常終了します。ただし `rfc7432` で RT4 の広告に失敗した場合はエラー終了します。
無効にするときや ESI を 0 に戻すときは、有効な RT2 の ESI を同じ key のまま 0 に書き換えてから、per-ES RT1、per-EVI RT1 の順に取り下げます。
更新に失敗すると、有効な広告を残して再試行します。途中で再び有効にすると、取り下げを中止します。
per-EVI RT1 の取り下げに失敗した場合は、その service SID を使う最後の広告を取り下げるか差し替えるまで、SID をほかの用途に割り当てません。
送信元を変えずに ES の RD を変える場合は、各経路の新しい広告を出してから古い経路を取り下げます。
送信元や domain の binding を変更すると、経路が一時的に途切れることがあります。
VLAN 間の移動や通知の欠落で古い ESI が残る場合、次の FDB 照合まで待ちます。照合間隔は `fdb_aging_seconds` 秒で、既定は 300 秒、0 を指定すると 30 秒です。

広告の可否と ESI は MAC と domain の組ごとに 1 度だけ決めるので、同じホストの MAC 経路とすべての MAC+IP 経路の ESI は一致します。
ホストは local FDB entry が示す回線にいるとみなします。local entry がなければ、最後の local entry が示した回線にいるとみなします。SVI の neighbour は FDB entry が消えた後も残り、そこで ESI を 0 に変えると移動とみなされて、同じ segment のほかの PE が経路を取り下げるためです。

| ホストの位置 | 回線が稼働中 | 回線が停止、または domain から外れた |
|--------------|--------------|--------------------------------------|
| この設定が有効な segment | segment の ESI。per-ES RT1 が domain を含まなければ 0 | 広告しない |
| そのような segment にいる可能性がある port (後述) | ESI 0 | 広告しない |
| そのような segment ではない場所 | ESI 0 | ESI 0 |
| 不明 (local entry がなく、最後にそのような segment で学習したホストでもない) | ESI 0。同じ bridge domain でほかの PE がその MAC を広告していれば広告しない | 同じ |

- FDB の VLAN が 0 のときは port しか分かりません。タグなしの回線と VLAN が不明な回線のどちらも 0 になります。
  同じ domain の回線が 1 つの port に複数あると、`fdb create`、bridge 経由の学習、xdp モードの通知で RT2 から MAC を引き継ぐ場合では VLAN に 0 を記録します。
  この場合、その port の domain 内の回線がすべて同じ segment にあるときに限り、ホストはその segment にいるとみなします。
  それ以外ではホストの ESI は 0 になり、タグなしの回線で ESI が一致する RT2 から MAC を引き継ぐと sequence number が増えます。
  後述の再広告も同じ規則に従います。
  VLAN が 0 以外の回線で XDP がフレームを受け取ると、学習した entry に回線を記録します。ESI は次の FDB 照合で反映されます。
  タグなしのフレームが続いても回線は特定できません。port しか示さない static entry はそのままです。
- port の回線の構成は、同じ segment のすべての PE で揃えてください。1 台だけ異なる回線を混在させると、その PE の ESI 0 の経路がホストを引き取り、その PE を経由しなければ到達できなくなることがあります。
- static entry (`fdb create`) も表に従うので、segment の回線に固定したホストは segment の ESI を保ちます。回線を削除したり別の domain に移したりすると、固定したホストは segment にいないものとして扱います。`fdb create` と `fdb delete` は次の FDB 照合で反映されます。
- SVI の neighbour の位置が不明になるのは、再起動、binding の付け直し、この設定の有効化より前に FDB entry が期限切れになっていた場合と、`fdb_map` に空きがなく MAC を登録できなかった場合です。通信していない single-homed のホストかもしれないので、この設定がない場合と同じように広告します。segment にいる可能性もあるため、そのような segment を持つ PE は、ほかの PE が広告しているホストを引き取りません。その PE がまだ広告しているかどうかは、5 秒おきに、1 回につき最大 1,024 ホストまで、順不同で確認します。最初のフレームが届くと、ホストの位置が決まります。
- 位置が不明なホストについて、GoBGP は bridge domain 内での競合の確認と経路の登録を一度の処理で行います。
  自 PE の bridge domain の L2 RT を含まない経路は、L3 RT を共有し、segment の ESI を持っていても、このホストの広告を妨げません。
- bridge domain を無効にするときに経路の取り下げに失敗すると、古い属性のまま経路がセッションに残ることがあります。
  再び有効にしたとき、回線がわかっているホストの経路は新しい広告で置き換わります。
  neighbour の回線が不明なままだと、デーモンを再起動するまで GoBGP は広告を拒み続けます。
- 再起動した PE は、BGP セッションが確立する前に SVI の neighbour を読み込みます。そのため、位置が不明なホストを同じ segment のほかの PE が広告していても、この時点ではわかりません。その間、ほかの PE がこのホスト宛ての転送先に、再起動した PE を選ぶことがあります。再起動した PE はフレームを自分の回線に flooding するので、segment へのリンクが停止していればフレームは失われます。ほかの PE の経路を書き込んでから約 5 秒以内に、自分の経路を取り下げます。
- 同じ segment の PE が同時に再起動すると、通信していないホストの位置はどちらの PE にもわかりません。両方が ESI 0 で広告し、どちらかの PE で最初の FDB 照合が行われると、その PE の経路を取り下げます。照合が重なると両方の経路がなくなり、次のフレームか neighbour の通知まで経路がありません。この設定がない場合も同じです。
- PE 内で移動したホストの MAC+IP 経路は、最初のフレームが届くまで元の回線に従います。回線が停止して復旧したときは、フレームがなくても経路が戻ります。
- FDB entry が remote になると、ホストの経路を取り下げます。ただし、最後にそのような segment で学習したホストでは、ESI が 0 で sequence number も大きくない経路による remote entry は移動とみなしません。同じ segment のほかの PE が再起動した直後に、そのような経路を広告することがあるためです。この場合は広告を続けますが、remote entry が 15〜20 秒たっても残っていれば、経路を取り下げます。`fdb delete` のように、ホスト自身の entry が通知なしに消えていた場合は、次の FDB 照合かそのホストに関する通知から数えます。
  remote entry が消えてから次の remote entry が入るまでに、worker の実行、FDB 照合、通知のいずれでも空白期間を検出できなかった場合は、最初の待ち時間の残りだけ待ちます。
- SVI に neighbour が残り、remote entry の ESI がホストを最後に学習した回線について自 PE が記憶している 0 以外の ESI と一致すれば、自 PE は 5 秒おきに再試行します。
  再試行するのは、その回線が引き続き同じ segment で稼働し、自動広告が有効で、その segment の per-ES RT1 が bridge domain を含む間だけです。
  1 回につき最大 1,024 ホストの枠は、位置が不明なホストと共通です。
  同じ segment のほかの PE が経路を取り下げて entry が消えると、フレームや neighbour の通知を待たずに、segment の ESI を付けて MAC+IP 経路を広告できます。
  別の segment の ESI または ESI 0 の remote entry を検出すると、再試行を打ち切ります。
  その entry が消えた場合や `fdb create` で置き換えた場合は、次の neighbour の通知で再び広告できます。
  この設定がない場合は、FDB 照合で remote entry を検出すると、entry が消えた後もフレームか neighbour の通知を待ちます。
- 設定を無効にしたときや、回線が segment から外れたときは、ESI が 0 になります。ただし、変更前にその回線で学習したホストの経路は、回線が停止するか domain から外れると取り下げます。FDB entry が期限切れになり、ホストを学習し直すと、この扱いは終わります。
- 回線を削除しても port が bridge に残る場合、その後に学習したホストは segment にいないものとして扱います。タグなしの回線や、複数の回線がある port のように、entry が port しか示していなかった場合は、削除の前後の entry を区別できません。そのようなホストの経路は、entry が期限切れになり、ホストを学習し直すまで、取り下げたままにします。tc モードでは、bridge が MAC を保持している間、つまりホストがフレームを送っている間は、entry が期限切れになりません。
- これらの状態をすぐに終わらせるには、port を停止してから再び稼働させます。tc モードでは、`bridge fdb del <mac> dev <port> master` を使えばホスト 1 台だけを対象にできます。`vinbero fdb delete` では足りません。bridge の entry は残るのでホストが再び通知されず、また、entry が消えたことを FDB 照合で検出する前に XDP がホストを学習し直すことがあるためです。

学習した entry から回線を特定できない場合は、bridge domain ごとに 1 度だけ警告します。
回線を記録するのは、最後にそのような segment で学習したホストだけです。そのうち FDB entry も neighbour もないものの記録は、domain ごとに 16,384 件までです。この設定がなければ何も記録しません。

異なる ESI で sequence number が同じ場合、GoBGP は自 PE の経路を残します。
受信側の Vinbero は異なる segment の受信経路から選ぶときに、next hop のアドレスが小さい PE を優先します。

どちらのモードでも、ホストが送った unicast フレームが core を通って同じ segment の別の PE に届くことがあります。
End.DT2U は、受信側で最後に学習してから 30 秒未満の動的な local entry を次の条件で残します。
entry に記録した port と VLAN が `--auto-esi-routes` を有効にした segment の回線を指し、外側の送信元がその segment のメンバーの RT4 の next hop と一致する場合です。
End.DT2M でも、BUM フィルタが学習を許す場合は同じ条件を使います。
core から届いたフレームでは学習時刻を更新しません。両方の PE がホストの移動とみなさずに RT2 を維持できます。

ホストが送信側 PE の別の回線へ移動すると、受信側 PE がローカルで最後に学習してから 30 秒以上経った後、最初に core から届くフレームで entry を置き換えられます。
segment 外の PE から届いたときは最初のフレームで置き換えられます。
この PE を通るホストの送信間隔が 30 秒以上になると、local entry が remote に変わり、次の FDB 照合で RT2 を取り下げることがあります。
RT4 の next hop とカプセル化の送信元が異なる場合や、回線が複数ある port で entry に回線の VLAN が残っていない場合も同様です。
この設定が有効な segment では、どちらのモードでもホストから再びフレームが届けば、bridge がすでに MAC を学習していても local entry に戻せます。

このオプションの確認には、回線の拡張情報を 1 回、segment に属する回線ではさらに segment の情報を 1 回検索します。XDP モードでは以前から回線の拡張情報を検索していました。
オプションが無効で、core から学習した送信元 MAC のフレームが回線側から届く場合の処理時間を測りました。segment に属さない tc モードの回線では、1 フレームあたり変更前の 146 ns から 161 ns になりました。
segment に属する回線では、tc モードで 143 ns から 190 ns、XDP モードで 288 ns から 316 ns になりました。
同じマシンで `BPF_PROG_TEST_RUN` を使い、2 万フレームずつ 5 回測った平均値のうち最小の値です。tc モードの segment では、同じホストのフレームがほかの PE からも届き続けると、この処理が繰り返されることがあります。

VLAN が 0 のとき、どちらも同じ BD のタグなし回線があればその回線で判定します。
同じ port に別の BD の回線があっても、その回線を理由に local entry を残すことはありません。
vinberod は起動のたびに `state.json` に記録した回線から `headend_l2_ext_map` を作り直します。この map は pin しません。
pin した `headend_l2_map` にしか残っていない回線は再起動で segment との対応が失われます。ESI を指定して回線を作り直してください。

30 秒はローカルで最後に FDB entry を学習した時点から数えます。
tc モードでは netlink の再購読後などに watcher が bridge の FDB を読み直すと、学習時刻が更新されることがあります。
古い entry が bridge に残っていると、ローカルで最後にフレームを受け取ってから移動を検出するまでに 30 秒以上かかることがあります。

ある domain で稼働中の最後の回線が停止するか削除されると、その per-EVI RT1 を取り下げます。
広告対象がなくなるときは、ほかの PE がすべての alias group から自 PE を一度に外せるように、先に per-ES RT1 を取り下げます。
point-to-point 回線があっても、稼働中の最後の bridge 回線が停止すると RT4 を取り下げます。
split horizon には local bias を使います。Arg.FE2 による絞り込み、AC ごとの DF 選出、single-active の予備経路には対応していません。

**順次更新する手順**

自動広告を有効にする前に、同じ segment に接続するすべての PE を更新してください。
CE 側で回線を束ねてループを防ぎ、各 PE で DF 選出と split horizon の設定を揃えます。
RT1 と RT2 の `bgp.global.next_hop` には、PE の loopback interface に設定した到達可能な IPv6 アドレスを使います。locator の範囲外から選んでください。
RT4 の `--local-pe` にはカプセル化の送信元を指定します。BGP が設定する headend では `bgp.global.source_locator` の基底アドレスです。
受信側が SID から送信元を特定できるように、binding の `default_locator` と基底アドレスを揃えます。
route reflector で next hop を書き換えないでください。
`--local-pe` が `bgp.global.source_locator` の基底アドレスと異なると、`es create --auto-esi-routes` と `es list` に警告が出ます。
vinberod は不一致が解消するまで、segment ごとに 1 回だけ警告を記録します。RT1 と RT2 に別の loopback アドレスを使っても、この警告は出ません。
不一致が続くと、ほかの PE からフレームが届くたびに local entry が remote に変わり、回線側からも前述の上限まで通知が繰り返されることがあります。

リモート MAC の学習時、End.DT2U と End.DT2M は RT4 の next hop だけで segment のメンバーかどうかを判定します。
これが外側の送信元と異なると、同じ segment の別の PE が送ったフレームでも送信元 MAC を remote として学習することがあります。
この場合に `bd_peer_reverse_map` で代わりに判定できるのは split horizon だけです。同じ domain 内で送信元ごとに識別できる共有 segment は 1 つだけです。
Vinbero は local bias を使うので、他社製品と接続する前に双方向の転送を検証してください。
保守時間中に重複する手動広告を取り下げ、予備を含む全 PE で有効にします。受信側で RT4、per-ES RT1 の対象、alias、MAC 経路を確認してから通信を再開します。
設定を戻す場合も全 PE で揃えます。
既定では無効のままです。各 PE は自分の設定と回線の状態に従います。
RT4 や手動で広告した A-D 経路、古い A-D 経路が見えても、対向 PE が RT2 に ESI を載せているとは限りません。
分断時は両側で DF が選ばれることがあります。重複を許せない場合は外部で片側の転送を止めてください。

更新前に重複 MAC の警告を確認してください。
全 PE で有効にしても重複の判定は残るので、以前に重複と判定されたホストを 1 台しか広告しないことがあります。
ループや実際の重複がないことをまず確認します。
保守時間中にホストからの送信を止め、学習情報の期限が切れるのを待つか、広告元の回線を停止して、該当する各 PE でその MAC の受信 RT2 がすべて消えたことを確認します。
最後の移動から 180 秒待って履歴が消えてから通信を再開し、各 PE が再学習して広告することを確認します。

1 台だけが設定を無効にした場合や、RD の重複や RT 数の超過で ESI を 0 に戻した場合は、共有するすべてのホストの広告元がその 1 台に絞られることがあります。
ほかの PE は A-D 経路の広告を続けていても、MAC と MAC+IP の RT2 を取り下げることがあります。
無効にした PE がホストを再学習して大きな sequence number で ESI 0 の RT2 を広告すると、ほかの PE の `fdb_map` で local entry が静的な remote entry に置き換わることがあります。
Linux bridge に学習情報が残っていても、定期確認では広告を復旧できません。
その PE の session が切れた場合、残った PE が再広告するには、ホストが送ったフレームから再学習する必要があります。
Ethernet A-D の自動広告を無効にしても、`--df-link-tracking off` を指定しない限り RT4 は引き続き回線の状態に従います。
aliasing で転送先となった PE に local entry がないと、End.DT2U がその domain 内で unicast を flooding することがあります。
競合経路が残る間は再広告できません。graceful restart や long-lived graceful restart で保持した経路も対象です。
vinberod は確認が一巡するたびに 5 秒待ち、設定が無効な segment も含めて自 PE の広告の UUID を再確認します。
再広告には、現在も自 PE が広告を管理し、上記の規則で local FDB entry から稼働中の回線が決まり、自 PE がその all-active segment に接続していることが必要です。
entry は所有者のない動的なものに限ります。segment でこの設定が有効なら static entry も対象です。
IP 付きの経路では、さらに neighbour が残り、IRB の広告準備が整っていることを確認します。
GoBGP は登録時に、設定した L2 RT と import policy 適用後に残った L2 RT の両方で MAC と tag を照合します。
削除された L2 RT でも再広告を見送ることがありますが、sequence number の下限を決めるのは残った L2 RT だけです。
広告上の ESI が異なる経路、sticky の経路、sequence number が上限に達した経路があれば再広告を見送ります。
上記の接続を確認できれば、ESI が 0 の経路同士も共存できます。古い学習情報が残っていると、別の回線の ESI が 0 の経路を押しのけるおそれがあります。
最後の競合経路が消えてから、実行中の確認の残り時間、5 秒の待ち時間、次の一巡と経路の伝播にかかる時間を見込んでください。
policy、学習情報の消失、過負荷、繰り返すエラーがあると、復旧時間に上限はありません。
障害を検出するまでは停止した PE に転送され、復旧までは宛先不明の unicast が flooding されるか破棄されることがあります。
local FDB entry を失った場合は再学習が必要です。
v0.2.1 以前の Vinbero は、GoBGP によるこの取り下げを検知できません。
対向 PE の回線が切れると、古い PE にホストが接続したままでも、その MAC への経路がなくなることがあります。
対向 PE だけを更新しても、古い PE からの広告は復旧しません。
v0.2.1 を含む Vinbero の受信側は、どちらの RT1 も届く前から RT2 の広告元に直接転送できます。
その PE と segment の mass withdraw の印が残っている間は、per-ES RT1 が戻るまで直接転送を再開しません。
aliasing には per-EVI RT1 も必要です。
DF 選出の設定は PE 間で揃えてください。

**DF の選出**

同じ Ethernet Segment (ES) に接続する PE は、10 byte の ESI と ES-Import RT を載せた RT4 を交換します。segment ごとに `vinbero es create --df-election legacy|rfc7432` で DF 選出方式を指定します。更新時に省略すると前の設定を維持し、新規 segment と旧版 state file では既定の `legacy` になります。`legacy` では、自 PE の送信元を含む RT4 の IPv6 next hop のうち最小アドレスを持つ PE が segment 全体の DF になります。

`rfc7432` 方式では、同じ segment でも bridge domain (BD) ごとに DF を選びます。自 PE が接続する segment では、BGP・EVPN auto-advertise・自 PE の IPv6 送信元・RD のすべてが必要です。

- 候補リストの構築: RT4 では DF Election の algorithm 0 を追加機能なしで広報します。community の欠落や複数指定時も algorithm 0 を使い、peer が別方式や追加機能を求めた場合は警告を出して algorithm 0 を使います。各 PE は RT4 の originating router アドレスに自アドレスを加えて重複を除き、数値の昇順に並べます。IPv4 と IPv6 の混在時は警告を出し、zebra-rs と同様に IPv4 を先に並べます。split-horizon は引き続き outer IPv6 送信元と next hop を照合し、IPv4 next hop では照合できないため、route reflector で next hop を書き換えないでください。
- モジュロ計算と V の決定: 候補が N 台のとき、RFC 7432 §8.5 と RFC 8584 に従い、0 起点で `V % N` 番目の PE が split-horizon を通過したリモート BUM を転送します。2 台構成なら V=100 で 1 台目、V=101 で 2 台目となり、segment に BD が 1 つしかなくても同じです。V の既定値はその segment と BD に属する回線の最小 access VLAN ID (1〜4094) です。タグなし回線や VLAN 4095、あるいは peer が VNI/EVI (例: `70101`) を使う場合は、`vinbero hl2 create --df-id` で該当組の全回線に同じ値 (1〜4294967294) を指定してください。`--df-id auto` で自動選択へ戻し、省略時は既存値を維持します。必要な ID が不足している場合や指定が食い違う場合はエラーになります。RT4 には V が載らないため、各 PE の設定を必ず照合してください。
- `legacy` から `rfc7432` への移行手順と状態表示: まず全 PE を更新し、`legacy` のまま必要な `--df-id` を設定して `vinbero_l2_is_df` を呼ぶ plugin を再ビルドします。次に既存の `es create` 引数に `--df-election rfc7432` を加えて短時間で順次切り替えます。切り替え中は一時的に BUM の二重配送や欠損が起き得ます。
  たとえば V=101 で PE が 2 台なら、順位が先の PE だけが legacy の間は両方が転送し、後の PE だけが legacy の間はどちらも転送しません。
  初めて接続するときは、RT4 の広告に成功してから設定した待ち時間が経過するまで非 DF として扱います。
  起動時には、vinberod が BGP neighbor を追加してから待機を始めます。
  RT4 の広報に失敗すると、`es create` はエラーを返します。設定は保存されますが、自 PE は非 DF のままです。
  vinberod は RT4 の広告を 1 秒ごとに再試行し、FDB の照合時にも再試行します。
  RT4 の広告に成功すると待機を始めます。
  - `es list` の `DF_STATUS` 欄には、広報成功前が `RT4 not advertised`、既定の待ち時間中が `waiting` (変更した場合は `waiting (200ms)` など)、待ち時間が経過しても graceful restart の保持が続く場合が `waiting for graceful restart`、初回 map 更新失敗時が `map write failed` (成功まで 1 秒ごとに再試行)、順位書き込み完了後が `ready`、graceful restart 中に前回の順位を使える間だけ `held` と表示されます。
  - `vinbero es list` で候補、N、V が全 PE で一致し、各 BD の DF が 1 台だけであることを確認してください。旧版へ戻す前は全 PE を `--df-election legacy` と `--df-id auto` へ戻します。

手動で DF を指定できるのは `legacy` 方式のときだけです。

- operator による手動 DF (`es create --df-pe` または `es df-set`) の扱いは次のとおりです。
  - election がその segment について他 PE の RT4 を持たない間だけ有効です。EVPN を運ばない BGP PE がこれに該当し、自分を選ぶと全 PE が DF になります。他 PE の RT4 が届くと election の結果に切り替わります。その RT4 がすべて withdraw されたときは、手動指定の PE が停止している可能性があるため、自 PE を DF にします。
  - 手動 DF は、次の `es create` や `es df-set`、または再起動時に再び有効になります。前回 run の DF を保持する graceful restart では、保持終了後に他 PE の RT4 を未受信なら有効になり、前回 run で効いていた場合は維持します。残した DF が他 PE の場合、その PE が停止しているとどの PE も BUM を転送しなくなるため、vinberod は Warn ログを出力します。
  - `es df-set` は指定した DF を直ちに `esi_map` に書き込みます。他 PE の RT4 があれば、次に RT4 が更新または撤回されたときに DF を選び直します。
    `es create` や `es df-set` の直後に `esi_map` を読み取れない場合は、書き込んだ自 PE のアドレスを使って、コマンドが完了した時点で他 PE の RT4 が残っているかを判定します。
    RD のない segment では、その時点ですべての他 PE が RT4 を取り下げていれば、次の選出でも新しい手動指定が有効です。他 PE の RT4 が残っていれば、最後の 1 件が撤回されたときに自 PE が DF になります。
    `legacy` では回線の状態に応じて自 PE が RT4 を取り下げたときと再び広報したときにも、自 PE で DF を選び直します。手動指定は RT4 では伝わりません。全 PE で同じ DF を指定していても、復旧後はアドレスが最小の PE が DF になります。
  - 手動で指定した PE に代わって別の PE が DF に選ばれると、手動指定の効力は失われます。
    その後の選出で同じ PE が再び DF になっても、`es list` の `DF_STATUS` には `replaced <手動指定したアドレス>` が残り、`DF_PE` には選出した PE が表示されます。
    JSON では `replaced_df_pe_src_addr` に手動指定したアドレスが入ります。
    同じアドレスを再び指定する場合も `es df-set` を実行します。指定を取り消すには `es df-clear` を使います。
  - `vinberod` の稼働中に DF を手動で指定すると、指定後に初めて別の PE が DF に選ばれたときに限り、ESI と交代前後のアドレスをログに記録します。
    設定の書き込み中に交代し、コマンドが成功した場合は、応答で結果を返し、交代のログは出しません。
    コマンドが失敗した場合は、選出によって手動指定の DF が交代し、ロールバック後もその結果が残ったときに限り、交代を記録します。
    保存とロールバックの両方に失敗して、未保存の手動指定が残っただけでは、交代として扱いません。
    state file には手動指定したアドレスが残ります。
    再起動時には選出結果をもとに表示を更新し、復元した指定については交代のログを出しません。
  - EVPN auto-advertise が有効で `rd` を持つ segment は、自 PE の RT4 を使って他 PE が選出するため、RT4 の送出成否にかかわらず常に election に任せます。起動時・`es create` 時・RT4 受信時に選出します。ただし `local_pe_src_addr` が routable でない segment は RT4 が広報されず、他 PE はこの PE を除いて選出します。この PE 自身は自アドレスを含めて最小を選び、自アドレスが IPv4-mapped なら DF を書きません。EVPN を運ばない BGP session 環境では全 PE が自分を選んでしまうため、`rd` を付けないでください。
  - 手動広報した RT4 (`bgp advertise-evpn-es`) は考慮しないため、手動広報する segment には手動 DF を設定しないでください。`es create`、`es df-set`、`es df-clear` の応答と `es list` は election 後の `esi_map` 上の DF を返し、state file には operator 指定の DF を保持します。保存中は、変更がすでに `esi_map` に反映されていても、`es list` には変更前の確定した segment が表示されます。
    コマンドが変更前のエントリを読み取れなかった場合は、`es list` が `esi_map` から読み取ったエントリを表示します。
- `local_pe_src_addr` と RT4 広報の検証規則は次のとおりです。
  - `rd` 付きで `es create` した segment の自動広報 RT4 では、NLRI の originating router IP と next hop の両方に `local_pe_src_addr` を設定し、`bgp.global.next_hop` は使いません。前述のとおり、RT4 による split horizon の判定では、この next hop と外側の送信元を照合します。route reflector で next hop を書き換えると `legacy` の DF 選出と両方式の split-horizon に影響します。
  - `es create` で `local_pe_src_addr` を変更すると、アドレスが NLRI の一部で自動置換されないため、`rd` の変更有無にかかわらず旧アドレスの RT4 を撤去してから新 RT4 を広告します。
  - BGP speaker が有効なとき、attached segment の `es create` は routable でない `local_pe_src_addr` (IPv4、IPv4-mapped、`::`、loopback、link-local、multicast) を拒否します。RT4 で広報できず複数 PE が DF になり得るためです。`legacy` の `--df-pe` や `es df-set` も同様の検証を行い、`es df-set` では空や `::` も拒否します。DF なしにするには `es df-clear` を使ってください。
  - BGP 無効時はこれらの検証を行わず、`es df-set` の空や `::` は `es df-clear` と同じ動作になります。BGP 無効時や旧版で保存された非 routable アドレスの segment も起動時に復元されますが、BGP 有効時は Warn ログを出すため routable なアドレスで作り直してください。非 routable な `local_pe_src_addr` の RT4 は広告せず、既広告分も撤去します。不正な手動 DF は `es df-set`、`es df-clear`、または election で上書きされるまで残ります。
- EVPN auto-advertise が RT4 の撤去に失敗すると、ほかの PE がこの PE を引き続き DF に選ぶことがあります。
  `vinberod` は `es delete` の後も、1 秒ごとに撤去を再試行し、FDB の照合時にも再試行します。
  同じ ESI と RD で RT4 の広告に成功すると、その組の再試行を取り消します。
  以前の RD の撤去は引き続き試みます。
  撤去待ちになったときに一度だけ、警告に ESI と RD を記録します。
  撤去待ちの件数は `vinbero_bgp_evpn_export_rt4_pending_withdrawals` で確認できます。
- ESI の検証規則 (RFC 7432 §5): ESI は 10 octet で先頭 1 octet が type です。`vinbero es create`、`bgp advertise-evpn-mac` / `advertise-evpn-es` / `advertise-evpn-ad`、`hl2 create`、`bd-peer create` の `--esi` に共通で適用し、不正値は補正せず誤った octet と期待形式をエラーで返します。
  - type 0 (任意): 続く 9 octet は任意です。全 0 は single-homed を表します。
  - type 1 (LACP): system MAC 6 octet、port key 2 octet、末尾 1 octet は `0x00` です。
  - type 2 (bridge protocol): bridge MAC 6 octet、priority 2 octet、末尾 1 octet は `0x00` です。
  - type 3 (MAC): system MAC 6 octet、local discriminator 3 octet です。予約 octet はありません。
  - type 4 (router ID): router ID 4 octet、local discriminator 4 octet、末尾 1 octet は `0x00` です。
  - type 5 (AS): AS 番号 4 octet、local discriminator 4 octet、末尾 1 octet は `0x00` です。
  - type 6 以上は未定義のため受け付けません。末尾が `0x00` でない type 1、2、4、5 は受信側 GoBGP が UPDATE 不正として session を切断する原因となるため拒否し、type 6 以上も RFC 7432 に定義がないため広告しません。
- BUM 転送の抑制と回線削除順: BUM 受信時は DF だけが顧客へ転送し、非 DF は該当 segment の port へ送りません。実装は data plane の `es_rx_verdict` ([es_filter.h](../../../src/l2vpn/es_filter.h)) です。DF 判定と受信側 split-horizon が効くのは、`esi_map` がその segment を接続ありとして保持する間だけです。回線 (`hl2 create --esi`) を残したまま `es delete` や非接続の `es create` を行うと、End.DT2M はその回線を除外しなくなり、非 DF からの BUM 配送やループが発生します。なお送信側は回線の ESI を直接読むため同 ESI peer の除外は続きます。操作自体は成功し警告ログを出すため、必ず segment より先に回線を削除してください。
- `es create --mode`: redundancy mode の記録だけであり転送処理は参照しません。`SINGLE_ACTIVE` も `ALL_ACTIVE` と同じ転送になり、非 DF が止めるのは segment 向け BUM だけで既知 unicast は両方向転送します。`SINGLE_ACTIVE` 指定時は `es create` 時と起動時に警告ログを出します。RT1 の自動広告には `ALL_ACTIVE` が必要です。remote PE の aliasing を止めるには Single-Active bit 付きの per-ES RT1 (`bgp advertise-evpn-ad --single-active`) を手動広報してください。詳細は [ecmp.md](ecmp.md) を参照してください。
- split-horizon (RFC 9252 Local Bias): ある PE が受けた BUM を、同じ ES の別 PE 経由で共有顧客へ再 flood しないよう、受信フレームの outer source (相手 PE の encap source) を鍵に抑止します。
  - 受信側 End.DT2M は、frame の outer source がその BD で自 PE と同じ ES に接続する member だと RT4 で判明している場合、その ES の port へ送りません。RT4 で決まらないときは、PE ごとに ESI を 1 つしか持たないため、その PE の `bd_peer_reverse_map` エントリが持つ ESI が自 PE の接続先 ES のいずれかに一致すれば BD の全 segment port へ送りません。ただし port ごと判定の BD では、その ESI の segment について RT4 が相手 PE を member として認識していれば、全 segment を RT4 だけで判定します。
  - `bd_peer_reverse_map` の ESI は、FDB を他 RT2 が持っている場合も含め、その PE から受信して BD に取り込んだ全 RT2 から決定します。最後の RT2 ではなく全 RT2 から算出するため、非ゼロ ESI の RT2 が 1 つでもあればその最小 ESI を採用し、すべて single-homed なら 0 にします。これにより ES MAC の withdraw 後に single-homed MAC が残った場合や、ES MAC の後に single-homed MAC を受けた場合でも一貫します。同一 PE が 1 つの BD で同じ outer source になる複数 End.DT2U SID を使う場合もエントリは 1 つで、全 SID の RT2 から ESI を算出します。
  - それら SID の peer は `bd_peer_l2_ext_map` にも同じ ESI を持ち、plugin の `vinbero_l2_dst_peer_esi` がこれを参照します。ESI が 0 のときはエントリを置かず、出力 ESI を全 0 にして `-1` を返します。この entry は peer とともに削除します。参照先 SID の RT2 がすべて withdraw されると、共有の `bd_peer_reverse_map` の entry を残存 RT2 を持つ別 SID の peer へ向き直します。
- port 単位のフィルタリング (RFC 7432 §8.3 / §8.5): DF と split-horizon が除外するのは、BD 全体ではなく対象 segment の port だけです。
  - BD の全 port が単一 segment に属する場合はフレームごとに 1 回判定します。segment 外の port と混在する BD や複数 segment を持つ BD では AC device 単位で判定します。segment port を持たない BD は DF 判定を行わず、split-horizon は `bd_peer_reverse_map` の ESI 一致時に BD 全体で drop します。
  - 除外 port がなければ従来どおり bridge (xdp モードでは devmap) へ渡し、全 port 除外なら drop します。一部 port だけを除外する flood は、BUM モードが tc でも xdp でも、送信元 PE アドレスを XDP metadata へ積んで tc へ渡し、`vinbero_tc_ingress` が対象外以外の AC device へ 1 つずつ clone 送信します。driver が XDP metadata 書き込みに非対応の場合は、表を持たない BD と同様に BD 全体へ単一判定を適用します。bridge の flood を使わないため除外 port への漏洩はありませんが、AC でない bridge port への配送や STP など bridge 機能は効きません。
  - 表にない device 宛ての既知 unicast は一部除外 flood として tc へ渡します。除外 port 宛ての既知 unicast は drop し、それ以外は従来どおり転送します。segment を共有する PE からのフレームでは、自 PE 側で local の可能性があるため送信元 MAC を remote 学習しません。
  - control plane が構築する port 表 (`bd_es_port_map`) の上限は BD ごとに 32 device、8 segment です。表に入る BD 数の既定値は 1,024 です（`settings.entries.headend_l2.capacity`）。AC の VLAN ID が揃っていない BD は tag 書き換えが clone と一致しないため表を作らず、segment 上の最小 `(ifindex, VLAN)` の判定を BD 全体へ適用して警告を記録します。
  - 送信側では、`bd-peer create --esi` で ESI を付けた flood peer が送信元 AC と同 segment なら複製を省きます。この ESI は、その peer の BD port がすべて該当 segment にある宣言となります。RT3 (IMET) は ESI を運ばないため、BGP 由来の flood peer にはすべて複製し、除外 port は受信側で決定します。

![2 台の PE が BUM フレームを受け取り、PE1 だけが VLAN 100 の共有 CE へ転送します。](shared-segment.svg)

この図は、2 台の PE が RFC 7432 モードで DF 選出を終えた状態で、segment 外の PE から BUM フレームが届く例です。送信元 PE は RT3 で得た 2 台の宛先へフレームを複製して送りますが、候補が 2 台のため VLAN 100 では rank 0 の PE1 だけが共有 CE へ転送します。V = 101 を使う別の bridge domain があれば、そちらは PE2 が転送します。

### DF election の収束 (RT4 と es create の到着順)

RT4 は自 PE が接続する前から記録しますが、DF を選出するのは接続済みの ESI だけです。待ち時間が終わると、接続前に受け取った RT4 も候補に含めます。次の上限は origin と next hop のそれぞれに適用します。

crafted RT4 の氾濫による membership の無制限な増加を防ぐため、件数には上限を設けています。

- 未接続を含む全体上限: segment ごとに member PE 32 個、全体で segment 256 個、path 8192 本です。
- 接続済み segment の優遇: 自 PE が接続する segment には全体上限の 2 つを適用せず、member 32 個と member ごとの path 8 本 (RD と neighbor の違い、接続前の記録は消去対象外) だけを適用します。他 segment の RT4 で表が埋まっても自 PE の接続 segment が選出漏れしないようにするためであり、接続 segment 総数は `esi_map` の 256 entry で制限されます。
- 上限超過時の replay: 上限で拒否した RT4 は保存しません。後からその segment が接続された場合、最初に接続を検知した処理 (`es create` または同 segment の次の RT4) が EVPN 経路の replay を要求して取り込みます。replay 完了までの election には入りません。接続済み segment でも、withdraw で member 枠や path 上限の空きができた場合 (PE の新アドレスが拒否されたまま旧アドレスが withdraw された場合など) に replay を要求します。
- `esi_peer_map` の更新と掃除: `esi_peer_map` (split-horizon が参照) に書くのは接続済み segment の member だけで、`es delete` や非接続の `es create` で削除します。RT4 受信時は該当 segment の member と、以前書き込み・削除に失敗して待機中の peer (全 segment 対象) を処理し、失敗分は [書き込みに失敗したときの再試行](#書き込みに失敗したときの再試行) で再試行します。全体上限を超過している状態で接続を外した segment は、作成・削除の繰り返しによる肥大化を防ぐため membership から消去し、再作成時に RT4 を replay します。

graceful restart で前回のエントリを再利用できるときの扱いは、方式によって異なります。

- `rfc7432` では前回の N と順位を維持したまま origin を集めます。最初の EVPN End-of-RIB の到着、再起動時の掃除、segment の差し替えのいずれかで保持を終了します。すでに順位が決まっており `rfc7432` のまま接続と `local_pe_src_addr` を維持している場合は待たずに選び直します。`rfc7432` への切り替え、再接続、または送信元アドレス変更時は RT4 の広告に成功してから設定した時間だけ待ちます。保持中に回線の停止で RT4 を取り下げると、前回の順位を消します。保持が終了し、かつ RT4 の再広告に成功してから設定した待ち時間が経過するまで、自 PE は非 DF のままです。
- `legacy` の場合 (`pin_maps.enabled: true` の graceful restart): `esi_map` と `esi_peer_map` が前回 run の DF と member を保持し、最初の EVPN End-of-RIB 到着 (未到着なら再起動の掃除) まで保持を続けます。保持中は自 PE と受信 RT4 に加え、前回 run の残存 member と DF (operator 指定の DF なら通常起動と同様に維持) を候補に含め、`esi_peer_map` にも残します。受信後に取り下げられた候補は外れます。保持終了時に、どの RT4 も戻さなかった member を消して受信 RT4 から DF を選び直します。詳細は [persistence.md](persistence.md#ethernet-segment) を参照してください。cold start では DF が operator 指定か未指定 (全 PE 転送) のためこの待機は不要です。

### data plane の分担

入口の XDP は送信元 MAC を学習したあと、宛先 MAC に応じて転送先を振り分けます。宛先が gateway MAC なら IRB に進みます。遠端の unicast なら FDB から対向の peer を引いて End.DT2U に向けて encap し、peer が見つからなければ kernel へ渡します。ローカルの unicast は通常 bridge が配送します。XDP が直接配送するモードの BD では学習済みの port へ redirect し、受信 port に戻るフレームは drop します。

グループアドレス宛てのフレームや FDB に一致しないフレームは、End.DT2M に向けて [BUM 転送](fdb_vrf.md#bum転送) します。tc モードでは copy device 上の `vinbero_tc_ingress` が複製したフレームを encap し、XDP モードでは直接複製できます。送信側は複製の前に split horizon を適用し、受信側は decap 前に外側 IPv6 の送信元で split horizon を調べ、次に DF を調べます。全 port が対象外ならその場でフレームを破棄し、一部なら decap 後の配送時に mask で該当 port を除きます。interop の検証構成は `examples/interop-clab/scenarios/evpn-2site` (RT2/RT3) と `evpn-multihoming` (RT4 DF + split-horizon) を参照してください。

## SRv6 MUP (mobile user plane)

### 概要

SRv6 MUP (RFC 9433、draft-mpmz-bess-mup-safi) は、モバイルの GTP-U セッションを SRv6 へマッピングするサービスです。5G では gNB と UPF の間 (N3) を GTP-U で運びます。これを SRv6 segment に載せ替えるとコアを純粋な IPv6/SRv6 fabric にでき、per-UE のトンネル状態をコアの中間ノードから排除できます。

役割は 3 つに分かれます。MUP Controller (MUP-C) が UE セッション状態を BGP で配布し、MUP Gateway (MUP-GW) が access 側で GTP-U と相互接続します。MUP Provider Edge (MUP-PE) は data 側で DN へ届けます。AFI/SAFI は IPv4 MUP が 1/85、IPv6 MUP が 2/85 です。L3VPN や EVPN と同じく RD で経路を一意にし、RT で VPN の所属を決め、SID は Prefix-SID で運びます。

### route type と方向

MUP は経路の種類で役割が分かれ、方向ごとにペアになります。

- T1ST (session transformed type 1): per-UE の downlink セッションです。UE prefix・TEID・QFI・gNB endpoint を運び、MUP-PE が消費します。
- T2ST (session transformed type 2): uplink の aggregate セッションです。endpoint と可変長の TEID prefix を運び、MUP-GW が消費します。
- ISD (interwork segment discovery): interwork segment の到達性を表します。MUP-GW が広報し、T1ST の SID 解決に使います。GoBGP v3.6 や v3.7 のようにアドレス全体を送る peer もありますが、GoBGP は prefix 後ろの余分な octet を無視し、送信時は prefix に必要な octet だけを送ります。どちらの形式の withdraw でも同じ経路を取り消しますが、prefix 長に必要な octet が不足している場合はエラーです。GoBGP v3.6 と v3.7 は短い形式を受け取れず、アドレス全体より短い ISD を受けると session の MUP を無効にするため、該当する ISD は policy で止めて送らないでください。同様に、T1ST でも UE prefix がアドレス全体より短いと draft 形式と区別できず TEID を誤読するため、これらの版の peer には host prefix で送らせてください。
- DSD (direct segment discovery): direct segment の到達性で、MUP Extended Community の segment id を持ちます。MUP-PE が広報し、T2ST の SID 解決に使います。

ペアは downlink が T1ST + ISD、uplink が T2ST + DSD です。T1ST は TEID を exact 値で運びます。一方 T2ST は TEID を可変長 prefix で運び (`EndpointAddressLength` が endpoint と TEID の有効ビットを覆います)、1 経路で TEID 範囲を集約できます。これが uplink の data plane の選択を決めます。

TEID が 0 の T1ST は不正な経路です。
Vinbero は同じ path から同じ RD と UE prefix で届いていた T1ST の撤回として扱います。
T1ST の経路のキーには TEID が含まれないため、前の TEID が違っていても撤回されます。
import policy が拒否した更新を GoBGP が新しい TEID 付きの撤回に変えた場合も同じです。
SDK の MUP controller も TEID が 0 の T1ST を使いません。

Vinbero が追跡する ISD と DSD はそれぞれ 1,024 件、T1ST と T2ST はそれぞれ 4,096 件までです。
どの上限も IPv4 と IPv6 の合計に適用します。表が満杯で新しい経路を取り込めなかった場合、Vinbero はその経路の family を記録します。
その表に空きができると、EVPN RT1 の再試行とまとめて、記録した family の loc-rib を読み直します。
たとえば、IPv6 の ISD を取り込めなかった後に IPv4 の ISD が削除されると、`mup_ipv6` の loc-rib を読み直します。
読み直す前に撤回された経路は取り込みません。再び上限に達して取り込めなかった経路は、次に空きができるまで待ちます。
loc-rib を読み直すときは、ISD と DSD の変更を処理した後で全 session を一度に確認します。読み取りが途中で失敗しても、そこまでに受け取った経路で確認します。
T2ST を撤回しても、Vinbero が uplink のエントリを削除するまで、その T2ST の枠は空きません。
`mup_uplink_v4_map` と `mup_uplink_v6_map` の上限はそれぞれ 4,096 件です。

Vinbero は MUP の経路ごとに、peer と path ID の組み合わせを区別して最大 32 本の path を保持します。
long-lived graceful restart で保持していることを示す community `LLGR_STALE` (RFC 9494) が付いていない path を優先します。
同じ条件なら、到着順によらず peer アドレス、path ID の順で選びます。
先頭の path でセッション (T1ST、T2ST) または discovery 経路 (ISD、DSD) が決まります。

撤回や受け入れられない更新が届くと、その送り元の直前の path だけを取り除きます。
該当するのは次のいずれかです。

- T1ST の TEID が 0 の場合
- gNB endpoint や discovery 経路の SID が使えない場合
- セッションが後述の RT フィルタで拒否された場合

セッション経路自身の Prefix-SID が使えない場合 (`::` など) は、その SID を無視します。SID は ISD (T1ST) か DSD (T2ST) からだけ解決し、一致する経路がない間は何も登録しません。
ほかに path が残っていれば、その中で最も優先順位の高いものを使います。
このため route reflector が 2 台あれば、片方から撤回が届いても転送を続けられます。
最後の path が消えると経路を撤去します。
先頭の 32 本に入らなかった path は、再広報かローカルの MUP 経路表 (Loc-RIB) の再処理で戻ることがあります。

### セッション経路の取り込み

Vinbero は T1ST と T2ST の経路について、`mup_ipv4` と `mup_ipv6` の family ごとに import RT を照合します。
複数の binding に一致した場合は、名前が辞書順で最初の VRF にセッションを取り込みます。

binding にその family の import RT か export RT を設定することを、family の宣言と呼びます。
どの import RT にも一致しないセッションの path を拒否するのは、その family の宣言があり、かつ `bgp.global.mup_default_allow` が無効のときだけです。
この条件で export RT だけを設定し、どの binding にも import RT がなければ、その family のセッションはすべて拒否されます。
宣言がない場合や `bgp.global.mup_default_allow` が有効な場合は、一致しないセッションを global VRF (VRF ID 0) に取り込みます。

ISD と DSD の discovery 経路は VRF をまたいだ SID 解決に使うため、このフィルタの対象外です。
先に受け入れた path を撤去できるように、撤回も対象外です。

### SID 解決 (segment discovery)

L3VPN や EVPN は service SID を経路自身の Prefix-SID で運びます。MUP では RFC 9433 §3 に従い、セッション経路が segment discovery 経路から SID を解決することもできます。controller はセッション状態だけを配り、SID は各 gateway や PE が相手の discovery 経路から引きます。

- T1ST → ISD: gNB endpoint を含む ISD prefix の longest-match で interwork SID を解決します。同じ prefix 長の ISD の間では RFC 9494 §4.4 に従い `LLGR_STALE` のないものを優先し、次に SID の小さいものを選びます。prefix の長い stale な ISD は別経路のため、prefix の短い stale でない ISD より優先します。gNB endpoint が未指定または解釈できない T1ST は downlink を install せず、withdraw と同じく同一 path から置き換えるセッションを撤去します。
- T2ST → DSD: 同じ segment id を持つ DSD から direct SID を解決します。同じ segment id の DSD が複数ある場合は、`LLGR_STALE` のないものを優先し、次に SID の小さいものを選びます。
  - segment id は MUP Extended Community の Direct Segment Identifier で、draft-ietf-bess-mup-safi-01 §3.2 の 3 形式 (2-octet AS、IPv4 address、4-octet AS) すべてを読み取ります。sub-type が値の形式を決めるため、sub-type と 6 octet の値の両方が一致したときに同一 segment id とみなします (§3.3.12)。Vinbero が広報する DSD と T2ST は 2-octet AS 形式だけを使います。
  - Go の control-plane SDK の MUP projection (`sdk/go/cplane/mup`) も 3 形式すべてを読み、sub-type と 6 octet (`DirectSegment.SubType`、`High`、`Low`) で照合します。ただし applier と異なる点が 3 つあります。SDK は値 `0:0` の 2-octet AS identifier を有効な segment として扱いますが、applier は identifier なしと区別できません。また SDK は Direct Segment Identifier を 2 つ持つ経路や、Interwork Segment など他 sub-type の MUP Extended Community を持つ経路を退けます。applier は先頭の Direct Segment Identifier を使い、残りを無視します。
- fallback: セッション経路が自身の Prefix-SID を載せる構成も可能であり、discovery で解決できない場合の fallback になります。

解決は同じ VPN の中に限定します。所属の判定は L3VPN と同じく RT で行い、セッション経路と discovery 経路の RT リストが少なくとも 1 つ重なるときだけ解決の候補にします。RD は広報者ごとに経路を一意にする鍵であって VPN の境界ではないため、cross-vendor 構成で同じ VPN の経路が別々の RD で届いても解決できます。RT が重ならない限り、別 VPN の経路がより具体的な prefix や同じ segment id を広報して他セッションの SID を奪うことはありません。

BGP は到着順を保証しません。discovery 経路が後から届いたら同型の全セッションを再解決し、deferred だったものを install します。discovery を withdraw したら依存セッションを撤去します。解決結果が一意に決まるよう、ISD の longest-match が同じ長さで並んだときも DSD の segment id が衝突したときも最小の SID を決定的に選びます。これにより map の反復順でデータプレーンが揺れるのを防ぎます。

### 広報の wire format

ISD と DSD を広報するとき、Prefix-SID には SID とともに endpoint behavior を載せます。

- ISD の behavior: End.M.GTP4.E または End.M.GTP6.E を載せます。T1ST が自身の SID を載せる場合も、behavior から downlink の合成可否を判定する受信実装に合わせ、gNB endpoint の family に応じた End.M.GTP4.E または End.M.GTP6.E を載せます。
- DSD の behavior: SID を longest-match で覆う SID function の End.DT4 / End.DT6 / End.DT46 を載せます。該当する SID function がないときはアドレス family に合わせて End.DT4 / End.DT6 を載せ、SID を示した warning を出力します。REPLACE-C-SID locator の SID では、VPN 経路と同様にその behavior の REPLACE-C-SID 版 (RFC 9800) を載せます。
- SID Structure sub-sub-TLV (RFC 9252): locator block で next hop tracking を行う受信実装が構造不明の SID を unreachable 扱いするのを防ぐため、SID が登録済み locator に属する場合はその構成から導いて載せます。複数 locator が該当するときは払い出し元 locator を優先し、記録がなければ longest-match の locator を使います。locator に属さない SID では省略します。

SID Structure の具体的な決定規則と自動再広報の挙動は次のとおりです。

- ISD の function 長と argument 長: argument が `args_offset` から始まり locator の function 長と一致しない場合があるため、SID を実行する End.M.GTP4.E / End.M.GTP6.E から導きます。SID を longest-match で覆う SID function を引き、locator block 長と locator node 長は locator から、function 長は `args_offset * 8` から locator 長を引いた値、argument 長は End.M.GTP4.E なら 72 (IPv4 DA と Args.Mob.Session)、End.M.GTP6.E なら 40 (Args.Mob.Session) とします。たとえば locator が `32/16/16/64` で End.M.GTP4.E の `args_offset` が 7 なら、ISD は `32/16/8/72` を広告します。
- ISD の fallback と警告: 該当 SID function がない場合、behavior が ISD の期待 (IPv4 なら End.M.GTP4.E、IPv6 なら End.M.GTP6.E) と異なる場合、function 長が 0 以下になる場合 (受信側が function 長 0 の構造を拒否するためです)、または argument が 128 bit を超える場合は、locator 由来の構造のまま広告して SID を示した warning を出力します。
- T1ST・T2ST・DSD の構造: T1ST と T2ST は locator 由来の構造を使います。DSD の argument 長は運用者が広告する VPN 経路と同じで、対応する REPLACE-CSID の service prefix が登録されているときだけ非ゼロになります。
- 自動再広報の契機: `sid create`、`sid delete`、`sid flush`、`sid hold release` (`SidFunctionService`) による SID function の変更、SID hold 掃除による hold 終了 (hold 済みアドレスが短い SID function を隠すため)、または `locator create` / `locator delete` による locator 変更が起きると、`mup create` と `bgp advertise-mup` の ISD・DSD のうち影響する prefix を含むものを導き直し、構造や behavior が変わった経路を再広告します。`settings.pin_maps.enabled: false` の再起動で SID function 再作成前に復元された経路も、最初は locator 由来構造で出て SID function 作成時に直ります。なお、cplane plugin や VRF auto-advertise など他部品が登録する SID function の変更では自動再広報しないため、変更後に `mup update` または `bgp advertise-mup` で広告し直してください。

T1ST の NLRI framing は draft-mpmz-bess-mup-safi の版で異なります。Vinbero は source 付きの `-03` 形式と source なしの `-01` 形式の両方を decode します。`-01` のみを話す peer との interop のため、source なしの広報は `-01` 形式 (末尾の `SourceAddressLength` を省略した 23 byte) で送信します。

### data plane の分担

downlink と uplink で lookup キーが非対称で、これはセッション経路が運ぶ情報に対応します。

- downlink (T1ST): MUP-PE が UE prefix に対し、interwork SID へ Args.Mob.Session (gNB、TEID、QFI) を合成して H.Encaps します。受信側 MUP-GW の End.M.GTP4.E が SID 宛先から gNB/TEID/QFI を実行時に読み、GTP-U を gNB へ送ります。SID がセッション情報を内包するので、End.M.GTP4.E はセッション非依存に一度設置すれば足ります。GTP6 も同型で、Args.Mob.Session には TEID と QFI だけを載せ、gNB の IPv6 は End.M.GTP6.E 側の aux 設定から取ります。
- uplink (T2ST): MUP-GW が 2 段で dispatch します。まず endpoint に H.M.GTP4.D_TEID の gate を置いて GTP-U を変換対象と認識させ、次に GTP-U の TEID で mup_uplink_v4_map (LPM) を最長一致 lookup して direct SID へ encap します。T2ST が TEID を可変長 prefix で運ぶため、exact HASH でなく LPM になります。受信側 MUP-PE の End.DT4 が inner IP で DN へ届けます。GTP6 も同型で、H.M.GTP6.D_TEID と mup_uplink_v6_map を使います。

downlink で引数を書き込む位置 (`args_offset`、SID 先頭からの byte 数) は、interwork SID とともに届いた SID Structure から導きます。ISD で解決したときは ISD の値を使います。T1ST 自身の Prefix-SID へ fallback したときは、T1ST の SID Structure と endpoint behavior を使います。

gNB endpoint の family に応じて、IPv4 なら GTP4、IPv6 なら GTP6 として扱います。GTP4 の引数は gNB IPv4 と Args.Mob.Session の 9 byte で最大 offset は 7、GTP6 の引数は Args.Mob.Session の 5 byte で最大 offset は 11 です。offset には locator block・locator node・function の合計長を byte に換算した値を使います。argument 長を通知しない gateway に配慮して 0 も受け入れるため、GTP4 の `32/16/8/72` と `32/16/8/0` はどちらも offset 7、GTP6 の `32/16/16/64` は offset 8 です。SID Structure がないときは offset 7 とし、受信側 End.M.GTP4.E / End.M.GTP6.E の `args_offset` と運用で揃えてください。次の条件に当たる場合は downlink を install せず、前の広告で install した headend も撤去します。

- endpoint behavior が 0 (未通知) または Opaque (`0xFFFF`) 以外で、gNB family に対応するもの (IPv4 なら End.M.GTP4.E、IPv6 なら End.M.GTP6.E) ではない場合
- SID Structure が transposition を示す、locator block 長と locator node 長がともに 0 である、または function 長が 0 である場合
- function の終わりが byte 境界にない、または上記の最大 offset を超える場合
- argument 長が 0 でなく、かつ引数の長さより短い場合

longest-match で選んだ ISD が拒否されても、より短い ISD や T1ST 自身の SID には切り替えません。ISD 受信ごとに導いた offset とその根拠 (SID Structure の長さまたは既定値 7) を `MUP ISD downlink args offset` として info ログに 1 行出し、拒否時は広告ごとに 1 回 warning を出します。SID Structure だけを変えた再広告でも新しい offset で再合成して install し直します。この判定は SDK の `mup.ArgsOffset` と同じ規則です。

uplink の状態は VRF 単位に分離できます。しくみは次のとおりです。

1. VRF に `vinbero vrf ac-add` で ingress access circuit (`{interface, VLAN}`) を宣言します。その VRF には `vrf.Manager` が割り当てた `vrf_id` が付きます。
2. ingress front door が `ingress_vrf_map` を {ifindex, vlan} で引いて vrf_id を決め、`tailcall_ctx.vrf_id` に載せます。
3. import RT が一致した T2ST の F-TEID エントリは、その vrf_id をキーに含めて install されるので、複数の VRF が同じ N3 endpoint アドレス空間と TEID 空間を使っても衝突しません。
4. gate も headend エントリなので、入口の VRF で引かれます。そのため gate はセッションの VRF に置き、{VRF, endpoint} ごとに参照を数えます。同じ endpoint でも VRF が違えば別の gate です。
5. T1ST の downlink も、セッションの VRF に {VRF, UE prefix} で書きます。DN 側の口はその VRF の AC にします。

入口の VRF に gate かセッションがなければ、GTP-U はそのまま通過します。
ほかの VRF は検索しません。
AC と BGP binding は名前で同じ VRF を指しますが、binding を変更しても入口の分類は変わりません。
`examples/interop-clab/scenarios/mup-2site-multivrf` では、{endpoint, TEID} が同じ 2 つの VPN を入口の interface で分けています。

RT の変更や binding の解除後は、既存のセッションにも同じ取り込み条件を適用します。
その family の最後の宣言を外すと、一致しなくなったセッションは global VRF に移ります。
宣言が残っていて `bgp.global.mup_default_allow` が無効なら、一致する path がなくなったセッションを撤去します。
MUP の Loc-RIB を再処理するので、後から追加した binding でも受信済みの経路を取り込めます。
移動先のエントリが空いていれば、通常は移動先に書き込んでから元のエントリを撤去します。
ただし、再起動時に引き継いでまだ書き直していないエントリは先に撤去します。

2 台の controller が同じ UE を広告する場合など、同じセッションを複数の RD が運ぶことがあります。data plane のキーには RD が入らないため、install されるのはそのうちの 1 つのセッションだけです。

| entry | キー |
|---|---|
| T1ST の downlink | {VRF, UE prefix} |
| T2ST の uplink | {VRF, endpoint, TEID, TEID prefix 長}。prefix 長より後ろの TEID の bit は数えません |
| エントリの owner (T1ST、T2ST 共通) | 自 AS 番号とセッションの RD |

同じ RD のセッション同士でも、TEID の違いが prefix 長より後ろの bit だけならキーは同じです。
通常は先に install したセッションがエントリを使い続けます。
同じキーの別のセッションは空きを待ちます。
待機中の T2ST は gate の参照を持ちません。
Vinbero は待機の開始と owner の交代を info レベルで記録します。
待機は書き込み失敗に数えません。

残っているすべての path に `LLGR_STALE` が付いたセッションを stale、それ以外を fresh と呼びます。
同じキーの fresh なセッションで SID が解決し、外側の送信元アドレスも使えるときは、stale なセッションがエントリを譲ります。
元のセッションが fresh に戻っても、それだけでエントリを取り戻すことはありません。

セッションが撤回されたり、SID を解決できなくなったり、VRF が変わったり、取り込みの対象から外れたりすると、Vinbero は同じキーのほかのセッションをすぐに調べます。
次の順で最初に install できるセッションが空いたエントリを使います。

1. 別の VRF に install 済みで、そこから移ってくるセッションを待機中のセッションより優先します。
2. 移動するセッション同士でも待機中のセッション同士でも、fresh なものを stale なものより優先します。
3. それでも決まらなければ、RD の 8 byte を type、administrator、assigned number の順で比較します (RFC 4364 §4.2)。
   たとえば到着順によらず `65100:2` が `65100:10` より先です。
   RD も同じなら、T1ST は UE prefix の文字列順、T2ST は TEID 順です。

binding の変更で複数のセッションが移るときは、同じ VRF に残るセッションを先に確認します。
次に移動先のエントリが空いているセッションを、上の順で 1 つずつ移します。
移動先が空かなければ、元のエントリを手放して待ちます。
移動先が循環するときは、先頭のセッションの移動先を使っているセッションがエントリを手放し、待機に回ります。
再び install するには外側の送信元が必要です。
GTP4 の downlink では、後述の方法で IPv4 アドレスを埋め込んで送信元を作ることもできます。
書き込みや撤去に失敗すると再試行するため、別のセッションがエントリを得ることがあります。

graceful restart で前回のエントリを残している間は、同じ owner だけがそのキーを使えます。
同じ owner でキーが重なるときは、再受信した順に、最初に書き込めるセッションがエントリを引き継ぎます。
再起動後の掃除の時点で、同じ owner、キー、VRF のセッションを再受信し、SID が解決していれば、エントリを引き継げます。
書き込みの再試行や source locator を待っている間も引継ぎができます。
書き直すか撤去するまで、前回のエントリで転送を続けます。
掃除では引き継がれなかったエントリを撤去します。
撤去に失敗した場合、別の RD の T1ST は再試行の成功を待ちます。別の RD の T2ST はエントリの書き込みを試み、撤去が成功するまで書き込みの失敗をログに出します。

GTP4 の downlink では、outer IPv6 の送信元が GTP-U の外側 IPv4 送信元の運び手を兼ねます (RFC 9433 §6.6)。埋め込むには、次のようにします。

1. セッションの RD と同じ `rd` を持つ binding の `mup_gtp4_source_prefix` に、長さが /96 以下の IPv6 prefix を指定します。
   import RT で選ばれる VRF は別のことがあります。
   同じ RD の binding がない場合や複数ある場合、その RD では警告を出さずに埋め込みを無効にします。
2. 受信側の MUP-GW で End.M.GTP4.E を作るときは、`vinbero sid create` の `--gtp-v4-src-position` に prefix 長を bit 単位で指定します。
   この位置は BGP では通知されません。
   IPv4 の送信元を固定する場合は、代わりに `--gtp-v4-src-addr` を指定します。

prefix の直後に埋め込む address (anchor) は、次の順で選びます。

1. T1ST の Source Address が IPv4 の global unicast アドレスならそのアドレスです。draft-ietf-bess-mup-safi-01 は Source Address を SRv6 header の送信元とし (§3.3.9)、IPv4 の送信元については、設定した prefix から IPv6 アドレスを作ってよいとしています (§3.1.5.3、Source Address TLV についての記述)。
2. それ以外の場合は、同じ RD で IPv4 endpoint を持つ T2ST のうち、TEID prefix が downlink の TEID に一致するものを調べます。
   最も長く一致する TEID prefix を選びます。
   同じ長さなら fresh な T2ST を優先し、さらに同じ条件なら最小の IPv4 アドレスを選びます。
3. anchor がなければ locator から決めた送信元を使います。

5G では downlink の TEID を gNB が、uplink の TEID を UPF が割り当てます。
T2ST から UPF の N3 アドレスを得るには、downlink の TEID を含む TEID prefix を controller が T2ST で広報してください。
endpoint が未指定アドレス (`0.0.0.0` または `::`) の T2ST はログに記録し、uplink にも anchor にも使いません。
GTP6 では常に locator から決めた送信元を使います。

T2ST を撤回すると、uplink の撤去を再試行している間も、その T2ST は直ちに anchor の候補から外れます。
T2ST の増減や `LLGR_STALE` の有無が変化したときは、anchor アドレスが変わる UE prefix とその競合セッションだけを再評価します。
より長い prefix で anchor が決まっている downlink は、短い prefix が変わっても影響を受けません。
内容の変わらない T2ST の再広報では downlink を再評価しません。

送信元の prefix を設定していなければ、locator から決めた送信元を使います。
binding を変更すると、その RD で install 済みの downlink に新しい prefix を反映するか、locator から決めた送信元に戻します。

egress 側の End.M.GTP4.E / End.M.GTP6.E は、SRH 付き encap に加え、RFC 8986 §4.1.1 の reduced encap による単一 SID パケットも受理します。H.Encaps reduced で送出する送信側と相互接続するためです。

End.M.GTP6.E は RFC 9433 §6.5 の定める最後から 2 番目の SID としても動作します。

- Segments Left が 1 のとき: SRH がこの SID を含むか省くか (reduced SRH) によらず、SRH[0] の gNB へ GTP-U を送信するため、1 つの SID で複数台の gNB へ送信できます。SID の登録には引き続き `dst_addr` が必要ですが、この形のみ受ける場合は任意のアドレスで構いません。
- Segments Left が 0 または reduced encap のとき: SID の `dst_addr` を gNB として送信します。これは 1 SID あたり 1 台の gNB に向けた Vinbero 独自の形式であり、Vinbero の T1ST downlink は interwork SID のみの H.Encaps でこの形式を使います。
- 無効な Segments Left: End.M.GTP6.E で Segments Left が 2 以上のパケット、および End.M.GTP4.E (RFC 9433 §6.6 に従う最終 SID であり gNB を引数から取得) で Segments Left が 0 でないパケットは drop し、`SRH_INVALID_DROP` に計上します。

End.M.GTP6.E が送出する GTP-U/IPv6 の UDP checksum は、内側パケット全体にかかる計算を省くため 0 です。RFC 6935 と RFC 6936 で tunnel に認められた値であり、gNB 側で checksum 0 の UDP over IPv6 を受け付ける必要があります。Linux の通常 UDP socket は `UDP_NO_CHECK6_RX` オプションがないと破棄します。End.M.GTP4.E も checksum 0 で送出しますが、UDP over IPv4 ではすべての受信側が受け付けます。

ingress 側の H.M.GTP4.D と H.M.GTP4.D_TEID が変換するのは、分割されていない GTP-U/IPv4 パケットだけです。IPv4 fragment (More Fragments フラグあり、または Fragment Offset が非ゼロ) は届いたまま kernel へ渡します。先頭 fragment は内側パケットの一部しか持たず、後続 fragment は UE が制御できる payload で始まります。そのため任意の TEID を装った UDP/GTP-U ヘッダに見せかけられる恐れがあるためです。gNB が GTP-U を分割しないよう、N3 の MTU には内側 MTU に IPv4/UDP/GTP-U ヘッダ分の 36 byte を足した値以上を指定してください。PDU Session Container がある場合は 44 byte 以上 (任意フィールドがあればさらに加算) を足します。IPv6 fragment には Fragment header が付くため、H.M.GTP6.D も解析しません。

これらの GTP-U 変換には次の 4 つの制限があります。

- H.M.GTP4.D は GTP-U パケットの IPv4 source (gNB アドレス) を outer IPv6 source へ埋め込まず、headend entry の `src_addr` をそのまま使います。outer source から IPv4 source を読む End.M.GTP4.E (`gtp_v4_src_position`) は `src_addr` の該当バイトを受け取ってしまうため、静的な `gtp_v4_src_addr` を指定してください。
- PDU Session Container の後ろに 2 つ目の extension header が続くパケット (handover forwarding が PDCP PDU number を付ける場合など) は先頭の extension header しか読めないため、`GTP_DROP` に計上して破棄します。
- End.M.GTP4.E と End.M.GTP6.E は T-PDU 長をフレーム長から算出するため、Ethernet の padding が outer IPv4 total length / IPv6 payload length、UDP 長、GTP-U 長に含まれます。
- End.M.GTP6.D が変換できる SRH は 160 byte まで (9 segment と最大 8 byte の TLV) です。10 segment すべてを使う場合など 160 byte を超える SRH は per-CPU の `scratch_map` に収まりません。そのパケットは GTP-U のまま kernel へ渡し、kernel が送信元へ送り返す場合は破棄します (`SEGMENTS_LEFT_DROP`)。

interop の検証構成は `examples/interop-clab/scenarios/mup-2site` を参照してください。MUP-C・MUP-GW・MUP-PE・gNB・DN を模した環境で、controller が SID なしの T1ST/T2ST を、各 gateway/PE が SID 付きの ISD/DSD を広報します。これにより、解決だけで双方向の GTP-U ⇄ SRv6 が通ることを検証します。また downlink の outer 送信元が per-VRF prefix で UPF anchor を埋め込んでいることも検証します。gNB に届く downlink GTP-U の TEID と QFI が T1ST の値と一致することも assert します。

次の図は IPv4 での上りと下りの転送例です。上りでは MUP-GW が gNB から届いた GTP-U パケットの F-TEID を引き、一致すれば direct SID で MUP-PE の End.DT4 経由で DN へ渡します。F-TEID に一致しない場合は kernel へ渡します。下りでは MUP-PE が UE prefix 宛てのパケットを MUP-GW の End.M.GTP4.E へ encap し、MUP-GW がセッション引数を使って gNB へ GTP-U を送ります。

```mermaid
sequenceDiagram
    participant G as MUP-GW
    participant P as MUP-PE
    G->>P: direct SID (End.DT4)
    P->>G: interwork SID (GTP4.E)
```

## 広報方向

Vinbero は経路や SR Policy の受信に加えて広報も行えます。ローカルの顧客 prefix を service SID 付きの VPN 経路として広報でき、ローカル定義の SR Policy も SAFI 73 で広報します。広報した SR Policy は `{distinguisher, color, endpoint}` で管理して取り消しを行い、必ず route target または `NO_ADVERTISE` を付けます。詳細は [宛先の headend](#宛先の-headend-route-target-と-no_advertise) を参照してください。MUP も同様に、MUP-C が T1ST / T2ST を、MUP-GW と MUP-PE がそれぞれ ISD / DSD を広報できます。

広報経路の管理と取り消し、および producer 間の所有権の規則は次のとおりです。

- NLRI による取り消しと producer の所有権: この node が出す経路は全 family で NLRI によって取り消します。GoBGP は RIB を走査せずに対象経路を特定します。GoBGP がすでに経路を取り下げていても、key 所有者による取り消しは成功します。ある producer が広報中の経路を別の producer が別の key で引き継ぐことはできず、その広報はエラーで拒否されます。
- MUP 経路の鍵管理: route type ごとの鍵は、ISD が `{RD, prefix}`、DSD が `{RD, address}`、T1ST が `{RD, prefix}`、T2ST が `{RD, endpoint, TEID, TEID prefix 長}` です。
  - T1ST の TEID は鍵に含まれないため、同じ prefix に新しい TEID を広報すると前の経路を置き換え、削除・withdraw も TEID を参照しません。T1ST の RQI は経路とともに保存されて `vinbero --json mup list` にも表示されますが、NLRI に RQI フィールドがないため広報されず、受信側 PE は 0 として扱います。
  - T2ST の TEID は NLRI が運ばない prefix 長以降の bit を 0 にして扱うため、そこだけが違う 2 つの TEID は同一経路になります。削除・取り消しで一致する鍵がない場合は、同じ RD と endpoint の経路に対し指定 TEID (末尾 bit を 0 にしない値) を照合し、TEID 一致で prefix 長だけが異なる経路があればエラーでその長さを通知します。該当する経路がなければ成功を返します。短い `--teid-len` の経路に `--teid-len` を省いて TEID を渡した場合などは一致せず成功が返り経路が残るため、TEID は `vinbero --json mup list` の出力どおりに `--teid-len` と併せて指定してください。RD・endpoint・TEID が同じで prefix 長が異なる T2ST が 2 本ある場合、片方を削除した後に同じ削除を繰り返すと、もう片方が残っている間はエラーになります。
- MUP 経路の route target 自動追従: route target を指定しない MUP 経路 (`mup create` および `bgp advertise-mup`) は、RD に一致する VRF binding の該当 family (`mup_ipv4` / `mup_ipv6`) の export RT で広報します。該当 binding がない場合や同 RD の binding が 2 つ以上ある場合は RT を付けません。binding の作成・RT 変更・RD 変更・unbind で export RT が変わると新しい RT で広報し直します。失敗した経路は warning ログを出し、次の binding 変更・経路更新・再起動まで旧 RT のまま残ります。明示指定した RT は binding に追従しません。`vinbero mup list` は `MupService` の経路ごとに TEID 長、RQI、route target の一覧、route target が binding に由来するかどうかを表示します。
  `--json` での項目名は順に `teid_len`、`rqi`、`route_targets`、`route_targets_derived` です。
  binding の RT への追従を保つには、binding 由来を示す `route_targets_derived` を付けたまま `MupUpdate` に渡すか、`vinbero mup update` で `--route-targets` を省きます。
- EVPN 経路の producer 分離: EVPN 広報には EVPN auto-advertise (`vinbero:export`) と `bgp advertise-evpn-*` RPC (`vinbero:operator`) の 2 つの書き手があり、VPN 経路と同様に producer 名で所有権を分けます。どちらも RT1 から RT5 まで送信できます。RT1 の自動広告には `--auto-esi-routes` が必要です。片方が key を持つ間はもう片方の同一経路広報を拒否し、他方による取り消し試行では warning を出します。
  - auto-advertise や plugin が所有する VPN・unicast・EVPN 経路は operator から取り消せず、GoBGP がすでに取り下げていても RPC は所有者名付きでエラーを返します。operator 自身の記録を消した場合や所有者不在時は成功します。
  - `bgp withdraw` は `evpn` や `mup_ipv4` / `mup_ipv6` の key も受け付けますが保存済み記録は消さず、`bgp advertise-evpn-*` の経路は次回起動時に復元され、MUP 経路も消えません。一致しない key は何も消さずに成功を返し、一致する key は別 producer 所有として拒否されます。これらは対応する `bgp withdraw-evpn-*` または `mup delete` で取り消してください。
  - auto-advertise は拒否された RT2 を pass ごとに再試行し、拒否ログは MAC ごとに 1 回だけ出力するため、operator が自経路を取り消せば自動的に広報されます。同じ key (`{RD, Ethernet Tag}` または `{RD, ESI}`) の RT3 / RT4 を別 next hop で再広報するときは、NLRI の originating router IP が変わるため旧経路を先に取り消してから置き換えます。
  - RFC 7432 §15 により GoBGP が別 ESI・より大きい MAC Mobility sequence number の RT2 を受けて local RT2 を自ら取り下げた後も、auto-advertise による取り消しは成功し、記録を消して再学習時に再び広報します。

## graceful restart

`settings.graceful_restart.enabled` を有効にすると、vinberod は各 session で BGP Graceful Restart (RFC 4724) を交換し、再起動中も対象 family の転送を維持します。既定の対象は設定済みの opaque family と組み込みの 8 family (`vpnv4`、`vpnv6`、`evpn`、`sr_policy_ipv6`、`mup_ipv4`、`mup_ipv6`、`ipv4_unicast`、`ipv6_unicast`) で、`settings.graceful_restart.families` で対象を指定できます。BGP-LS を含めるには `ls` を明記します。headend entry・ECMP group・EVPN entry・SID といった転送状態を pin 済み map に残すため、`settings.pin_maps.enabled: true` が必要です。data plane 側の詳細は [persistence.md](persistence.md#graceful-restart) を参照してください。以下では VPNv4 / VPNv6、IPv6 unicast、EVPN の動作を説明します。

- Capability: 各 neighbor に Restart Time (`restart_time_sec`) と、その neighbor に設定した graceful restart 対象 family ごとの tuple を送ります。対象外 family の経路は session 切断時点で通常どおり削除されます。
- Long-lived graceful restart (LLGR): 再起動中も転送を続ける対向 (helper) が、通常の Restart Time を過ぎても path を保持できる仕組みです (RFC 9494)。`settings.graceful_restart.enabled` と `settings.graceful_restart.long_lived.enabled` の両方を有効にして使います。`settings.graceful_restart.long_lived.families` で graceful restart 対象の中から LLGR 対象を絞れ、対象外 family を指定するとエラーになります。
  - `settings.graceful_restart.restart_time_sec` で Restart Time (1〜4095 秒、既定 120 秒)、`settings.graceful_restart.long_lived.restart_time_sec` で Long-lived Stale Time (1〜16777215 秒、既定 3600 秒) を設定します。詳細は [configuration.md](configuration.md#settingsgraceful_restart) を参照してください。
  - 保持時間が延びるのは LLGR の使用に合意した family だけです。Restart Time を過ぎると helper は `NO_LLGR` 付き path を撤去し、残りの stale path を Long-lived Stale Time を上限に保持します。
  - 同じ経路に有効な fresh path があれば、Vinbero は `LLGR_STALE` 付き path より優先します。`LLGR_STALE` と `NO_LLGR` の両方が付いた path は撤回として扱います。
- 停止 (自 node が restarting speaker): auto-advertise は経路を withdraw せず、session は NOTIFICATION を送らずに閉じます。TCP が切断されると、helper はこの node の経路を stale として保持し、session の復旧を待つ間も転送に使えます。crash 時も TCP 切断により同じ挙動です。graceful restart を交換していない session には通常どおり NOTIFICATION (Cease) を送ります。
- 起動: 前回の map が残っていれば OPEN の Restart State bit と各 family の Forwarding State bit を立てます。GoBGP は全 neighbor から End-of-RIB を受けるまで (または `restart_time_sec` まで) 経路広告を待機 (selection deferral) した後に経路と End-of-RIB を送り、helper は再受信しなかった stale 経路をそこで削除します。
  - dynamic neighbor: `bgp.dynamic_neighbors` の range から受け入れた neighbor も設定済み neighbor と同様に扱い、後述の有効時間内に接続すれば OPEN で両 bit を立て、未完了の family 広告前に End-of-RIB を待ちます。有効時間内に再接続した range neighbor は 2 回目は待ちません。前回エントリの掃除処理は range neighbor を待ちません。詳細は [persistence.md](persistence.md#graceful-restart) を参照してください。
  - 再起動処理に参加する有効時間: 現在の設定値に基づき、起動から neighbor の `hold_time_sec + restart_time_sec` (LLGR 時はさらに `long_lived.restart_time_sec` を加算) の間だけです。この間は再起動処理完了後でも OPEN に両 bit を立てますが、有効時間を過ぎてから接続した neighbor (link 遅延の unnumbered neighbor や遅れた dynamic neighbor) には bit を立てず End-of-RIB も待ちません。動作中に `vinbero bgp peer add` で追加した neighbor も対象外です。すでにいずれかの session へ経路を送り始めた family でも、withdraw 遅延を防ぐため他 neighbor を待ちません。
  - 起動時の初期経路投入と listen 順序: `endpoint_behavior` に plugin codepoint を持つ binding の経路を End-of-RIB より先に入れるため、起動初期に XDP plugin を再 load し ([persistence.md](persistence.md#plugin-登録))、neighbor 追加前に plugin を復元して初回宣言を最大 5 秒待ちます。同様に、VRF 経路・underlay 経路の auto-advertise (最大 5 秒待機、未完時は warning を出して続行) と EVPN auto-advertise (起動時有効 BD の RT3、bridge FDB の RT2、`state.json` 復元の ES 経路) も neighbor 追加前に BGP へ投入します。TCP listen (`bgp.global.listen_port`) は全 neighbor 追加後に開始します。先に listen すると未登録 neighbor の接続を即時切断してしまい、FRR が約 30 秒再接続せず `restart_time_sec` 超過で転送停止を招くためであり、graceful restart 無効時も同じ順序です。
  - `passive: true` の neighbor に関する注意: 再起動後も vinberod から passive neighbor に接続することはありません。helper によっては Restart Time の間自分から接続しない実装があります。FRR 10.2.1 は [bgpd/bgp_fsm.c の `bgp_timer_set`、`case Active`](https://github.com/FRRouting/frr/blob/frr-10.2.1/bgpd/bgp_fsm.c#L358-L379) で `PEER_STATUS_NSF_WAIT` 中に connect timer を停止します。その場合 Restart Time 経過まで session が戻らず、前回エントリの掃除が先に走って転送が途切れます。graceful restart 利用時は相手側を passive にしてください。vinberod は起動のたびに、graceful restart 対象 family を持つ passive neighbor (`peer_group` 継承分を含みます) と、peer group がその family を持つ dynamic neighbor の範囲（設定ファイルと実行時の登録分） ごとに warning を 1 行出力します。
- 受信した経路: 前回 applier が書いたエントリを起動時に残し、新 session で届いた経路で同じエントリを書き直します。全 neighbor の End-of-RIB 到着、または起動完了から `restart_time_sec` 経過後に未到達分を削除します。EVPN でも再受信経路が同じ場所の FDB エントリと同一 index の bd_peer を書き直します。詳細は [persistence.md](persistence.md#graceful-restart-での-evpn-の-entry) を参照してください。End-of-RIB を前の経路より先に受け取らないよう、neighbor は demux の購読開始後に追加します。
- 通常の graceful restart で helper として動作する Vinbero は、相手が通知した Restart Time を上限に session の復旧を待ち、その間も相手の path で転送を続けられます。
  再起動だけで path の優先順位が下がることはありません。
  session が復旧すると、GoBGP は restart timer を止め、Forwarding State bit が立っている family の stale な path だけを残します。
  v0.2.1 から更新すると、復帰した peer の Router ID または ASN が変わっていれば、session が Established になった時点で GR と LLGR が終了し、GoBGP は以前の stale path を撤去します。
  family ごとに End-of-RIB が届いた時点で、受け直さなかった path を撤去します。
  その family の End-of-RIB が届く前に session が再び切れると、Restart Time が残っていても、GoBGP は前回の再起動から stale のままの path を先に撤去します (RFC 4724 Section 4.2)。
  片側からだけ接続した場合も同じです。
  復旧後に受け直した path は、今度の切断で新たに stale になることがあります。
  FRR は既定で helper として動作します。
  - 同時接続の衝突処理: 復帰時に双方から同時接続し自 node 側の session 確立後に相手接続が届いた場合、GoBGP は相手接続を最大 5 秒保留します。その間に相手が閉じれば接続衝突 (RFC 4271 Section 6.8) とみなして session と stale 経路を保ち、閉じなければ相手の再起動 (RFC 4724 Section 4.2) とみなして新接続へ切り替え、前回の stale 経路を削除します。

計画的にもう一度再起動する前に、各 peer で必要な経路を受け直したか確認してください。
session が Established に戻っても、広告がまだ届いていないことがあります。
対向の Vinbero の `/metrics` で、再起動する node に対応する neighbor の `vinbero_bgp_gr_active` を family ごとに確認します。
復旧中は受信した path の数に stale な path も含まれるので、この値が 0 に戻るまで待ちます。
次に、再起動する node のアドレスを指定して `vinbero --json bgp peer get --neighbor <address>` を実行し、`family_counts` の各 family の `received` を再起動前の値と比べます。
転送に必要な経路は個別に確認してください。たとえば SR Policy なら、`vinbero sr-policy list` で BGP から受けた candidate を確認します。

上がらない neighbor がある場合は `restart_time_sec` まで End-of-RIB を待つため、他 neighbor への新規経路広告が遅れます。前回経路自体は相手が保持しています。`admin_down: true` の neighbor は session を開かないため広告前も掃除前も待ちません。有効時間内に有効化すると、その時点で追加された neighbor と同様に再起動処理へ加わりますが、掃除前には待ちません。

## GoBGP の MRT dump

Vinbero が使う GoBGP fork で MRT dump をローテーションするとき、Go の時刻レイアウトとして扱うのは `mrt-dump.config.file-name` の最後のファイル名だけです。`/var/log/bgp-20261225/20060102.dump` なら、ディレクトリ名の `bgp-20261225` は変わりません。ローテーションしない table dump ではファイル名も指定どおりです。これは `gobgpd` の設定であり、`vinberod` にはこの設定項目はありません。

## 今後の BGP SRv6 サービス

この資料は SRv6 over BGP の置き場所であるため、今後追加するサービスもここに追記します。いずれも本文と同じメンタルモデルが下敷きになります。具体的には RD/RT による区別とインストール、color と SR Policy による steering、そして MUP の segment discovery 解決です。新しいサービスを追加する際は、VPNv4/v6・EVPN・MUP の各節と同じ粒度で整理します。具体的には RD/RT での区別対象、service SID への紐付け、および Vinbero での役割分担を記述します。

## 参照 RFC

| 仕様 | 対象範囲 |
|---|---|
| RFC 4724 | Graceful Restart Mechanism for BGP (restarting speaker と helper、End-of-RIB、Restart State / Forwarding State bit) |
| RFC 9252 | BGP ベースの SRv6 services (L3VPN service SID と transposition、§6 EVPN と Local Bias、§8 steering) |
| RFC 9256 | SR Policy アーキテクチャ (candidate path、§2.9 active 選定、protocol-origin) |
| RFC 9830 | Advertising SR Policies in BGP (SAFI 73 NLRI、Tunnel Encap、Segment Type B) |
| RFC 9012 | Tunnel Encapsulation 属性 (§4.3 Color Extended Community) |
| RFC 8986 | SRv6 Network Programming (End / End.DT4 / End.DT6 / End.DT2U / End.DT2M / H.Encaps) |
| RFC 9831 | SR Policy の segment type 拡張 (Type C〜K。これらを含む list は使いません) |
| RFC 7432 | BGP MPLS-Based Ethernet VPN (EVPN の route type RT2/RT3/RT4) |
| RFC 8584 | EVPN の default DF election (`rfc7432` で使う algorithm 0) |
| RFC 9433 | SRv6 Mobile User Plane (End.M.GTP4.E / End.DT4 / Args.Mob.Session ほかの GTP behavior、§6.6 の IPv4 source address embed) |
| draft-mpmz-bess-mup-safi | BGP MUP SAFI (85) による MUP route (ISD/DSD/T1ST/T2ST) のシグナリング |
| draft-ietf-dmm-srv6-mobile-uplane 系 | SRv6 MUP のアーキテクチャ |
