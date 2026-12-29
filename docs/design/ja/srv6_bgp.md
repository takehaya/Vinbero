# SRv6 over BGP 設計

## 概要

このドキュメントは、Vinbero が BGP control plane の上で SRv6 サービスをどう実現しているか、そのメンタルモデルを説明します。実装のクラスや関数の羅列ではなく、概念とデータの関係、そして Vinbero がどの役割分担で組んでいるかに焦点を当てます。

BGP でシグナルする SRv6 サービスは複数あり、この資料はそれらを 1 つの枠組みで捉える場所にします。現在カバーするのは次の 4 つです。

- L3VPN (VPNv4/VPNv6): RD/RT で経路を区別してインストールする
- color steering: 経路に付く color を SR Policy の path に紐付けて転送する
- EVPN (L2VPN): MAC を RD/RT で配り、SRv6 service SID で拠点をブリッジする (multi-homing を含む)
- SRv6 MUP (mobile user plane): モバイルの GTP-U セッションを BGP で配り、SRv6 の GTP behavior へ反映する

RD/RT による区別とインストールというメンタルモデルは、これらすべてに共通します。MUP は加えて、セッション経路 (T1ST/T2ST) が segment discovery 経路 (ISD/DSD) から SID を解決する仕組みを持ちます (詳細は [SRv6 MUP (mobile user plane)](#srv6-mup-mobile-user-plane))。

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

受信した VPN 経路は、次の順に解釈します。

1. RD で区別する。共有 BGP テーブルでは prefix が重複しうるので、NLRI は `RD:prefix` の組で持ちます。RD が違えば同じ prefix でも別経路として共存し、衝突しません。RD は所属を決めないので、ここでは取り込み先 VRF を判断しません。
2. RT で取り込み可否を決める。経路の RT が、登録済みのどれかの VRF の import RT に一致したときだけ取り込みます。一致しなければ破棄します。これが顧客ごとの経路分離の実体です。
3. service SID へ向ける encap として install する。取り込む経路には SRv6 service SID (End.DT4/DT6) が添えられています。Vinbero はこれを、この prefix 宛のパケットを service SID へ encap するという 1 つの転送指示に変換し、headend の encap エントリとして data plane に置きます。

RD は経路を一意にして取り消しを識別するために使い、転送先 VRF の判断には使いません。判断は RT だけで行います。この役割分担で、重複 prefix と経路分離を同時に実現します。

```mermaid
flowchart LR
    R["受信 VPN 経路<br/>RD 65000:100<br/>10.2.0.0/24<br/>RT 65000:200<br/>service SID S"]
    Q{"RT が VRF の<br/>import RT に一致?"}
    INST["install:<br/>10.2.0.0/24 → S へ encap<br/>(headend エントリ)"]
    DROP["破棄"]
    R --> Q
    Q -->|一致| INST
    Q -->|不一致| DROP
```

### RD と RT の書き方

RD と RT は、どちらも `管理者:番号` の形で書きます。config、API、CNI の network configuration で書き方は同じです。

| 形 | 例 | wire の型 | 番号の範囲 |
|---|---|---|---|
| AS 番号が 65535 以下 | `65000:100` | 2-octet AS | 0〜4294967295 |
| AS 番号が 65536 以上 | `70000:100` | 4-octet AS | 0〜65535 |
| 点で区切った AS 番号 (RFC 5396) | `1.4464:100` | 4-octet AS | 0〜65535 |
| IPv4 address | `192.0.2.1:100` | IPv4 address | 0〜65535 |

範囲に収まらない値は切り詰めず、エラーにします。config の `bgp.vrf_bindings` に書けない値があれば vinberod は起動を止め、API は要求を拒否します。どの経路にも一致しない import RT でも、binding がその family を宣言したことになり、その family の経路をすべて捨てることになるためです。binding の RT は `65000:01` のような余分な 0 もエラーにします。RD と、binding のほかで書く RT (経路の広報や plugin の grant) は、AS 番号と番号の余分な 0 を落として読みます。IPv4 address の余分な 0 (`192.00.2.1`) はどこでもエラーです。点で区切った形は入力として受け付けますが、binding には 10 進の形で保持します。`1.4464:100` と `70000:100` は同じ値で、一覧にはどちらも `70000:100` と出ます。受信した経路の RD と RT も同じ形で表示し、import RT とはこの形どうしで比べます。

例外は、4-octet AS の型に 65535 以下の AS を入れた値です。`65000:100` (2-octet AS の型) とは wire の上で別の値なので、`0.65000:100` と表示して区別します。これを送る peer の経路を取り込むときは、import RT にもこの形で書きます。

route policy では、`ext_community` の defined set の entry と `ext_community` action の値を、`rt:` か `soo:` に続けて上の形で書きます (例: `rt:70000:100`)。GoBGP は set の entry と `remove` の値を正規表現として扱い、値を表示した文字列と比べます。この文字列では、4-octet AS は点で区切った形 (`1.4464:100`) になります。そこで、上の形で 1 つの値を表す entry は、その値にだけ一致します。vinbero がその値の文字列を、前後を固定し、点をエスケープして GoBGP に渡すためです。`rt:70000:100` と `rt:1.4464:100` は同じ route target に一致し、`rt:1.1:200` の点は `101:200` には一致しません。それ以外の entry は正規表現として GoBGP にそのまま渡り、この文字列と比べられます。正規表現の中では、4-octet AS を点で区切り、点をエスケープして書きます (`rt:^1\.4464:.*$`)。数だけの entry (`rt:70000`) は GoBGP の 32 bit の community の形で、2-octet AS と番号に分けて読みます (`1:4464`)。1 つの値の形をしていても正しい値でない entry は正規表現のまま GoBGP に渡り、点は任意の 1 文字に一致します (`rt:1.2.3:100` は `10203:100` に一致します)。点を含まず、どの値も一致しえない entry と `remove` の値は、API がエラーにします。数字とコロン 1 つで正しい値でないもの (範囲外の数 `rt:70000:70000` や余分な 0 の `rt:065000:1`) と、32 bit に収まらない数だけのもの (`rt:4294967296`) がこれに当たります。config か `state.json` にこのような entry があれば、vinberod は書いたとおりに読み込み、起動時に set か policy ごとに 1 つ警告を出します。`add` と `replace` の値は文字列と比べず値そのものを表すので、binding のほかで書く RT と同じく余分な 0 を落として読みます。一覧には entry を書いたとおりに表示します。以前の版の vinberod は、65535 を超える AS を 10 進で書いた `add` と `replace` の値 (`rt:70000:100`) を受け付けず、そのような値を持つ `state.json` からは起動しません。また、その版では set の entry `rt:70000:100` はふたたびどの値にも一致しません。以前の版に戻す前に、これらの値を点で区切った形 (`rt:1.4464:100`) で書き直してください。

`ext_community` の `remove` は、条件に合う transitive な拡張コミュニティだけを取り除きます。経路の origin validation の結果など、non-transitive な拡張コミュニティは残ります。

### Vinbero での実装

この区別とインストールを、Vinbero は次の役割分担で組んでいます。

- BGP speaker: default では gobgp を in-process で動かして実現します。gobgp が peer と VPNv4/VPNv6 を交換し、受信した経路を route handler へ渡します。BGP speaker は差し替え可能な interface で、gobgp はその default 実装です。
- route handler (applier): 受信経路ごとに RD・prefix・service SID・RT・next hop を取り出します。
- VRF と RT の対応: VRF ごとの RT は config か RPC で事前に登録し、VRF 名を鍵にした map で保持します。RPC で登録した binding は state file にも保存し、再起動では BGP session の起動より前に戻します ([persistence.md](persistence.md#vrf-の-bgp-binding))。binding は family (vpnv4 / vpnv6 / evpn / mup_ipv4 / mup_ipv6) ごとに RT と import/export の方向を持てます。applier は経路の RT を該当 family の import RT と照合し、どれにも一致しない経路を落とします。
- encap entry の生成: 一致した経路を H.Encaps の headend エントリ (segments = [service SID]) に変換し、{vrf_id, prefix} を鍵にした eBPF の LPM trie (headend map) へ、import RT が一致したすべての VRF の vrf_id で書きます。1 つの経路を複数の VRF が import すれば、それぞれの VRF に入ります。宛先は {VRF, family, prefix} ごとに 1 つの ECMP group を持ち、同じ VRF に入る別の PE (RD) の path だけが同じ group にまとまります。VRF の決定は RT だけで行い、RD は path を区別するためだけに使います。その family を RT 付きで宣言する binding が無い間は default-allow で、vrf_id 0 (global VRF) に書きます。RT は方向を問わず宣言として数えるので、vpnv4 を export するだけの binding でも vpnv4 の default-allow は終わります。そのとき vpnv4 を import する binding が無ければ、受信した vpnv4 の経路はすべて落とします。書き込みには owner tag を付け、後で同じ owner の経路だけを正確に withdraw できるようにします。withdraw は RT を運ばないので、applier は path ごとに入れた VRF を記録しておき、記録したすべての VRF から外します。data plane は入口の AC が分類した VRF の entry だけを引くので、tenant の CE の口はその VRF の access circuit にします ([vrf.md](vrf.md#access-circuit-の無い-binding))。
- encap source: outer の送信元 IPv6 は、設定したローカル locator の prefix から取ります。`vinbero locator create` で登録した locator も state file に保存し、再起動では binding の適用と BGP session の起動より前に戻すので、`bgp.global.source_locator` と binding の `default_locator` は最初に届いた経路と最初の auto-advertise から解決できます ([persistence.md](persistence.md#locator))。auto-advertise の service SID (End.DT4 / DT6 / DT2 / DT2M) は state file の `service_sids` に保存し、再起動でも同じ VRF / bridge domain と locator で再利用します ([persistence.md](persistence.md#auto-advertise-の-service-sid))。

BGP の UPDATE は属性全体の暗黙の置換なので、applier は追跡済み NLRI の再広告が使えない内容になったときも withdraw と同じ撤去を行います。service SID が使えなくなった再広告 (空のほか、remote PE に届かないアドレス、つまり `::`、loopback、link-local、multicast、IPv4-mapped。空には decode 時の検証で不正と判定された場合を含む) は、L3VPN の headend エントリ、EVPN RT2 の FDB / bd_peer、RT3 の flood bd_peer、per-EVI A-D の aliasing 寄与、MUP ISD/DSD ではその neighbor から受けた path を撤去してから読み飛ばします (discovery が使う path が変わると、そこから SID を解決していたセッションを解決し直し、最後の path が消えると discovery も消えます)。EVPN の RT1/RT2/RT3 では、再広告が置き換えるのは同じ neighbor から受けた前の経路だけです。next hop が前と違っていても置き換え、ほかの neighbor から受けた経路があればそれに切り替えます (後述の「EVPN の経路を複数の neighbor から受けた場合」)。MUP の経路も同じです (SRv6 MUP の「route type と方向」)。RT がどの import filter にも一致しなくなった再広告の撤去は、filter を持つ経路種別、つまり L3VPN、EVPN RT2/RT3 と per-EVI A-D (bridge-domain binding 不一致)、MUP の session route (T1ST/T2ST) に適用します。MUP の discovery route (ISD/DSD) は cross-VRF 解決のため import-RT filter を意図的に迂回するので、RT 不一致による撤去はありません。

```mermaid
flowchart LR
    PEER["BGP peer"]
    subgraph VB["Vinbero (control plane)"]
        SPK["BGP speaker<br/>(default: gobgp, in-process)"]
        APP["route handler (applier)"]
        VRFRT["VRF↔RT map<br/>VRF 名 → import/export RT"]
        LOC["locator<br/>encap source prefix"]
    end
    HM["headend map<br/>eBPF LPM trie ({vrf_id, prefix} 鍵)<br/>+ owner tag"]
    XDP["XDP data plane<br/>H.Encaps / decap"]

    PEER -->|VPNv4/v6 UPDATE| SPK
    SPK -->|受信経路| APP
    APP <-->|RT 照合| VRFRT
    LOC -->|encap source| APP
    APP -->|encap エントリを書く| HM
    HM -->|参照| XDP
```

広報方向も同じ BGP speaker を使い、ローカル prefix を service SID 付きで経路として出します。受信と広報で同じ data model を共有します。

XDP の data plane は、受信が headend エントリを引いて H.Encaps し、egress 側は service SID (End.DT4/DT6) で decap して VRF の table へ渡します。BGP は何を install するかを決め、XDP がそれを高速に実行する、という分担です。

### binding と locator の変更による再評価

受信経路の取り込み可否は、届いた時点で 1 度だけ判定します。gobgp の watch は同じ経路を送り直さないので、判定の材料が後から変わったときは、applier が gobgp の loc-rib にある受信済みの VPN 経路を受け取り直して評価し直します。結果は新しく届いた場合と同じになるので、取り込みと撤去の両方が起きます。

- binding の変更: vpnv4 / vpnv6 の RT をどちらかの方向で持つ binding が 1 つも無い family は、受信した経路をすべて取り込みます (default-allow)。binding の作成、更新、削除、RT や family の追加と削除でその family の import 判定が変わると、評価し直します。import RT が増えれば、それまで落としていた経路が入ります。RT や binding が減れば、どの VRF も import しなくなった経路が data plane から消えます。最初の binding で default-allow は終わり、global VRF に入っていた経路は import する VRF へ移ります。RT が import されるかどうかだけでなく、どの VRF が import するかが変わる変更 (別の VRF が既に import している RT を足す場合や、RT を別の VRF へ移す場合) でも評価し直します。経路は import しなくなった VRF から外れ、新しく import する VRF に入ります。同じ内容で bind し直すなど、判定が変わらない変更では評価し直しません。MUP の family (mup_ipv4 / mup_ipv6) の変更も同じように MUP の loc-rib を評価し直します。EVPN の family の変更は EVPN の loc-rib を評価し直し、どの VRF の bridge domain にも入らなくなった RT2、RT3、per-EVI の Ethernet A-D が install したエントリを撤去します。bridge の detach も同じく評価し直します ([vrf.md](vrf.md#bridge-facet))。bridge facet を持つ VRF に EVPN の import RT を足したときも、同じように EVPN の loc-rib を受信経路に適用し直します。この評価し直しは非同期で、RPC は取り消しの完了を待ちません。import RT を外した直後は、外した VRF に経路が残っている間があります (後述の再試行で消えるまで)。
- source locator の登録: headend エントリの送信元は `bgp.global.source_locator` の locator から取るので、この locator が無い間に届いた経路は、取り込んでも書き込めません。ただし `mup_gtp4_source_prefix` で送信元を埋め込む GTP4 の T1ST は書き込みます (L3VPN では prefix ごと、MUP ではセッションごとに 1 回 warning を出します)。`vinbero locator create` でこの locator を登録すると、その RPC の中で書き込みます。対象は追跡している L3VPN の経路と MUP のセッション経路 (T1ST/T2ST) で、EVPN は続けて loc-rib を受け取り直して書き込みます。書き込みに失敗した経路があれば log に残し、locator の登録は成功させたうえで、後述の再試行に任せます。
- source locator を別の prefix で登録し直したとき: 書き込み済みのエントリも、登録の RPC の中で送信元を新しい prefix に書き換えます。peer が経路を送り直す必要はありません。対象は、L3VPN の ECMP group と trigger、EVPN の RT2 (unicast) と RT3 (BUM) の bd_peer、EVPN aliasing の group と ES peer、MUP の T1ST と T2ST です。EVPN の bd_peer は同じ index のまま書き換えるので、FDB のエントリと BUM の flood の slot は変わりません。MUP T2ST の gate は送信元を持たないので書き換えません。ECMP group を書き換えると liveness の bitmap は初期化されますが、prober は登録し直す時点の down の判定を引き継ぎます。書き換えに失敗したエントリは、後述の再試行で書き直します (その間、bd_peer は元の送信元のまま、aliasing の segment は PE ごとの転送に戻ります)。bd_peer の書き換えは bridge domain ごとにまとめ、BUM の flood の状態はその BD について 1 回だけ作り直します。bd_peer_reverse_map のエントリは相手 PE の送信元を鍵に index と ESI を持つだけで、自分の送信元に依らないので書き換えません。同じ prefix で登録し直した場合は、何も書き換えません。`mup_gtp4_source_prefix` で VRF ごとの送信元を埋め込む GTP4 の T1ST は、locator を使わないので、その送信元のままです。plugin が src_addr を省略して宣言した headend エントリは、宣言したときの送信元のままで、plugin が宣言し直すまで変わりません。
- source locator の削除: 書き込み済みのエントリは、持っている送信元のまま転送を続けます。削除時に warning を 1 回出します。新しいエントリ (届いた経路の最初の書き込み) は、locator を登録し直すまで書き込みません。送信元を埋め込む GTP4 の T1ST は待たせません。書き込み済みのエントリへの変更は待たせず、そのエントリが持っている送信元で書き込みます。その間に埋め込みが無くなった GTP4 の T1ST は、最後に見た locator のアドレスで書き込み、一度も見ていなければ、持っている送信元で書き込みます。ECMP や aliasing の group から抜けた member はすぐに外れ、MUP の SID の解決し直しや、書き込み済みの PE の背後で新しく学習した MAC もそのまま反映します。送信元が記録されていない aliasing の segment は、PE ごとの転送に戻します。経路が無くなったエントリの撤去も、locator が無くても行います。

> **binding を減らすときの注意**: `vinbero vrf-bgp unbind`、`vrf-bgp rt remove`、`vrf-bgp family remove` などで、vpnv4 / vpnv6 の RT を持つ binding が 1 つも無くなると、その family は default-allow に戻り、受信済みの経路がすべて data plane に入ります。binding が無いノードを起動したときと同じ結果です。このとき vinberod は warning を 1 回出します。EVPN の L3 の経路も、EVPN の RT を持つ最後の binding が無くなると同じになります ([受信した L3 経路のインストール](#受信した-l3-経路のインストール-rt5--rt2-の-host-route))。ある tenant の経路を外したいだけなら、最後の binding を消す代わりに、残す側の import RT を持つ binding を置いてください。

binding の変更による評価し直しは、RPC とは別の goroutine で非同期に行い、RPC はその完了を待ちません。binding の変更は、どの経路で行われても binding の管理側が 1 回ずつ検出するので、後の変更で元に戻った変更も評価し直されます。実行中に届いた要求は次の 1 回にまとめます。評価し直しと、後で述べる loc-rib の受け取り直しで落とした経路は、経路ごとではなく件数で 1 行だけ log に出します。どの VRF も取り込まない VPN と EVPN RT5 の経路で 1 行、どの bridge domain も取り込まない EVPN RT1、RT2、RT3 の経路で別の 1 行です。

#### 書き込みに失敗したときの再試行

受け取り直し、locator の登録、受信経路の処理で data plane への書き込みや撤去に失敗した場合は、同じ goroutine が再試行します (unicast の kernel の経路は、別の goroutine が再試行します)。再試行の中身は、失敗に必要なものだけです。

- applier が追跡している状態 (L3VPN の ECMP group、MUP のセッション、EVPN の bd_peer の書き換えと aliasing の segment、esi_peer_map の Ethernet Segment の member、sr_policy_map の SR Policy の entry) の書き込みや撤去の失敗は、追跡している状態を書き直す処理だけをもう一度行います。loc-rib は読み直しません。受信経路の処理で起きた失敗も、ここに入ります。graceful restart の掃除で消せなかった前回の VPN の trigger と ECMP group の撤去と、graceful restart なしの起動で消せなかった前回の ECMP group の撤去も、ここでやり直します。
  - 同じ失敗を繰り返す書き込みや撤去は、entry (L3VPN の prefix、SR Policy、MUP のセッション、消せずに残った MUP の uplink) ごとに、error として 1 回だけ log に出します。最初に失敗したときと、エラーの内容が変わったとき、entry を一度書き込めた後に失敗したときに出します。その間の再試行では debug として出し、失敗が残った再試行ごとに、まだ失敗している書き込みの数を 1 行出します。
  - この daemon が持つ MUP の uplink のうち消せなかったもの (前回の起動が残したものや、別の VRF に移ったセッションが残したもの) は、この処理と、VRF の binding を変えたときに消し直します。MUP の経路を受け取るたびや、control-plane plugin の batch ごとには消し直しません。
- IPv6 unicast の prefix は、kernel への書き込みか撤去に失敗すると書き直し待ちになり、unicast の kernel の経路だけを書き直す処理で書き直します。kernel にまだ経路が無い prefix の最初の書き込みも、claim していた plugin が経路を手放した後の書き込みも同じです。書き直す時点で、どこかの peer が経路を広告していればその経路を書き込み、どの peer も広告していなければ撤去します。書き直し待ちは、書き込みか撤去が成功するまで続きます。一時的な失敗で優先度の低い経路を書き込んだ prefix ([IPv6 unicast の経路を複数の peer から受けた場合](#ipv6-unicast-の経路を複数の-peer-から受けた場合)) では、それより優先する経路を書き込めるか、それらが試し直さない理由で失敗するまで続きます。
  - 経路を書き込めない間も、kernel に前の経路があれば消しません。gobgp は変わらない経路を送り直さないので、消すと、広告されている prefix の経路が無いままになりえます。graceful restart で前回の起動が残した経路も、受け直した prefix のものは書き込めるまで残します。
  - 再試行の回数、間隔、止まった後の 5 分は、ほかの family と別に数えます。next hop に届かない経路は peer が広告している限り失敗し続けうるので、一緒に数えると、L3VPN、MUP、EVPN の再試行まで止まったままになるためです。binding の変更や locator の登録では、unicast の経路を書き直しません。
  - 書き直しに失敗しても、prefix ごとには log に出しません。1 回の処理につき 1 行の error に、失敗した数と最後の失敗の内容を出します。
- EVPN の RT2 と RT3 は、設置、切り替え、撤去のどれに失敗しても、追跡している状態を書き直す処理の中でやり直します。gobgp は次の更新を送らないためです。撤去できていない bd_peer は index を確保したままにし、同じ SID の経路がまた届けば書き直して使います。bd_peer を書き終えた PE の RT2 がまた届いても、bd_peer の中身（source、encap mode、ESI、相手 PE の source）が変わるときと、前の書き込みが失敗していたときにだけ書き直します。書き込みは 1 回ごとに、bd_peer を書くすべての処理が共有する lock の下での十数回の map 操作になるためです。書き込みに失敗した bd_peer は、追跡している状態を書き直す処理でも書き直すので、次の RT2 を待ちません。そこで書くのは bd_peer と `bd_peer_l2_ext_map` のエントリです。`bd_peer_reverse_map` のエントリは、その PE のエントリを決め直す処理が書くので、どちらも相手が済むのを待ちません。どちらも送信元は今の source locator から取ります。locator が移ったときの書き換えに失敗した bd_peer を、前の送信元でまた書くことはありません。失敗した書き込みで消えた bd_peer があれば、それを指していた `bd_peer_reverse_map` のエントリも消えているので、そのエントリも書き直します。
- loc-rib を読めなかった場合は、その受け取り直し全体をもう一度行います。

再試行の間隔は 1 秒から倍々に延ばし、最大 30 秒です。再試行は 1 回の失敗につき 6 回まで (1、2、4、8、16、30 秒後で、合わせて約 1 分) で、受信経路の処理で失敗した書き込みや撤去は、その前に待たずに 1 回やり直します。それでも失敗する場合は、まだ失敗している書き込みの数を error で 1 行だけ log に出して、いったん止めます。flood の list が上限に達した bridge domain、別の owner が持つエントリ、満杯の map のように、待っても直らない失敗で loc-rib を読み続けないためです。新しい要求 (binding の変更、locator の登録) は、再試行の待ち時間を待たずにすぐ実行し、待っていた再試行もそこに含め、回数と間隔を最初から数え直します。受信経路の処理で書き込みに失敗したことによる要求は、数え直しません。再試行が続いている間はその次の再試行に含め、待ち時間と回数はそのまま数えます。再試行が止まった後は 5 分間、失敗による要求をすぐには実行しません。失敗し続ける書き込みが、受信経路の更新のたびに再試行をやり直すことがないようにするためです。追跡している状態の失敗が残っているか、この 5 分の間に新しく失敗したときは、5 分たった時点で、追跡している状態を書き直す処理を再試行します。withdraw された経路のように、次の更新が届かないものも、ここで撤去し直します。binding の変更や locator の登録があれば、5 分を待たずに再試行します (unicast の kernel の経路を除きます)。

L3VPN の ECMP group や trigger を消したときに、map が満杯で書き込めずに待っている L3VPN (EVPN RT5 を含む) の prefix があれば、追跡している状態を書き直す処理をすぐに行います。`ecmp_group_map` が満杯で書き込めなかった prefix を、空きができた時点で書き込むためです。source locator の登録を待っている prefix、エントリを組み立てられない prefix、ほかの理由で書き込みに失敗した prefix は、空きができても書き込めないので、待っている prefix に数えません。ほかの理由には、同じ VRF と prefix の `hv4 create` のように、別の owner が entry を持っていて trigger を拒まれた場合があります。これらも前述の再試行では書き直します。trigger の entry を最初から別の owner が持っていた prefix は、最後の経路が withdraw されると group を消し、別の owner の entry はそのまま残します。group を消すのは、prefix の最後の経路の withdraw と、graceful restart の掃除です。消すのに失敗したときも、失敗するまでに entry を消していることがあるので同じです。ただし、書き込んだ後の同じ entry について行うのは、最初に失敗したときの 1 回だけです。別の owner が持っている entry で消せなかったときは、何も消していないので行いません。ただし、追跡している状態を書き直す処理の中で失敗したときは、その処理の再試行に任せます。同じように、追跡の上限 ([ecmp.md](ecmp.md#l3vpn-の-path-集約)) や EVPN RT5 の GW-IP 解決テーブルの上限で捨てた経路があるときに withdraw 等で枠が空くと (宛先の上限では、捨てた経路がすべて入るか 64 個分の枠が空くか、withdraw から 10 秒たつと。[ecmp.md](ecmp.md#l3vpn-の-path-集約) を参照)、その family (L3VPN なら `vpnv4` / `vpnv6`、EVPN RT5 なら `evpn`) の loc-rib をすぐに受け取り直します。捨てた経路は記録していないので、受け取り直さないと、広告され続けていても取り込まれないためです。GW-IP 解決テーブルは、gateway IP を持つ RT5 (4096 本まで) と、どれかの VRF が取り込む、使える L3 SID を持つ RT2 の path (8192 本まで) を持ちます。どの RT5 もその IP を指していない RT2 も、空きがある間は持っておきます。後から来た RT5 がすぐに gateway を見つけられるようにするためです。テーブルが満杯のときは、RT5 が IP を指している RT2 が、どの RT5 も IP を指していない RT2 の場所を取ります。場所を取られた RT2 と、満杯のテーブルに届いた、どの RT5 も IP を指していない RT2 は、受け取り直さずに捨てます。大きな fabric の host の RT2 で、host の withdraw のたびに loc-rib を受け取り直さないためです。こうして捨てた RT2 の IP を RT5 が待ち始めると、EVPN の loc-rib を受け取り直します (捨てた IP が 8192 を超えた後は、どの gateway IP でも受け取り直します)。RT5 が IP を指している RT2 を断るのは、テーブルの path がすべてその種類のときだけで、枠が空くと受け取り直します。枠が空くのは、withdraw の後と、別の path の IP を指していた RT5 がその IP を指さなくなった後です。RT5 と、そうした RT2 を断ったことは、枠が空くまでの間に 1 回だけ log に出します。再試行が続いている間は、その次の再試行を待ち時間を待たずに行い、回数はそのまま数えます。再試行が止まった後の 5 分の間でも、追跡している状態を書き直す処理を 1 回だけ行い、それが失敗すると 5 分をそこから数え直します。loc-rib の受け取り直しは、binding の変更による要求と同じく、回数を最初から数えて行います。それでも loc-rib を読めずに再試行が止まったときは、5 分たった時点でその family をもう一度受け取り直します。

### IPv6 unicast の経路を複数の peer から受けた場合

IPv6 unicast の経路は kernel の FIB に入れます。経路は peer ごと (ADD-PATH では path ごと) に覚え、prefix ごとに 1 本を選んで書き込みます。複数の peer の経路を multipath にはしません。

- 選ぶ順は、peer のアドレスの小さい順、同じ peer なら ADD-PATH の path id の小さい順です。届いた順には依りません。LOCAL_PREF、AS_PATH、MED は見ません。
- 選んだ経路の next hop を kernel が受け付けなければ、次の経路を試します。次の経路を書き込めたときは warning を出します。書き込んだ経路より優先する経路の書き込みが、時間がたてば通りうる理由 (socket buffer や kernel の memory の不足、要求の中断や timeout、kernel が busy だったこと) で失敗したときは、書き込んだ経路のまま書き直し待ちにもなり、unicast の kernel の経路だけを書き直す処理で優先する経路をもう一度試します。kernel の経路が変わることを待っても、試し直す機会は来ないためです。そのほかの error では、next hop を受け付けなかったときと同じく試し直しません。そうした prefix の書き込みが前回と同じ経路、同じ error で終わる間は warning を繰り返し出さず、その処理の error の行に最後の error を出します。
- 使っている経路が withdraw されると、残りの経路へ切り替えます。kernel の経路を消すのは、最後の経路が withdraw されたときだけです。withdraw の後も、いちばん優先する経路を使ったままなら、kernel には書き込みません (書き直し待ちの prefix は書き直します)。
- plugin が経路の 1 つを claim すると、同じ prefix のほかの peer の経路も applier には渡らず、kernel の経路は消えます。claim された経路が無くなると、残りの経路を書き込みます。

### unicast の next hop と kernel の経路

kernel は、直結の network にある address だけを経路の gateway として受け付けます。BGP の next hop が別の経路の先にあるとき (router を挟んだ iBGP の peer の loopback など)、vinberod は next hop を解決します。vinberod 自身の経路 (protocol `bgp`、metric 986) を除いた main table で next hop を引き、見つけた経路の gateway と interface で経路を書き込みます。見つけた経路に next hop が複数あれば、そのすべてを使う multipath の経路にします。したがって、経路が自分自身や、自分を通って解決される別の BGP 経路を通って解決されることはありません。

- 見つける経路は、いちばん長く一致する prefix の経路のうち metric のいちばん小さいもので、kernel の選び方と同じです。default route、転送しない経路 (blackhole、unreachable、prohibit など)、encapsulation や `onlink` の next hop を持つ経路、kernel が next hop を書かない nexthop object を通る経路 (`net.ipv4.nexthop_compat_mode` が 0 のとき) では解決しません。multipath の経路は、next hop の 1 つがこれに当たる間は同じ扱いです。source prefix や TOS を持つ経路と、kernel が dead にした next hop は使いません。link-local の next hop、zone 付きの next hop、IPv4-mapped の next hop は解決しません。
- 直結の network にある next hop は、これまでどおり gateway にします。したがって、これまで kernel が受け付けた経路は同じ形で書き込みます。
- next hop が解決できない間は、これまでどおり next hop をそのまま kernel に渡し、kernel はそれを受け付けません。その間、prefix はほかの peer の経路を書き込めればその経路を使い、書き込めなければ書き直し待ちになります。next hop が解決できるようになると書き込みます。前に書き込んだ経路は、その間も残ります。
- vinberod が main table の family (IPv4 または IPv6) の写しを持つのは、その family の解決できる next hop (link-local、zone 付き、IPv4-mapped でないもの) を持つ path がある間だけです。そのような path が最後になくなってから 5 分後に写しを捨てます。その間に session が戻れば、table を読み直さずに済みます。写しは、main table にあるその family の経路 1 つあたり約 230 byte の memory を使います (100 万経路で約 220 MiB)。写しを作るときに、その family を 1 度読みます。読み終える前に来た最初の経路は、next hop が解決できないものとして書き込み、読み終えた後に書き直します。このとき kernel がその経路を拒んでも error の log は出さず、書き直し待ちの prefix の再試行も始めません。読み終えた後に書き直した経路は 1 行の log にまとめ、そこでも kernel が拒んだ経路は prefix ごとに log に出し、ほかの書き直し待ちの prefix と同じように再試行します。その間に優先度の低い経路で書き込んだ prefix は、優先する経路を kernel がそこでも拒んだときに warning を出します。優先するほかの経路の書き込みが時間がたてば通りうる理由で失敗したときは、warning をすぐに出し、[IPv6 unicast の経路を複数の peer から受けた場合](#ipv6-unicast-の経路を複数の-peer-から受けた場合) のとおり書き直し待ちにします。
- 写しは main table の route の event で更新します。ある network への経路が変わると、その network にある next hop のうち解決先の gateway が変わったものを使う prefix だけを書き直します。写しに経路がある interface が up や down にされる、carrier を得るか失う、消されると、その family を読み直し、1 秒後にもう一度読み直します。down にされたか消された interface を通る経路が写しに残っている間は、10 秒まで 1 秒ごとに読み直します。kernel がそのような経路を知らせずに消したり戻したりするためです。読み込みの最中に main table の経路 (vinberod 自身の経路を含みます) が消えたときは、kernel の dump がほかの経路を飛ばすことがあるので、読み直します。消える経路が続く間は、読み直しまでの待ちを 1 秒から 30 秒まで延ばすので、変化が絶えなければ、その family を 30 秒ごとに読み直すことになります。kernel は、最後の IPv4 address を失った interface を通る IPv4 の経路を知らせずに消し、multipath の経路のその interface を通る next hop を dead にします。その interface に IPv4 address が足されると、その next hop を、これも知らせずに戻します。kernel の version によっては、消えた address を preferred source にしていた IPv4 の経路も、知らせずに消します。interface の IPv6 address を消しても、IPv6 の経路はそのまま残ります。そのため、写しの経路 (address の network への kernel 自身の経路を除きます。kernel はそれを知らせて消します) が preferred source にしている IPv4 address が消えたときと、写しを初めて満たす前に IPv4 address が消えたときは、IPv4 の family を読み直し、1 秒後にもう一度読み直します。写しに経路がある interface から IPv4 address が消え、その interface に IPv4 address が残っていないときも同じです。続けて消えた address は interface ごとに 1 回だけ調べるので、自分の address を持つ uplink から VIP を外しても読み直しません。写しが dead の next hop を持つ interface に IPv4 address が足されたときと、そのような address の削除の後、調べる前か、address が残っていると調べてから 10 秒以内に、その interface に IPv4 address が足されたときも同じです。後者は、調べたときに見つけた address が、足されたその address だったかもしれないためです。どの場合も、読み込みの最中は、その間に足された経路も数えます。IPv4 address が消えた interface を通る IPv4 の経路を、その後 10 秒以内に写しに取り込んだときも、interface が down にされた後と同じように読み直します。ただし、address が残っていると調べ、その後 address が足されていなければ読み直しません。DHCP client が行うような address の lifetime の更新は、address の追加と同じように知らされるので、上の場合には同じように読み直します。ほかの address (経路がほかの table にある VRF の interface の address など) が消えても読み直しません。読み込みの最中に消えた address は、1 回の読み込みでまとめて扱います。nexthop object が消えたために kernel が知らせずに消す経路は、置き換えられるか、その family を読み直すまで写しに残ります。program が経路を、同じ prefix と metric の後ろの経路がすでに通る nexthop object を通る経路に置き換えたとき (`ip route replace`。IPv4 では、その経路との違いが MTU などの route metric だけのとき)、kernel はその metric の最初の経路を置き換えますが、写しはその object を通る経路を置き換えます。この違いは、その family を読み直すまで残ります。IPv6 の読み込みは、kernel にある経路を読み落とすことがあります。ある prefix の同じ metric に gateway を通る ECMP の経路があり、その最初の経路と次の経路の間にほかの経路 (on link の経路など) を足したときは、kernel の dump がその経路を飛ばし、写しはその読み込みから、その経路の event が来るか、ECMP の経路が消えた後に読み直すまで、その経路を持ちません。その prefix にある next hop は、そのまま gateway にせず、ECMP の経路の gateway に解決します。
- `ip route show proto bgp metric 986` (IPv6 では `ip -6`) に出るのは解決した gateway で、BGP の next hop ではありません。log の `unicast route installed` には両方が出ます。

interface が down になると、kernel はその interface を通る経路を消します。BGP の session が別の interface で続いていれば peer は経路を送り直さないので、BGP が有効な間は vinberod が main table の変化を見て書き直します (実行中に `BgpPeerService` で追加・更新した neighbor から `ipv6_unicast` を受ける場合も含みます)。

- kernel から vinberod の経路 (protocol `bgp`、metric 986) が消えると、すぐに書き直します。ほかの peer の経路に届く next hop があれば、その経路に切り替わります。どれも書き込めなければ、書き直し待ちになります。ほかのプログラムが消した場合も同じです。別の metric の BGP 経路の削除は無視します。
- gateway を持たない経路 (address を付けたときの connected の経路など、protocol は問いません) が main table に加わると、その中に next hop がある prefix のうち、優先する経路が kernel に無いものを書き込みます。5 分の待ちの間でも、すぐに書き込みます。別の経路に切り替わっていた prefix は、優先する経路に戻ります。
- 変化の監視が途切れて (受信 buffer の溢れなど) 再開したときは、すべての prefix を kernel の経路と比べ、無いものを書き込みます。main table の写しを保つ監視が途切れたときは、その family を読み直し、経路の変わった network の先にある prefix だけを調べます。
- `net.ipv6.route.skip_notify_on_dev_down` が 1 だと、interface が down になって消えた経路を kernel が知らせません。IPv4 の経路では、常に知らせません。next hop をそのまま gateway にした prefix は、別の peer の経路へは切り替わらず、network が直結に戻ったときに書き直します。next hop を解決した prefix は、interface が down になった後の読み直しで next hop が解決できなくなったと分かれば、別の peer の経路へ切り替わります。書き込んだ gateway の network が直結に戻ったときか、読み直しで next hop の解決先が変わったときに書き直します。
- carrier だけが落ちた場合は、kernel は経路を消しません。`ignore_routes_with_linkdown` を設定していれば、その interface を通る経路で解決した next hop は、kernel が次に使う経路で解決し直します。
- graceful restart で前回の起動が残した経路が、peer が経路を送り直す前に消えた場合は、送り直されるまで書き込みません。

### service SID の運び方 (transposition)

service SID は RFC 9252 §4 の transposition で届くことがあり、そのときは SID の一部が MPLS label フィールドに転置されています。Vinbero 自身は転置せず、label 0 と 128 bit の SID をそのまま広報します。Vinbero は受信時に transposition を戻し、full SID を組み立ててから install します。これにより、egress PE がどんな割り当てで service SID を出しても、ingress 側は正しい full SID へ encap できます。

転置された bit は label フィールドの上位 bit に入ります。label フィールドの幅は経路の種類で違います (RFC 9252 §3.2.1、§5、§6)。

- VPNv4 / VPNv6: NLRI の 20 bit の label。
- EVPN: 24 bit のフィールド全体。RT2 (L2 Service TLV は Label1、L3 Service TLV は Label2)、per-EVI の RT1、RT5 は NLRI の MPLS Label、RT3 は PMSI Tunnel attribute の label、per-ES の RT1 は ESI Label extended community の label を使います。

transposition length がこの幅を超える SID と、転置が locator (block と node) の中から始まる SID は無効として使いません。転置されるのは function か argument で、locator の中を書き換える転置は、EVPN では受信側が導く送信元まで変えてしまうためです。label フィールドの無い経路 (MUP と opaque の NLRI、PMSI Tunnel attribute の無い RT3、ESI Label の無い per-ES の RT1、Label2 の無い RT2 の L3 Service TLV) では、transposition を示す SID を無効とします。転置された bit を運ぶ場所が無く、SID を組み立てられないためです (RFC 9252 §7)。SID Structure に locator の長さが無い EVPN の SID は、送信元を導くときと同じく locator を /48 とみなして判定します。MUP の ISD だけは、届いたままの SID と SID Structure を残します。セッションの install には使わず、より短い ISD への切り替えを止めるためです (後述)。

Prefix-SID attribute に経路の種類の Service TLV (VPN、MUP、EVPN RT5 と RT2 の L3 SID は L3、それ以外の EVPN は L2) が複数あるときは、最初の 1 つだけを見ます (RFC 9252 §7)。最初の TLV に使える SID が無ければ、後の TLV の SID は使わず、その経路は SID を持たないものとして扱います。endpoint behavior と custom の Sub-Sub-TLV も、SID と同じ Information Sub-TLV から取ります。

argument を持つ SID (SID Structure の argument 長が 0 でない) の endpoint behavior を Vinbero が知らないときは、その SID を使いません (RFC 9252 §3.2.1)。argument をどこに置き何を意味させるかが分からないためです。applier は SID の無い経路と同じに扱い、同じ経路が前に入れたものを取り除きます。知っている behavior は Vinbero 自身の behavior (plugin が claim できない codepoint) と、uSID の PE が広告する NEXT-CSID の service behavior である uDX6 (0x003C) から uDT2M (0x0044) までです。後者は End.DX6 から End.DT2M までと同じに扱います。plugin が claim した behavior (後者でもかまいません) の経路は applier に届かず plugin へ渡ります。IRB の RT2 の L3 Service SID は自分の behavior を持ちますが、経路の行き先はそれで決まりません。そこでは plugin が claim した codepoint を applier は知らない behavior として扱います。後から claim したり手放したりしても、こうした SID に効くのは経路が次に届いたとき (再広告か EVPN の replay) だけです。Vinbero はこうした SID へ、広告された argument の bit のまま送り、ESI filtering の argument を入れません。Vinbero 自身の split-horizon は Local Bias で行うためです (後述)。同じ Ethernet Segment の相手 PE が Local Bias でなくこの argument で filter するときも、Vinbero からは argument を受け取りません。behavior が 0 (通知なし) と Opaque (0xFFFF) は behavior を伏せただけなので、この規則の対象にしません。argument の無い SID は、behavior を知らなくてもこれまでどおり使います。MUP の ISD と T1ST 自身の SID はこの規則の対象にしません。downlink の引数の位置を導くときに End.M.GTP4.E / End.M.GTP6.E (と 0、Opaque) 以外の behavior をすでに拒否しており、拒否した ISD はより短い ISD への切り替えも止めるためです (後述)。

### 広報と取り消し

逆方向に、Vinbero はローカルの顧客 prefix を service SID 付きの VPN 経路として広報できます。広報した経路は family・prefix・RD の組で識別し、取り消し (withdraw) もこの識別で行います。VPNv4 と VPNv6 は family が違うだけで、同じ仕組みです。

VPN 経路と IPv6 unicast 経路は、BGP に渡す前に値を検査します。合わない経路は広報せず、RPC ではその経路だけのエラーになります。

- VPN 経路の family は `vpnv4` か `vpnv6` だけです。
- prefix は family と同じ address family で書きます。VPNv4 は IPv4、VPNv6 と IPv6 unicast は IPv6 で、IPv4-mapped 表記 (`::ffff:10.0.0.0/120` など) は受け付けません。NLRI には address family を示す情報がないので、食い違った prefix は peer で別の prefix として読まれるか、UPDATE の解釈に失敗して session が切れます。取り消しの鍵の prefix も同じように検査し、合わなければエラーにします。
- 経路に付ける service SID は global scope の IPv6 unicast address です。IPv4、IPv4-mapped 表記、`::`、loopback、link-local、multicast は受け付けません。zone は wire に載らないので、zone を除いて検査します。MUP の経路と opaque family の経路の SID にも同じ検査をします。
- next hop は、受信側が受け取らない値だけを拒否します。空、multicast、`0.0.0.0` 以外の `0.0.0.0/8` と `240.0.0.0/4` の IPv4 address (受信側が不正な next hop として経路を捨てます)、zone 付きの `::` と `::ffff:0.0.0.0` (GoBGP は session の address に置き換えず、未指定 address のまま送ります) です。IPv4-mapped 表記は IPv4 address として検査し、zone は wire に載らないので除いて検査します。IPv4、loopback、link-local の next hop は受け付けます。`::` と `0.0.0.0` は、GoBGP が session ごとにその local address に置き換えます。MUP の経路にも同じ検査をします。auto-advertise、`MupService`、SR Policy の next hop は、これまでどおり global scope の IPv6 unicast address に限ります。`bgp advertise-evpn-*` や plugin が渡す EVPN 経路の next hop は、IPv4-mapped でも `::` でもない IPv6 address でなければなりません。peer が送れない loopback、link-local、multicast の next hop はそのまま広報し、vinberod は route type と address ごとに多くても 1 回 warning を出します。
- EVPN RT5 (`vinbero bgp advertise-evpn-prefix`) は、0 でない ESI と GW IP address を併せて持つ経路を受け付けません。どちらも prefix の解決に使う overlay index を示すもので、RFC 9136 §3.2 は両方を同時に 0 でなくすることを禁じ、そうした経路を受信側は withdraw として扱うためです。Vinbero も、ESI と GW IP address を併せて持つ RT5 を受信すると、data plane と plugin には withdraw として渡し、同じ peer から同じ NLRI (ADD-PATH ではその path) で前に受けた経路を取り消して、経路ごとに warning を 1 行出します。GoBGP の RIB にはその経路が残るので、best path に選ばれればほかの peer へは広報されます。IPv4-mapped 表記の prefix (`::ffff:10.0.0.0/120` など) も、VPNv6 と同じく受け付けません。IPv6 の prefix として出ますが、Vinbero の受信側は address を IPv4 に戻すと長さが合わず、prefix を読めないためです。mask すると IPv4-mapped でなくなる prefix (`::ffff:10.0.0.1/0` は `::/0` になります) も、mask する前の形で検査します。IPv4-mapped の prefix を鍵にした取り消しは、以前の版が保存して起動時に広報しなかった記録を消すだけで、BGP の経路には触れません。そうした記録が無ければ拒否します。以前の版が保存した手動の RT5 のうち今は拒否するものは、起動時に広報せず、warning を出して state file に残します。

広報は VRF ごとに行います。auto-advertise は binding の VRF の kernel table を見て、その VRF の RD、export RT、その VRF の End.DT4/DT6 の SID で経路を出します。2 つの VRF が同じ prefix を持っていても、RD が違えば別の経路として広報され、受信側では RT で別々の VRF に入ります。同じ RD を 2 つの VRF に付けると、同じ prefix の経路は BGP で 1 つになるので、VRF ごとに別の RD を使います。

REPLACE-CSID locator では、exporter は service SID の prefix を登録してから経路を広告し、経路を取り消してから prefix を消します。VPNv4、VPNv6、EVPN RT5、対称 IRB の RT2 に載せる 2 つの SID、RT2 と RT3 の End.DT2U と End.DT2M が対象です。prefix 長は LBL + LNL + FL です。[RFC 9800 §6.1](https://www.rfc-editor.org/rfc/rfc9800.html#section-6.1) の圧縮条件に従い、128 からこの和を引いた値を argument 長として広告します。NEXT-CSID と classic の service SID は従来どおり /128 で登録し、argument 長は 0 です。

運用者が経路を広告しても service SID は登録されません。広告の前に function までの prefix を明示して対応する End.DT の entry を登録してください。広告時と再広告時には function までの prefix と、container index が取り得る 4 通りまたは 8 通りの宛先を確認します。別の service に届く宛先があれば、argument 長を 0 にします。再起動時には exporter も pin 済みの prefix を引き継ぐ前に同じ確認を行い、argument が 0 の宛先が別の entry に一致するときは、別の SID を割り当てます。[更新と旧版への切り戻し](persistence.md#auto-advertise-の-service-sid) も参照してください。運用者が広告した経路は保存され、起動時に再び広告されます。そのとき同じ NLRI の経路を exporter がすでに広告していれば (VPN 経路、unicast 経路、bridge domain の RT2 と RT3、Ethernet Segment の RT4、VRF の RT5)、保存された経路は warning を出して未復元のまま残り、広告されません。`bgp withdraw` (EVPN の経路なら `bgp withdraw-evpn-*`) で取り消すか、exporter がその key を手放した後に広告し直してください。

binding の `redistribute` は、指定した kernel の protocol の経路だけを広報します。

| キーワード | kernel の protocol |
|---|---|
| `connected` | kernel: VRF の port と VRF device の address に合わせて kernel が table に入れる経路 |
| `static` | static: operator か controller が `ip route add ... proto static` で入れた経路 |

これらの経路のうち、どれを広報するかは次の表のとおりです。同じ除き方を、main table の IPv6 prefix を出す underlay の広報 (`bgp.global.underlay_redistribute`) と、plugin の SID で出す VRF の広報にもします。

| 経路 | 広報するか | 理由 |
|---|---|---|
| address の subnet の経路 (`10.1.1.0/24`、`2001:db8:1::/64` など) と、address 自身の local の経路 (`10.1.1.1/32`、`2001:db8:1::1/128` など)。protocol は kernel | する | 上の `connected` の場合です |
| VRF device や loopback 用の dummy device に付けた IPv4 の /32 | する | local の経路しか持たないので、その経路で広報します |
| type が broadcast、anycast、multicast の経路: IPv4 の subnet の broadcast address、forwarding が有効な host で kernel が入れる IPv6 の subnet-router anycast address、`ff00::/8` | しない | subnet の経路の中にあるか、multicast です |
| IPv6 の link-local の範囲 (`fe80::/10`) に収まる prefix。type と protocol によらず、kernel が port ごとに入れる `fe80::/64` と link-local address の local の経路も含みます | しない | 受信側の Vinbero はこれらの宛先のパケットを headend の表を引く前に自分の kernel へ渡します ([forwarding_model.md](forwarding_model.md)) |
| multicast の範囲 (`224.0.0.0/4`、`ff00::/8`) に収まる prefix | しない | 同じです |
| IPv4-mapped address の範囲 (`::ffff:0:0/96`) に収まる IPv6 の prefix | しない | kernel は IPv6 の長さを持つ IPv4 address として返すので、有効な prefix になりません |
| IPv4 の link-local unicast (`169.254.0.0/16`)。たとえば `169.254.169.254/32` への static 経路や直結の `169.254.10.0/30` | する | 通常の unicast と同じ扱いです。受信側では [local prefix](vrf.md#connected-prefix-と自分のアドレス) が、それを含む BGP の取り込み経路に優先します。prefix 長が同じ場合も同様です。 |
| static の blackhole の経路 | する | ほかで届く prefix やここで落とす prefix を operator が広報するためです |
| static の default 経路 (`0.0.0.0/0`、`::/0`) | する | PE が VPN のほかの PE に default を送れます。underlay の広報は `::/0` を出しません |
| Vinbero が VRF の table に足す `unreachable default` | しない | protocol が boot です ([vrf.md](vrf.md#kernel-device-facet)) |
| protocol を指定せずに `ip route add` で追加した経路 | しない | 既定の protocol は `boot` です。手動で追加する経路を `static` で再配布するには `proto static` を指定します。 |

同じ prefix に複数の経路があるときは、対象の経路が 1 つでも残っている間はその prefix を広報します。IPv6 の multipath 経路は、leg の protocol をそろえてください。kernel はこの経路をそのうち 1 つの protocol で列挙するので、leg ごとに protocol が違うと、`redistribute` が名指しした protocol の leg を見落とします。

binding の RT は family と方向ごとに持ちます。`vinbero vrf-bgp update` は、RT のフラグが指定した family と方向だけを置き換え、残りは保存済みの値のままにします。`--import-rts` は vpnv4 と vpnv6 の import を、`--export-rts` は同じ 2 つの family の export を、`--rt FAMILY:RT[:DIRECTION]` はその family のその方向 (省略時は両方向) を置き換えます。`--import-rts ""` のように空の値を渡すと、その方向の RT を消します。`vrf-bgp bind` は binding 全体を置き換えるので、一部だけを変えるときは `update` を使います。`--rt` と `--import-rts` / `--export-rts` は併用できません。API でも、`families` と食い違う `import_rts` / `export_rts` を持つ要求は、一覧のほうが黙って捨てられないように拒否します。`VrfBgpList` で読んだ binding は両方を持ちますが、`families` だけを書き換えてそのまま `UpdateBinding` に送れます。ただし family をすべて消すときは、`import_rts` / `export_rts` も空にします。`families` が空の要求では、残した一覧が vpnv4 と vpnv6 の RT として展開されるためです。読んだままの一覧は、サーバーが持つ一覧と同じ間だけ受け付けます。`families` を変えた要求を送り直すときは、binding を読み直すか、`import_rts` / `export_rts` を空にします。`update` は保存済みの binding を読んでから全体を送るので、その間にほかの操作が変えた内容は上書きされます。同時に変更しうるときは `vrf-bgp rt add` / `rt remove` を使います。

広報している VRF の RD、VRF ID、`default_locator` (plugin の `endpoint_behavior` を持たない VRF の場合)、export RT、`redistribute` (空でない別の組への変更)、`max_prefixes`、`endpoint_behavior`、`evpn_rt5`、VRF の device を変える bind や update は、新しい binding で VRF を有効にし直すので、経路をいったん取り消して広報し直します。`default_locator` を `--force` で消し、同じ名前で別の prefix や layout で登録し直した後の同じ bind も同じです。VRF の End.DT4/DT6/DT46 の SID はもうその locator の SID ではないので、それを消し、いまの locator から SID を割り当て直します。その bind までは、VRF の経路は SID を切り出した locator の SID Structure と behavior のままです。同じ prefix と layout で登録し直した locator は install 済みの SID を取り戻すので、同じ bind はその SID を使い続けます。`redistribute` の無い L3 VRF を bridge domain の symmetric IRB が使っているとき (MAC+IP の RT2 のため)、その SID も、次にそれらの bridge domain の IRB を同期するときに同じように割り当て直します。`redistribute` を外す bind や update は、VRF の経路を取り消します。bridge domain の symmetric IRB がその VRF を L3 VRF として使っていて、binding が VRF ID、`default_locator` (省略も可) と L3 の export RT を保ち、VRF の device も同じで、SID がまだその locator のものである間は、End.DT4/DT6 の SID (`evpn_rt5.use_dt46` なら End.DT46 も) を残し、MAC+IP の RT2 はその SID を指したままです。それ以外では SID を消しと保存済みの記録、bind の後の IRB の同期で別の SID を割り当てます。`redistribute` を戻すと、同じ SID で経路を広報し直します。その前に確かめられる理由で有効にできない変更は、何も取り消す前に拒否し、VRF は今の binding のまま同じ SID で広報を続けます。その理由は、RD が無いこと、`default_locator` が無いか、その locator が登録されていないこと (plugin の `endpoint_behavior` を持たない VRF の場合)、`evpn_rt5` と plugin の `endpoint_behavior` を併せて指定したこと、`redistribute` に知らない語があること、VRF の device を解決できないか、その routing table が予約されているか別の VRF が広報していること、下の plugin の codepoint の規則が禁じる RD であることです。試して初めて分かる失敗 (SID を割り当てられないか書き込めない、table を読めない) は、今も取り消しの後に起き、そのときは直前の binding を保存済みの SID で有効にし直します。

binding の `max_prefixes` は、その VRF から広報する経路の数の上限です。どの prefix が上限の内に入るかは、経路が届いた順で決まります。上限で出せなかった prefix は覚えていて、広報済みの経路が取り消されて枠が空くと、prefix の小さい順に広報します。main table の IPv6 prefix を IPv6 unicast で出す underlay の広報も、`bgp.global.underlay_max_prefixes` の上限を同じように扱います。

広報や取り消しが失敗した prefix は、timer で再試行します。同じ経路を `vinbero bgp advertise-vpn` (underlay では `advertise-unicast`) や plugin などほかの出し手が広報している間は、BGP の経路が 1 つなので広報を断られます。その経路が取り消されると、再試行で広報します。断られたことは経路ごとに (1 つの prefix の VPN 経路と EVPN RT5 経路は別々に) 1 回だけ warning で log に出し、その後の再試行では debug level で出します。経路を広報できたとき、prefix が table から消えたとき、ほかの理由で広報に失敗したときは、次に断られたときにまた warning で出します。ほかの理由の失敗は、試すたびに error で出します。VPN、EVPN RT5、underlay の経路のどれも同じです。間隔は 200 ms から始まり、失敗が続くたびに倍にして 10 秒までのばし、残りが無くなると 200 ms に戻ります。table から消えた prefix は再試行で広報しません。unbind や bind し直しのときに取り消せなかった経路も、取り消せるまで再試行します。underlay の prefix の広報と取り消しも同じように再試行します。

binding の `endpoint_behavior` は、auto-advertise が経路に付ける service SID の出所を決めます。0 (既定) は上のとおり、`default_locator` から割り当てた End.DT4 / End.DT6 の SID です。0x8000 から 0xFFFE の値は control plane plugin が claim する behavior の codepoint で、その VRF の経路を plugin の SID で広報します ([cplane-plugin.md](cplane-plugin.md#vrf-の-auto-advertise-を-plugin-の-sid-で出す))。それ以外の値は、config の読み込み、`vinbero vrf-bgp bind`、state file からの復元のどれでも拒否します。config には 10 進か `0x` 付きの整数で書きます。小数などの整数でない値も読み込みで拒否します。

- exporter は End.DT4 / End.DT6 の SID を割り当てません。`default_locator` は要らず、書いてあっても使いません。`rd` は要ります。
- `rd` は、auto-advertise を有効にしているほかの VRF と重ねられません。同じ RD の VRF があると、後から有効にする方を拒否します (`vinbero vrf-bgp bind` はその VRF のエラーを返し、config の binding は起動を止めます)。同じ prefix の経路が 1 つの key で別々の SID を名指すことになり、一方の VRF が SID を失ったときの取り消しで、もう一方の経路も消えるためです。plugin の codepoint を使わない binding 同士は、同じ RD でも有効にできます (上の段落のとおり、経路は BGP で 1 つになります)。
- service SID は、その codepoint を claim している plugin が、`decap_vrf` にその VRF を指定し、argument を持たない (`argument_len` が 0) local SID として確保し、data plane に入れ終えたものです。SID の dispatch 先の endpoint slot に plugin の XDP program が入っていることも条件です。Prefix-SID の endpoint behavior は binding の codepoint、SID structure は plugin の SID の locator のものです。VPNv4 と VPNv6 のどちらの経路も同じ SID で出します。出すのは export RT を持つ family だけなので、plugin の data plane が decap する family にだけ export RT を付けます。
- 該当する SID が無い間は、その VRF の経路を 1 本も広報しません。codepoint を claim している plugin が無い、plugin が VRF 向けの SID をまだ確保していない、再起動の後で plugin がまだ宣言し直していない、該当する SID が 2 つ以上ある、のどれでも同じです。広報済みの経路はすべて取り消します。built-in の SID に切り替えることはありません。この間も VRF の kernel table は追い続け、SID が使えるようになった時点で、table にある経路をまとめて広報します。auto-advertise を有効にした時点で SID が無ければ info を、広報中に SID を失えば warning を 1 行ずつ log に出します。
- SID が別の値に変わると、広報済みの経路をすべて新しい SID で出し直します。plugin が SID を手放すとき (宣言から外す、plugin の解除、scope を狭める upgrade) と、endpoint slot の XDP program を外すときは、dispatch や program を撤去する前に経路を取り消します。取り消しに失敗すると撤去を中止してエラーを返し、SID も program も残ります。claim を手放す upgrade も、同じく取り消しに失敗すると中止し、それまでの plugin が動き続けます。plugin の解除と、scope を狭めて SID を減らす upgrade では、取り消しに失敗すると操作はエラーになり、plugin は止まったままになります (片付けのほかの失敗と同じです)。止まった plugin の SID では広報しないので、経路は再試行で取り消されます。同じ操作をもう一度実行すると完了します。endpoint slot の program を別の program で置き換えるときは、slot が空にならないので経路を取り消しません。ここまでの取り消しと中止は、vinberod が SID と program を撤去するときのものです。plugin の SID の管理を通らずに dispatch が消えたとき (map を直接書き換えた場合など) は事前の取り消しはなく、撤去を止めることもできません。その VRF を次に見直すとき (下の見直しの契機のどれか) に dispatch が無いことを確かめて取り消し、取り消しに失敗すれば再試行します。それまで経路は残ります。
- 見直すのは、plugin の SID を data plane に入れ終えたとき、SID が dispatch を失う直前、endpoint slot に XDP program が入ったときと外れる直前、codepoint の claim が変わったとき (plugin の登録、解除、upgrade)、kernel の経路の event が届いたときです。binding と plugin はどちらを先に用意しても同じ結果になります。
- 広報や取り消しが失敗した VRF、SID の確認で map の読み出しが失敗した VRF (このときは取り消します)、auto-advertise の無効化で取り消せなかった経路は、timer で再試行します。間隔は 200 ms から始まり、失敗が続くたびに倍にして 10 秒までのばし、残りが無くなると 200 ms に戻ります。取り消せていない経路があるうちは、その VRF の SID の撤去も上のとおり中止します。
- `redistribute`、export RT、取り消しの識別 (family・prefix・RD)、`max_prefixes` の扱いは、built-in の SID のときと同じです。SID が使えるようになってまとめて広報するときは、prefix の小さい順に上限まで出します。
- `endpoint_behavior` を変えた binding は、auto-advertise を無効にしてから有効にし直します。広報済みの経路は取り消され、新しい behavior の SID で出し直されます。

受信側では、この codepoint を持つ経路は claim している plugin に配られ、built-in の applier は install しません ([cplane-plugin.md](cplane-plugin.md#behavior-の-claim))。

### auto-advertise が kernel の table に追従するしくみ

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

**carrier が落ちたとき**は、転送できる next hop がなくても kernel に経路が残ることがあります。
Vinbero は link の event を追い、起動時と再購読時には全 link を読みます。
up の port は、IPv4 では `IFF_RUNNING` か `IFF_LOWER_UP`、IPv6 では `IFF_RUNNING` があれば転送できます。
どの next hop もその経路のアドレス family を転送できないときは、その経路の新規広報を控えます。
すでに広報している prefix は少なくとも 1 秒間維持します。
その後の確認で広報対象の経路が残っていなければ、prefix を撤回します。
転送が再開すると、該当する table を読み直し、その間に追加された経路も含めて広報します。
device が down になって kernel が削除した static 経路は、追加し直す必要があります。

local 経路、scope が host の経路、next hop の device がない経路、bridge を通る経路は carrier の確認から除きます。
bridge ではローカルの port がどれも転送できなくても、IRB でリモートの host に届くためです。
underlay の IPv6 経路や plugin の SID で広報する経路にも同じ条件を適用します。

### VPNv4 の経路と Extended Next Hop Encoding

auto-advertise の VPNv4 の経路は、IPv6 address の `bgp.global.next_hop` を next hop にします。API で広報する経路は指定した next hop のままで、`::` と `0.0.0.0` は GoBGP が session の local address に置き換えます。IPv6 で張った session では IPv6 address です。RFC 8950 section 4 では、IPv4 の family (VPNv4 を含みます) の経路を IPv6 の next hop で送ってよいのは、OPEN の Extended Next Hop Encoding capability (capability code 5) にその family と next hop の AFI IPv6 の組を載せた peer だけです。GoBGP は、この組を載せなかった peer にはそうした経路を送りません。session は Established になり、VPNv6 の経路は届きますが、IPv6 の next hop を持つ VPNv4 の経路は peer に届きません。

peer 側でこの capability を送るように設定してください。

- Vinbero と GoBGP は、設定した IPv4 の family (`ipv4_unicast` と `vpnv4`) ごとに、この組を必ず送ります。
- FRR は、interface を指定した neighbor (unnumbered) と `neighbor <peer> capability extended-nexthop` を設定した neighbor にだけ、IPv6 で張った session で、IPv4 unicast、IPv4 labeled unicast、VPNv4 の組を送ります。global address で指定した IPv6 の neighbor には既定では送らず、IPv4 で張った session ではどの設定でも送りません。IPv6 の next hop を持つ VPNv4 の経路を FRR に送るには、IPv6 で session を張ってください。

session が Established になったとき、vinberod は、peer と交換した family のうち peer がこの組を載せなかったものを 1 行の warning にまとめて出します。message は `BGP peer did not advertise the Extended Next Hop Encoding capability (RFC 8950) for these families` で始まり、`peer` に peer の address (unnumbered では interface 名と address)、`families` に family の名前を載せます。対象は、どの session でも VPNv4 (IPv4 で張った session で、VPNv4 の経路がどれも IPv4 の next hop を持ち、送られている場合も含みます) と、IPv6 で張った session の IPv4 unicast です。IPv4 で張った session の IPv4 unicast は対象にしません。GoBGP は、eBGP の peer に送る受信経路と next hop が未指定の経路に、session の IPv4 address を入れるためです。global の IPv6 の next hop で受けた経路を iBGP の peer へ IPv4 の session でそのまま渡すときと、export policy で IPv6 の next hop を付けたときは、送られないのに warning は出ません。warning は session が Established になるたびに 1 回で、経路ごとには出しません。送らなかった経路は、`vinbero --json bgp peer get --neighbor <peer>` の `family_counts` の `advertised` に数えません。

## IPv6 unicast の経路

受信した `ipv6_unicast` の経路は、kernel の main table に書きます。data plane は encap の外側の next hop を kernel の FIB で引くためです。

書く経路には protocol `bgp` と metric 986 を付けます。`ip -6 route show proto bgp metric 986` で一覧できます。main table の metric 986 は vinberod 専用で、これで自分の経路を見分けます。FRR のような別の BGP の daemon も protocol `bgp` を使うので、protocol だけでは見分けられません。kernel は同じ prefix でも metric の違う経路を別々に持つので、別の daemon や operator が同じ prefix に入れた経路は、metric が 986 でなければ、vinberod が経路を書いても消しても残ります。

- 同じ prefix に経路が複数あるとき、kernel は metric の小さいものを使います。metric を指定せずに入れた IPv6 の経路は 1024 なので、BGP の経路が優先します。BGP の経路を withdraw すると、残っている経路に戻ります。metric が 986 より小さい経路があれば、そちらが優先します。
- main table の metric 986 を、ほかのプログラムの経路に使わないでください。IPv4 でも IPv6 でも、protocol が `bgp` でなくても同じです。vinberod は、protocol `bgp` の経路を自分の経路と見なして消します。それ以外の protocol の経路も、同じ prefix の経路を書くときに置き換えることがあります。
- `graceful_restart` を使わないときは、停止で自分の経路を消します。
  netlink library が decode できないほかのプログラムの経路 (HMAC 付きの seg6 encapsulation など) があっても、main table から経路の一覧を取得できます。
  ほかのプログラムが table を変えている間は経路を取りこぼすことがあるため、まだ削除を試みていない自分の経路が見つからなくなるまで一覧を取り直します。
  一覧の取得は最大 5 回で、kernel が中断の印を付けた dump はやり直すため、1 回の取得につき最大 5 回、合計で最大 25 回 dump します。
  この実行で記録した経路 (書いた経路と、書き直し待ちや撤去待ちの経路) は、どの一覧にも載っていなくても削除を試みます。
  削除を試みるのは各 prefix につき 1 回で、最後の一覧の取得に失敗したときは warning を log に出します。
  一覧からの取りこぼしや crash、撤去の失敗で残った経路は、次に BGP を有効にして起動したときに、経路を受け取る前に削除を試みます。
  `graceful_restart` での扱いは [persistence.md](persistence.md#graceful-restart) にあります。
- metric 986 を付ける前の版が書いた IPv6 の経路は、metric が 1024 です。別のプログラムの経路と見分けられないので、この版は消しません。残っていると、同じ prefix の BGP の経路を withdraw した後に使われます。前の版は、crash したとき、停止で撤去しきれなかったとき、`graceful_restart` を使っていたときに経路を残します。撤去しきれなかったことが log に出ない場合もあるので、前の版から更新したときは必ず `ip -6 route show proto bgp metric 1024` で確かめ、前の版が書いた経路を手で消してください。
- `ipv6_unicast` を受信する vinberod と同じ netns で、BGP を有効にした別の vinberod を動かす構成には対応しません。どちらの vinberod の経路かは見分けられず、一方の起動や停止で他方の経路が消えるためです。別の vinberod が `ipv6_unicast` を受信しなくても同じです。

## color: 通す経路の意図を付ける

color extended community (RFC 9012) は、経路に特定の path を通すという意図を付ける 32bit のタグです。VPN 経路に color が付いていると、その経路宛のトラフィックを、bare な service SID へ直行させるのではなく、指定の path 上に乗せたい、という意味になります。

color はあくまで意図 (どの path グループか) であり、path の中身そのものではありません。path の中身 (通すべき transport segment の並び) は SR Policy が持ちます。color が 0 の経路は steering されず、service SID へ直行します。color extended community を複数持つ経路は、いちばん大きい color だけで steering します。その color を持ち、経路の next hop を endpoint とする SR Policy がなければ、小さいほうの color に policy があっても、経路は service SID へ直行します。RFC 9256 Section 8.4.1 では、有効な policy を持つ color のうちいちばん大きいものを使います。

## SR Policy

### モデル

SR Policy は path の定義で、{color, endpoint} で識別します (RFC 9256)。endpoint は steering の到達点で、L3VPN では egress PE です。color と endpoint の組が、color 付き経路と SR Policy を結ぶ鍵になります。

1 つの SR Policy は複数の candidate path を束ね、active を 1 つ選びます。candidate path は次を持ちます。

- preference: 大きいほど優先されます (未指定なら 100)。
- preference が同じときは origin が LOCAL、BGP、PCEP、PLUGIN の順に優先されます。
- segment list: 通すべき transport segment (SRv6 SID) の並びです。

candidate は BGP で運ぶときは NLRI {distinguisher, color, endpoint} と Tunnel Encapsulation 属性で表します (RFC 9830, SAFI 73)。distinguisher は同じ {color, endpoint} に対する複数の出し手を区別します。

BGP で受けた candidate は複数の Segment List を持てます。Vinbero が使う Segment List は、すべての segment が Type B (SRv6 SID) で、その SID が global scope の IPv6 unicast アドレスであるもの (IPv4 の SID、`::`、loopback、link-local、multicast、IPv4-mapped は不可) だけです。ほかの segment を 1 つでも含む list は、list ごと invalid にします (RFC 9256 §5.1)。残りの segment だけに縮めて使うことはしません。`<P1, adjacency, PE>` を `<P1, PE>` として入れると、traffic が送り手の求めた経路を外れるからです。Type A の segment は SR-MPLS の label で、SRv6 の headend は運べません。Type C〜H も SR-MPLS の segment で、node か adjacency を名指し、その SR-MPLS SID を持つこともあります。Type I〜K は IPv6 の node か adjacency を名指し、その SRv6 SID を持つこともあります (RFC 9831)。SID がなければ、解決には Vinbero の持たない topology database が要ります。weight が 0 の list と、segment を持たない list も invalid です。candidate は残りの list で続き、有効な list が 1 つも残らない candidate は選ばれず、preference が次の candidate が選ばれます。GoBGP は各 segment の長さを検査します。Type C〜K の segment や、type の番号が未割り当ての segment があれば、list 全体を一まとまりのバイト列として保持します。Vinbero はその list を使いません。Type I〜K の segment が SRv6 SID を持つ場合も同じです。ほかの list と preference はそのまま使え、BGP session も続きます。`SrPolicyList` は、各 candidate の元になる経路について、使わない list を理由とともに `invalid_segment_lists` に示します (`vinbero sr-policy list` では `INVALID_LISTS` 列)。vinberod は、この headend に宛てた受信経路の使わない list を、経路が初めて持ってきたときと変わったときに log に出します。graceful restart なしで peer が落ちた後など、withdraw の後に経路が改めて広告されたときにも出します。SID の検証を求める segment の V-flag には従いません。Type B だけの list はこれまでどおり使います。

### active の選び方

同じ {color, endpoint} では、preference を比べる前に、`LLGR_STALE` が付いた BGP の candidate よりも fresh な candidate を優先します (RFC 9494 §4.4)。
どちらも fresh またはどちらも stale なら、preference の高い順、次に origin の強い順、次に originator の小さい順、最後に distinguisher の大きい順で active を 1 つ選びます (RFC 9256 §2.9)。segment list が空、または長すぎて転送に乗せられない candidate と、別の headend に宛てた candidate は選びません ([宛先の headend](#宛先の-headend-route-target-と-no_advertise))。

originator は candidate を出した node で、AS 番号とアドレスの組です。AS 番号、アドレスの順に比べます。BGP で学習した candidate では、AS 番号は AS_PATH の最後の AS です。最後が AS_SET ならその中の最小の AS、confederation の segment を除いて AS が無ければ peer の AS とします。アドレスは、IPv4 アドレス形式の Route Origin community、ORIGINATOR_ID、peer の Router ID の順に、最初にあるものを使います (RFC 9830 §2.1)。Route Origin community が複数あれば、最小のアドレスを使います。

operator、BGP、[plugin](cplane-plugin.md) の candidate は node 全体で同じ table を使います。
plugin は {color, endpoint} ごとに 1 つの candidate を宣言できます。
host は plugin ごとに distinguisher を割り当て、再起動後も引き継ぎます。
plugin 同士で preference が同じなら distinguisher が大きい方を選びます。
active な candidate を撤去すると、applier は残った候補から次の経路を選びます。
plugin の変更に失敗すると host が再試行し、`self` に通知します。
candidate を宣言しても BGP では広告しません。

同じ NLRI を複数の peer (冗長な route reflector など) が広告しても、candidate は 1 つです。経路は peer ごと (ADD-PATH では path ごと) に覚え、その中から 1 本を選んで candidate の preference と segment list にします。

- 選ぶ順は、この headend に宛てた、segment list を転送に乗せられる経路が先で、次に originator の小さい順、peer のアドレスの小さい順、同じ peer なら ADD-PATH の path id の小さい順です。届いた順には依りません。LOCAL_PREF、AS_PATH の長さ、MED は見ません。
- 使っている経路が withdraw されるか、peer との session が切れて取り除かれると、残りの経路へ切り替えます。candidate が消えるのは、最後の経路が無くなったときだけです。

### 宛先の headend (route target と NO_ADVERTISE)

SR Policy の広報は、どの headend に宛てたものかを示します (RFC 9830 §4.1)。Vinbero は次の 2 つの形のどちらかで広報します。

- route target を指定したとき (`vinbero bgp advertise-sr-policy` と `vinbero sr-policy create` / `update` の `--route-target`、`BgpSrPolicy` と `SrPolicyDef` の `route_targets`) は、値ごとに宛先の headend の BGP Identifier を、IPv4 アドレス形式の Route Target extended community (Local Administrator は 0) として付けます。route reflector はこの policy を宛先の headend まで運びます。headend ごとにオプションを繰り返して指定します。
- route target が無いときは NO_ADVERTISE community を付けます。Vinbero が直接送る peer に宛てた広報で、受け取った側は他へ渡さないので、route reflector を通りません。

RFC 9830 に従う受信側は、どちらも無い SR Policy を malformed として扱い、使いません (§4.2.1)。以前のリリースは SR Policy をどちらも付けずに広報していました。そのため、Vinbero の SR Policy を route reflector 経由で配る構成では、宛先の headend を route target で指定する必要があります。upgrade 後は、以前のリリースが保存した policy も NO_ADVERTISE 付きで広報し直すので、route reflector はそれを他へ渡しません。local policy (`SrPolicyDef`) の route target は広報だけについての指定なので、`advertise` が必要です。この node は、route target に関わらず local の candidate を使います。

受信した candidate path が Route Target を持つとき、その宛先は IPv4 アドレス形式の Route Target が指す headend です。他の形式の Route Target はどの headend も指しません。Route Target を持ち、そのどれもこの node の BGP Identifier (`bgp.global.router_id`) でない candidate は、別の headend に宛てたものです。その candidate は保持し、`SrPolicyList` (`vinbero --json sr-policy list`) は `route_targets` と `not_for_this_headend` 付きで返しますが、active にはしません (§4.2.2)。`vinbero sr-policy list` の表では active でない candidate として表示します。route target も NO_ADVERTISE も無い candidate は RFC 9830 では malformed ですが、使います。以前のリリースを動かす送信側の SR Policy はどちらも付いていないので、それを使い続けられるようにするためです。

## color 紐付け (auto-steering) のメンタルモデル

[srpce plugin](../../../sdk/examples/cplane-srpce/README.ja.md) は `ls` (SAFI 71) で受け取った topology から最短経路を求めます。
起点を 16 進数で渡すと、最短経路木を log に出すだけです。
JSON で intent を渡し、`sr_policy` を許可すると、指定した administrative group の link を除いて IGP または TE の metric で経路を求め、color と endpoint の組ごとに候補を 1 つ宣言します。
その経路を指定できる segment list がなければ候補を宣言から外します。
ほかに有効な候補がなければ、パケットは service SID に直接向かいます。

### 経路と SR Policy を結ぶ

受信した VPN 経路に color が付いていると、その color と経路の next hop から {color, endpoint} を作り、同じ鍵を持つ SR Policy を探します。endpoint は経路の next hop と一致する必要があります。SRv6 の transport は IPv6 なので、endpoint は IPv6 に限ります。next hop が IPv4 の経路は SR Policy に結び付けず、service SID へそのまま転送します。

### policy_id という間接参照

経路と SR Policy を直結させず、間に policy_id という不透明な番号を置きます。{color, endpoint} ごとに policy_id を 1 つ割り当て、それを経路側 (encap エントリ) に書きます。transport segment の並びは policy_id を鍵にした eBPF の hash (sr_policy_map) に置きます。{color, endpoint} と policy_id の対応や candidate の集合は、in-process の SR Policy table ({color, endpoint} を鍵にした in-memory の map) が持ちます。

hash の `sr_policy_map` には、入力順で最初に採用した list が入ります。list が複数あるときは、未使用の 10 番目の slot の先頭 1 byte に印を付けます。
[weight による選択](ecmp.md#sr-policy-の-weighted-segment-list) に使う list は、印を付ける前にすべて `sr_policy_lists_map` にまとめて書き込みます。
この LPM trie の key はすべて /32 です。パケットごとに同じ node から weight と SID と詰め方の情報を読み取ります。
trie が書き込みを拒むと、先頭の list を印なしで登録し、残りを後で再試行します。
1 本に戻すときや撤去するときは、hash の entry を更新または削除してから trie の entry を削除します。経路側の policy ID は変わりません。
pin を有効にすると、両方の map を pin します。旧版で pin した hash は空の trie と組み合わせてそのまま使えます。旧版は印を読み飛ばします。
旧版の vinberod は `lists` を含む `state.json` を読み込めません。旧版に戻す前に、運用者が `lists` で設定した policy を list が 1 本の形式に直してください。

```mermaid
flowchart LR
    VR["color 付き VPN 経路<br/>color=100, next hop=PE2<br/>service SID=S"]
    KEY["{color, endpoint}<br/>= {100, PE2}"]
    PID["policy_id = N"]
    HE["encap エントリ<br/>service SID=S<br/>policy_id=N"]
    POL["transport テーブル<br/>policy_id N → [T1, T2]"]

    VR -->|color と next hop から鍵を作る| KEY
    KEY -->|割り当て| PID
    PID -->|経路側に書く| HE
    KEY -->|SR Policy の中身| POL
```

経路と SR Policy の到着順は問いません。経路が先なら policy_id を予約し、その時点ではテーブルが空なので転送は service SID へ fallback します。後から SR Policy が来れば同じ policy_id に transport が入り、経路を書き換えずに steering が始まります。逆順でも同じ番号に収束します。

policy_id は、それを指す経路の数で参照を数えます。経路も candidate も無くなった {color, endpoint} は table から外し、空いた番号は free list (slice) に戻して次の {color, endpoint} で再利用します。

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

```mermaid
flowchart LR
    T["transport (SR Policy)<br/>T1, T2"]
    S["service SID (経路)<br/>S = End.DT4"]
    C["合成 segment list<br/>T1, T2, S"]
    W["パケット<br/>outer 宛先 = T1 (最初の hop)<br/>最後に S で VRF へ decap"]

    T --> C
    S --> C
    C --> W
```

最初の transport hop がパケットの外側の宛先になり、segment を 1 つずつ辿って最後に service SID へ着き、そこで VRF に decap します。policy_id を引いてテーブルが無い場合 (SR Policy 未着、取り消し、合成が長すぎる) は、合成せず service SID へ直行する fallback になります。

## EVPN (L2VPN) over SRv6

### 概要

EVPN (RFC 7432) は、複数拠点の L2 セグメントを 1 つの broadcast domain として束ねる L2VPN です。Vinbero は EVPN を SRv6 で運び (RFC 9252 §6)、顧客の MAC を BGP で配って拠点間のフレームを SRv6 でブリッジします。コントローラも別の signaling もなく、PE 同士が iBGP で MAC と flood 宛先と Ethernet Segment を交換します。

L3VPN と同じく RD で経路を一意にし、RT で取り込み先を決めます。
L2 の転送には bridge domain (BD) に取り込む経路を、[IRB によるルーティング](#rt5-と-irb-で-subnet-間をルーティングする) には L3 VRF に取り込む経路を使います。
AFI/SAFI は L2VPN-EVPN (25/70) です。
service SID は Prefix-SID の L2 または L3 Service TLV に載せ、受信時に transposition を戻します。

auto-advertise を有効にする bridge domain には、それぞれ別の RD を付けます (RFC 7432 §7.9 は MAC-VRF ごとに RD を 1 つ持たせます)。RT3 の key は RD と Ethernet Tag 0 だけなので、2 つの bridge domain に同じ RD を付けると、後から有効にした方の RT3 が前の RT3 を置き換えます。remote PE は前の bridge domain へ BUM を送らなくなります。片方を無効にするか別の RD に移すと、その RT3 の取り消しはもう一方の RT3 も消すので、vinberod はもう一方の RT3 を広告し直します。同じ MAC の RT2 も 1 つの key になり、こちらは広告し直しません。vinberod はこの bind を拒否せず、両方を有効にしたまま、後から有効にした bridge domain と RD が重なる bridge domain を warning (`EVPN bridge domains share an RD`) に出します。

### route type と service SID

EVPN は経路の種類 (route type) で役割が分かれます。Vinbero が扱うのは次の 5 つです。

- RT1 (Ethernet A-D): multi-homed segment についての集合的な主張を配ります。per-ES 形式 (Ethernet Tag = MAX-ET) は mass withdraw の signal と Single-Active bit を、per-EVI 形式は aliasing の着地先になる End.DT2U SID を運びます。詳細は [ecmp.md](./ecmp.md) の EVPN RT1 の節を参照してください。広報は `vinbero bgp advertise-evpn-ad` で、per-ES と per-EVI を対で出します。
- RT2 (MAC/IP advertisement): 1 つの顧客 MAC の所在を配ります。End.DT2U service SID に紐付け、その MAC 宛ての unicast フレームを SID へ encap します。
- RT3 (Inclusive Multicast): BUM (broadcast / unknown-unicast / multicast) の flood 宛先を配ります。End.DT2M SID に紐付け、PMSI 属性で Ingress Replication を示します。10.7 より前の FRR は Ingress Replication で 4 byte の tunnel identifier だけを受け付けるため、Vinbero は IPv4 の BGP router ID を使います。NLRI の originating router address は IPv6 のままです。RFC 7432 §11.2 では tunnel identifier に到達可能な PE のアドレスを指定するよう求めています。IPv6 だけの網で router ID への経路がなくても、Vinbero は SRv6 の転送先に End.DT2M SID を使い、FRR master は RT3 の NLRI から remote VTEP のアドレスを得るため、どちらも flooding に影響はありません。
- RT4 (Ethernet Segment): multi-homing で、1 つの顧客が複数 PE に接続していることを配ります。service SID は載せず、ES-Import RT で同じ segment に接続する PE 同士を結びます。
- RT5 (IP Prefix) は VRF の prefix を L3 経路として広報します。
  再配布対象の prefix を RT5 で自動広報するには、binding の `evpn_rt5.enabled` を有効にし、EVPN の export RT を 1 つ以上設定します。
  自動広報ではアドレスの family に応じて End.DT4 または End.DT6 の SID を載せます。
  `evpn_rt5.use_dt46` が有効で End.DT46 の SID が install 済みなら、その SID を使います。
  router MAC は `evpn_rt5.router_mac` を設定したときだけ載せます。
  `vinbero bgp advertise-evpn-prefix` で手動広報するときは、`--sid` の代わりに `--gw-ip` でゼロ以外の gateway IP を指定できます。
  この場合も router MAC は省略できます。
  gateway を解決するには、RT5 を取り込む VRF ごとに、その IP と有効な L3 service SID を持つ RT2 を取り込む必要があります。
  [受信した L3 経路のインストール](#受信した-l3-経路のインストール-rt5--rt2-の-host-route) を参照してください。

```mermaid
flowchart LR
    RT2["RT2 MAC/IP"] --> DT2U["fdb_map[bd, MAC]<br/>→ bd_peer(End.DT2U SID)"]
    RT3["RT3 Inclusive Mc"] --> DT2M["bd_peer(End.DT2M SID)<br/>+ PMSI Ingress Replication"]
    RT4["RT4 Ethernet Segment"] --> ESI["esi_map に DF を書く<br/>(service SID なし)"]
```

受信側は、RT2 の SID から広報した PE の outer source を導き、remote MAC の学習 (`bd_peer_reverse_map`) の鍵にします。outer source は SID を locator の長さで切ったアドレスで、長さは SID Structure Sub-Sub-TLV の locator block と locator node から取り、SID Structure が無ければ /48 とします。そのため Vinbero は RT2 の SID に SID Structure を付けて広報します。SID を運ぶ RT1 (per-EVI) と RT3 にも同じ SID Structure を付けます。Vinbero の受信側がこの鍵に使うのは RT2 の outer source だけですが、SID の構造は経路の種類によらず同じだからです。auto-advertise では binding の `default_locator` の、`vinbero bgp` の RPC による広報では SID を払い出した locator (払い出しの記録が無ければ、SID を含む登録済みの locator のうち最も長いもの) の block、node、function の長さを載せ、argument 長は End.DT2U と End.DT2M が argument を使わないので 0 にします。Vinbero が実際に送る outer source は `bgp.global.source_locator` の prefix なので、その prefix のアドレスが `default_locator` の locator 部分と異なると、受信側の導く送信元と一致しません。この場合 bridge domain を有効にするときに warning を出します。

### RT5 と IRB で subnet 間をルーティングする

**IRB** (Integrated Routing and Bridging) では、bridge domain (BD) の host が最寄りの PE を gateway にして別の subnet と通信します。
**RT5** で subnet を広報すると、相手の PE は host の MAC を学習する前からその subnet への経路を持てます。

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

相互接続ラボの [evpn-rt5-irb-2site](../../../examples/interop-clab/scenarios/evpn-rt5-irb-2site/README.ja.md) は、これらのコマンドを 2 台の PE で実行し、上の一覧と ping を、host の学習前、`vinberod` の再起動の後、PE 1 の非対称 IRB でも確かめます。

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

対称 IRB で host を広報するには `bgp.global.auto_advertise` も有効にします。
L3 VRF に binding と export RT があれば、`redistribute` が空でも host を広報できます (RT5 は出ません)。
受信側は RT2 の IP を IPv4 なら `/32`、IPv6 なら `/128` として取り込みます。
[VPN の RT を使える条件](#受信した-l3-経路のインストール-rt5--rt2-の-host-route)も参照してください。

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

受信した RT2/RT3 は、L3VPN と同じ流れで bd へ落とします。

1. RD で区別する。同じ MAC でも RD が違えば別経路として共存します。
2. RT で取り込み先の VRF を決め、その VRF の bridge facet から bd を得る。経路の RT が binding の import RT に一致し、かつ binding の VRF に bridge facet が付いているときだけ取り込みます (facet の無い binding は fail-closed で match しません)。RT を import する bridge facet 付きの VRF が複数あるときは、経路は VRF 名が最小の VRF の bridge domain にだけ入ります (一致するすべての VRF に入れる L3VPN と違います)。
3. service SID へ向ける install にする。RT2 なら相手の End.DT2U SID を segment に持つ bd_peer を作り、`fdb_map[bd, MAC]` をその peer へ向けます。以後その MAC 宛ての L2 フレームは XDP headend が SID へ H.Encaps.L2 します。RT3 なら相手の End.DT2M SID への flood 用 bd_peer を作り、BUM をそこへ複製します。

RT2 の台帳の鍵は NLRI の鍵と同じ `{RD, Ethernet Tag, MAC, IP}` です。MAC だけの RT2 と、同じ MAC に host の IP を付けた RT2 は別の経路として数え、片方が withdraw されても、もう片方があれば `fdb_map[bd, MAC]` を残します。`fdb_map[bd, MAC]` は、その MAC の行き先を変える広告が最後に届いた経路のものです。別の経路が withdraw されても、エントリは書き換えません。その経路が withdraw されたときは、残りの経路のうち、広告が最後に届いたもので書き直します。

RT3 の台帳の鍵は `{RD, Ethernet Tag, originating router の IP}` です。複数の PE が同じ RD を使っていても、flood 用 bd_peer は PE ごとに持ちます。同じ bd で同じ End.DT2M SID を指す RT3 が複数あるときは、1 つの flood 用 bd_peer を共有し、最後の RT3 が消えたときに撤去します。PE が originating router の IP を変えて広告し直し、前の経路が残っていても、BUM は 1 部だけ複製します。

RT と VRF の対応は config か RPC で事前に登録し、bd はその VRF の bridge facet (vrf bridge-attach) が唯一の出所です。import 面がそろう前に届いて drop された route は、VrfBridgeAttach / vrf-bgp bind が面を広げると gobgp loc-rib の snapshot から再適用されます (自 node が広告した route は local-origin として skip)。[binding の変更による評価し直し](#binding-と-locator-の変更による再評価) と同じく非同期に行います。広報方向も同じ data model で、ローカルの顧客 MAC を End.DT2U SID 付きで RT2、flood 宛先を End.DT2M SID 付きで RT3 として出します。

```mermaid
flowchart LR
    PEER["BGP peer"]
    subgraph VB["Vinbero (control plane)"]
        SPK["BGP speaker<br/>(default: gobgp, in-process)"]
        APP["route handler (applier)"]
        BIND["VRF↔RT binding<br/>import RT → VRF → bridge facet の bd"]
    end
    FDB["fdb_map[bd, MAC]<br/>→ bd_peer(End.DT2U SID)"]
    MC["bd_peer(End.DT2M SID)<br/>BUM flood"]
    DP["XDP / TC data plane<br/>H.Encaps.L2 / flood"]

    PEER -->|RT2 / RT3 UPDATE| SPK
    SPK -->|受信経路| APP
    APP <-->|RT 照合| BIND
    APP -->|RT2: MAC を install| FDB
    APP -->|RT3: flood 宛先を install| MC
    FDB --> DP
    MC --> DP
```

### 受信した L3 経路のインストール (RT5 / RT2 の host route)

RT5 (IP Prefix) と、IP アドレスと L3 service SID を持つ RT2 (Dual-TLV、symmetric IRB) の host route は L3 の経路です。L3VPN の経路と同じく VRF の headend エントリとして install し、bridge facet を必要としません。bridge facet を持ち、kernel device も AC も持たない VRF には host route を入れません。これは経路が届いたときと、EVPN の loc-rib を評価し直すときに判断します。そのような VRF でも、取り込む RT5 は入れます。まだその VRF で packet を引くことはありませんが、最初の device や AC より先に bind した VRF は、その間に届いた RT5 を、device や AC が付いた時点で評価し直さずに route します。

- EVPN の RT を持つ binding が 1 つも無い間は、受信した RT5 と host route をすべて global VRF に install します。vpnv4 / vpnv6 の RT を持つ binding が無い間の L3VPN の経路と同じです。EVPN の RT を持つ最初の binding でこの既定は終わります。bridge facet だけを持つ VRF の binding、つまり L2 だけの EVPN instance の binding でも終わります。EVPN の RT も方向を問わず数えるので、EVPN の RT を export するだけの binding でもこの既定は終わります。EVPN を bridge するだけの PE が、border leaf の default route も含めて、すべての tenant の RT5 と host route を global VRF に install しないようにするためです。後で述べるように vpnv4 / vpnv6 の import RT で host route を取り込む symmetric IRB の L3 VRF は、それだけでは既定を終わらせません。既定が終わると、global VRF にあった経路はそれを取り込む VRF へ移り、ほかは撤去します。EVPN の RT を持つ最後の binding を unbind すると、経路は global VRF に戻ります。どちらのときも EVPN の loc-rib を評価し直し、vinberod は warning を出します。既定が終わった後に EVPN import RT を持つ VRF がどれも bridge facet だけを持つとき (L2 だけの EVI の binding で終わったときなど) は、RT5 はそれらの VRF に入りますが、device か AC が付くまでそこで packet を引くことはありません。warning はそのことを言い、それらの VRF の名前を挙げます。既定が効いている間は、global VRF に install する最初の経路についても、既定が始まるたびに 1 度 warning を出します。
- RT5 は、その RT のどれかを EVPN import RT に持つ binding の VRF すべてに入れます。
- host route も同じ VRF に入れます。加えて、EVPN import RT を持たない binding の VRF が symmetric IRB の bridge domain の L3 VRF なら、IPv4 の host route をその vpnv4 import RT で、IPv6 の host route をその vpnv6 import RT で取り込みます。これは auto-advertise がそのような bridge domain の配下の host の RT2 に付ける RT と同じ規則です。その RT2 には bridge domain の EVPN export RT と、L3 VRF の EVPN export RT、L3 VRF が持たなければその vpnv4 と vpnv6 の export RT が付きます。L3 VRF を同じ形で bind した Vinbero の PE 同士は、EVPN RT でも vpnv4 / vpnv6 の RT だけでも、L3 VRF を bind した family の IP の host route を互いに install します (vpnv6 の RT だけで bind した L3 VRF は、その RT で IPv4 の host route を取り込みません)。EVPN import RT も、そこへ route する symmetric IRB facet も持たない VRF は、vpnv4 / vpnv6 の RT で EVPN の経路を取り込みません。RT2 に別の RT を付ける PE (L3 VNI の RT を付ける FRR など) から取り込むには、その RT を L3 VRF の EVPN import RT にします。
- symmetric IRB facet の attach と detach は、その L3 VRF が vpnv4 / vpnv6 の import RT で host route を取り込むとき、EVPN の loc-rib を評価し直します。その VRF の vpnv4 / vpnv6 の import RT を変えたときも同じです。
- L3 SID を持つのに、route する VRF のどれにも host route が入らない RT2 は、経路ごとではなく RT の組ごとに 1 度 warning を出します。EVPN の loc-rib を評価し直すたびに、もう 1 度出します。その segment を bridge するだけの PE (bridge facet だけの VRF が RT2 を取り込み、symmetric IRB を node に設定していない) は、何も出しません。

### EVPN の経路を複数の neighbor から受けた場合

route reflector を 2 台置くと、同じ NLRI の経路が neighbor の数だけ届きます。applier は RT1 (per-ES と per-EVI)、RT2、RT3 の経路を neighbor ごと (ADD-PATH では path ごと) に覚えます。RT2 と RT3 は、NLRI ごとに 1 本を選んで data plane に反映します。RT1 は選ばずに、すべての経路を数えます。per-ES の経路がどれか 1 本でも PE を指している間、その PE を segment に接続しているものとして扱い、per-EVI の経路が指す PE のうち接続しているものを aliasing の member にします。ただし、segment の per-ES の経路のどれかが Single-Active と言っていれば、どの PE のものであっても aliasing しません ([ecmp.md](./ecmp.md) を参照)。RT4 も neighbor ごとに数えます。

- 選ぶ順は、neighbor のアドレスの小さい順、同じ neighbor なら ADD-PATH の path id の小さい順です。届いた順には依りません。LOCAL_PREF、AS_PATH、MED は見ません。
- 選んだ経路が withdraw されると、残りの経路へ切り替えます。切り替えでは、新しい bd_peer を用意し、RT2 なら FDB エントリを書き換えてから、古い bd_peer を外します。bd_peer の index が満杯のときなど、選んだ経路の bd_peer を用意できない間は、次の順の経路を使います。どの経路も用意できなければ、古い bd_peer を外して index を空けてからもう一度試します。ただし、RT2 の経路が古い bd_peer と同じ SID を指していて、その bd_peer の書き直しに失敗したときは、古い状態を残し、追跡している状態を書き直す処理でやり直します。古い bd_peer を外すと、作り直しに source locator が要り、locator が無い間は MAC を失うためです。FDB エントリ、flood 用 bd_peer、aliasing の member を撤去するのは、最後の経路が withdraw されたときだけです。gobgp は残った経路を送り直さないので、applier が覚えておきます。bd_peer を外すときは、data plane がその bd_peer の背後で学習した remote の MAC も、applier が index を別の bd_peer に渡す前に消します。残すと、同じ index に入る別の bd_peer へ既知 unicast が届くためです。そのような MAC があるのは、`bd_peer_reverse_map` のエントリを持つ unicast（RT2）の bd_peer だけです。flood（RT3）の bd_peer や ES peer を外すときは FDB を読みません。1 つの経路のイベントで外す unicast の bd_peer は、イベントの終わりに FDB を 1 回読むだけで済ませます。追跡している状態を書き直す処理で外すものも、その処理の終わりに 1 回読むだけです。ただし、その間にイベントや処理が空いた index を取るときは、先に読みます。学習した MAC を消し終えるまで、共有の allocator は外した unicast の bd_peer の index を確保しておきます。削除に失敗したときは、再試行に成功するまで applier にも plugin にもその index を渡しません。空きが確保中の index しかないときは満杯と扱い、index を解放した時点で EVPN の経路を再生します。plugin は保留中の宣言を自分で再試行します。
- 使えない内容 (RT がどの binding にも一致しない、SID が使えないなど) の経路は覚えません。その neighbor から受けた前の経路も捨てます。import 面が広がったときは、loc-rib の snapshot からすべての経路を受け直します。
- 同じ MAC の RT2 が複数の NLRI にあるときの順番は、広告が届いた順で決まり、書き込めた順や、失敗してやり直した順では変わりません。import の変更で bridge domain が変わっても、順番は引き継ぎます。最後の広告が別の bridge domain 向けだった経路は、別の path で残った bridge domain では、ほかのどの経路よりも後ろに並びます。その経路が FDB エントリを持っている間も、その bridge domain 向けに広告された経路が書き込まれれば、エントリはそれらのうち順番が最後の経路へ移ります。MAC Mobility の sequence number (RFC 7432 §15.1) が大きい経路は、届いた順によらず、小さい経路より後ろに並びます。届いた順で決まるのは sequence number が同じ経路の間だけで、extended community の無い経路は 0 とします。選び直しただけのときや、同じ内容の経路が別の neighbor から届いただけのときは、別の NLRI の経路が書いた `fdb_map[bd, MAC]` を書き換えません。選ばれていない neighbor の経路は、RT が変わって別の bridge domain を指しても、順番も bridge domain も変えません。ただし MAC Mobility の sequence number と sticky は数えます。RT2 の sequence number は、どの neighbor から届いた経路も含めたうちの最大値です (後述の MAC Mobility を参照)。host が別の PE へ移った後に、移動元の PE の経路が neighbor の間で切り替わっても、MAC は移動先を指したままです。
- per-ES A-D の mass withdraw は、その PE と segment を指す per-ES の経路が、RD と neighbor を問わず 1 本も無くなったときに働きます。PE が戻るまで、その PE と segment を指す RT2 の経路は、選ばれていなかったものも含めて使いません。詳細は [ecmp.md](./ecmp.md) の mass withdraw の節を参照してください。

### MAC Mobility

別の PE から自 PE の port へ移った host は、その PE が広告した RT2 に代わって local になります (RFC 7432 §15)。

- tc モードの BD の kernel の bridge が、受信した RT2 が FDB エントリを持っている MAC を port で学習したと通知すると、applier はそのエントリを外し、代わりに local のエントリを書きます。その間に RT2 のエントリが書かれることはありません。local のエントリを書けなかったときは、RT2 のエントリを書き戻します。EVPN の自動広告は、その MAC を、受信した RT2 の MAC Mobility の sequence number の最大値と、自 PE がその MAC に以前広告した値の最大値のうち、大きい方より 1 大きい値で広告します。RT2 の sequence number は、どの neighbor から届いた経路も含めたうちの最大値で、どれかの経路が sticky なら RT2 も sticky です。以前広告した値より大きくするのは、GoBGP が次の照合で取り下げるまでその RT2 を持っていてそれより小さい値の local の RT2 を受け付けないか、値の大きい RT2 を受け取って自分でその RT2 を取り下げていることがあり、EVPN の自動広告は値が変わったときにしか RT2 を送り直さないためです。自 PE が引き継いでいない MAC は MAC Mobility の extended community を付けずに広告します。このとき GoBGP は、その MAC の RT2 を別の PE から受け取っていれば、それらの RT2 の値のうち最大のものに 1 を足した extended community を付けます。どの RT2 も extended community を持たないときの値は 0 です。resubscribe や bind の後に bridge の FDB を読み直しただけでは MAC を引き継ぎません。
  すでに移ったホストのエントリが bridge に残っていることがあるためです。
- ホストが元の port に戻ったときに bridge にエントリが残っていると、Linux は通知を出さずにエントリを更新します。
  別の PE 宛ての既知 unicast は bridge を通らないこともあります。
  tc モードでは、tc への fallback 時も含め、送信元 MAC に静的な remote エントリがあると、自 PE のどの Ethernet Segment にも属さない AC に限って XDP が通知します。
  watcher がこの通知を使うには、AC の port 自体がその BD の bridge に属している必要があります。
  AC が `{eth0, 100}` なら、`eth0` を bridge に入れてください。`eth0.100` を bridge に入れる構成には対応していません。
  watcher は AC が今もその BD に属し、bridge の port が稼働中で、学習が有効で転送状態にあり、ロックされておらず、その VLAN を通すことを確かめます。
  bridge 自身と各 port の MAC のほか、bridge の permanent、static、sticky、外部学習のエントリは対象外です。
  applier が通知を受けて MAC を引き継ぐのは、自 AS の EVPN が受信した RT2 が、通知にある peer 宛ての静的な remote エントリを今も持っている場合だけです。
  tc モードで core から学習した動的なエントリは、従来どおり bridge の学習通知か ageing を待ちます。
- tc モードで自 PE の Ethernet Segment 上の port にホストが戻った場合、受信した RT2 から MAC を引き継ぐのは、bridge が MAC を学習したときの通知を受けたときだけです。
  bridge が通知を出さずにエントリを更新すると、remote エントリが残ります。
  自動広告する RT2 の ESI は 0 なので、同じ segment のもう一方の PE を経由した通信とホストの移動を区別できません。
  そのたびに移動とみなすと、重複を検出するまで両方の PE が交互に同じ MAC を広告しかねません。
- xdp モードの BD では、ローカルの port から来たフレームの送信元 MAC が、XDP の学習で置き換えられない remote のエントリ (受信した RT2 のもの、core から学習したもの) を持つと、data plane が MAC ごとに 1 秒に 1 回まで、CPU ごとに 1 秒に 64 回まで通知し、kernel の bridge が学習したときと同じ手順で MAC を引き継ぎます。core から学習したエントリには local のエントリを上書きし、RT2 のエントリは上と同じく applier が譲ります。引き継がないとき (sticky な RT2、operator のエントリなど) はエントリがそのまま残り、次の通知が可能になってからフレームを受けると再び通知します。core から学習した remote のエントリは、segment の port から来たフレームでは通知しません。その host はその segment のもう一方の PE 経由でもこの PE に届き、そのフレームのたびにエントリが remote に戻るためです。そのエントリはこれまでどおり remote のまま残ります。
- 通常の負荷では、条件を満たす最初のフレームを受けてから 1 秒以内に MAC を引き継ぐことを目標とします。
  どちらのモードでも、remote エントリがあるときの通知は同じ BD の同じ MAC につき 1 秒に 1 回まで、CPU ごとに 1 秒に 64 回までです。
  この制限や ring buffer の空き不足で通知が届かなければ、次に条件を満たすフレームか bridge の学習通知で再試行できます。
  照合だけでは取りこぼしたフレームを検出できません。
- アクセス網にループがないことが前提です。
  All-Active の segment では CE から各 PE へのリンクを 1 つの LAG にまとめてください。
  この LAG をつなぐ circuit には、両 PE で同じ ESI を設定してください。
  設定しないと、各 PE がホストのフレームを移動と数え、その MAC に重複の印が付きます。
  転送状態の AC にフレームが回り込むと、戻ってきたホストのフレームと区別できず、MAC が移動したと誤認することがあります。
- 受信した RT2 が local の MAC を書き換えるのは、sequence number が、自 PE がその MAC に付けて広告している値 (引き継いでいない MAC では 0) より大きいときか、sticky のときだけです。それ以外の RT2 は書き込まずに台帳に残し、local のエントリが無くなったときに書き込みます。bridge や ageing が消したときと、core から届いたフレームで data plane がその MAC を remote として学習し直したときで、後者は次の照合 (30 秒ごと、または `fdb_aging_seconds` ごと) で気づきます。これにより、広告した PE と共有する segment で自 PE が学習した MAC も local のまま残ります。EVPN の自動広告の RT2 は ESI が 0 なので、経路からは segment を見分けられないためです。受信した RT2 が MAC を取ったときは、次の照合で local の RT2 を取り下げます ([bridge_domain.md](./bridge_domain.md) を参照)。
- どれかの neighbor から sticky の RT2 が届いている MAC は、local の port に移りません (RFC 7432 §15.2)。
- 自 PE が接続する segment の ESI を持つ RT2 は、移動とみなしません。host が両方の PE の local にいるためです (RFC 7432 §14.1)。local の MAC を書き換えず、その RT2 が FDB エントリを持っているときに MAC を引き継いでも移動として数えません。ただし引き継ぐときは sequence number を 1 上げます。GoBGP は、その MAC について別の PE から受け取ったどの RT2 よりも大きい値を持たない local の RT2 を受け付けないためです。
- 180 秒の間に local の port と別の PE の間を 5 回移った MAC は、重複とみなし (RFC 7432 §15.1)、警告を記録します。移動は FDB エントリを書けたときに数え、書き込みに失敗したときは数えません。5 回目の移動になる local での観測は、引き継がずに移動として数え、その MAC を重複とします。その後は、local のエントリが無くなるか、その MAC の RT2 が 1 本も無くなるまで、受信した RT2 が FDB エントリを持ち、local の port に移りません。RT2 が別の SID で届き直しても終わりません。終わった後も直近 180 秒の移動は数えたままなので、その間にまた移った MAC はすぐに重複に戻ります。
- core から届いたフレームで data plane が学習した remote のエントリは、bridge が port で学習したと通知した MAC で置き換えます。local のエントリが remote のエントリで置き換わるのと同じです。上と同じ理由で、bridge の FDB を読み直すときは置き換えません。applier が bd_peer を消すときにその先で学習した MAC を消す場合も、一覧を読んだ後に local の MAC で置き換わったエントリは残します。
- sequence number は vinberod の再起動をまたいで保存しません。再起動の後は local の MAC を、引き継いでいない MAC と同じく自分の sequence number なしで広告し、受信した RT2 は sequence number が 0 より大きいときか sticky のときにその MAC を取ります。

### multi-homing (RT4 / DF election / split-horizon)

1 つの顧客を 2 つの PE にぶら下げると (multi-homing)、BUM が両 PE から顧客へ二重に届いたり、片方が受けた BUM をもう片方経由で顧客へ送り返してループになったりします。これを防ぐのが Designated Forwarder (DF) と split-horizon です。

同じ Ethernet Segment (ES) に接続する PE は、10 byte の ESI と ES-Import RT を載せた RT4 を交換します。
segment ごとに `vinbero es create --df-election legacy|rfc7432` で DF の選び方を指定します。
更新時に指定を省くと、前の設定が残ります。
新規の segment と旧版の state file では、既定の `legacy` を使います。
この方式では、自 PE の送信元を含む RT4 の IPv6 next hop のうち、最小のアドレスを持つ PE が segment 全体の DF になります。

`rfc7432` では、同じ segment でも bridge domain (BD) ごとに DF を選びます。
自 PE が接続する segment には BGP、EVPN auto-advertise、自 PE の IPv6 送信元と RD が必要です。
RT4 では DF Election の algorithm 0 を追加機能なしで広報します。
この community がない場合も、複数ある場合も algorithm 0 を使います。
peer が別の方式や追加機能を求めると、警告を出して algorithm 0 を使います。
各 PE は、RT4 の originating router のアドレスに自分のアドレスを加え、重複を除いて数値の昇順に並べます。
IPv4 と IPv6 が混在すると、警告を出し、zebra-rs と同じく IPv4 を先に並べます。
split horizon は引き続き outer IPv6 の送信元を next hop と照合するので、route reflector で next hop を書き換えないでください。
IPv4 の next hop では照合できません。

候補が N 台なら、0 から数えて `V % N` 番目の PE が、split horizon を通ったリモートの BUM を転送します (RFC 7432 §8.5、RFC 8584)。
2 台なら V=100 では 1 台目、V=101 では 2 台目です。
segment に BD が 1 つしかなくても同じです。
V の既定値は、その segment と BD に属する回線の access VLAN の最小値です。
自動で選べる範囲は 1 から 4094 までです。
タグなしの回線や VLAN 4095 では `vinbero hl2 create --df-id` で V を指定してください。
たとえば peer が VNI や EVI の 70101 を使うなら、各 Vinbero PE でその組の全回線に `--df-id 70101` を指定します。
全回線に同じ値を 1 から 4294967294 の範囲で指定するか、全回線で自動選択を使います。
指定を省くと前の値が残り、`--df-id auto` で自動選択に戻ります。
必要な ID がない場合や指定が食い違う場合は、回線の作成や方式の切り替えがエラーになります。
RT4 に V は載らないため、各 PE の設定を照合してください。

最初に全 PE を更新し、`legacy` のまま必要な ID を設定します。
`vinbero_l2_is_df` を呼ぶ plugin は再ビルドしてください。
次に、現在の `es create` の引数に `--df-election rfc7432` を加え、同じ segment の PE を短時間で順に切り替えます。
切り替え中はリモートの BUM が二重に届くか、届かなくなることがあります。
たとえば 2 台で V=101 の場合、アドレスが小さい方が `legacy` なら両方が転送し、大きい方が `legacy` ならどちらも転送しません。
初めて接続するときは、RT4 の広報に成功してから 3 秒間は非 DF として扱います。
RT4 の広報に失敗すると、`es create` はエラーを返します。設定は保存されますが、自 PE は非 DF のままです。
原因を直して同じコマンドを再実行してください。
`es list` の `DF_STATUS` 欄には、広報に成功するまでは `RT4 not advertised`、その後の 3 秒間は `waiting` と表示されます。
最初の map 更新に失敗すると、表示が `map write failed` に変わり、成功するまで 1 秒ごとに書き込みを試みます。
順位を map に書き込むと `ready`、graceful restart 中に前回の順位を使っている間は `held` と表示されます。
`vinbero es list` で候補、N、V が各 PE で一致し、各 BD の DF が 1 台だけか確かめます。
旧版に戻す前に全 PE を `--df-election legacy` に戻し、`--df-id auto` で ID の指定を解除してください。

DF を手動で指定できるのは `legacy` のときだけです。

- operator が `es create --df-pe` か `es df-set` で与えた DF は、election がその segment について他の PE の RT4 を持たない間は残ります。EVPN を運ばない BGP の PE がこれに当たり、ここで自分を選ぶと segment の全 PE が DF になります。
  - 他の PE の RT4 が最初に届くと、DF は election が決めます。その RT4 がすべて withdraw されると、election は自 PE を DF にします。operator の DF は、いなくなった PE かもしれないからです。
  - operator の DF は、その segment の次の `es create` か `es df-set`、または再起動で、止まっている PE であっても再び効きます。前回の run の DF を残す graceful restart (後述) では、その保持が終わり、起動時に復元した segment を選んでから他の PE の RT4 を一度も受けていないときに効きます。前回の run がその DF を効かせていたときは、そのまま効きます。他の PE の RT4 が届くと、再び election が決めます。そうして残した DF が他の PE のとき、vinberod は Warn の log を出します。自 PE はその segment へ BUM を転送しないので、その PE が止まっていれば、どの PE も転送しません。
  - `es df-set` は DF をすぐに `esi_map` に書きます。他の PE の RT4 があるときは、その segment の次の RT4 で election が書き直し、その RT4 が withdraw されると自 PE を DF にします。
  - EVPN auto-advertise が有効なときの `rd` を持つ segment は、これまでどおり election に任せます。`es create` のとき、起動時、RT4 を受けるたびに、自 PE がまだ RT4 を受けていなくても選出します。自 PE がその RT4 を広報し、受け取った PE はそれを使って選出するので、ここで別の DF を保つと segment に DF が無くなることがあります。この規則は `rd` と設定で決まり、RT4 が実際に出たかどうかは見ません。routable でない `local_pe_src_addr` を持つ segment (BGP が無効なとき、または `es create` がそれを拒否する前に保存され、起動時に復元されたもの。下記) の RT4 は広報されません。ほかの PE はこの PE を除いて選出します。この PE は自分のアドレスも数え、知っている中でいちばん小さいアドレスを選びます (`::1` なら自分です)。自分のアドレスが IPv4-mapped なら、この PE は DF を書きません。そのような segment への `es df-set` は、これまでどおり次の RT4 までしか保ちません。BGP の session が EVPN を運ばないところでは、その RT4 はどの PE にも届かず、各 PE が自分を選びます。そこでは `rd` を付けないでください。
  - 手で広報した RT4 (`bgp advertise-evpn-es`) は考慮しません。RT4 をそのように広報する segment には DF を与えないでください。
  - `es create`、`es df-set`、`es df-clear` の応答は election の後に `esi_map` にある DF を返し、`es list` もそれを示します。state file には operator が与えた DF を残します。
- `rd` を付けて `es create` した segment について EVPN auto-advertise が送る RT4 は、PE を segment の `local_pe_src_addr` で表します。NLRI の originating router's IP と next hop の両方がこのアドレスです。`rfc7432` では、受信側は originating router の IP で DF を選びます。route reflector が next hop を書き換えると、`legacy` の DF 選出と、両方式の split horizon に影響します。受信側が next hop と照合できるように、`local_pe_src_addr` には PE が encap したフレームの outer source を指定してください。RT4 に `bgp.global.next_hop` は使いません。`es create` で segment の `local_pe_src_addr` を変えると、`rd` を変えたかどうかに関わらず、古いアドレスの RT4 を撤去してから新しい RT4 を広告します。アドレスは NLRI の一部なので新しい RT4 は古い RT4 を置き換えず、古い RT4 が残ると peer の候補に残り続けるからです。BGP speaker が有効なとき、attached な segment の `es create` は、routable な IPv6 address でない `local_pe_src_addr` (IPv4、IPv4-mapped、`::`、loopback、link-local、multicast) を拒否します。どの PE も RT4 でそのアドレスを名指せないので、ほかの PE はこの PE を候補から外し、2 台の PE が DF になりえるからです。`legacy` では、`es create --df-pe` や `es df-set` で与える DF も同じ条件を満たす必要があります。どの PE のアドレスでもない DF では、segment へ BUM を送る PE が無くなることがあるからです。`es df-set` は空のアドレスと `::` も拒否します。`esi_map` ではこれらは DF なし (すべての PE が転送する) を意味するからで、DF を消すには `es df-clear` を使います。BGP が無効なときは選出も RT4 の送信も無く、静的な DF の判定はバイト列を比べるだけなので、これらの検査はしません。空のアドレスや `::` を与えた `es df-set` は、`es df-clear` と同じく DF を消します。BGP が無効なとき、またはこれらの検査より前に、そのようなアドレスで保存された segment も起動時には復元されます。BGP speaker が有効なら、vinberod は起動時に segment と field を示す Warn の log を出すので、routable なアドレスで作り直してください。そのような `local_pe_src_addr` の segment の RT4 は広告せず、広告済みの RT4 も撤去します。どの PE のアドレスでもない DF は、復元されたあと `es df-set`、`es df-clear` または election が置き換えるまで残ります。
- ESI は 10 octet で、先頭の 1 octet が type です (RFC 7432 §5)。vinberod が受け付けるのは次の形だけで、`vinbero es create`、`bgp advertise-evpn-mac` / `advertise-evpn-es` / `advertise-evpn-ad`、`hl2 create`、`bd-peer create` の `--esi` が同じ検査を通ります。それ以外はエラーを返し、値を直して通すことはしません。エラーには、誤っている octet と、その type の並びを示します。
  - type 0 (任意): 続く 9 octet は何でもかまいません。全 0 は single-homed を表します。
  - type 1 (LACP): system MAC 6 octet、port key 2 octet、最後の 1 octet は 0x00 です。
  - type 2 (bridge protocol): bridge MAC 6 octet、priority 2 octet、最後の 1 octet は 0x00 です。
  - type 3 (MAC): system MAC 6 octet、local discriminator 3 octet です。予約された octet はありません。
  - type 4 (router ID): router ID 4 octet、local discriminator 4 octet、最後の 1 octet は 0x00 です。
  - type 5 (AS): AS 番号 4 octet、local discriminator 4 octet、最後の 1 octet は 0x00 です。
  - type 6 以上は定義がないので受け付けません。
  - 最後の octet が 0x00 でない type 1、2、4、5 の ESI は、受信した GoBGP が UPDATE を不正として session を切ります。そのため 1 つの誤った入力が、その経路を受け取るほかの node の BGP session を落とします。type 6 以上は GoBGP の受信側は通しますが、RFC 7432 に type が無いので vinberod は広告しません。
- BUM が来たとき、DF だけが顧客へ流し、非 DF はその segment の port へ送りません (data plane の `es_rx_verdict`、[es_filter.h](../../../src/l2vpn/es_filter.h))。これで二重配送が消えます。
- 回線 (`hl2 create --esi`) に DF の判定と受信側の split-horizon が効くのは、`esi_map` がその segment を接続ありとして持つ間だけです。segment を `es delete` するか、接続しない設定で `es create` すると、End.DT2M はその ESI を持つまま残った回線を外さなくなります。PE は DF かどうかに関わらず remote の PE からの BUM を CE に送り、CE が segment のほかの PE 経由で出した BUM は、この PE を通って CE に戻ります。送信側は `esi_map` ではなく回線の ESI を読むので、同じ ESI の peer を引き続き外します。どちらの呼び出しも成功し、vinberod はその回線を示す警告を log に出します。segment より先に回線を削除してください。
- `es create --mode` は redundancy mode を記録するだけで、転送はこれを読みません。`SINGLE_ACTIVE` は `ALL_ACTIVE` と同じに転送します。非 DF の PE が止めるのは segment へ向かう BUM だけで、既知の unicast は両方向とも転送します。vinberod はそのような segment について、`es create` のときと起動時に警告を log に出します。Vinbero は RT1 を自分では広報しないので、remote の PE が aliasing に使うのは手で広報した RT1 だけです。Single-Active bit を立てた per-ES RT1 (`bgp advertise-evpn-ad --single-active`) を広報すると、remote の PE はその segment へ aliasing しなくなります ([ecmp.md](ecmp.md))。
- split-horizon (RFC 9252 Local Bias) は、ある PE が受けた BUM を、同じ ES の別 PE 経由で共有顧客へ再 flood しないようにします。受信フレームの outer source (相手 PE の encap source) を鍵に、その PE 向けの flood を抑えます。
  - 受信側の End.DT2M は、frame の outer source が、その BD で自分が接続する ES の member だと RT4 で分かった PE なら、その ES の port へ送りません。RT4 の membership で決まらないときは、その PE の `bd_peer_reverse_map` のエントリが持つ ESI が自分の接続する ES のどれかであれば、BD のどの segment の port へも送りません。エントリは PE ごとに ESI を 1 つしか持たず、その PE がほかにどの segment を共有しているかは分からないためです。ただし port ごとに判定する BD では、その ESI の segment について RT4 がその PE を member としているなら、どの segment も RT4 だけで判定します。この ESI は、その PE から受けて bridge domain に取り込んでいる RT2 すべてから決めます (同じ MAC の FDB エントリをほかの RT2 が持っていても数えます)。ESI が 0 でない RT2 が 1 つでもあればその ESI (ESI が複数あれば値の最も小さいもの) にし、すべて single-homed なら 0 にします。最後に受けた RT2 の ESI は使いません。そのため、ES の MAC をすべて withdraw して single-homed の MAC だけが残った PE は、RT4 の membership で決まらない限り、split-horizon で drop されません。PE が ES の MAC を広報したあとに single-homed の MAC を広報しても、ESI は 0 に戻りません。PE が 1 つの bridge domain で、outer source が同じになる End.DT2U SID を複数使っていても、エントリは 1 つで、ESI はそのすべての SID の RT2 から決めます。それらの SID の peer は、`bd_peer_l2_ext_map` にも同じ ESI を持ちます。plugin が `vinbero_l2_dst_peer_esi` で読むのはこの ESI です。ESI が 0 のときは `bd_peer_l2_ext_map` にエントリを置かないので、`vinbero_l2_dst_peer_esi` は出力の ESI をすべて 0 にして -1 を返します。エントリが指す SID の RT2 がすべて withdraw されたときは、RT2 が残っているほかの SID の peer を指すように書き直します。
- DF と split-horizon が外すのは、BD 全体ではなくその segment の port だけです (RFC 7432 §8.3 / §8.5)。BD の port がすべて 1 つの segment にあるときは、これまでどおりフレームごとに 1 回判定し、外すなら drop します。segment に属さない port と segment の port が混ざる BD や、複数の segment の port を持つ BD では、port ごとに判定します。port は AC の device です。segment の port を持たない BD では DF の判定をしません。split-horizon は、これまでどおり、相手 PE の `bd_peer_reverse_map` のエントリの ESI が自分の接続する ES なら BD 全体で drop します。
  - 何も外さないフレームは、これまでどおり bridge (xdp モードでは devmap) へ渡します。すべての port を外すフレームは drop します。一部の port を外す flood は、送信元 PE のアドレスを XDP の metadata に入れて tc へ渡し、`vinbero_tc_ingress` が残りの port の device へ 1 つずつ clone を送ります。driver が XDP の metadata を書かせず tc へ渡せないときは、表を持たない BD と同じく BD 全体に 1 つの判定を使います。BUM モードが tc でも xdp でも同じです。bridge の flood を使わないので、kernel bridge が外すべき port へ flood することはありません。そのかわり、AC でない bridge の port へは送らず、STP など bridge の機能もこの flood には効きません。表にない device (bridge が VLAN device 上で学習した MAC など) 宛ての既知 unicast は、一部の port を外す flood として tc へ渡します。segment を共有する PE からのフレームでは、送信元 MAC を remote として学習しません。その MAC は segment 上の host で、この PE では local かもしれないためです。外す port 宛ての既知 unicast は drop し、ほかの port 宛ては今までどおり送ります。
  - control plane は BD の AC から port の表 (`bd_es_port_map`) を作ります。表に入るのは 32 device、8 segment までです。AC の VLAN ID が揃っていない BD も表を持ちません。tc が送る clone は送信元の AC の tag のままで、bridge が tag を書き換える構成の frame と同じにならないためです。表を持たない BD は、segment にある AC のうち (ifindex, VLAN) が最も小さいものの segment の判定を BD 全体に使い、警告を記録します。
  - 送信側は、`bd-peer create --esi` で ESI を付けた flood peer を、送信元 AC と同じ segment なら複製しません。この ESI は、その peer の BD の port がすべてその segment にあることを宣言します。RT3 (IMET) は ESI を運ばないので、BGP で作る flood peer はどれも複製し、外す port は受信側が決めます。

```mermaid
flowchart TB
    SRC["BUM (remote PE から)"]
    DF["End.DT2M (DF = pe1)"]
    NDF["End.DT2M (非 DF = pe2)"]
    CE["共有 CE<br/>1 回だけ受信"]
    DROP["segment の port へは送らない<br/>(es_rx_verdict)"]
    SRC -->|RT3 で両 PE へ flood| DF
    SRC -->|RT3 で両 PE へ flood| NDF
    DF -->|forward| CE
    NDF --> DROP
```

### DF election の収束 (RT4 と es create の到着順)

RT4 は自 PE が接続する前から記録しますが、DF を選ぶのは接続した ESI だけです。
待ち時間が終わると、接続前に受け取った RT4 も候補に含めます。
次の上限は、origin と next hop のそれぞれに適用します。

crafted RT4 の氾濫で membership が際限なく増えないよう、件数には上限があります。segment ごとに member PE 32 個、全体で segment 256 個と path 8192 本です。自 PE が接続する segment には後の 2 つを当てず、member 32 個と member ごとの path 8 本 (RD と neighbor の違い。接続より前に記録した path は消しません) だけを当てます。ほかの segment の RT4 が表を埋めても、その segment の PE が election から漏れないようにするためです。自 PE が接続する segment の数は `esi_map` (256 entry) で抑えられます。上限で受け付けなかった RT4 は保存しません。その segment が後から接続されたときは、接続を最初に読み取った処理 (es create か、その segment の次の RT4) が EVPN 経路の replay を求め、replay がその RT4 を取り込みます。replay が済むまでの election には、その RT4 は入りません。すでに接続している segment では、その segment の path が withdraw されて、受け付けなかった RT4 が入る空き (member の枠、または path の上限に達した member の path) ができたときに replay を求めます。PE の新しい address を受け付けられないまま、古い address が withdraw された場合がこれに当たります。`esi_peer_map` (split-horizon が読む map) に書くのは接続している segment の member だけで、es delete か、接続しない設定の es create で消します。RT4 を受けて書くのはその segment の member と、それより前に書き込みや削除に失敗して待っている peer (どの segment のものでも) だけで、書き込みや削除に失敗したものは、segment の次の RT4 を待たずに追跡している状態の再試行 ([書き込みに失敗したときの再試行](#書き込みに失敗したときの再試行)) でやり直します。ほかの segment に当てる上限を表が超えているときにこうして接続を外した segment は、membership から消します。segment の作成と削除を繰り返して表が際限なく増えないようにするためです。その segment を再び作成すると、RT4 を replay します。

graceful restart で前回の entry を再利用できるときは、`rfc7432` では前回の N と順位を保ったまま origin を集めます。
最初の EVPN End-of-RIB が届くか、再起動時の掃除が始まると、その時点で DF を選び直します。
segment の差し替えでも保持を終了します。すでに順位が決まっていて、`rfc7432` のまま接続を保ち、`local_pe_src_addr` も同じなら、3 秒待たずに選び直します。
`rfc7432` に切り替えたとき、接続し直したとき、送信元アドレスを変えたときは、RT4 の広報に成功してから 3 秒待ちます。
以下は `legacy` の場合です。

`pin_maps` を有効にした graceful restart では、`esi_map` と `esi_peer_map` が前回の run の DF と member を保ち、election は、peer から EVPN の End-of-RIB が最初に届くまで (届かないときは restart の掃除まで) その segment を保持します。それより前には、RT4 がすべて戻るとは限らないためです。保持している間は、自 PE と受信した RT4 に加えて、前回の run が残した member と、operator が記録した DF でなければ前回の run が残した DF を候補に数え (記録した DF なら operator の規則がほかの起動と同じくそれを保ちます)、その member を `esi_peer_map` に残します。RT4 を受けたあと取り下げられた候補は外れます。保持が終わると、どの RT4 も戻さなかった member を消し、受信した RT4 から DF を選びます ([persistence.md](persistence.md#ethernet-segment))。cold start にこの待ちは要りません。DF は operator が決めたものか無しで、無しは自 PE が DF のときと同じく転送するためです。

```mermaid
flowchart TB
    subgraph O1["RT4 が先 (es create より前)"]
        direction TB
        A1["RT4 受信"] --> A2["membership に記録<br/>未 attach なので election は保留"]
        A2 --> A3["es create"] --> A4["ReelectDF"]
    end
    subgraph O2["es create が先"]
        direction TB
        B1["es create"] --> B2["election<br/>(member まだ無し)"]
        B2 --> B3["RT4 受信"] --> B4["election"]
    end
    A4 --> R["同じ DF に収束<br/>esi_map に DF を書く"]
    B4 --> R
```

### data plane の分担

control plane は何を install するかを決め、eBPF/XDP の data plane がそれを高速に実行します。XDP headend が unicast フレームを End.DT2U SID へ H.Encaps.L2 し、End.DT2 / End.DT2M で decap して bridge domain へ渡します。BUM は peer ごとの TC の clone で各 flood 先へ複製し、copy device 上の vinbero_tc_ingress が encap します ([BUM 転送](fdb_vrf.md#bum転送))。送信側の PE は clone の前に split-horizon を効かせ、受信側の PE は End.DT2M で DF と split-horizon により segment の port を外します。interop の検証構成は `examples/interop-clab/scenarios/evpn-2site` (RT2/RT3) と `evpn-multihoming` (RT4 DF + split-horizon) を参照してください。

```mermaid
flowchart LR
    F["顧客フレーム (bd)"]
    Q{"宛先 MAC を<br/>fdb_map で解決?"}
    U["unicast<br/>End.DT2U へ H.Encaps.L2"]
    B["BUM<br/>peer ごとの TC clone で<br/>全 End.DT2M peer へ複製"]
    EU["egress: End.DT2 で decap → bd"]
    EB["egress: End.DT2M で decap<br/>DF だけ転送 / split-horizon で抑制"]

    F --> Q
    Q -->|"解決 (unicast)"| U --> EU
    Q -->|"未解決 / BUM"| B --> EB
```

## SRv6 MUP (mobile user plane)

### 概要

SRv6 MUP (RFC 9433、draft-mpmz-bess-mup-safi) は、モバイルの GTP-U セッションを SRv6 へマッピングするサービスです。5G では gNB と UPF の間 (N3) を GTP-U で運びますが、これを SRv6 segment に載せ替えると、コアを純粋な IPv6/SRv6 fabric にでき、per-UE のトンネル状態をコアの中間ノードから排除できます。

役割は 3 つに分かれます。MUP Controller (MUP-C) が UE セッション状態を BGP で配り、MUP Gateway (MUP-GW) が access 側で GTP-U と相互接続し、MUP Provider Edge (MUP-PE) が data 側で DN へ届けます。AFI/SAFI は MUP (1/85) を使い、L3VPN/EVPN と同じく RD で経路を一意にし、RT で VPN の所属を決め、SID は Prefix-SID で運びます。

### route type と方向

MUP は経路の種類で役割が分かれ、方向ごとにペアになります。

- T1ST (session transformed type 1): per-UE の downlink セッションです。UE prefix・TEID・QFI・gNB endpoint を運び、MUP-PE が消費します。
- T2ST (session transformed type 2): uplink の aggregate セッションです。endpoint と可変長の TEID prefix を運び、MUP-GW が消費します。
- ISD (interwork segment discovery): interwork segment の到達性です。MUP-GW が広報し、T1ST の SID 解決に使います。GoBGP v3.6 や v3.7 のようにアドレス全体を送る peer もあります。GoBGP は prefix の後ろの余分な octet を無視し、送信時には prefix に必要な octet だけを送ります。どちらの形式で withdraw を受けても同じ経路を取り消します。指定された prefix 長に必要な octet が足りない場合はエラーです。GoBGP v3.6 と v3.7 は、短い形式を受け取れません。prefix がアドレス全体より短い ISD を受けると、その session の MUP を無効にします。このような ISD は policy で止めて、送らないでください。T1ST でもアドレス全体を送ります。UE の prefix がアドレス全体より短いと、draft の形式と見分けられず、TEID を誤って読みます。この版の peer には host prefix で送らせてください。
- DSD (direct segment discovery): direct segment の到達性で、MUP Extended Community の segment id を持ちます。MUP-PE が広報し、T2ST の SID 解決に使います。

ペアは downlink が T1ST + ISD、uplink が T2ST + DSD です。T1ST は TEID を exact 値で運びますが、T2ST は TEID を可変長 prefix で運び (EndpointAddressLength が endpoint と TEID の有効ビットを覆う)、1 経路で TEID 範囲を集約できます。これが uplink の data plane の選択を決めます。

TEID が 0 の T1ST は不正な経路です。
Vinbero は同じ path から同じ RD と UE prefix で届いていた T1ST の撤回として扱います。
T1ST の経路のキーには TEID が含まれないため、前の TEID が違っていても撤回されます。
import policy が拒否した更新を GoBGP が新しい TEID 付きの撤回に変えた場合も同じです。
SDK の MUP controller も TEID が 0 の T1ST を使いません。

Vinbero は MUP の経路ごとに、peer と path ID の組み合わせを区別して最大 32 本の path を保持します。
long-lived graceful restart で保持していることを示す community `LLGR_STALE` (RFC 9494) が付いていない path を優先します。
同じ条件なら、到着順によらず peer アドレス、path ID の順で選びます。
先頭の path でセッション (T1ST、T2ST) または discovery 経路 (ISD、DSD) が決まります。

撤回や受け入れられない更新が届くと、その送り元の直前の path だけを取り除きます。
たとえば T1ST の TEID が 0 の場合、gNB endpoint や discovery 経路の SID が使えない場合、セッションが後述の RT フィルタで拒否された場合です。
セッション経路自身の Prefix-SID が使えない場合 (`::` など) は、その SID を無視します。SID は ISD (T1ST) か DSD (T2ST) からだけ解決し、一致する経路がない間は何も登録しません。
ほかに path が残っていれば、その中で最も優先順位の高いものを使います。
このため route reflector が 2 台あれば、片方から撤回が届いても転送を続けられます。
最後の path が消えると経路を撤去します。
先頭の 32 本に入らなかった path は、再広報かローカルの MUP 経路表 (Loc-RIB) の再処理で戻ることがあります。

```mermaid
flowchart LR
    T1ST["T1ST (downlink)"] --> ISD["ISD (MUP-GW 広報)<br/>endpoint で SID 解決"]
    T2ST["T2ST (uplink)"] --> DSD["DSD (MUP-PE 広報)<br/>segment id で SID 解決"]
    ISD --> ENC["MUP-PE: UE prefix へ<br/>H.Encaps (interwork SID)"]
    DSD --> FTE["MUP-GW: F-TEID lookup<br/>(direct SID)"]
```

### セッション経路の取り込み

Vinbero は T1ST と T2ST の経路について、`mup_ipv4` と `mup_ipv6` の family ごとに import RT を照合します。
複数の binding に一致した場合は、名前が辞書順で最初の VRF にセッションを取り込みます。

binding にその family の import RT か export RT を設定することを、family の**宣言**と呼びます。
どの import RT にも一致しないセッションの path を拒否するのは、その family の宣言があり、かつ `bgp.global.mup_default_allow` が無効のときだけです。
この条件で export RT だけを設定し、どの binding にも import RT がなければ、その family のセッションはすべて拒否されます。
宣言がない場合や `bgp.global.mup_default_allow` が有効な場合は、一致しないセッションを global VRF (VRF ID 0) に取り込みます。

ISD と DSD の discovery 経路は VRF をまたいだ SID 解決に使うため、このフィルタの対象外です。
先に受け入れた path を撤去できるように、撤回も対象外です。

### SID 解決 (segment discovery)

L3VPN/EVPN は service SID を経路自身の Prefix-SID で運びますが、MUP は加えて、セッション経路が segment discovery 経路から SID を解決できます (RFC 9433 §3)。controller はセッション状態だけを配り、SID は各 gateway/PE が相手の discovery 経路から引きます。

- T1ST → ISD: gNB endpoint を含む ISD prefix の longest-match で interwork SID を解決します。prefix 長が同じ ISD の間では、LLGR_STALE の付かないものを付いたものより先にし (RFC 9494 §4.4)、次に SID の小さいものを選びます。prefix の長い stale の ISD は、prefix の短い stale でない ISD より優先します。両者は別の経路だからです。gNB endpoint が未指定のアドレスか解釈できない T1ST は downlink を install せず、withdraw と同じく、同じ path から置き換えるセッションを撤去します。
- T2ST → DSD: 同じ segment id を持つ DSD から direct SID を解決します。同じ segment id の DSD が複数あれば、LLGR_STALE の付かないものを付いたものより先にし、次に SID の小さいものを選びます。segment id は MUP Extended Community の Direct Segment Identifier で、3 つの形式 (draft-ietf-bess-mup-safi-01 §3.2 の 2-octet AS、IPv4 address、4-octet AS) のどれでも読みます。sub-type が値の形式を決めるので、sub-type と 6 octet の値の両方が一致するときに同じ segment id とします (§3.3.12)。Vinbero が広報する DSD と T2ST は 2-octet AS の形式だけを使います。Go の control-plane SDK の MUP projection (`sdk/go/cplane/mup`) は 3 つの形式をすべて読み、sub-type と 6 octet (`DirectSegment.SubType`、`High`、`Low`) で照合します。applier と違うのは 3 つの場合です。値が 0:0 の 2-octet AS の identifier を segment として扱います。applier はこれを identifier が無いことと区別できません。また、Direct Segment Identifier を 2 つ持つ経路や、Interwork Segment などほかの sub-type の MUP Extended Community を持つ経路は退けます。applier はそうした経路でも最初の Direct Segment Identifier を使い、残りは無視します。
- セッション経路が自分の Prefix-SID を載せる構成も可能で、その場合は discovery で解決できないときの fallback になります。

解決は同じ VPN の中に限定します。所属の判定は L3VPN と同じく RT で行い、セッション経路と discovery 経路の RT リストが少なくとも 1 つ重なるときだけ解決の候補にします。RD は広報者ごとに経路を一意にする鍵であって VPN の境界ではないので、cross-vendor 構成で同じ VPN の経路が別々の RD で届いても解決できます。別 VPN の経路がより具体的な prefix や同じ segment id を広報して他セッションの SID を奪うことは、RT が重ならない限り起きません。

BGP は到着順を保証しないので、discovery 経路が後から届いたら同型の全セッションを再解決し、deferred だったものを install、discovery を withdraw したら依存セッションを撤去します。解決は一意に決まるよう実装し、ISD の longest-match が同じ長さで並んだときも DSD の segment id が衝突したときも最小の SID を決定的に選び、map の反復順でデータプレーンが揺れないようにします。

### 広報の wire format

ISD/DSD を広報するとき、Prefix-SID には SID とともに endpoint behavior を載せます。ISD なら End.M.GTP4.E / End.M.GTP6.E です。DSD なら、SID を longest-match で覆う SID function の End.DT4 / End.DT6 / End.DT46 です。そのような SID function が無いときは、address の family に合わせて End.DT4 / End.DT6 を載せ、SID を示した warning を log に出します。REPLACE-C-SID の locator の SID では、VPN 経路と同じく、その behavior の REPLACE-C-SID 版 (RFC 9800) を載せます。T1ST が自身の SID を載せるときは、UE prefix ではなく gNB endpoint の family に合わせて End.M.GTP4.E / End.M.GTP6.E を載せます。behavior を見て downlink の合成可否を決める受信実装があるためです。SID が登録済みの locator に属するときは、その locator の構成から SID Structure sub-sub-TLV (RFC 9252) を導いて合わせて載せます。SID の locator block で next hop tracking する受信実装が、構造の分からない SID を unreachable と扱うためです。複数の locator prefix が同じ SID を含むときは SID を払い出した locator から、払い出しの記録が無ければ longest-match の locator から導き、locator に属さない SID では省略します。

ISD では、function と argument の長さを locator ではなく、SID を実行する End.M.GTP4.E / End.M.GTP6.E から導きます。argument はその SID function の args_offset の位置から始まり、locator の function 長と一致するとは限らないためです。SID を longest-match で覆う SID function を引き、locator block と locator node の長さは locator から、function 長は args_offset×8 から locator の長さを引いた値、argument 長は End.M.GTP4.E なら 72 (IPv4 DA と Args.Mob.Session)、End.M.GTP6.E なら 40 (Args.Mob.Session) とします。たとえば locator が 32/16/16/64 で End.M.GTP4.E の args_offset が 7 なら、ISD は 32/16/8/72 を広告します。SID function が無いとき、その behavior が ISD の behavior (IPv4 prefix なら End.M.GTP4.E、IPv6 prefix なら End.M.GTP6.E) と違うとき、function 長が 0 以下になるとき (argument が locator の中か直後から始まる)、argument が SID の 128 bit からはみ出すときは、locator 由来の構造のまま広告し、SID を示した warning を log に出します。function 長 0 を除くのは、SID Structure から引数の位置を導く受信側がその構造を拒否するためです。T1ST と T2ST は locator 由来の構造です。DSD の argument 長は運用者が広告する VPN 経路と同じで、対応する REPLACE-CSID の service prefix が登録されているときだけ 0 以外の値になります。`sid create`、`sid delete`、`sid flush`、`sid hold release` (SidFunctionService) で SID function が変わったとき、SID の hold の掃除が hold を終えたとき、`locator create` / `locator delete` で locator が変わったときは、`mup create` と `bgp advertise-mup` の ISD と DSD のうち、変わった prefix が SID を含むものを導き直し、構造か behavior が変わったものを広告し直します (hold された address はそれを覆う短い SID function を隠すので、hold が終わると SID を実行する function が変わることがあります)。再起動後、SID function を作り直す前に復元した経路は (`settings.pin_maps.enabled: false` のとき)、最初は locator 由来の構造で出て、SID function を作ったときに直ります。変更が SID に触れない経路は見ません。ほかの部品が入れる SID function (cplane plugin や VRF の auto-advertise) ではこれは起きないので、そのような経路は SID function を変えたあとで `mup update` (または `bgp advertise-mup`) で広告し直してください。

T1ST の NLRI framing は draft-mpmz-bess-mup-safi の版で異なります。Vinbero は source 付きの -03 形式と source なしの -01 形式の両方を decode し、source なしの広報は -01 の形式 (末尾の SourceAddressLength を省略した 23 byte) で出します。-01 だけを話す peer との interop のためです。

### data plane の分担

downlink と uplink で lookup キーが非対称で、これはセッション経路が運ぶ情報に対応します。

- downlink (T1ST): MUP-PE が UE prefix に対し、interwork SID へ Args.Mob.Session (gNB、TEID、QFI) を合成して H.Encaps します。受信側 MUP-GW の End.M.GTP4.E が SID 宛先から gNB/TEID/QFI を実行時に読み、GTP-U を gNB へ送ります。SID がセッション情報を内包するので、End.M.GTP4.E はセッション非依存に一度設置すれば足ります。GTP6 も同型で、Args.Mob.Session には TEID と QFI だけを載せ、gNB の IPv6 は End.M.GTP6.E 側の aux 設定から取ります。
- uplink (T2ST): MUP-GW が 2 段で dispatch します。まず endpoint に H.M.GTP4.D_TEID の gate を置いて GTP-U を変換対象と認識させ、次に GTP-U の TEID で mup_uplink_v4_map (LPM) を最長一致 lookup して direct SID へ encap します。T2ST が TEID を可変長 prefix で運ぶため、exact HASH でなく LPM になります。受信側 MUP-PE の End.DT4 が inner IP で DN へ届けます。GTP6 も同型で、H.M.GTP6.D_TEID と mup_uplink_v6_map を使います。

downlink で引数を書き込む位置 (args offset、SID の先頭からの byte 数) は、interwork SID とともに届いた SID Structure から導きます。ISD で解決したときは ISD の、T1ST 自身の Prefix-SID に fallback したときは T1ST の SID Structure と endpoint behavior を使います。gNB endpoint が IPv4 なら GTP4 (引数は gNB の IPv4 と Args.Mob.Session の 9 byte、offset は 7 まで)、IPv6 なら GTP6 (Args.Mob.Session の 5 byte、offset は 11 まで) として、locator block、locator node、function の長さの合計を byte に直した位置を offset にします。たとえば GTP4 の 32/16/8/72 と 32/16/8/0 はどちらも offset 7、GTP6 の 32/16/16/64 は offset 8 です。argument 長 0 を受け入れるのは、argument 長を通知しない gateway があるためです。SID Structure が無いときは offset 7 とし、受信側の End.M.GTP4.E / End.M.GTP6.E の args_offset と運用で揃えます。次のときはそのセッションの downlink を install せず、前の広告で install した headend も撤去します。

- endpoint behavior が 0 (未通知) と Opaque (0xFFFF) 以外で、gNB の family のもの (IPv4 なら End.M.GTP4.E、IPv6 なら End.M.GTP6.E) でない
- SID Structure が transposition を示す、locator block と locator node の長さがともに 0、または function 長が 0
- function の終わりが byte 境界にない、または上の最大 offset を越える
- argument 長が 0 でなく、引数の長さより短い

longest-match で選んだ ISD が拒否されたときも、より短い ISD や T1ST 自身の SID には切り替えません。導いた offset とその根拠 (SID Structure の長さ、または SID Structure なしの既定値 7) は ISD の広告を受けるたびに `MUP ISD downlink args offset` として info ログに 1 行出し、拒否したときは理由を warning で広告ごとに 1 回出します。SID Structure だけを変えた再広告でも、新しい offset で合成し直して install し直します。この判定は SDK の `mup.ArgsOffset` と同じ規則です。

uplink の状態は VRF 単位に分離できます。しくみは次のとおりです。

1. VRF に `vinbero vrf ac-add` で ingress access circuit ({interface, VLAN}) を宣言します。その VRF は vrf_id を持ちます (`vrf.Manager` が allocate します)。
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

同じセッションを複数の RD が運ぶことがあります (2 台の controller が同じ UE を広告する場合など)。data plane のキーには RD が入らないので、install されるのはそのうちの 1 つのセッションだけです。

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

残っているすべての path に `LLGR_STALE` が付いたセッションを **stale**、それ以外を **fresh** と呼びます。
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
T2ST から UPF の N3 アドレスを得るには、controller が downlink の TEID を含む TEID prefix を T2ST で広報する必要があります。
endpoint が未指定アドレス (`0.0.0.0` または `::`) の T2ST はログに記録し、uplink にも anchor にも使いません。
GTP6 では常に locator から決めた送信元を使います。

T2ST を撤回すると、uplink の撤去を再試行している間も、その T2ST は直ちに anchor の候補から外れます。
T2ST が増減したり `LLGR_STALE` の有無が変わったりしたときは、anchor のアドレスが変わる UE prefix と、その prefix で競合するセッションだけを再評価します。
より長い prefix で anchor が決まっている downlink は、短い prefix が変わっても影響を受けません。
内容の変わらない T2ST の再広報では downlink を再評価しません。

送信元の prefix を設定していなければ、locator から決めた送信元を使います。
binding を変更すると、その RD で install 済みの downlink に新しい prefix を反映するか、locator から決めた送信元に戻します。

egress 側の End.M.GTP4.E / End.M.GTP6.E は、SRH 付きの encap に加えて、SRH を省いた reduced encap (RFC 8986 §4.1.1) の単一 SID パケットも受理します。H.Encaps reduced で出す送信側との interop のためです。

End.M.GTP6.E は、RFC 9433 §6.5 の定める形、つまり最後から 2 番目の SID としても動きます。Segments Left が 1 のときは、SRH がこの SID も持つか省くか (reduced SRH) によらず、SRH[0] の gNB へ GTP-U を送るので、1 つの SID で何台の gNB にも送れます。SID には引き続き `dst_addr` が必要ですが、この形だけを受ける SID ではどのアドレスでもかまいません。Segments Left が 0 のときと reduced encap のときは、SID の `dst_addr` が gNB です。この形は Vinbero 独自のもので、1 つの SID が送れる gNB は 1 台です。Vinbero の T1ST の downlink はこの形で送ります (interwork SID だけを segment にした H.Encaps)。Segments Left が 2 以上のパケットは drop し、`SRH_INVALID_DROP` に数えます。End.M.GTP4.E では Segments Left が 0 でないパケットを同じく drop します (RFC 9433 §6.6)。End.M.GTP4.E は最後の SID で、gNB は引数から取るからです。

End.M.GTP6.E が送る GTP-U/IPv6 の UDP checksum は 0 です。RFC 6935 と RFC 6936 が tunnel に認めている値なので、gNB は checksum 0 の UDP over IPv6 を受け付ける必要があります。Linux の通常の UDP socket は、`UDP_NO_CHECK6_RX` の socket option を設定しない限り、これを捨てます。checksum は内側パケット全体にかかるので計算していません。End.M.GTP4.E の checksum も 0 ですが、UDP over IPv4 ではどの受信側も 0 を受け付けます。

ingress 側の H.M.GTP4.D と H.M.GTP4.D_TEID が変換するのは、分割されていない GTP-U/IPv4 パケットだけです。IPv4 の fragment (More Fragments が立つか、Fragment Offset が 0 でないもの) は、届いたまま kernel へ渡します。先頭の fragment は内側パケットの一部しか持たず、それより後の fragment は内側パケットの byte 列で始まります。その byte 列は UE が決めるので、任意の TEID を持つ UDP と GTP-U のヘッダに見せかけられます。gNB が GTP-U を分割しないよう、N3 の MTU は内側の MTU に 36 byte (IPv4、UDP、GTP-U のヘッダ)、PDU Session Container があれば 44 byte 以上 (container が任意のフィールドを持てばさらに多く) を足した値以上にしてください。IPv6 の fragment には Fragment header が付くので、H.M.GTP6.D もこれを解析しません。

これらの GTP-U の変換には 4 つの制限があります。
H.M.GTP4.D は GTP-U パケットの IPv4 source (gNB のアドレス) を outer の IPv6 source に入れず、headend entry の `src_addr` をそのまま outer の source に使います。
outer の source から IPv4 source を読む End.M.GTP4.E (`gtp_v4_src_position`) は、gNB のアドレスではなく `src_addr` のその位置のバイトを受け取るので、静的な `gtp_v4_src_addr` を指定してください。
PDU Session Container の後ろに 2 つ目の extension header が続くパケット (handover forwarding が PDCP PDU number を付ける場合) は、最初の extension header しか読まないため、`GTP_DROP` に数えて捨てます。
End.M.GTP4.E と End.M.GTP6.E は T-PDU の長さを frame から取るので、Ethernet の padding が outer の IPv4 total length か IPv6 payload length、UDP 長、GTP-U 長に入ります。
End.M.GTP6.D が変換するのは 160 byte までの SRH です (9 segment と、最大 8 byte の TLV)。
それより長い SRH (10 segment いっぱいを含みます) は per-CPU の `scratch_map` に収まらず、GTP-U を残したまま kernel へ渡します。

interop の検証構成は `examples/interop-clab/scenarios/mup-2site` を参照してください。MUP-C・MUP-GW・MUP-PE・gNB・DN を模し、controller が SID なしの T1ST/T2ST を、各 gateway/PE が SID 付きの ISD/DSD を広報して、解決だけで双方向の GTP-U ⇄ SRv6 が通ることを検証します。downlink の outer 送信元が per-VRF prefix で UPF anchor を embed していることと、gNB に届く downlink GTP-U の TEID と QFI が T1ST の値と一致することも、ここで assert します。

```mermaid
flowchart LR
    UP["uplink: gNB GTP-U"] --> GW["MUP-GW<br/>gate + F-TEID lookup"]
    GW -->|direct SID で SRv6| PE["MUP-PE<br/>End.DT4 → DN"]
    DN["downlink: DN → UE prefix"] --> PE2["MUP-PE<br/>H.Encaps (interwork SID)"]
    PE2 -->|Args.Mob.Session で SRv6| GW2["MUP-GW<br/>End.M.GTP4.E → gNB GTP-U"]
```

## 広報方向

Vinbero は経路や SR Policy を受け取るだけでなく、広報もできます。ローカルの顧客 prefix を service SID 付きで VPN 経路として広報し、ローカル定義の SR Policy を SAFI 73 で広報できます。広報した SR Policy は {distinguisher, color, endpoint} で管理し、取り消しもこの鍵で行います。どの SR Policy にも route target か NO_ADVERTISE を付けます ([宛先の headend](#宛先の-headend-route-target-と-no_advertise))。MUP も同じく広報でき、MUP-C は T1ST/T2ST を、MUP-GW/MUP-PE はそれぞれ自分の ISD/DSD を出します。この node が出す経路は、どの family でも NLRI で取り消します。GoBGP は RIB を走査せずにその経路を見つけます。GoBGP がすでに経路を取り下げていても、key の持ち主による取り消しは成功します。ある producer が広報した経路を、別の producer が別の key で引き継ぐこともできず、その広報は error で拒否されます。MUP 経路は route type と NLRI の鍵 (ISD は {RD, prefix}、DSD は {RD, address}、T1ST は {RD, prefix}、T2ST は {RD, endpoint, TEID, TEID prefix 長}) で管理します。T1ST の TEID は鍵に入らないので、同じ prefix に新しい TEID を広報すると前の経路を置き換え、削除と withdraw は TEID を見ません。T1ST の RQI は経路とともに残り、`mup list` にも出ますが、広報はされません。T1ST の NLRI には RQI の field がないので、受け取った PE は 0 として扱います。T2ST の TEID は TEID prefix 長より後ろのビットを 0 にしてから扱うので、そこだけが違う 2 つの TEID は 1 つの経路です。NLRI はその後ろのビットを運ばないからです。削除や取り消しでこの鍵に一致する T2ST がなければ、同じ RD と endpoint を持つ経路の TEID と、各項目で指定した TEID を照合します。このときは指定した TEID の後ろのビットを 0 にしません。TEID が一致して prefix 長だけが違う経路があれば、error でその長さを示します。なければその項目の処理は成功します。TEID prefix 長より後ろのビットを指定した TEID を、経路と違う `--teid-len` で渡すと (短い `--teid-len` で作った経路に、`--teid-len` を省いて TEID をそのまま渡した場合など)、経路に一致せず、削除は成功を返し、経路は残ります。TEID は `mup list` が出すとおりに、経路の `--teid-len` と一緒に指定してください。例えば、RD、endpoint、TEID が同じで prefix 長が違う T2ST が 2 つあるとします。片方の削除に成功してから同じ削除を繰り返すと、もう片方が残っている間は error になります。route target を指定しない MUP 経路 (`mup create` と `bgp advertise-mup`) は、RD の VRF binding がその経路の family (mup_ipv4 / mup_ipv6) に持つ export RT で広報します。RD の binding がないか、2 つの binding が同じ RD を持つときは route target を付けません。binding の作成、RT の変更、RD の変更、unbind でこの export RT が変わると、その RD の該当する経路を新しい RT で広報し直します。広報し直しに失敗した経路は warning の log に出し、その binding の RD か MUP の export RT がまた変わるか、経路を更新するか、再起動するまで前の RT のままです。指定した route target はそのまま使い、binding に追従しません。`mup list` は経路が実際に持つ route target を返し、binding から取ったものには `route_targets_derived` を付けます。`route_targets_derived` を付けた経路を `mup update` に渡すと、route target を binding から取り直すので、一覧をそのまま送り返しても binding への追従は続きます。

この node が出す EVPN 経路には、EVPN auto-advertise と `bgp advertise-evpn-*` の RPC という 2 つの書き手があり、session はこれを producer 名 (`vinbero:export` と `vinbero:operator`) で分けます。auto-advertise と RPC の VPN 経路と同じ扱いです。auto-advertise は RT2、RT3、RT4、RT5 を、RPC はそれに加えて RT1 を送ります。片方が EVPN 経路の key を持つ間、session はもう片方による同じ経路の広報を拒否します。もう片方が取り消そうとすると、warning を log に出します。auto-advertise や plugin が key を持つ VPN 経路、unicast 経路、EVPN 経路は、operator には取り消せません。GoBGP がすでに経路を取り下げていても、RPC はその key の error に持ち主の名前を示します。取り消しで operator 自身の記録を消した場合や、誰も key を持っていない場合は成功します。`bgp withdraw` は `evpn` や `mup_ipv4` / `mup_ipv6` の key も受け付けますが、広報が保存した記録は消しません。`bgp advertise-evpn-*` で広報した EVPN の経路は、次の起動でその記録から戻ります。MUP の経路は消しません。経路に一致しない key は何も消さずに成功を返し、経路に一致する key は別の producer のものとして拒否されます。これらの経路は、対応する `bgp withdraw-evpn-*` か `mup delete` で取り消してください。auto-advertise は拒否された RT2 を pass ごとに出し直し、拒否は MAC ごとに 1 度だけ log に出すので、operator が自分の経路を取り消せば auto-advertise の経路が出ます。同じ key ({RD, Ethernet Tag} または {RD, ESI}) の RT3 や RT4 を別の next hop で広報し直すと、NLRI の originating router の IP が変わるので、前の経路を先に取り消してから置き換えます。EVPN 経路も、ほかの family と同じく NLRI で取り消します。GoBGP は、同じ MAC の RT2 を別の ESI とより大きい MAC Mobility sequence number で受け取ると local の RT2 を自分で取り下げます (RFC 7432 §15)。その後の auto-advertise による取り消しも成功します。auto-advertise はその RT2 の記録を消し、MAC を学習し直したときにまた広報します。

## graceful restart

`settings.graceful_restart.enabled` を有効にすると、vinberod は BGP Graceful Restart (RFC 4724) を各 session で交換し、再起動の間も、graceful restart の family の転送を続けます。graceful restart の family は、組み込みの family (`vpnv4`、`vpnv6`、`evpn`、`sr_policy_ipv6`、`mup_ipv4`、`mup_ipv6`、`ipv4_unicast`、`ipv6_unicast`) と、設定した opaque family です。`settings.graceful_restart.families` に書くと、その一部だけにできます。この節では VPNv4 / VPNv6、IPv6 unicast、EVPN の動作を説明します。`settings.pin_maps.enabled` が必要です。転送の状態 (headend の entry、ECMP group、EVPN の entry、SID) は pin した map に残るためです。data plane 側の扱いは [persistence.md](persistence.md#graceful-restart) にあります。

- **Capability**: 各 neighbor に、Restart Time (`restart_time_sec`) と、family ごとの tuple を、graceful restart の family のうちその neighbor に設定したものについて送ります。相手は、それ以外の family の経路を、session が閉じた時点でいつもどおり消します。
- **Long-lived graceful restart (LLGR)** では、再起動中も転送を続ける相手 (**helper**) が、通常の Restart Time を過ぎても path を保持できます (RFC 9494)。
  LLGR を使うには `settings.graceful_restart.enabled` と `settings.graceful_restart.long_lived.enabled` の両方を有効にします。
  `settings.graceful_restart.long_lived.families` で graceful restart の対象のうち LLGR を使う family を絞れます。
  graceful restart の設定で対象外の family を指定するとエラーになります。
  - `settings.graceful_restart.restart_time_sec` で Restart Time を設定します (1 から 4095 秒、既定 120 秒)。
    `settings.graceful_restart.long_lived.restart_time_sec` で相手に通知する Long-lived Stale Time を設定します (1 から 16777215 秒、既定 3600 秒)。
    [configuration.md](configuration.md#settingsgraceful_restart) を参照してください。
  - 保持時間が延びるのは、LLGR の使用に合意した family だけです。
    Restart Time が過ぎると、helper は `NO_LLGR` が付いた path を撤去します。
    残りの stale な path は、通知された Long-lived Stale Time を上限に保持できます。
  - 同じ経路に利用できる fresh な path があれば、Vinbero は `LLGR_STALE` が付いた path よりもそちらを優先します。
    `LLGR_STALE` と `NO_LLGR` の両方が付いた path は撤回されたものとして扱います。
- **停止 (この node が restarting speaker)**: auto-advertise は経路を withdraw せず、session は NOTIFICATION を送らずに閉じます。相手 (helper) は TCP が閉じたのを見て、この node の経路を stale として Restart Time の間保ち、転送にも使い続けます。crash でも TCP が閉じるので同じです。graceful restart を交換していない session には、今までどおり NOTIFICATION (Cease) を送ります。
- **起動**: 前回の map が残っていれば、OPEN の Restart State bit と各 family の Forwarding State bit を立てます。GoBGP は、全 neighbor から End-of-RIB を受けるまで (または `restart_time_sec` まで) この node の経路の広告を待ち (selection deferral)、その後で経路と End-of-RIB を送ります。相手は、受け直さなかった stale の経路をそこで消します。
  - `bgp.dynamic_neighbors` の range から受け入れた neighbor も、設定した neighbor と同じに扱います。次の項目の時間のうちに接続してくれば、OPEN で両方の bit を立てます。再起動の処理が終わる前なら、GoBGP は、まだどの session にも送っていない family の広告の前に、その End-of-RIB も待ちます。その時間のうちに接続し直した range の neighbor は、もう一度は待ちません。接続し直し続ける neighbor が広告を止め続けないようにするためです。前回の entry を消す処理は、range の neighbor を待ちません ([persistence.md](persistence.md#graceful-restart))。
  - neighbor が再起動の処理に加わるのは、起動から、その neighbor の `hold_time_sec` と `restart_time_sec` を足した時間 (long-lived graceful restart では、さらに `long_lived.restart_time_sec` を足した時間) の間だけです。相手が前の session が切れたことに気付くのは最大で Hold Time の後で、そこから Restart Time の間この node の経路を stale で保つので、その時間が過ぎると保つものが残っていません。その時間のうちは、再起動の処理が終わっていても、その neighbor を待たないときでも、OPEN で両方の bit を立てます。相手がまだこの node の経路を保っているかもしれないからです。それより後に足したり接続してきたりした neighbor (link が遅れて上がった unnumbered の neighbor、遅れて接続してきた dynamic neighbor) には、どちらの bit も立てず、その End-of-RIB も待ちません。vinberod の動作中に `vinbero bgp peer add` で足した neighbor は、処理に加わりません。時間は今の設定の値で数えるので、前回の値のほうが長かった場合は、その分を見込みません。また、経路をすでにどこかの session に送った family では、どの neighbor も待ちません。そこで広告を待つと、その session への withdraw が遅れ、待ちの終わりの広告はその時点の経路しか送らないので、遅れた withdraw は送られないままになるからです。
  - `endpoint_behavior` に plugin の codepoint を書いた binding の経路は、plugin が SID を宣言し直し、その SID の endpoint slot に XDP program が入った後に BGP に入ります。登録済みの XDP plugin は起動の初めに load し直し ([persistence.md](persistence.md#plugin-登録))、plugin は neighbor を足す前に復元して最初の宣言を最大 5 秒待つので、この経路は End-of-RIB より先に BGP に入ります。plugin が待ちに間に合わない場合や、XDP plugin を load し直せなかった場合は End-of-RIB が先に出ます。相手はその経路を消してから受け直し、その間その経路あての転送が止まります。
  - このため neighbor は、auto-advertise が起動時の VRF の経路 (と underlay の経路) を BGP に入れ終えてから足します。先に足すと、すぐに接続した neighbor に、それらの経路より先に End-of-RIB を送ることがあり、相手はその経路を消してから受け直します。その間、その経路あての転送が止まります。待つのは最大 5 秒で、終わらなければ warning を出して neighbor を足します (kernel の route table の読み出しが失敗し続けた場合など。そのときは上の停止が起こりえます)。EVPN auto-advertise の経路も、neighbor を足す前に BGP に入れます。起動時に有効にする bridge domain の RT3 と、bridge の FDB にある MAC の RT2、`state.json` から戻した Ethernet Segment の経路です。
  - TCP の listen (`bgp.global.listen_port`) は、neighbor をすべて足した後に始めます。それより前に届いた接続は kernel が拒否し (ECONNREFUSED)、相手は connect retry の間隔で接続し直します。先に listen すると、GoBGP はまだ足していない neighbor の接続を受けてすぐに閉じます。FRR はその後 30 秒ほど接続し直さないため、`restart_time_sec` が先に過ぎることがあります。そうなると、前回の applier がその neighbor の経路から書いた entry を、経路を受け直す直前に消してしまい、その経路あての転送が止まります。graceful restart を使わない起動でも、listen は neighbor を足した後に始めます。
  - `passive: true` の neighbor には、再起動の後もこの node から接続しないので、session が戻るには相手が接続してくる必要があります。graceful restart の family (上の Capability を参照) をその neighbor に設定していると、相手は helper としてこの node の再起動を待ちます。helper の中には、待つ間 (この node が伝えた Restart Time の間) は自分から接続しないものがあります。FRR 10.2.1 がこの状態で接続しないことを確かめています。FRR は待つ間 (`PEER_STATUS_NSF_WAIT`) は、passive の neighbor と同じく connect timer を止めます ([bgpd/bgp_fsm.c の `bgp_timer_set`、`case Active`](https://github.com/FRRouting/frr/blob/frr-10.2.1/bgpd/bgp_fsm.c#L358-L379))。そうした相手との session は Restart Time が過ぎるまで戻りません。`restart_time_sec` を変えずに再起動したなら、それはこの node の `restart_time_sec` が過ぎるのとほぼ同じ頃です。経路がそれより後に届くと、前回の applier がその neighbor の経路から書いた entry が先に消え、経路を受け直すまで転送が止まります。graceful restart を使うときは、そうした相手との間では `passive` をこの node ではなく相手の側に付けてください。vinberod は、graceful restart が有効なとき、そうした `passive` の neighbor ごとに、起動のたびに warning を 1 行出します。`passive` や family を `peer_group` から受け継ぐ neighbor も対象です。`bgp.dynamic_neighbors` の range も、その `peer_group` が自分の family のどれかで graceful restart を交換するなら、range ごとに warning を出します。range の neighbor には、この node から接続しないからです。
- **受信した経路**: 前回の applier が書いた entry は、起動時に消さずに残します。新しい session で経路が届くと同じ entry を書き直し、全 neighbor の End-of-RIB が届くか、起動が終わってから `restart_time_sec` が過ぎると、届かなかった分を消します。EVPN では、受け直した経路が FDB entry を同じ場所に、bridge domain の peer を同じ index に書き直します ([persistence.md](persistence.md#graceful-restart-での-evpn-の-entry))。End-of-RIB は経路と同じ購読で届き、その前の経路を applier が書いた後に数えます。このため neighbor は、demux が購読した後に足します (GoBGP は購読の時点で受けていた End-of-RIB を、その前の経路の再送より先に渡すためです)。
- graceful restart の helper として動作するときは、通常の Restart Time の間、相手の path で転送を続けます。
  再起動だけで path の優先順位が下がることはありません。
  相手が復帰して End-of-RIB を送ると、GoBGP は再受信しなかった path を撤去します。
  FRR は既定で helper として動作します。
  - 相手が戻るときに両側が同時に接続すると、この node から張った接続で session が確立した後に、相手からの接続も届くことがあります。GoBGP はこの接続を最大 5 秒保留し、その間に相手が閉じれば、接続の衝突 (RFC 4271 Section 6.8) とみなして session と stale の経路を保ちます。相手が閉じなければ、前の TCP が切れたことに気付かないまま相手が再起動したとみなし (RFC 4724 Section 4.2)、session を新しい接続に切り替えます。前の再起動から stale のまま残っている経路は、このとき消えます。

上がらない neighbor があると、その neighbor の End-of-RIB を `restart_time_sec` まで待ちます。その間、他の neighbor への新しい経路の広告も遅れます (前回の経路は相手が保っています)。`admin_down: true` の neighbor は、この node の広告でも、受け直さなかった entry を消す前でも待ちません。session を開かないからです。上の時間のうちに有効にすると、その時点で足した neighbor と同じく、そこから再起動の処理に加わります。entry を消す前には、そのときも待ちません。

## GoBGP の MRT dump

Vinbero が使う GoBGP fork で MRT dump をローテーションするとき、Go の時刻レイアウトとして扱うのは `mrt-dump.config.file-name` の最後のファイル名だけです。`/var/log/bgp-20261225/20060102.dump` なら、ディレクトリ名の `bgp-20261225` は変わりません。ローテーションしない table dump ではファイル名も指定どおりです。これは `gobgpd` の設定で、`vinberod` にこの設定項目はありません。

## 今後の BGP SRv6 サービス

この資料は SRv6 over BGP の置き場所なので、今後追加するサービスもここに積みます。いずれも本文と同じメンタルモデル (RD/RT による区別とインストール、color と SR Policy の steering、MUP の segment discovery 解決) が下敷きになります。新しいサービスを足すときは、本文の VPNv4/v6・EVPN・MUP の節と同じ粒度で、何を RD/RT で区別し、何を service SID に紐付け、Vinbero がどの役割分担で install するかを書き足します。

## 参照 RFC

- RFC 4724 — Graceful Restart Mechanism for BGP (restarting speaker と helper、End-of-RIB、Restart State / Forwarding State bit)
- RFC 9252 — BGP ベースの SRv6 services (L3VPN service SID と transposition、§6 EVPN と Local Bias、§8 steering)
- RFC 9256 — SR Policy アーキテクチャ (candidate path、§2.9 active 選定、protocol-origin)
- RFC 9830 — Advertising SR Policies in BGP (SAFI 73 NLRI、Tunnel Encap、Segment Type B)
- RFC 9012 — Tunnel Encapsulation 属性 (§4.3 Color Extended Community)
- RFC 8986 — SRv6 Network Programming (End / End.DT4 / End.DT6 / End.DT2U / End.DT2M / H.Encaps)
- RFC 9831 — SR Policy の segment type 拡張 (Type C〜K。含む list は使いません)
- RFC 7432 — BGP MPLS-Based Ethernet VPN (EVPN の route type RT2/RT3/RT4)
- RFC 8584 — EVPN の default DF election (rfc7432 で使う algorithm 0)
- RFC 9433 — SRv6 Mobile User Plane (End.M.GTP4.E / End.DT4 / Args.Mob.Session ほかの GTP behavior、§6.6 の IPv4 source address embed)
- draft-mpmz-bess-mup-safi — BGP MUP SAFI (85) による MUP route (ISD/DSD/T1ST/T2ST) のシグナリング
- draft-ietf-dmm-srv6-mobile-uplane 系 — SRv6 MUP のアーキテクチャ
