# uSID の uN / uA / uT と REPLACE-C-SID

## 概要

このドキュメントは RFC 9800 の NEXT-C-SID flavor による uSID のデータプレーンとコントロールプレーン設計を説明します。uSID は 128 bit の IPv6 アドレス 1 つに複数の SID を詰める圧縮方式です。SRH を短縮または省略できるため、encap の MTU オーバーヘッドを減らせます。

Vinbero は uN、uA、uT と binding SID の uB6 で NEXT-C-SID に対応します。uN は End、uA は End.X、uT は End.T の NEXT-C-SID 版です。SID 構造は F3216、F4816、F3232 の 3 種類に対応し、aux の block 長と C-SID 長で決まります。本ページの bit 幅、byte offset、prefix 長は、断りがない限り F3216 の値です。uDT4 などの terminal behavior に専用実装は不要です。後述のとおり、既存の End.* をゼロ埋めした `/128` へ登録して container の最終 uSID とします。

| behavior | 対応する classic behavior | trigger prefix | 1 回の実行で消費する幅 | 転送先 |
|---|---|---|---|---|
| uN | End | /48 (block + node) | 16 bit (node) | shift 後の DA を FIB で解決 |
| uA | End.X | /64 (block + node + function) | 32 bit (node + function) | 設定した adjacency |
| uT | End.T | /48 (block + node) | 16 bit (node) | shift 後の DA を SID に bind した VRF table で解決 |
| uB6 | End.B6.Encaps(.Red) | /64 (block + node + function) | 32 bit (node + function) | 指定した policy の先頭の SID |

## SID 構造と用語

RFC 9800 では SID を 4 要素に分けます。locator block の LBL、locator node の LNL、function の FL、argument の AL です。F3216 は LBL が 32 bit、uSID が 16 bit の構造です。Vinbero の NEXT-C-SID 実装は、さらに 2 つの構造を受け付けます。F4816（LBL 48 bit、uSID 16 bit）と F3232（LBL 32 bit、uSID 32 bit）です。下図は F3216 の例です。

```
             0        32       48       64                          128
             +--------+--------+--------+---------------------------+
uN の SID    |  LBL   |  LNL   |            Argument                |
             |fd00:aaaa| b002  |  次の uSID 列 (container の残り)    |
             +--------+--------+--------+---------------------------+
             |<-- trigger prefix /48 -->|

             0        32       48       64                          128
             +--------+--------+--------+---------------------------+
uA の SID    |  LBL   |  LNL   |   FL   |          Argument         |
             |fd00:aaaa| b002  |  a003  | 次の uSID 列               |
             +--------+--------+--------+---------------------------+
             |<------ trigger prefix /64 -------->|
```

container は SID 列を 1 つのアドレスに並べたもので、Argument はまだ消費されていない残りの uSID 列を指します。Argument が全ゼロなら container はこのノードで終わりです。

CSID `0x0000` は container の終端を示す予約値であり、node CSID にも function CSID にも使えません。この予約には転送上の意味もあります。uN の shift は末尾 2 byte をゼロ埋めします。function CSID 0 を許すと、shift 後のアドレスが既存の service SID の `/128` エントリと偶然一致し得ます。allocator が 0 を払い出さないことで、この衝突を構造的に防いでいます。

## dispatch 経路

uN、uA、uT は SRH の有無にかかわらず動作します。shift 処理は SRH を読まないため、どちらの入口からも同じコア関数へ入ります。

- SRH ありのパケットは `process_srv6_localsid` が `sid_function_map` を検索し、`DISPATCH_LOCALSID` として endpoint slot へ tail call します。
- SRH なしのパケットは `process_srv6_decap_nosrh` が payload 検査より前に SID を検索します。uN、uA、uT、uB6、REPLACE-C-SID は上位プロトコルを問わず受け付け、それ以外の action は IPIP、IPv6、Ethernet を受け付けます。`segments` を持つ End.M.GTP6.D は宛先ポート 2152 の UDP も受け付けます。
- どちらも VRF 0 で IRB を経由しないパケットだけが対象です。テナント VRF の AC から来たパケットは SID 表を引かずに headend lookup へ進みます。詳しくは [vrf.md](vrf.md#local-sid-と-ac) を参照してください。組み込み endpoint プログラムも、plugin からの tail call に備えて `vrf_id` が 0 でなければ破棄します。

LPM trie である `sid_function_map` では、`/48` や `/64` の locator prefix エントリと、container 終端の `/128` service SID エントリが同居できます。終端 DA では `/128` が最長一致で勝つため、uDT4 などの terminal behavior は既存の実装のまま動作します。

入口の検索で SID に一致しない場合や payload が対象外の場合は、IPv6 headend lookup に進みます。一致した SID が撤去のため保持中ならその場で破棄し、有効なら action が指す `sid_endpoint_progs` の slot を選びます。その slot が空の場合は、カーネルへ渡すと behavior を経ずに転送されてしまうため破棄します。uSID の slot（26、27、28）は `sid_aux_map` から形式を読み取り、block 長や C-SID 長が不正なら破棄します。

次の図は uN と uT のループを示します。アドレスを shift したあと、uN と uT は新しい宛先で再び SID を検索します。一方 uA は再検索せず、設定された adjacency を使います。出力先デバイスを指定した link-local の next hop であれば、uA はパケットを直接 tc に渡します。

```mermaid
flowchart TD
    A["Argument"] -->|ゼロ| E["End / End.T"]
    A -->|非ゼロ| S["宛先を shift"]
    S -->|uN / uT| L["SID を再検索"]
    L -->|"action と aux<br/>が同じ"| A
```

## shift アルゴリズム

`src/endpoint/srv6_endpoint_usid.h` に実装があります。処理手順は次のとおりです。

1. Argument 全体がゼロか判定します。uN は byte 6 から 10 byte、uA は byte 8 から 8 byte を確認します。次の 16 bit だけを見る実装は誤りであり、後続に uSID が残っていても終端と誤判定してしまいます。
2. Argument を locator block 直後の byte 4 へ左詰めし、空いた末尾をゼロ埋めします。埋める幅は uN が 2 byte、uA が 4 byte です。
3. Hop Limit が 0 または 1 の場合は、値を変えず後述の traceroute 処理へ進みます。
4. それ以外は論理 hop ごとに Hop Limit を 1 減らします。
5. 更新後の DA で転送します。uN は DA 自身を、uA は aux の nexthop を FIB lookup のキーにします。

traceroute の probe が NEXT の shift や REPLACE の更新で Hop Limit 切れになると、Linux は ICMPv6 Time Exceeded を返します。この応答には更新後 DA を含むパケットが引用されます。IPv6 forwarding を有効にし、入口経路を `ip -6 route get <更新後の DA> from <送信元> iif <入口の device>` で確認してください。応答には送信元への戻り経路が必要で、`FORWARD` chain のルールでは応答を止められません。

ただし次の条件に当てはまる場合は XDP で破棄します。

- 次の SID が自ノードにある、または behavior に VRF を指定している場合
- 転送経路がない、または CPU ごとの token bucket（毎秒 50 パケット、burst 8 パケット）が空の場合

VLAN デバイスが別経路表を使うことがあるため、XDP から VLAN tag が見える probe も Hop Limit 切れで破棄します。classic SID と uB6 は応答を返さず破棄するため、traceroute には `*` が表示されます。

offset はすべてコンパイル時定数として SID 構造ごとに用意しています。tail call 冒頭で `usid_resolve_format` が `aux->usid.block_len_bytes` と `csid_len_bytes` から構造を決定します。旧 F3216 エントリの `csid_len_bytes` が 0 の場合は 2 byte とみなします。対応構造（F3216、F4816、F3232）に該当しないエントリはそこで破棄します。

[NEXT を宣言した plugin](cplane-plugin.md) は uA と同じ範囲を消費し、[XDP SDK](plugin-sdk.md) で宛先を shift してからカーネル FIB に渡します。

### uN と uA の shift 幅の違い

uN の 16 bit と uA の 32 bit は、RFC 9800 Sec.4.1.1 の N05・N06 という 1 つの規則から導かれます。

```
N05.   Copy DA.Argument into the bits [LBL..(LBL+AL-1)] of the
          Destination Address.
N06.   Set the bits [(LBL+AL)..127] of the Destination Address to
          zero.
```

ここで `DA.Argument` は bits `[LBL+LNFL..127]` であり、LNFL は SID の LNL と FL の和として定義されています。Sec.4.1.2 は N08 を adjacency 転送に置き換えるだけで N05 と N06 を変えないため、shift 幅は常に LNL + FL になります。

- uN は Function を持たないため LNL の 16 bit を消費します。
- uA は adjacency を識別する Function を持つため LNL + FL の 32 bit を消費します。

uA を 16 bit だけ shift すると Function を消費せず転送してしまい、次の CSID として自分の Function を読み直すことになります。Linux カーネルの `seg6local` も `End.X flavors next-csid lblen 32 nflen 32` で 32 bit を消費し、同じ仕様に従います。

### 同一ノードの連続 uSID

container 内に自ノードの uSID が連続して並ぶ場合があります。shift 後の DA が再び自ノードの prefix に一致しても、FIB に返すと自分宛てとなって XDP に再入できずカーネルへ落ちてしまいます。そこで shift 後に `sid_function_map` を再検索します。

- 再検索先が撤去保持中の SID なら破棄します。現在の SID と action および `aux_index` がともに一致する場合はループ内で shift を継続します。回数上限は F3216 で 5 回（最大 6 uSID）、F4816 で 4 回、F3232 で 2 回です。
- 別のローカルエントリに一致した場合は、その action と aux で tailcall context を書き換えて対応 slot へ tail call します。別の uN でも terminal behavior でも同様です。slot が空の場合や context 書き込みに失敗した場合は fail-closed で破棄します。
- SRH のないパケットには例外があります。一致エントリが uN、uA、uT、uB6、REPLACE-C-SID のいずれでもなく、inner プロトコルも IPIP、IPv6、Ethernet でなく、`segments` 付き End.M.GTP6.D 宛ての GTP-U でもない場合は、no-SRH dispatcher と同じく tail call せずカーネルへ渡します。tail call 先の組み込み slot も SRH なしパケットの上位ヘッダを SRH として読みません。End、End.AN、End.T は USD flavor かつ inner が IPIP または IPv6 なら decap し、それ以外はカーネルへ渡しますが、送り返されるだけの tunnel payload は `DECAP_PROTO_DROP` として破棄します（[container の終端処理](#container-の終端処理)）。ほかの組み込み slot は SRH の有無で分岐するか、Next Header が type 4 の Routing header でなければ破棄します。plugin の slot にも SRH なしパケットが届くため、`DISPATCH_NOSRH` または Next Header と Routing Type の両方で判定してください。SDK の `TAILCALL_PARSE_SRH` は SRH でなければ破棄します。
- 自ノードのどの SID にも一致しなければ転送します。

uA はこのループを持ちません。RFC 9800 Sec.4.1.2 のとおり adjacency へ転送するため、同じ uA が 2 回並べば adjacency を 2 回通過します。

### FIB 結果の扱い

DA を書き換えた後に転送失敗パケットをカーネルへ渡すと、中途半端に処理された container が流れてしまいます。そのため blackhole、unreachable、prohibit は fail-closed で破棄します。

neighbour 未解決を表す `BPF_FIB_LKUP_RET_NO_NEIGH` だけは扱いを分けます。経路自体は存在し、NDP が未解決なだけの状態です。XDP は Neighbor Solicitation を送れないため、ここで破棄すると別トラフィックが解決するまで復旧しません。

- uN はカーネルへ渡します。FIB lookup のキーは shift 後の DA 自身のため、カーネルが同じ転送判断をやり直せます。`ip6_forward` が再度減算するため、カーネルへ渡す直前にこの実行で減らした Hop Limit を 1 戻し、論理 hop あたりの消費を 1 に保ちます。
- uA は tc へ渡します。設定された adjacency へ送る必要があるため、lookup で得た出口デバイスと next hop を metadata に書いて `XDP_PASS` し、`vinbero_tc_ingress` が `bpf_redirect_neigh` で adjacency へ送信します。カーネルが neighbour を解決すると、後続パケットは XDP redirect で送られます。tc 送信はカーネル転送経路を通らないため Hop Limit は戻しません。詳しくは [adjacency への転送](forwarding_model.md#adjacency-への転送) を参照してください。neighbour 未解決以外の失敗は破棄します。
- uT は shift 後や SRH 進行後の lookup で `NO_NEIGH` となった場合、必ず破棄します。カーネルへ渡しても bind 先 VRF での lookup を再現できないため、その VRF で事前に neighbour を解決してください。一方、SL=0 で USD decap を行った後は End.T と同じく bind 先 VRF で inner パケットを引き、未解決なら出力デバイスと next hop を添えて tc へ渡します。

### container の終端処理

Argument が 0 なら、uN は End、uA は End.X、uT は End.T の処理に進みます。
SRH がないか Segments Left が 0 なら、通常は kernel が次の header を処理します ([RFC 8986 §4.1.1](https://www.rfc-editor.org/rfc/rfc8986.html#section-4.1.1))。
ただし、SID が IPv4、IPv6、Ethernet の payload を decapsulate しないと、kernel がパケットをそのまま送信元の node へ送り返すことがあります。
フレームに VLAN tag がなく、port で引いた経路が同じ port から送信元の MAC アドレスへ戻る場合、Vinbero はパケットを drop します (`DECAP_PROTO_DROP`)。
それ以外のパケットは kernel に渡します。port で経路を引いても、パケットの行き先は判断できないためです。たとえば、port の上の VLAN device が属する VRF のアドレスを SID にしている場合があります。
classic の End、End.AN、End.T、End.X、End.B6、End.B6.Encaps、End.M.GTP6.D、End.M.GTP6.D.Di と、進める C-SID が残っていない NEXT-C-SID、REPLACE-C-SID でこの判定を行います。
USP は従来どおり SRH を取り除いて kernel に渡します。

この終端経路には、1 度も shift しなかった場合と、自ノードの uSID だけの container が shift されて縮んだ場合の 2 通りがあります。どちらもカーネルが見る DA は自ノードの SID になるため、書き換え済みパケットを渡せるのはここだけです。ただし uN SID が自ノードのローカルアドレスとして設定されている必要があり、未設定だとカーネルは locator prefix 経路でルーティングを試みます。

例外は USD flavor です。SRH なしの終端で USD が有効なら、IPIP または IPv6 の inner を取り出して FIB 転送します。H.Encaps.Red は単一 container で SRH を省くため、既存の SL=0 処理（`endpoint_handle_usd`）では扱えません。そこで core が sentinel（`USID_RET_USD_NOSRH`）を返し、`tailcall_endpoint.c` の decap ヘルパへ引き継ぎます。uT では decap 後の FIB も VRF table を使います。PSP と USP は pop すべき SRH がないためこの経路では何もしません。SRH あり終端では classic End への fall-through で 3 flavor とも通常どおり適用されます。

uA の USD は RFC 8986 Sec.4.16.3 に従い、adjacency J へ転送して decap します。外側パケットが残っているうちに nexthop を引いて宛先 MAC を Ethernet ヘッダに書き、decap 後に redirect します。この MAC は decap 時の Ethernet 保存復元で維持されます。adjacency の neighbour が未解決なら decap 後の inner パケットを lookup 結果とともに tc へ渡します。それ以外の理由で引けなければ decap せず破棄します。

## uT

uT（RFC 9800 Sec.4.1.3）は uN と同じ `/48`、16 bit shift、ループ処理を使います。違いは shift 後の FIB lookup を SID に bind した VRF table で行う点だけです。実装も `process_end_un_core` を `is_ut` リテラル付きで共有し、呼び出し側の `tailcall_endpoint_end_ut`（slot 28）が 1 を渡します。`__always_inline` の定数畳み込みで不要分岐が消えるため、uN の slot に End.T のコードは混入しません。

aux には新 variant を増やさず、usid variant の先頭 4 byte に VRF ifindex を書き込みます。データプレーンはこれを l3vrf view として読みます。uN は先頭がゼロのため `aux_vrf_or_ingress_ifindex` の ingress fallback と両立します。

Argument がゼロになった際の fall-through 先は `process_end_t` です。SRH に Segments Left が残っていれば classic End.T として次 segment へ進み VRF table を引きます。次 segment が自ノードの local SID なら、classic End.T と同じく table を引かずその behavior へ渡します。

RFC 9800 Sec.4.1.3 は shift 後の lookup を table T で行うと定めます。しかし shift 後 DA が自ノードの local SID に一致した場合だけは、uN と同じくループ内で直接消費または再 dispatch し、table T を引きません。XDP は自分宛て FIB 転送で自プログラムへ再入できないための設計であり、送信者は uT を経由せず `/128` へ直接送信できるため VRF 分離の迂回にはなりません。

## terminal uSID (uDT4 / uDT6 / uDT46 / uDX4 / uDX6)

`sid_function_map` の検索はすべて prefix 長 128 のため、ゼロ埋め終端 uSID に `/128` で既存の End.DT4 などを登録すれば uN や uT の `/48` に最長一致で勝ちます。shift ループが自ノードの別エントリへ着地した場合も対応 slot へ tail call で引き継ぐため、`[uN, 自ノードの uDT4]` のような container も 1 ノード内で完結します。専用 action や専用コードは不要で、`examples/end-udt4/` が Linux oracle との比較で実証しています。なお Linux の `seg6local` は shift 後 DA を自ノードの local SID へ転送できないため、1 ノード内引き継ぎは Vinbero 側でのみ検証しています。

## map とエントリ

新しい map は追加していません。uN / uA / uT は既存の `sid_function_map` と `sid_aux_map` を使います。

aux は union で、uSID 用の variant を追加しました。

```c
struct {
    __u8 nexthop[16];             // uA の adjacency (uN では未使用)
    __u8 block_len_bytes;         // F3216 / F3232 なら 4、F4816 なら 6
    __u8 csid_len_bytes;          // C-SID の byte 長 (2 か 4。古い F3216 の entry の 0 は 2 とみなす)
    __u8 _pad[2];
    __u8 target_block[16];        // End.LBS / End.XLBS の target block
    __u8 target_block_len_bytes;  // target block の byte 長 (0 なら swap しない)
    __u8 _pad2[3];
} usid;
```

nexthop を offset 0 に置いているので、uA の fall-through が `process_end_x` に aux をそのまま渡せます。既存の nexthop variant と同じ view になるためで、変換コードも分岐も増えません。

plugin ABI として `sid_aux_entry` は 256 byte 固定です。union の variant 追加は sizeof も既存 member の offset も動かしませんが、静かに壊れやすい制約のため `_Static_assert(sizeof(struct sid_aux_entry) == SID_AUX_PLUGIN_RAW_MAX)` でコンパイル時に固定しました。

## コントロールプレーン

`SidFunctionCreate` で prefix を直接指定すると、まず `protoToEntry` が形式を検査します。検査対象は `trigger_prefix` の長さ、node と function の C-SID、next hop、および `usid_block_len` と `csid_len` です。一致する locator があれば `claimLocatorFunction` が map 書き込み完了までその function を仮確保し、エラー時を含めて終了時に解放します。書き込み後は `locator.Manager` の allocator が既存の SID キー index を参照して使用状況を確認するためです。`LocatorCreate` は既存の予約を取り込んだうえで locator を保存して公開します。

実際の登録では `CreateSidFunctionAs` が prefix に対応する action と `aux_index` を `sid_function_map` に書き込みます。その `aux_index` が `sid_aux_map` 内のパラメータを指します。SID の owner は `sid_function_owner_map`、aux の owner は `aux_owner_map` に記録します。削除時は `SidFunctionDelete` が `removeOneSidFunction` で SID を取り除きます。BGP からの経路は `pkg/bgp/apply` の applier 経由で headend map に入ります。詳細は [BGP 統合](#bgp-統合) を参照してください。

### locator

`pkg/locator` の `BehaviorUSID` が uSID locator を表します。`Validate` は prefix の node CSID が非ゼロであることと、4 要素の長さの組を検査します。受け付ける組は F3216（32/16/16/0）、F4816（48/16/16/0）、F3232（32/32/32/0）のいずれかです。この組は Argument を使わない service SID の構造を表すため、classic に課す合計 128 bit の条件は課しません。転送中の uN や uA の SID には RFC 9800 の Argument があり、長さは `128 - LBL - LNFL`（uN は 80 bit、uA は 64 bit）になります。

`BuildSID` と `ParseSID` は block、node、function が並び残りがゼロの service uSID を扱います。CSID 0 は `BuildSID`、`ParseSID`、および allocator の手動・自動の全経路で拒否します。

`BehaviorReplaceCSID`（`replace_csid` / `LOCATOR_BEHAVIOR_MODE_REPLACE_CSID`）は REPLACE-C-SID の locator を表します。`Validate` は次の条件を検査します。`block_len` が 8 bit 以上の byte 境界であること、`function_len > 0`、`node_len + function_len` が 16 bit または 32 bit であることです。さらに container 内 index 用に byte 15 を残すため `block_len + node_len + function_len <= 120` も確認します。`argument_len` は 0 か、index bit（32 bit C-SID は 2 bit 以上、16 bit C-SID は 3 bit 以上）を含めて合計 128 bit になる値を受け付けます。`node_len` が 0 または prefix の node bit が 0 のときは、払い出す C-SID が全ゼロにならないよう function 0 を拒否します。

BGP へ渡す SID Structure sub-sub-TLV は locator が払い出す service SID の構造を表します。F3216 の場合は LBL/LNL/FL/AL = 32/16/16/0 です。RFC 9252 の AL は behavior が実際に使う argument 幅のため、合計が 128 である必要はありません。

### 自動の function の範囲 (GIB / LIB)

RFC 9800 Sec.5 は、block 内の C-SID 値を GIB と LIB に分ける運用を認めています。GIB は全ノード共通の node C-SID（uN と uT）、LIB は単一ノード固有の領域です。同 Sec.9.2 は、End.X や End.T、End.DT*、End.DX* の NEXT-C-SID を LIB に置くよう推奨しています。他ノードの node C-SID と同じ値を function に使うと、その node C-SID を覆い隠してしまいます。たとえばノード `b002` で function `0x0011` の uA は `blk:b002:0011::/64` に入り uN の `blk:b002::/48` より長く一致するため、ノード `0011` へ向かう container `[b002, 0011, ...]` が shift されずに uA へ渡ります。同様に `uDT4` が `blk:b002:0011::/128` にあれば、`0x0011` を最終 C-SID とする container はそこへ入ります。

そこで、`function_auto_start` と `function_auto_end` をどちらも指定しない uSID locator は、LIB 帯の `0xE000〜0xFDFF`（F3232 では `0xE0000000〜0xFDFFFFFF`）から function を自動割り当てします。`0xFE00` 以上は手動 pin 用に空けており、他実装の `usid-f3216` 形式（明示 LIB は `0xFE00` から、W-LIB は `0xFFF0` から）と揃えています。block 内のノード番号は `0xE000` 未満に収めてください。classic と REPLACE-C-SID の locator は従来どおり 16〜65534 を使います。function が 16 bit 未満なら最大値の手前で終わります。たとえば 8 bit なら 16〜254 となり、16 が収まらない幅では 1 から始めます。設定の詳細は [configuration.md の bgp.locators[]](configuration.md#bgplocators) を参照してください。

既存の運用設定を壊さないため、範囲の重なりは拒否せずログで警告します。

- 登録時に、uSID locator の自動範囲が同じ block の uSID locator（自身を含む）の node C-SID を含んでいる場合です。
- uSID locator で `0xE000`（F3232 では `0xE0000000`）未満の function が使われている場合です。自動割り当て、再起動後の復元、手動 pin、plugin 予約のうち最初の 1 つを locator ごとに 1 回だけ警告します。

なお、受信経路は検査しません。受信経路ごとに allocator を引いて既出警告を管理するコストを避けるためです。

既定の LIB 帯には 7,680 個の function が入ります。さらに多く使うノードでは、`function_auto_start: 0xe000` と `function_auto_end: 0xfffe` のように両方の境界を指定してください。ドメインのノード採番と重ならなければ `0xE000` 未満の範囲も指定できます。片方の境界だけを省略すると、uSID locator でも省略側は 16 または 65534 として解釈されます。たとえば `function_auto_end: 0xfffe` だけでは 16〜65534 となり node C-SID と衝突し得るため注意してください。範囲が枯渇すると、自動割り当ては locator 名、範囲、両設定名を添えてエラーを返します。

#### 前の版からの upgrade

範囲未指定の uSID locator の既定範囲を 16〜65534 から LIB 帯（`0xE000〜0xFDFF`）へ変更しました。アップグレード時は次の点に注意してください。

- `bgp.locators[]` で両境界を省略した uSID locator は、新規割り当てが `0xE000` からになります。既存の service SID は graceful restart の pin 済み map や state file の `service_sids`（[persistence.md](persistence.md#auto-advertise-の-service-sid)）から維持されるため、経路の撤回や再広告は起きません。旧範囲の 16〜65534 を維持したい場合は `function_auto_start: 16` と `function_auto_end: 65534` を明示してください。この場合、起動時に LIB 帯未満の使用や node C-SID との重なりについて警告が出ます。
- 範囲未指定の uSID locator で `0xE000〜0xFDFF` に手動 pin していた function は、起動時に自動割り当てされる service SID と衝突する可能性があります。手動 pin には `0xFE00` 以上を使ってください。
- 範囲を明示した locator と、API で作成し state file に保存された locator は範囲が変わりません。ただし `bgp.locators[]` や新しいクライアントで両境界に `0` を指定した場合の意味は自動割り当てなしに変わりました。自動割り当てを無効にする場合は `vinbero locator create --function-auto-start 0 --function-auto-end 0` のように指定してください。なお片方だけ `0` を指定した場合は従来どおり 16 または 65534 とみなします。
- 境界フラグをどちらも省略した `LocatorCreate` と `vinbero locator create` は behavior の既定範囲を受け取ります。旧版の `vinberod` に対して作成する場合は両フラグを明示してください。

### SID function の登録

uN、uA、uT、uB6、LBS 系、REPLACE 系は `trigger_prefix` の明示指定に加えて `locator_ref` からも登録できます。`locator_ref` で実体化する SID の形は action と locator の behavior で決まります。

| action | 受け付ける locator behavior | 実体化する `trigger_prefix` | function の払い出し | `usid_block_len` / `csid_len` |
|---|---|---|---|---|
| `uN` / `uT` / `End.LBS` | `usid` | locator 自身の prefix (`block + node`、F3216 なら `/48`) | なし (`locator_ref.function` は拒否) | locator から導出 (`block_len` / `node_len`)、食い違う明示値は拒否 |
| `uA` / `End.XLBS` / `END_B6_ENCAPS_NEXT` | `usid` | `block + node + function` (F3216 なら `/64`) | あり (uSID claim を兼ねる) | locator から導出 (`block_len` / `node_len`)、食い違う明示値は拒否 |
| `REPLACE` 系 (`END_LBS_REPLACE` / `END_XLBS_REPLACE` / `END_B6_ENCAPS_REPLACE` を含む) | `replace_csid`、または `node_len + function_len == 32` の `usid` | `block + node + function` | あり | `replace_csid` locator では `usid_block_len` と `csid_len` (16 または 32) を導出し、`usid` locator では `usid_block_len` を `block_len` から導出して 32 bit の `csid_len` だけを払い出す (`csid_len` 16 や食い違う明示値は拒否) |
| `/128` を受け付けるその他の action (terminal の `End.DT4` などの classic action、endpoint plugin) | `classic`、`usid`、`replace_csid` | `/128` の service SID | あり | 対象外 (指定すると拒否) |

`End.M.GTP4.E` と `End.M.GTP6.E` は `args_offset × 8` bit 以下の明示的な `trigger_prefix` のみ受け付けます。`locator_ref` は `/128` を払い出しますが、この 2 つはどの offset でも `/128` を拒否するため作成はロールバックされます。

自動割り当てでは呼び出すたびに別の function を選びます。同じ prefix を更新するには `locator_ref.function` を固定してください。なお `uN`、`uT`、`End.LBS` は function を取りません。`uA`、`End.XLBS`、REPLACE 系はその prefix にある運用者エントリを更新できます。`/128` の場合は運用者エントリに記録した要求 identity も一致すれば再送可能です。hold マーカーは稼働中エントリとして扱いません。`usid` locator 自身の prefix を trigger とする SID が残っている間は、action にかかわらず `force` なしでは locator を削除できません。

登録時の検査内容は次のとおりです。

- uN、uA、uT では、`usid_block_len` と `csid_len` の組として 32/16（F3216、既定）、48/16（F4816）、32/32（F3232）のみを受け付けます。Get から Create への往復でフィールドが黙って消えないよう、NEXT-C-SID 系と REPLACE-C-SID 系（LBS 系を含む）以外の action に指定した場合は拒否します。
- prefix 長は uN が block + node（F3216 なら `/48`）、uA が block + node + function（F3216 なら `/64`）です。
- node CSID が 0 の prefix は拒否します。uA では function CSID 0 も拒否します。
- uN に nexthop を指定した場合は拒否します。
- uA の nexthop は IPv6 アドレスのみを受け付け、`netip.ParseAddr` で IPv4 リテラル、IPv4-mapped 表記、unspecified を拒否します。
- link-local の uA nexthop にはインターフェース（`fe80::1%eth0` または `oif`）を指定し、ほかの nexthop に付けた zone は拒否します。データプレーンが転送できない nexthop（インターフェースのない link-local、multicast、loopback）は End.X と同じく警告をログに出して受け付けます。詳しくは [adjacency への転送](forwarding_model.md#adjacency-への転送) を参照してください。

たとえば F3216 の uA と同じアドレスに service SID の `/128` を割り当てると、LPM で `/128` が `/64` に優先して終端パケットが uA に届きません。そのため、action を問わず locator が作るアドレスにエントリがあればその function を使用中とみなします。別 SID がそのアドレスを使用中なら uA や REPLACE の新規登録は拒否しますが、同じ prefix の既存エントリ更新は再起動の前後を問わず受け付けます。

### CLI

```bash
# uN
vinbero sid create --trigger-prefix fd00:aaaa:b002::/48 --action END_UN

# uA
vinbero sid create --trigger-prefix fd00:aaaa:b002:a003::/64 --action END_UA --nexthop fc00:23::1

# uT (vrf_name は必須で、実在の VRF device であることを検証します)
vinbero sid create --trigger-prefix fd00:aaaa:b002::/48 --action END_UT --vrf-name vrf100

# terminal uDT4 (zero-padded /128、専用 action なし)
vinbero sid create --trigger-prefix fd00:aaaa:b002:d004::/128 --action END_DT4 --vrf-name vrf100

# uN + USD flavor
vinbero sid create --trigger-prefix fd00:aaaa:b002::/48 --action END_UN --flavor USD
```

`--usid-block-len` は SID 構造を明示する場合に使います。NEXT-C-SID 系（uN、uA、uT、`END_B6_ENCAPS_NEXT`）では既定が 32 です。`--csid-len`（既定 16）との組が F3216（32/16）、F4816（48/16）、F3232（32/32）のいずれかである必要があります。REPLACE-C-SID 系（`END_REPLACE`、`END_X_REPLACE`、`END_T_REPLACE`、`END_B6_ENCAPS_REPLACE`）では必須で、0 でない byte 境界長を指定し、`--csid-len`（既定 32、または 16）との和を 120 bit 以下にします。`--locator-ref` を使うと両方の長さを locator から自動取得し、locator と食い違う明示値は拒否します。

## 圧縮 SID 列の binding SID (uB6)

RFC 9800 §4.1.4–5 および §4.2.4–5 の uB6 を使うと、指定した SR Policy を経由したあと元の SID 列の続きをたどれます。このノードは内側の DA を進め、内側の Hop Limit を 1 減らしてからパケットをカプセル化します。内側の次 SID が自ノードの SID でもここでは実行しませんが、外側の policy 先頭が自ノードの SID ならその場で実行します。

```bash
vinbero sid create --action END_B6_ENCAPS_NEXT --trigger-prefix fd00:aaaa:b002:d006::/64 \
  --src-addr fc00:2::1 --segments fc00:3::1,fc00:4::1 --headend-mode H_ENCAPS_RED
vinbero sid create --action END_B6_ENCAPS_REPLACE --trigger-prefix fd00:aaaa:b002:d007::/64 \
  --usid-block-len 32 --csid-len 32 --src-addr fc00:2::1 --segments fc00:4::1
```

- `END_B6_ENCAPS_NEXT`（105）は uA と同じく node と function をまとめて消費します。prefix 長は F3216 で `/64`、F4816 で `/80`、F3232 で `/96` です。最初の例では SRH の有無や Segments Left 0 にかかわらず、内側 DA が `fd00:aaaa:b002:d006:b003:d004::` から `fd00:aaaa:b003:d004::` へ進みます。Argument が全ゼロなら通常の `End.B6.Encaps` に進み、次 segment がなければパケットをカーネルへ渡します。ただし SRH の有無にかかわらず、送り返されるだけの tunnel payload（IPv4、IPv6、Ethernet）は classic End と同じく `DECAP_PROTO_DROP` として破棄します。
- `END_B6_ENCAPS_REPLACE`（106）の prefix 長は block 長と C-SID 長の和です。index に従って SRH から次の C-SID を読み、終端の次に 128 bit SID があればそれを内側 DA に書きます。SRH がない場合と列末尾ではカーネルへ渡しますが、SRH の有無にかかわらず、送り返されるだけの tunnel payload は `DECAP_PROTO_DROP` として破棄します。

policy の指定方法はどちらも `End.B6.Encaps` と同じです。送信元 IPv6 アドレスと 1〜10 個の segment を指定します。既定 mode は `H_ENCAPS` で、`H_ENCAPS_RED` を選ぶと segment 1 個時に外側 SRH を省きます。`--flavor`、`--nexthop`、`--oif`、`--vrf-name` は指定しません。

slot 11 の統計には通常の `End.B6.Encaps` と uB6 の両方を計上します。dispatch と locator 予約では、map に保存した flavor の最上位 bit で uB6 を判別します。256 byte の aux の先頭 208 byte に policy を格納します。続く offset 208〜210 に種別、block 長、C-SID 長（byte 単位）を入れます。既存エントリは種別が 0 のため通常の `End.B6.Encaps` として動きます。

uB6 非対応の旧版へ切り戻す場合は、現在の daemon を止める前に `END_B6_ENCAPS_NEXT` と `END_B6_ENCAPS_REPLACE` の SID をすべて削除してください。`pin_maps` 有効時は旧版が残存エントリを通常の `End.B6.Encaps` とみなし、エラーなく現在 container 内の残余 C-SID を飛ばして SRH の次 segment へ進んでしまいます。

## REPLACE-C-SID (End / End.X / End.T)

RFC 9800 Sec.4.2 の REPLACE-CSID flavor を `SRV6_LOCAL_ACTION_END_REPLACE`（29）と `END_X_REPLACE`（30）として実装しています。DA 内で shift する NEXT-C-SID に対し、REPLACE は packed container を SRH の segment list に置きます。container 内の index は DA の Argument 下位 bit（LNFL=32 なら 2 bit、16 なら 3 bit）で運びます。

endpoint は container 内を進める際も次 container へ跨ぐ際も、DA の C-SID 部分（bits `[LBL..LBL+LNFL-1]`）だけを書き換えます。跨ぎ時には index を `K-1` に戻します。RFC の R01–R21 に従い、container がゼロ C-SID で早期終了したとき（R06–R10）だけ、次の完全な 128 bit SID を丸ごと読み込みます。また次のエントリへ跨いだときにエントリ全体が 0 で後続エントリがある場合も同様に次 SID を読み込みます。この全ゼロ container は後述の headend packer が付与する Vinbero 独自の終端拡張です。他実装の REPLACE-CSID endpoint はこれを解釈できません。

- SID 構造は可変です。locator block は byte 境界の任意長、C-SID 長は 32 bit（RFC 必須）と 16 bit（任意）の 2 系統をコンパイル時定数で実装し、aux の `csid_len_bytes` で選びます。index 用の byte 15 を残すため、aux の `block_len_bytes` と C-SID 長の和は 120 bit 以下です。
- trigger prefix は block + C-SID です。C-SID 0 は container 終端の予約値のため登録を拒否します。
- terminal 条件（S02）は `SL == 0` かつ `Index == 0` または `SegList[0][Index-1] == 0` であり、`SL == 0` だけでは終端になりません。最終 C-SID は DA の argument bit が変動するため、`/128` ではなく block + C-SID の prefix で登録します。
- flavor は `entry.Flavor` をそのまま使います。PSP は RFC 9800 Sec.4.2.8 の 2 箇所（R09 後は `SL == 0`、R20 後は R20.1 の複合条件）、USP と USD は S02 terminal で既存の SL=0 ハンドラを呼びます。SRH なし（reduced encap）の裸 SID も USD で decap し、End(REP) は inner の FIB 転送、End.X(REP) は uA と同じ adjacency 転送を行います。
- 転送処理は uN と同じ `usid_forward` です。End(REP) は置換後 DA の FIB を使い、`NO_NEIGH` はカーネルへ渡します。End.X(REP) は uA と同じく aux nexthop を使い、`NO_NEIGH` は tc へ渡し、ほかの失敗は破棄します。インターフェース指定の link-local nexthop は毎パケット tc へ渡します。詳しくは [adjacency への転送](forwarding_model.md#adjacency-への転送) を参照してください。
- End.X 系（End.X、uA、End.X(REP)）の USD は RFC 8986 Sec.4.16.3 に従い、SRH の有無を問わず adjacency J へ転送します。SRH ありは `endpoint_handle_usd_nexthop`、SRH なしは `nosrh_decap_and_adj` が外側パケットの残るうちに adjacency を引き、neighbour 未解決なら decap 後に tc へ渡し、それ以外の失敗は decap せず破棄します。redirect はカーネル転送経路を通らないため、露出する inner パケットの Hop Limit / TTL は redirect 前に 1 減らします。End.DT4 などの FIB ベース decap 経路も同様に 1 減らします。詳しくは [forwarding_model.md](forwarding_model.md#decap-後の転送) を参照してください。
- REPLACE には uN のようなループ内消費はありません。代わりに End(REP) と End.T(REP) は置換後 DA が自ノードの local SID に一致すると `endpoint_local_redispatch` で対応 slot へ tail call します。その SID が hold 中なら破棄し、SRH なしパケットを扱えない action なら `XDP_PASS` でカーネルへ渡します。End.X(REP) は adjacency 転送のため再 dispatch しません。
- End.T(REP) は API の仮想 action `END_T_REPLACE`（104）です。VRF binding は自エントリの advance と USD decap の lookup にのみ効き、自ノードの別 local SID への再 dispatch には引き継ぎません。着地先で VRF を通したい場合は次の C-SID も `END_T_REPLACE` で登録してください。攻撃者は local SID を `/128` で直接叩けるため VRF 迂回にはなりません。VRF 束縛の実体は uT と同じく VRF デバイスを ifindex とする `BPF_FIB_LOOKUP_DIRECT` 付きの `bpf_fib_lookup` であり、ip rule はたどりません。詳しくは [vrf.md](vrf.md#ip-rule-と-fib-lookup-のコスト) を参照してください。
- 格納方式は uT や LBS と同じプロパティ方式で、実体は `END_REPLACE` と aux 先頭 4 byte の VRF ifindex であり、新 slot は消費しません。データプレーンは End(REP) の転送点と USD decap の FIB context に `aux_vrf_or_ingress_ifindex` を使い、先頭ワードが 0 の素の End(REP) は ingress へ fallback します。End.X(REP) の先頭 16 byte は実 nexthop のため対象外です。`vrf_name` は必須で実在確認を行い、`List` は先頭ワード非ゼロの `END_REPLACE` を `END_T_REPLACE` と VRF 名へ逆引きします。`examples/end-t-replace/` が main table blackhole で VRF lookup を検証しています。

REPLACE の R03 と R14 では不正パケットを応答せず破棄し、segment list 上限は `MAX_SEGMENTS` とします。

verifier 対策として 2 点をヘルパに組み込んでいます。clang が範囲チェックを subtract-and-mask 形へ変換してレジスタ範囲を狭めなくなる問題を防ぐため、block 長は使用直前にマスクしてから比較します。また可変 offset のパケットポインタは固定 offset の `data_end` 検査を引き継がないため、導出したポインタ自身を `data_end` と比較します。

## End.LBS / End.XLBS (Locator-Block Swap)

RFC 9800 Sec.7 の Locator-Block Swap を両 flavor で実装しています。対象は NEXT-C-SID（Sec.7.1.1 / 7.2.1）と REPLACE-CSID（Sec.7.1.2 / 7.2.2）です。ルーティングドメイン境界で残余 C-SID 列を target block `B2/m` 上へ載せ替える behavior です。

- 新しい tail call slot は使いません。target block は aux の usid variant に追加した `target_block[16]` と byte 長で保持し、非ゼロなら uN、uA、End(REP)、End.X(REP) の advance が target block 上に新 DA を合成します。API の 4 action（`END_LBS`、`END_XLBS`、`END_LBS_REPLACE`、`END_XLBS_REPLACE`、plugin 範囲を避けて 100 番台）は登録時に base action へ写像し、`List` で aux から逆写像します。
- NEXT 系は N05–N06 を置き換えます。`A = B2` として DA の Argument を `A` の bits `[m..m+AL-1]` へコピーして DA にします。terminal（Argument ゼロ）は無変更で、swap 後は同一エントリに再一致しないため新 block 側の local SID は既存の再 dispatch が拾います。
- REPLACE 系は R20 を置き換えます。`A = B2` に C-SID を `[m..m+LNFL-1]`、index を下位 bit へ書き込み、旧 Argument は持ち越しません。スタック上で合成して固定 offset の 16 byte コピー 1 回で書くため、可変 offset のパケット書き込みは発生しません。
- `m` は byte 境界とし、登録時に NEXT では `m <= base SID の block + node (+ function) 幅`、REPLACE では `m + LNFL/8 <= 15`（index byte を残す）、さらに target の `m` より後ろの全 bit がゼロであることを検証します。

## headend 側

H.Encaps.Red は segment が 1 つのとき SRH なしの encap を出します。そのため事前パック済みの container を segment list として渡せば、そのまま uSID パケットになります。

SR Policy の transport list に metadata がある場合、`pkg/headend/csid_pack.go` が RFC 9800 Sec.6.2 に沿って C-SID container へ詰めます。metadata（endpoint behavior と SID structure）は `--segment-meta` や BGP Type B segment から受け取ります。run の開始・参加は NEXT-CSID や REPLACE-CSID の codepoint、または NEXT-C-SID 構造を持つ behavior 0 で判定します。32/16/16 構造の classic End SID は形が同じでも shift しません。そのため `0x0001` のような classic behavior で並べた uN ノードは詰めずに送ります。NEXT-CSID codepoint（または AL 0 の behavior 0）を付けてください。classic SID を詰めるのは、下表のとおり run 末尾に置く 1 つだけです。

| segment | 詰め方 |
|---|---|
| NEXT-CSID の codepoint、F3216 / F4816 / F3232 の layout、AL が 0 か 128-LBL-LNL-FL | uSID として詰める。block と node 長が同じものが続けば同じ container に入れる。End.LBS か End.XLBS があればそこまで |
| behavior が 0 (未指定)、F3216 / F4816 / F3232 の layout、AL が 0 | 同上 |
| uSID に分けられない NEXT-C-SID の segment (node か function が 0、詰め済みの container のように function より後ろに bit がある) | そのまま |
| NEXT の run に続く同じ block の classic SID で、構造が分かり、node、function、argument が空きに収まるもの | 3 つとも残りの領域に写す (RFC 9800 §6.2 S10–S15)。直前の shift で argument まで元の SID に戻る。次の segment は新しい entry から始める。 |
| REPLACE-CSID の codepoint | 先頭の SID は 128 bit のまま、続く block と C-SID 長が同じものは位置 K-1 から順に packed container へ。End.LBS か End.XLBS があればそこまで。endpoint が使えない structure (block が byte 境界にない、LNL+FL が 16 でも 32 でもない、LBL+LNL+FL が 120 を超える、index の bit が立っている) なら list を受け付けない |
| REPLACE の run の直後にある segment で、behavior が argument を読まないもの (End、End.X、End.T とその PSP / USP / USD flavor、End.B6.Encaps(.Red)、End.DX6 / DX4 / DT6 / DT4 / DT46 / DX2 / DX2V / DT2U)、先頭の SID と block も structure も同じ、structure が圧縮に使える (Sec.6.1。両方とも AL = 128-LBL-LNL-FL)、argument が 0。ただし run が End.LBS か End.XLBS で終わったときは除く | run の最後の C-SID (Sec.4.2) |
| それ以外 (metadata なし、classic の behavior、ほかの layout) | そのまま |

node 長が異なる SID や非ゼロの argument を持つ SID も、条件を満たせば NEXT container に入ります。広告された構造外の bit はすべて 0 であり、直前 endpoint が shift できるよう block より後ろに少なくとも 1 つの 1 bit が必要です。End.LBS と End.XLBS は container を閉じます。表の REPLACE 末尾行の behavior では、node 長一致・非ゼロ node・byte 境界終端の条件を満たせば全ゼロ argument を省略できます。SRH の index 0 の最終 container が複数 segment を含む場合、直前 endpoint が PSP 付きなら読み込み時に SRH を外します。これは [RFC 9800 §6.3 の規則 2](https://www.rfc-editor.org/rfc/rfc9800.html#section-6.3) に従う動作であり、残りの NEXT shift は SRH なしで進めます。

VPN 経路の service SID が 1 つであれば、headend はパケットごとに SR Policy の最終 container へ畳み込めるか判定します。たとえば F3216 で uN を 2 つ詰めた `fd00:1:1:2::` に service SID `fd00:1:3:4::` を続けると、宛先は `fd00:1:1:2:3:4::` になります。全体が 1 container に収まるため H.Encaps.Red は SRH を省き、H.Encaps は SRH を付けます。複数 container にまたがる場合、service SID を含む最終 NEXT container にも上記 PSP 規則が適用されます。

畳み込みには、block の長さと値および C-SID 長が一致し、コピー先 container の空き領域がすべて 0 である必要があります。NEXT では広告された node、function、argument が整数個の slot に収まり後続 bit がすべて 0 なら末尾へ写します。REPLACE では列先頭の完全 SID で block を照合し、次の空き slot（末尾が `::` なら位置 `K-1`）へ node と function を入れます。対象は index を受け取れる `End.DT4`、`End.DT6`、`End.DT46` のうち、AL が残り全体を占め argument が 0 のものです。条件を満たさなければ従来どおり 128 bit SID として続けます。

REPLACE 列が `1 + mK` 個の SID からなるとき、最後の SID は index 0 に入ります。その後に 128 bit SID を続けるには、末尾から 2 番目の SID で列を始め直し、最後の C-SID を新 container の `K-1` に入れる方法があります。`K = 4` で A〜E の 5 個なら、転送順に `A`、`[0, 0, C, B]`、`D`、`[0, 0, 0, E]` となります。endpoint は [RFC 9800 §4.2.1 の R06–R10](https://www.rfc-editor.org/rfc/rfc9800.html#section-4.2.1) に従い、0 slot を読むと次エントリを丸ごと宛先アドレスへ写します。そのため `D` は 128 bit で置きます。

この再開方式は従来より 1 エントリ多く消費します。Vinbero がこの方式を使う条件は、NEXT 末尾への畳み込みで 1 エントリ空き、かつ元先頭と再開位置の argument がともに 0 の場合です。条件を満たさない場合や REPLACE SID が 1 個だけの場合は、従来どおり全ゼロ終端（`::`）を送ります。古い headend からの終端も引き続き受け付けますが、全ゼロ終端を次の 128 bit アドレス読み込みと解釈するのは Vinbero 独自拡張です。他実装を通る場合は、表の条件を満たす通常 SID を末尾に置くか、終端不要な長さにしてください。

REPLACE run の最終 C-SID として詰めた SID には、argument 下位 bit に container index が入って届きます。index が 0 になるのは位置 0 に入ったときだけです。そのため RFC 9800 Sec.5.3 の推奨どおり、対象ノードでは locator と function の長さ（prefix 長 `LBL + LNL + FL`）で SID を登録してください。`/128` エントリに一致するのは位置 0 のときだけです。`AL = 128 - LBL - LNL - FL` の metadata はこの形で登録した SID にだけ付けてください。Vinbero は `--locator-ref` や `/128` の `--trigger-prefix` で作った classic SID を `/128` で登録し AL 0 で広告します。metadata の AL が 0 の segment は REPLACE run の最終 C-SID には詰めないため、128 bit エントリのまま従来どおり届きます。

## BGP 統合

L3VPN の広告側では、SID を払い出した locator から構造を取り出します。その構造を RFC 9252 の SID Structure Sub-Sub-TLV として VPNv4 / VPNv6 経路に付与します。F3216 の uSID locator なら 32/16/16/0 を運びます。auto-advertise（`pkg/bgp/export`）は binding の default locator から、`BgpAdvertiseVpn` は SID を含む locator 検索から構造を得ます。構造がない経路は Sub-Sub-TLV なしで広告し、wire 互換性を保ちます。

`replace_csid` locator の auto-advertise は、`End.DT4`、`End.DT6`、`End.DT46`、`End.DT2U`、`End.DT2M` を function 末尾までの prefix で登録します。locator 設定で `argument_len` を 0 にしても、SID Structure には残余 bit 数を argument 長として載せます。たとえば 48/16/16 なら `/80` で登録し 48/16/16/48 で広告するため、下位 bit に非ゼロの container index が入っても一致します。範囲内に運用者や plugin のより長い prefix があれば最長一致でそちらが優先されます。新規エントリが container index に一致すると圧縮 peer から新エントリへ届くため、`vinberod` は登録時に service SID と所属先を示す警告を 1 回出します。新規割り当てでは他所有者の SID を含む function をスキップします。

End.DT2M の argument には RFC 9800 [§4.2.7](https://www.rfc-editor.org/rfc/rfc9800.html#section-4.2.7) が別用途を定めています。しかし Vinbero は split horizon に Local Bias を使うため、argument 長を広告しても Arg.FE2 によるフィルタリングは行いません。

受信側は peer の SID Structure を decode して経路に載せ、applier は uSID 形状の経路を `buildHeadendEntryFrom` の `reduced` として H.Encaps.Red で設置します。uSID 形状かは `SIDStructure.Classification` が `SIDClassNextCSID` を返すかで判定します。判定条件は次の 4 点です。

- endpoint behavior が REPLACE-C-SID codepoint でないこと
- Argument がないこと
- function 長が 0 または node 長と同一であること
- block と node の長さが 32/16、48/16、32/32 のいずれかであること

ECMP member の fingerprint にもこのフラグを含めるため、flavor が変わると group が reconcile されます。

transposition は判定から除外しません。FRR は `format usid-f3216` でも function uSID を VPN label に転置して送るためです。decoder が label を畳み戻してから applier が動くため、設置される SID は常にフルの micro-SID です。この条件により 32/16/16/0 の classic 転置経路（FRR の classic locator も同形）も H.Encaps.Red になります。RFC 8986 は単一 segment 時の SRH 省略を許容しています。FRR の End.DT4 が SRH なし encap を decap できることも interop lab で確認済みです。

第三者実装との interop は `examples/interop-clab/scenarios/usid-l3vpn-2site/` で検証しています。FRR 10.2.1 の `usid-f3216` locator と Vinbero の uSID locator を iBGP で対向させて検証します。label fold、H.Encaps.Red 設置、双方向 ping に加え、Vinbero から FRR 方向の wire に SRH がないことを tcpdump で確認します。また [usid-te-3node](../../../examples/interop-clab/scenarios/usid-te-3node/README.ja.md) では SR Policy の中継点に Linux の uN を置きます。service SID を畳み込んだ場合と SRH に載せた場合の両方で、uN 両側の IPv6 宛先とパケット長を検証します。

## C-SID のパケット数

`settings.enable_stats: true` にして `vinbero stats show` を実行します。tail call をまたいでも各カウンタが同じパケットを数えるのは 1 回までであり、その後に転送が失敗してもそれまでの処理は計上します。

shift 回数の目安には `vinbero stats slot show` の各 C-SID action（uN、uT、uA、REPLACE）の実行回数を使えます。ただし 1 回の実行で shift しない場合も、複数回 shift する場合もあります。

| カウンタ | 数える条件 |
|---|---|
| `CSID_END` | NEXT の argument が 0 になり、元の behavior に処理を渡した。SRH が無いときの上位層の処理も含む。REPLACE の index が 0 でも次の container に進めるので、こちらは数えない。 |
| `CSID_FOLD` | L3 headend が SR Policy の転送列の最後の container に service SID を畳み込んだ。 |
| `CSID_FOLD_FALLBACK` | 最初の検査には通ったが、policy の版を確認できなかったか、コピーした container が検査に通らず、service SID を独立した segment として末尾に足した。 |
| `HOP_LIMIT_PASS` | NEXT の shift または REPLACE の更新後、hop limit 切れのパケットを XDP が Linux に渡した。 |

policy がない場合や、最初の検査で block 不一致・空き不足が分かった場合は、畳み込みのカウンタはどちらも増えません。バイト数には各処理を最初に行った時点のフレーム長（畳み込みの 2 項目は encap 前の長さ）を記録します。

## 運用上の制約

- trigger prefix は uSID 専用にしてください。uN の `/48` や uA の `/64` はワイルドカードのため、SID 自身を除く prefix 内アドレスがすべて container として上位プロトコルを問わず shift 転送されます。locator 内にノードの loopback を採番すると、そのアドレス宛ての BGP や SSH が書き換えられて到達不能になります。
- uN、uA、uT の SID 自身はノードのローカルアドレスとして設定してください。
- uA の nexthop は入口インターフェースから経路で引ける必要があります。経路なしや自ノードアドレス宛てのパケットは破棄します。neighbour の事前解決は不要です。
- uT で shift 後や SRH 進行後に転送するには、bind 先の VRF であらかじめ neighbour を解決しておいてください。
- flavor は単一値のみ対応します。PSP と USP の併用など複数 flavor の同時指定は classic 実装と同じく未対応です。
- IPv6 拡張ヘッダを挟んだ NEXT-C-SID 処理は未対応です。dispatcher は IPv6 ヘッダ直後の SRH しか認識しないため、Hop-by-Hop や Destination Options を挟むパケットは SRH なし経路に入り、uN、uA、uT が option を処理せず container として shift 転送します。RFC 9800 との仕様差です。
- shift 経路は SRH を検証しないため、壊れた routing header を持つパケットもそのまま中継します。RFC 9800 の疑似コードも Argument 非ゼロ時に SRH を見ないため仕様どおりです。
- 上位層チェックサムは RFC 9800 Sec.6.5 に従い最終宛先を疑似ヘッダの DA として計算する必要があります。途中 container のアドレスで計算した TCP、UDP、ICMPv6 パケットは最終到達点で不一致になります。実運用の uSID は H.Encaps 経由の encap トラフィックのため問題ありません。

## 検証

データプレーン単体テストは `pkg/bpf/xdp_b6_csid_test.go`（uB6）、`pkg/bpf/xdp_usid_test.go`（NEXT-C-SID）、`pkg/bpf/xdp_replace_test.go`（REPLACE-C-SID）、`pkg/bpf/xdp_lbs_test.go`（End.LBS / End.XLBS）にあります。素の `BPF_PROG_TEST_RUN` 環境では FIB lookup が転送先を返さないため、戻り値だけでは判定できません。そこで出力パケットの DA と Hop Limit を直接検証します。adjacency 転送 decap テストでは veth ペアと permanent neighbour エントリを用意し、redirect と宛先 MAC まで検証します。neighbour 未解決時の tc 受け渡しは、`pkg/bpf/adjacency_handoff_test.go` で metadata を、`pkg/bpf/adjacency_handoff_kernel_test.go` で veth と netns 上のパケット到着を検証します。

E2E の netns example は 7 本です。`end-un`、`end-ua`、`end-udt4` は Linux カーネルの `seg6local` を oracle とする 2 フェーズ検証です。一方、`end-ut`、`end-un-usd`、`end-replace`、`end-lbs` はカーネルに対応する native 実装がないため Vinbero 単独で検証します。具体的には、`seg6local` の `next-csid` は End と End.X のみであり、End への `flavors usd` や REPLACE-CSID 実装を持たないためです。

| example | 対象 | Linux 側の設定 | kernel 要件 |
|---|---|---|---|
| `examples/end-un/` | uN | `action End flavors next-csid lblen 32 nflen 16` | 6.1 以上 |
| `examples/end-ua/` | uA | `action End.X flavors next-csid lblen 32 nflen 32` | 6.6 以上 |
| `examples/end-udt4/` | terminal uDT4 | `action End.DT4 vrftable 100` (/128) + next-csid uN | 6.1 以上 |
| `examples/end-ut/` | uT | oracle なし (main table blackhole で VRF lookup を証明) | VRF 対応 |
| `examples/end-un-usd/` | uN + USD | oracle なし (到達自体が decap の証明) | - |
| `examples/end-replace/` | End(REP) | oracle なし (2 台の Vinbero を 4 hop 往復する walk) | - |
| `examples/end-lbs/` | End.LBS | oracle なし (block A を blackhole して swap を構造証明) | - |

Linux の `seg6local` では、`nflen` が 1 回の実行で消費する幅、`lblen` が shift せず残す locator block 長であり、SID prefix 長は `lblen + nflen` になります。uA は node と function を同時に消費するため、prefix が `/64` になる `nflen 32` を指定します。`nflen 16` では function CSID が DA に残る uN 動作になります。

`end-ua` の router2 は terminal SID への経路を持たないため、uA が設定済み nexthop を使わず shift 後 DA を FIB で引くと転送できません。フェーズ 2 の疎通自体が adjacency 転送の確認になります。また `end-un` のフェーズ 2 は neighbour テーブルを flush してから通信するため、`NO_NEIGH` を破棄する退行を検知できます。

## 未対応

- EVPN の uSID service SID 自体は扱えます。`pkg/bgp/export/evpn.go` が SID Structure を付け、`pkg/bgp/apply/evpn.go` が NEXT-C-SID 形状の経路を H.Encaps.L2.Red で設置します。ただし `pkg/bgp/gobgp/decode.go` の `remoteSrcOf` は、対向 PE の encap source が SID の locator base（SID Structure の locator 長、なければ `/48`）と一致する前提です。
- End.BM は SR-MPLS の binding SID であり、Vinbero は MPLS データプレーンを持たないため classic 版を含め対象外です。
- NEXT-C-SID は F3216、F4816、F3232 以外の SID 構造に未対応です。shift offset が構造ごとのコンパイル時定数のため、構造追加には `pkg/locator/csid_format.go` と `src/endpoint/srv6_endpoint_usid.h` の両方への追加が必要です。なお REPLACE-C-SID は可変 block 長と 32/16 bit C-SID に対応済みです。
- 前述の Vinbero 独自の全ゼロ終端が必要な REPLACE 列では、境界 endpoint に Vinbero が必要です。
- flavor は単一値のみ対応し、PSP と USP の併用などは未対応です。
- USP は RFC 8986 Sec.4.16.2 S03.4 に従い、End.X 系も classic 実装も SRH を pop した後のパケットをカーネルへ渡して次ヘッダの処理を任せます。DA は自ノードの SID のままのため XDP では FIB を引きません。SID がノードアドレスとして登録されていればカーネルが次ヘッダを処理し、未登録なら経路に従って転送または破棄します。
- SRH なし終端の USD は、nexthdr が直接 IPIP または IPv6 の場合のみ decap します。Hop-by-Hop や Destination Options を挟むパケットは拡張ヘッダ非対応の方針どおりカーネルへのローカル配送へ進みます。DA が自ノード SID のため情報漏洩にはなりません。
