# uSID の uN / uA / uT と REPLACE-C-SID

## 概要

このドキュメントは RFC 9800 の NEXT-C-SID flavor による uSID のデータプレーンとコントロールプレーンの設計を説明します。uSID は 128 bit の IPv6 アドレス 1 つに複数の SID を詰め込む圧縮方式で、SRH を短縮または省略できるため encap の MTU オーバーヘッドが減ります。

Vinbero は uN、uA、uT と binding SID の uB6 で NEXT-C-SID に対応します。uN は End の、uA は End.X の、uT は End.T の NEXT-C-SID 版です。SID 構造は F3216、F4816、F3232 の 3 つに対応し、どれを使うかは aux の block 長と C-SID 長で決まります。このページの bit 幅、byte offset、prefix 長は、断りがなければ F3216 の値です。uDT4 のような terminal behavior は専用実装を持たず、既存の End.* を zero-padded /128 に登録する形で container の最終 uSID になります (後述)。

| behavior | 対応する classic behavior | trigger prefix | 1 回の実行で消費する幅 | 転送先 |
|---|---|---|---|---|
| uN | End | /48 (block + node) | 16 bit (node) | shift 後の DA を FIB で解決 |
| uA | End.X | /64 (block + node + function) | 32 bit (node + function) | 設定した adjacency |
| uT | End.T | /48 (block + node) | 16 bit (node) | shift 後の DA を SID に bind した VRF table で解決 |
| uB6 | End.B6.Encaps(.Red) | /64 (block + node + function) | 32 bit (node + function) | 指定した policy の先頭の SID |

## SID 構造と用語

RFC 9800 の用語で、SID は LBL (locator block)、LNL (locator node)、FL (function)、AL (argument) に分かれます。F3216 は LBL が 32 bit、uSID が 16 bit という意味です。Vinbero の NEXT-C-SID 実装はこのほかに F4816 (LBL 48 bit、uSID 16 bit) と F3232 (LBL 32 bit、uSID 32 bit) を受け付けます。下の図は F3216 の例です。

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

CSID 0x0000 は container の終端を示す予約値です。node CSID にも function CSID にも 0 は使えません。この予約には転送上の意味もあります。uN の shift は末尾 2 byte をゼロ埋めするので、function CSID 0 を許すと shift 結果が既存の service SID の /128 エントリと偶然一致しえます。allocator が 0 を配らないことで、この alias が構造的に閉じています。

## dispatch 経路

uN / uA / uT は SRH の有無に関係なく動きます。shift 処理は SRH を読まないので、両方の入口から同じ core 関数へ入ります。

- SRH ありのパケットは `process_srv6_localsid` が `sid_function_map` を引き、`DISPATCH_LOCALSID` として endpoint slot へ tail call します
- SRH なしのパケットは `process_srv6_decap_nosrh` が入口です。この経路には従来、inner protocol が IPIP / IPv6 / Ethernet のときだけ decap するという gate がありました。uSID は任意の upper-layer protocol を運ぶため、lookup を先に行い、hit した entry が uN / uA / uT / uB6 / REPLACE-C-SID なら gate を通す形に変えています。他の action の到達性は変わりません
- どちらの入口も、ingress front door が vrf_id 0 に分類したパケットだけが通ります。tenant VRF の AC から来たパケットは SID の表を引かずに headend の lookup へ進みます ([vrf.md](vrf.md) の「local SID と AC」)。built-in の endpoint program も、tail call で受けた context の vrf_id が 0 でなければ drop します (plugin からの tail call に備えたものです)

`sid_function_map` は LPM trie なので、/48 や /64 の locator prefix エントリと、container 終端の /128 service SID エントリが同居できます。終端 DA では /128 が longest match で勝つため、uDT4 のような terminal behavior は従来の実装のまま動きます。

どこで table を引き、その結果がどの分岐を決めるかを図にすると次のようになります。丸括弧付きの箱が BPF map です。

tail call の飛び先は uN / uA / uT 固定ではなく、hit した entry の action の slot です。SRH なし経路の 2 つの判定は、どの slot へ飛ぶかではなく、そもそも tail call するかどうかを決めています。uN / uA / uT / uB6 / REPLACE-C-SID は upper-layer protocol を問わず通し、それ以外の action は従来どおり tunnel payload のときだけ通します。uN / uA / uT 以外の slot に入ったパケットはこの図の対象外で、既存の behavior がそのまま処理します。

```mermaid
flowchart TD
    RX["ingress packet (XDP)"] --> S1{"nexthdr = 43 かつ<br/>SRH type = 4 か"}
    S1 -->|yes| L1[("sid_function_map (LPM)<br/>key = DA /128")]
    S1 -->|no| L2[("sid_function_map (LPM)<br/>key = DA /128")]
    L1 -->|miss| PASS0["XDP_PASS"]
    L2 -->|miss| PASS0
    L1 -->|hit| TC
    L2 -->|hit| G{"action は uN / uA / uT / uB6 /<br/>REPLACE-C-SID か"}
    G -->|yes| TC
    G -->|no| GATE{"inner proto が<br/>IPIP / IPv6 / Ethernet か"}
    GATE -->|yes| TC
    GATE -->|no| PASS0
    TC["tail call sid_endpoint_progs[entry->action]<br/>slot が空なら kernel が転送するものは drop"] -->|"slot 26 / 27 / 28"| AUX[("sid_aux_map[aux_index]<br/>usid variant")]
    TC -->|"それ以外の slot"| OTHER["既存の End 系 behavior<br/>(この図の対象外)"]
    AUX -->|"block_len_bytes / csid_len_bytes が<br/>F3216 / F4816 / F3232 のどれでもない"| DROP["XDP_DROP"]
    AUX --> ARG{"Argument = 0 か"}
    ARG -->|yes| TERM["classic End / End.X / End.T へ fall through<br/>SRH 無しなら、USD で中身が IPv4 / IPv6 のとき decap、<br/>それ以外は XDP_PASS (kernel が転送する tunnel の payload は DECAP_PROTO_DROP)"]
    ARG -->|no| ADV["Argument を locator block の直後へ shift"]
    ADV --> HL{"hop limit ≤ 1 か"}
    HL -->|yes| EXP{"VLAN tag がなく、DA は他ノードあてで入口に経路があり、<br/>VRF の指定がなく token があるか"}
    EXP -->|yes| KERNEL["hop limit を保って XDP_PASS"]
    EXP -->|no| DROP
    HL -->|no| SHIFT["hop limit を 1 減らす"]
    SHIFT -->|uN / uT| RE[("sid_function_map 再 lookup<br/>key = shift 後の DA")]
    SHIFT -->|uA| FWD
    RE -->|同じ entry| ARG
    RE -->|別の local entry| RD["その slot へ tail call で再 dispatch<br/>SRH 無しで不適格なら XDP_PASS"]
    RE -->|local に無し| FWD["bpf_fib_lookup<br/>uN と uT は DA / uA は aux の nexthop"]
    FWD -->|REDIRECT| OUT["bpf_redirect"]
    FWD -->|NO_NEIGH| NN["uN は hop limit を戻して XDP_PASS<br/>uA は lookup の答えを付けて tc へ渡す<br/>uT は XDP_DROP"]
    FWD -->|blackhole / unreachable / prohibit| DROP
```

## shift アルゴリズム

`src/endpoint/srv6_endpoint_usid.h` が実装です。処理は次のとおりです。

1. Argument 全体がゼロかを判定します。uN は byte 6 から 10 byte、uA は byte 8 から 8 byte を見ます。
   1. 次の 16 bit だけを見る実装は誤りで、後続に uSID が残っていても終端と誤判定します
2. Argument を locator block の直後にあたる byte 4 へ左詰めし、空いた末尾をゼロ埋めします。uN は 2 byte、uA は 4 byte です
3. hop limit が 0 か 1 なら、そのままの値で下記の traceroute の処理に進みます
4. それ以外は論理 hop ごとに hop limit を 1 減らします
5. 更新後の DA で転送します。uN は DA 自身を、uA は aux の nexthop を FIB lookup のキーにします

traceroute の probe が NEXT の shift または REPLACE の更新で hop limit 切れになると、Linux は更新後の DA を含むパケットを引用して ICMPv6 Time Exceeded を返せます。
IPv6 forwarding を有効にし、入口での経路を `ip -6 route get <更新後の DA> from <送信元> iif <入口の device>` で確認します。
応答には probe の送信元への戻り経路が必要で、`FORWARD` chain のルールでは応答を止められません。
次の SID が自ノードにある場合、behavior に VRF を指定した場合、転送経路がない場合、CPU ごとの token bucket (毎秒 50 パケット、burst は 8 パケット) が空の場合は XDP で drop します。
VLAN device が別の経路表を使うことがあるため、XDP から VLAN tag が見える probe も hop limit 切れで drop します。
classic SID と uB6 では応答を返さずに drop するので、traceroute には `*` と表示されます。

offset はすべてコンパイル時定数で、SID 構造ごとに別の組を持ちます。tail call の冒頭で `usid_resolve_format` が `aux->usid.block_len_bytes` と `csid_len_bytes` から構造を決め (古い F3216 の entry が持つ `csid_len_bytes` 0 は 2 byte とみなします)、F3216 / F4816 / F3232 のどれでもない entry はそこで drop します。

[NEXT を宣言した plugin](cplane-plugin.md) は uA と同じ範囲を消費し、[XDP SDK](plugin-sdk.md) で宛先を shift してから kernel の FIB に渡します。

### shift 幅が uN と uA で違う理由

uN が 16 bit、uA が 32 bit なのは特例を 2 つ持っているのではなく、1 つの規則から出てきます。RFC 9800 Sec.4.1.1 の N05 と N06 は次のとおりです。

```
N05.   Copy DA.Argument into the bits [LBL..(LBL+AL-1)] of the
          Destination Address.
N06.   Set the bits [(LBL+AL)..127] of the Destination Address to
          zero.
```

DA.Argument は bits [LBL+LNFL..127] で、LNFL は Terminology で the sum of the LNL and the FL of the SID と定義されています。Sec.4.1.2 は N08 を adjacency 転送に差し替えるだけで、N05 と N06 は変えません。したがって shift 幅はその SID の LNL + FL です。

- uN は Function を持たないので LNL = 16 bit を消費します
- uA は adjacency を識別する Function を持つので LNL + FL = 32 bit を消費します

uA を 16 bit shift にすると Function を消費しないまま転送し、container の次の CSID として自分の Function を読み直すことになります。Linux kernel の seg6local も `End.X flavors next-csid lblen 32 nflen 32` で 32 bit を消費し、この導出と一致します。

### 同一ノードに連続する uSID

container に自ノードの uSID が連続して並ぶことがあります。この場合 shift 後の DA が再び自ノードの prefix にマッチしますが、FIB に返しても自分宛なので XDP には再入せず kernel に落ちてしまいます。そこで shift 後に `sid_function_map` を引き直し、次の 3 通りに分けます。

- 同じ entry に再ヒットした場合は loop 内で続けて shift します。上限は 5 回で、F3216 の container が最大 6 uSID を持つことから導かれます (F4816 は 4 回、F3232 は 2 回)
- 別の local entry にヒットした場合は、その entry の action と aux で tailcall context を書き直し、対応する slot へ tail call します。別の uN でも、terminal behavior でも同じ扱いです。slot が空か context の書き込みに失敗した場合は fail-closed で drop します
- ただし SRH の無いパケットには例外があります。ヒットした entry が uN / uA / uT / uB6 / REPLACE-C-SID のいずれでもなく、inner protocol が IPIP / IPv6 / Ethernet のいずれでもなく、`segments` を持つ End.M.GTP6.D あての GTP-U でもない場合は tail call せず kernel に渡します。これは no-SRH dispatcher と同じ条件です。tail call した先の組み込みの slot も、SRH の無いパケットの upper-layer ヘッダを SRH として読みません。End、End.AN、End.T は USD flavor で inner が IPIP / IPv6 なら decap し、それ以外は kernel に渡します。ただし tunnel の payload は、kernel が転送するなら `DECAP_PROTO_DROP` として drop します。ほかの組み込みの slot は SRH の有無で処理を分けるか、IPv6 の Next Header が type 4 の Routing header (SRH) でなければ drop します。plugin の slot にも SRH の無いパケットが届くので、plugin が dispatch type (`DISPATCH_NOSRH`) で見分けるか、Next Header と Routing Type の両方を調べる必要があります。SDK の `TAILCALL_PARSE_SRH` は SRH でなければ drop します
- 自ノードのどの SID でもない場合は転送します

uA はこの loop を持ちません。uA は adjacency へ転送する behavior なので、RFC 9800 Sec.4.1.2 のとおり、同じ uA が container に 2 回現れるなら adjacency も 2 回通るのが正しい挙動です。

### FIB 結果の扱い

DA を書き換えた後なので、転送に失敗したパケットを kernel に渡すと半端に処理された container が流れます。したがって blackhole、unreachable、prohibit は fail-closed で drop します。

neighbour 未解決を表す `BPF_FIB_LKUP_RET_NO_NEIGH` だけは扱いが分かれます。これは経路自体は存在し、NDP がまだ解決していないだけの状態です。XDP は Neighbor Solicitation を送れないので、ここで drop すると他のトラフィックが偶然 neighbour を解決するまで通信が復旧しません。

- uN は kernel に渡します。uN の FIB lookup のキーは shift 後の DA そのものなので、kernel は同じ転送判断をやり直します。classic End と同じ動作です。kernel に渡す直前に、この実行で減らした hop limit を 1 戻します。`ip6_forward` がもう一度減らすためで、戻さないと hop limit 2 のパケットが 1 論理 hop で Time Exceeded になります。結果として消費は論理 hop あたり 1 のままです
- uA は tc に渡します。uA は設定した adjacency へ転送する behavior なので、kernel に渡すと DA 側の経路で転送されてしまいます。そこで lookup が答えた出口の device と next hop を metadata に書いて XDP_PASS し、`vinbero_tc_ingress` が `bpf_redirect_neigh` で adjacency へ送ります。kernel が adjacency の neighbour を解決し、その後のパケットは XDP の redirect で送ります。uA で減らした hop limit は戻しません。tc からの送信は kernel の転送経路を通らず、hop limit がもう一度減らないためです。詳しくは [adjacency への転送](forwarding_model.md#adjacency-への転送) にあります。adjacency に経路が無いなど、neighbour の未解決以外の理由で引けないパケットは drop します
- uT も drop します。VRF に属さない interface に届いたパケットに対して、kernel は ingress interface の VRF 所属で経路を引くため、SID に bind した table での lookup を再現できません。uT の経路では NDP の事前解決が必要です。この規則は shift 経路だけでなく SRH 終端の fall-through にも共通で、`endpoint_fib_redirect_core` は fib ifindex が ingress と異なる lookup の未解決を kernel へ渡さず drop し、SL=0 の USD decap 後の inner lookup も bind した VRF table で行います (classic End.T も同じ経路を通るため、VRF 束縛時の挙動はこの形に統一されています)

### container がこのノードで終わる場合

Argument がゼロになったら classic behavior へ fall through します。SRH があれば `process_end` または `process_end_x` を呼びます。SRH がなければ segment list のない classic End なので、RFC 8986 Sec.4.1 に従って upper layer、つまり kernel に渡します。ただし、SID が decapsulate しない tunnel の payload (IPIP、IPv6、Ethernet) は、kernel が転送しないとき (この node のアドレスあてなど) だけ kernel に渡します。USD flavor が無いときと、payload が Ethernet フレームのときがこれにあたります。kernel はそのパケットを変えずに SID を覆う経路へ送るので、転送するときは `DECAP_PROTO_DROP` として drop します。classic の End、End.T、End.X、REPLACE-C-SID の SID、End.B6、End.B6.Encaps、End.M.GTP6.D、End.M.GTP6.D.Di と、進める C-SID が残っていない uB6 も、SRH が無ければ同じように扱います。

この経路には 2 つの形があります。1 つは shift を 1 回も行わなかった場合で、DA は uN SID そのものです。もう 1 つは container が自ノードの uSID だけで構成されていた場合で、DA は shift されて uN SID まで縮んでいます。どちらも kernel が見る DA は自ノードの SID なので、書き換え済みのパケットを渡してよいのはここだけです。ただしこれは uN SID がノードのローカルアドレスとして設定されていることを前提にします。設定がないと kernel は locator prefix の経路でルーティングを試みます。

例外が USD flavor です。SRH なしの container 終端で entry の flavor が USD、かつ inner が IPIP / IPv6 の tunnel payload なら、kernel に渡す代わりに outer IPv6 を剥がして inner パケットを FIB 転送します。H.Encaps.Red は単一 container のとき SRH を出さないため、SRH あり SL=0 を前提にした既存の USD 処理 (`endpoint_handle_usd`) はこの形を扱えず、ここが唯一の追加点です。decap ヘルパは tailcall 側 (`tailcall_endpoint.c`) にあるため、core は sentinel (`USID_RET_USD_NOSRH`) を返して判断だけを伝えます。uT では decap 後の FIB も VRF table になります。PSP と USP は pop すべき SRH が存在しないため、この経路では何もしません (SRH ありの終端では classic End への fall-through で 3 flavor とも従来どおり適用されます)。uA の USD は adjacency 転送で decap します。RFC 8986 Sec.4.16.3 の End.X 系 USD は inner の FIB lookup でなく adjacency J への転送であり、外側パケットが残っているうちに nexthop を引いて MAC を eth に書き (decap の eth 保存復元で生き残ります)、decap 後に redirect します。adjacency の neighbour が未解決なら、decap した inner パケットを lookup の答えとともに tc へ渡します。それ以外の理由で adjacency を引けなければ、decap せずに drop します。

## uT

uT (RFC 9800 Sec.4.1.3) は uN と同じ /48・同じ 16 bit shift・同じ loop で、shift 後の FIB lookup が SID に bind した VRF table で行われる点だけが違います。実装も `process_end_un_core` を `is_ut` リテラル付きで共有し、呼び出し側の tailcall body (`tailcall_endpoint_end_ut`、slot 28) が 1 を渡します。`__always_inline` の定数畳み込みで死んだ側の分岐は消えるため、uN の slot に End.T のコードは混入しません。

aux に新しい variant は増やしていません。uT は nexthop を持たないので、usid variant の先頭 4 byte (uA なら nexthop の先頭) に VRF ifindex を書き、data plane は l3vrf view で読みます。uN は先頭が全ゼロなので `aux_vrf_or_ingress_ifindex` の ingress fallback と両立します。uA が nexthop variant と layout を揃えているのと同じ view aliasing です。

Argument がゼロになったときの fall-through は `process_end_t` です。SRH の Segments Left が残っていれば、classic End.T として次の segment へ進み、VRF table を引きます。次の segment が自ノードの local SID なら、classic End.T と同じく table を引かずにその SID の behavior へ渡します。

RFC 9800 Sec.4.1.3 は shift 後の lookup を table T で行うと定めていますが、shift 後の DA が自ノードの local SID に一致した場合だけは、uN と同じく loop 内で直接消費または re-dispatch し、table T を引きません。これは意図した設計です。XDP は自分宛の FIB 転送で自プログラムに再入できないため、loop 内消費が動作する唯一の形であることに加え、宛先が自ノードの local SID なら送信者は uT を経由せず /128 に直接パケットを当てられるので、この短絡が VRF 分離の迂回になることはありません。

## terminal uSID (uDT4 / uDT6 / uDT46 / uDX4 / uDX6)

`sid_function_map` の lookup はすべて prefixlen 128 なので、zero-padded な終端 uSID に /128 で既存の End.DT4 などを登録すると、uN / uT の /48 より longest match で勝ちます。shift loop が自ノードの別 entry に着地した場合も、その entry の action の slot へ tail call で引き継ぐため、`[uN, 自ノードの uDT4]` のような container も 1 ノード内で完結します。専用 action・専用コードは不要で、`examples/end-udt4/` が Linux oracle との比較でこれを実証しています。なお Linux の seg6local は shift 後の DA を自ノードの local SID へ転送できない (FIB 経由の self-forward になる) ため、この 1 ノード内引き継ぎは Vinbero 側だけの検証です。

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

`sid_aux_entry` は plugin ABI として 256 byte 固定です。union の variant 追加は sizeof も既存 member の offset も動かしませんが、これは静かに壊れる種類の制約なので `_Static_assert(sizeof(struct sid_aux_entry) == SID_AUX_PLUGIN_RAW_MAX)` でコンパイル時に固定しました。

## コントロールプレーン

実線は書き込み、破線は読み取りを表します。`locator.Manager` は userspace で割り当てと予約を管理します。割り当ての際には `sid_function_map` の key の index を参照します。

```mermaid
flowchart LR
    OP["operator (vinbero CLI)"] --> RPC1["SidFunctionService<br/>SidFunctionCreate"]
    OP --> RPCD["SidFunctionService<br/>SidFunctionDelete"]
    OP --> RPC2["LocatorService<br/>LocatorCreate"]

    RPC1 --> VAL["protoToEntry<br/>prefix 長 / node CSID / function CSID<br/>nexthop / usid_block_len を検証"]
    VAL --> CLAIM["claimLocatorFunction<br/>エントリの address が指す function を予約"]
    VAL --> PUT["MapOperations.CreateSidFunction"]

    RPCD --> DEL["removeOneSidFunction"]
    MGR -.->|"同じ address の prefix を確認"| SFM
    DEL --> DPUT["MapOperations.RemoveSidFunction"]
    DPUT --> SFM

    RPC2 --> ADD["AddLocatorAndClaim<br/>保存後に locator を公開"]

    CLAIM --> MGR["locator.Manager<br/>allocator と予約"]
    ADD --> MGR
    ADD -.->|"既存 SID を走査"| SFM

    PUT --> SFM[("sid_function_map (LPM)<br/>prefix → action + aux_index")]
    PUT --> SAM[("sid_aux_map<br/>usid variant: nexthop + block_len_bytes + csid_len_bytes")]
    PUT --> OWN[("sid_function_owner_map<br/>aux_owner_map")]

    SFM -.->|"lookup"| DP["data plane (XDP)"]
    SAM -.->|"lookup"| DP
```

BGP からの経路は `pkg/bgp/apply` の applier 経由で headend map に入ります。詳細は BGP 統合の節を参照してください。

### locator

`pkg/locator` の `BehaviorUSID` が uSID locator を表します。`Validate` は、block、node、function、argument の長さが F3216 (32/16/16/0)、F4816 (48/16/16/0)、F3232 (32/32/32/0) のどれかであることと、prefix の node CSID が非ゼロであることを検査します。classic に課している bit 長の合計が 128 という条件は課しません。この長さの組は locator が払い出す service SID の構造を表していて、その service SID は Argument を使わないためです。転送中の uN / uA SID のほうには RFC 9800 の意味での Argument があり、その長さは 128 - LBL - LNFL です。uN なら 80 bit、uA なら 64 bit になります。

`BuildSID` と `ParseSID` は service uSID の形、つまり block + node + function が並び残りがゼロの形を扱います。CSID 0 は `BuildSID`、`ParseSID`、allocator の manual と auto の全経路で拒否します。

`BehaviorReplaceCSID` (`replace_csid` / `LOCATOR_BEHAVIOR_MODE_REPLACE_CSID`) は REPLACE-C-SID の locator を表します。`Validate` は、`block_len` が 8 bit 以上の byte 境界であること、`function_len > 0`、`node_len + function_len` が 16 bit または 32 bit であること、container 内の index 用に byte 15 を残すため `block_len + node_len + function_len <= 120` であることを検査します。`argument_len` は 0 か、32 bit C-SID で 2 bit 以上・16 bit C-SID で 3 bit 以上の index bit を含めて合計 128 bit になる値を受け付けます。`node_len` が 0 か prefix の node bit が 0 のときは、払い出す C-SID が全ゼロにならないよう function 0 を予約値として拒否します。

BGP へ渡す SID Structure sub-sub-TLV は locator の長さで、F3216 なら LBL/LNL/FL/AL = 32/16/16/0 です。これは locator が払い出す service SID の構造であって、uN / uA 自身の構造ではありません。RFC 9252 の AL は behavior が実際に使う argument 幅で、合計が 128 になる必要はありません。

### 自動の function の範囲 (GIB / LIB)

RFC 9800 の Section 5 は、block の C-SID の値を、どのノードでも同じ意味を持つ GIB (uN と uT の node C-SID) と、1 つのノードの中でだけ意味を持つ LIB に分けてよいとしています。Section 9.2 は、NEXT-C-SID の End.X、End.T、End.DT*、End.DX* を LIB に置くよう勧めています。ほかのノードの node C-SID と同じ値の function は、その node C-SID を覆い隠します。ノード b002 で function 0x0011 の uA は blk:b002:0011::/64 に入り、uN の blk:b002::/48 より長く一致します。そのため、ノード 0011 へ向かう container [b002, 0011, ...] は、shift されずに uA へ渡ります。uDT4 が blk:b002:0011::/128 にあれば、0x0011 が最後の C-SID の container はそこに入ります。

そこで、config や create の要求が `function_auto_start` と `function_auto_end` のどちらも指定しない uSID locator は、LIB の帯 0xE000〜0xFDFF (F3232 では 0xE0000000〜0xFDFFFFFF) から function を渡します。0xFE00 以上は、手で pin する function のために空けておきます。ほかの実装の `usid-f3216` 形式 (明示の LIB は 0xFE00 から、W-LIB は 0xFFF0 から) と同じ分け方です。block のノードは 0xE000 より下で番号付けしてください。classic と REPLACE-C-SID の locator は 16〜65534 のままです。function が 16 bit より狭いときは、範囲は function の最大値の手前で終わります (8 bit なら 16〜254)。16 が入らないときは 1 から始まります。設定は [configuration.md の bgp.locators[]](configuration.md#bgplocators) を参照してください。

重なりは log で警告し、拒否はしません。前の版に向けて書いた範囲が動き続ける必要があるからです。

- 登録のとき、uSID locator の自動の範囲が、同じ block の uSID locator (自分を含む) の node C-SID を含む場合
- uSID locator で 0xE000 (F3232 では 0xE0000000) より下の function が使われている場合。locator ごとに 1 回だけで、自動で渡したもの、再起動の後に取り戻したもの、手で pin したもの、plugin が予約したもののうち最初の 1 つで警告します

受け取った経路は検査しません。相手の SID の node C-SID が手元で使用中の function と一致するかを見るには、受け取った経路ごとに allocator を引き、すでに出した警告の記録を持つ必要があるからです。

帯には 7,680 個の function が入ります。それより多く使うノードは、たとえば `function_auto_start: 0xe000` と `function_auto_end: 0xfffe` のように両方の境界を書きます。domain がノードをほかの値で番号付けしているなら、0xE000 より下の範囲でもかまいません。片方の境界だけを書くと、書いていない境界は uSID locator でも 16 または 65534 と読みます。そのため `function_auto_end: 0xfffe` だけでは 16〜65534 に戻り、その function は node C-SID と一致しえます。範囲がいっぱいになると、自動の割り当ては、locator の名前、その範囲、2 つの設定の名前を含み、両方を書くよう求めるエラーで失敗します。

#### 前の版からの upgrade

前の版は、範囲を書いていない `bgp.locators[]` の locator と、範囲の flag なしで `vinbero locator create` で作った locator に 16〜65534 を与えていました。upgrade の後は次のようになります。

- `bgp.locators[]` の uSID locator で `function_auto_start` と `function_auto_end` を書いていないものは、新しい function を 0xE000 から渡します。前の版が割り当てた service SID は、最初の起動で値を保ちます。graceful restart が pin された map から取り戻すものと、state file の `service_sids` が VRF や bridge domain について記録しているものです ([persistence.md](persistence.md#auto-advertise-の-service-sid))。そのため、それらの経路は撤回されず、広告し直されることもありません。locator には両方の帯の function が混ざり、log はその locator について 1 回警告します。前の範囲を保つには `function_auto_start: 16` と `function_auto_end: 65534` を書きます。このときは、起動のたびに LIB の帯より下の function が使われているという警告が log に出ます。範囲が block の uSID locator の node C-SID を含めば、その警告も出ます
- 範囲を明示した locator と、API で作って state file に保存された locator は、範囲が変わりません。意味が変わるのは、`bgp.locators[]` に `0` と `0` を両方書いた場合だけです。前の版は書いた 0 を書いていないものとして読んだので、これは 16〜65534 になりました。これからは自動の割り当てなしを意味します。片方の境界だけに書いた 0 は、今も 16 または 65534 と読みます
- 範囲のない uSID locator では、手で pin した 0xE000〜0xFDFF の function が、自動で渡した function とぶつかることがあります。前の版では自動の SID は 16 から始まりましたが、これからは起動時に作る service SID などが 0xE000 から先に取ります。そのため、その後に登録する pin した function は使用中として失敗します。function は、既定の帯が空けている 0xFE00 以上に pin してください
- 範囲が 0 と 0 の locator は、自動では何も渡しません。前の版では、classic の locator と、node の bit が 0 でない REPLACE-C-SID の locator は、function 0 を 1 回だけ渡していました
- どちらの境界も指定しない create の要求 (`LocatorCreate`、`vinbero locator create`) は、behavior の既定を受け取ります。前の版では、境界のない `LocatorCreate` の要求は 0〜0 になり、その locator は、classic の locator と、node の bit が 0 でない REPLACE-C-SID の locator の function 0 のほかには自動で何も渡しませんでした。一方、2 つの flag を省いた `vinbero locator create` は 0x10〜0xFFFE を送っていたので、そうして作る uSID locator はこれからは LIB の帯を使います。flag を 1 つだけ指定したときは、もう片方は今も 0x10 または 0xFFFE です。前の版の vinberod は 2 つの flag のない create を 0〜0 にするので、daemon をまだ upgrade していないときは 2 つとも指定します。前の proto から作った client は 0 の field を送らないので、その 0 と 0 はこれからは未指定と読まれます。自動の割り当てのない locator を作るには、field が `optional` になったこの proto から作った client で 0 と 0 を送ります。たとえば `vinbero locator create --function-auto-start 0 --function-auto-end 0` です

### SID function の登録

uN / uA / uT / uB6、LBS 系、REPLACE 系は `trigger_prefix` の明示指定に加えて `locator_ref` からも登録できます。`locator_ref` がどの形で SID を実体化するかは、action と locator の behavior で決まります。

| action | 受け付ける locator behavior | 実体化する `trigger_prefix` | function の払い出し | `usid_block_len` / `csid_len` |
|---|---|---|---|---|
| `uN` / `uT` / `End.LBS` | `usid` | locator 自身の prefix (`block + node`、F3216 なら `/48`) | なし (`locator_ref.function` は拒否) | locator から導出 (`block_len` / `node_len`)、食い違う明示値は拒否 |
| `uA` / `End.XLBS` / `END_B6_ENCAPS_NEXT` | `usid` | `block + node + function` (F3216 なら `/64`) | あり (uSID claim を兼ねる) | locator から導出 (`block_len` / `node_len`)、食い違う明示値は拒否 |
| `REPLACE` 系 (`END_LBS_REPLACE` / `END_XLBS_REPLACE` / `END_B6_ENCAPS_REPLACE` を含む) | `replace_csid`、または `node_len + function_len == 32` の `usid` | `block + node + function` | あり | `replace_csid` locator では `usid_block_len` と `csid_len` (16 または 32) を導出し、`usid` locator では `usid_block_len` を `block_len` から導出して 32 bit の `csid_len` だけを払い出す (`csid_len` 16 や食い違う明示値は拒否) |
| `/128` を受け付けるその他の action (terminal の `End.DT4` などの classic action、endpoint plugin) | `classic`、`usid`、`replace_csid` | `/128` の service SID | あり | 対象外 (指定すると拒否) |

`End.M.GTP4.E` と `End.M.GTP6.E` は `args_offset × 8` bit 以下の `trigger_prefix` の明示指定だけを受け付けます。`locator_ref` は `/128` を払い出しますが、この 2 つは許されるどの offset でも DA の検査で `/128` を拒否するため、作成は rollback します。

自動割り当てでは呼び出すたびに別の function を選びます。同じ prefix を更新するには `locator_ref.function` を固定します (`uN`、`uT`、`End.LBS` は function を取りません)。`uA`、`End.XLBS`、REPLACE 系は、その prefix にある operator の entry を更新できます。`/128` の場合は、operator の entry に記録した要求の identity も一致すれば、同じ要求を再送できます。hold の marker は稼働中の entry として扱いません。`usid` locator 自身の prefix を trigger にした SID が残っている間は、action にかかわらず `force` なしでは locator を削除できません。

登録時の検査は次のとおりです。

- uN / uA / uT では、`usid_block_len` と `csid_len` の組は 32/16 (F3216、既定)、48/16 (F4816)、32/32 (F3232) のみを受け付けます。NEXT-C-SID 系と REPLACE-C-SID 系 (LBS 系を含む) 以外の action に付けた場合は拒否します。Get から Create への往復でフィールドが黙って消えないようにするためです
- prefix 長は uN が block + node (F3216 なら /48)、uA が block + node + function (F3216 なら /64) です
- node CSID が 0 の prefix は拒否します。uA は function CSID 0 も拒否します
- uN に nexthop を付けた場合は拒否します
- uA の nexthop は IPv6 アドレスのみです。`netip.ParseAddr` で解析し、IPv4 リテラル、IPv4-mapped 表記、unspecified を弾きます
- link-local の uA の nexthop には interface を指定し (`fe80::1%eth0`、または `oif`)、ほかの nexthop に付けた zone は弾きます。data plane が転送できない nexthop (interface の無い link-local、multicast、loopback) は、End.X と同じく警告を log に残して受け付けます ([adjacency への転送](forwarding_model.md#adjacency-への転送))

たとえば F3216 の uA と同じ address に service SID の `/128` を割り当てると、LPM では `/128` が `/64` に優先し、終端の packet が uA に届きません。そこで、どの action でも、locator が作る address に entry があればその function を使用中とします。別の SID がその address を使っているときは、uA や REPLACE の新規登録を拒否します。すでにある同じ prefix の更新は、別の長さの entry が同じ address に残っていても、再起動の前後とも受け付けます。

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

`--usid-block-len` は SID 構造を明示する場合に使います。NEXT-C-SID 系 (uN/uA/uT, END_B6_ENCAPS_NEXT) では既定が 32 で、`--csid-len` (既定 16) との組が F3216 (32/16)、F4816 (48/16)、F3232 (32/32) のどれかである必要があります。REPLACE-C-SID 系 (END_REPLACE / END_X_REPLACE / END_T_REPLACE / END_B6_ENCAPS_REPLACE) では必須で、0 でない byte 境界の長さを取り、block と C-SID の長さの和は 120 bit 以下です (`--csid-len` は 32 既定 / 16)。`--locator-ref` を使うと両方の長さを locator から取り、locator と食い違う値を明示すると拒否します。

## 圧縮した SID 列の中で使う binding SID (uB6)

uB6 を使うと、指定した SR Policy を通った後で元の SID 列の続きをたどれます (RFC 9800 §4.1.4–5、§4.2.4–5)。この node は内側の DA を進め、内側の Hop Limit を 1 減らしてから packet をカプセル化します。内側の次の SID が自分の SID でも、ここでは実行しません。外側の policy の先頭が自分の SID なら、その場で実行します。

```bash
vinbero sid create --action END_B6_ENCAPS_NEXT --trigger-prefix fd00:aaaa:b002:d006::/64 \
  --src-addr fc00:2::1 --segments fc00:3::1,fc00:4::1 --headend-mode H_ENCAPS_RED
vinbero sid create --action END_B6_ENCAPS_REPLACE --trigger-prefix fd00:aaaa:b002:d007::/64 \
  --usid-block-len 32 --csid-len 32 --src-addr fc00:2::1 --segments fc00:4::1
```

- `END_B6_ENCAPS_NEXT` (105) は uA と同じく node と function をまとめて消費します。prefix 長は F3216 で /64、F4816 で /80、F3232 で /96 です。最初の例では、SRH がなくても Segments Left が 0 でも、内側の DA は `fd00:aaaa:b002:d006:b003:d004::` から `fd00:aaaa:b003:d004::` に変わります。Argument がすべて 0 なら通常の End.B6.Encaps と同じ処理に進み、次の segment がなければ packet をそのまま kernel に渡します。ただし SRH が無いとき、kernel が転送する tunnel の payload (IPv4、IPv6、Ethernet) は、classic End と同じく `DECAP_PROTO_DROP` として drop します。
- `END_B6_ENCAPS_REPLACE` (106) の prefix 長は block 長と C-SID 長の和です。index に従って SRH から次の C-SID を読みます。終端の次に 128 bit の SID があれば、それを内側の DA に書きます。SRH がない場合と列の末尾では、packet をそのまま kernel に渡します。ただし SRH が無いとき、kernel が転送する tunnel の payload は `DECAP_PROTO_DROP` として drop します。

どちらも policy の指定方法は End.B6.Encaps と同じです。送信元の IPv6 address と 1〜10 個の segment を指定します。既定の mode は `H_ENCAPS` です。`H_ENCAPS_RED` を選ぶと、segment が 1 個の場合は外側の SRH を省きます。`--flavor`、`--nexthop`、`--oif`、`--vrf-name` は指定しません。

slot 11 の計数には通常の End.B6.Encaps と uB6 の両方が入ります。dispatch と locator の予約では、map に保存した flavor の最上位 bit で uB6 を見分けます。256 byte の aux のうち、先頭の 208 byte に policy を置き、offset 208、209、210 にそれぞれ種類、block 長、C-SID 長を入れます。長さの単位は byte です。既存の entry は種類が 0 なので、通常の End.B6.Encaps として動きます。

uB6 に対応していない旧版に切り戻す場合は、現在の daemon を止める前に `END_B6_ENCAPS_NEXT` と `END_B6_ENCAPS_REPLACE` の SID をすべて削除してください。
`pin_maps` が有効な場合、旧版は残った entry を通常の End.B6.Encaps として扱います。
そのため、エラーを出さずに現在の container に残っている C-SID を飛ばし、SRH の次の segment に進むことがあります。

## REPLACE-C-SID (End / End.X / End.T)

RFC 9800 Sec.4.2 の REPLACE-CSID flavor を `SRV6_LOCAL_ACTION_END_REPLACE` (29) と `END_X_REPLACE` (30) として実装しています。NEXT-C-SID が DA の中で shift するのに対し、REPLACE は packed container を SRH の segment list に置き、DA の Argument 下位 bit (LNFL=32 なら 2 bit、16 なら 3 bit) が container 内の index を運びます。endpoint は container を歩く間も跨ぐときも DA の C-SID 部分 (bits [LBL..LBL+LNFL-1]) だけを書き換えます (跨ぎでは index を K-1 に戻すだけです)。次の 128 bit SID を丸ごとロードするのは、container が zero C-SID で早期に終わったとき (R06-R10) で、そのとき segment list の次の entry は packed container でなく完全な SID です (RFC の R01-R21)。次の entry へ跨いだとき、その entry 全体が 0 で後ろにまだ entry があれば、同じように次の SID をロードします。この全 0 の container は、128 bit の SID から再開すると従来の entry 数を超える場合や、run が 1 SID だけの場合に headend の packer が足す終端です (下の headend 側を参照)。Vinbero の拡張なので、ほかの実装の REPLACE-CSID endpoint はこれを読めません。

- SID 構造は可変です。locator block は byte 境界の任意長、C-SID 長は 32 bit (RFC 必須) と 16 bit (任意) の 2 つをコンパイル時定数の 2 系統として実装し、aux の `csid_len_bytes` で選びます。block 長も aux (`block_len_bytes`) にあり、block + C-SID は 120 bit 以下 (index の byte 15 を prefix の外に残すため)
- trigger prefix は block + C-SID です。C-SID 0 は container 終端の予約値なので登録を拒否します
- terminal 条件 (S02) は「SL==0 かつ (Index==0 または SegList[0][Index-1]==0)」で、SL==0 だけでは終端になりません。列の最終 C-SID は任意の behavior でよく、DA の argument bit が変動するため /128 でなく block + C-SID の prefix で登録して受けます
- flavor は entry.Flavor をそのまま使います。PSP は RFC 9800 Sec.4.2.8 の 2 挿入点 (R09 の後は素の SL==0、R20 の後は R20.1 の複合条件)、USP/USD は S02 terminal で既存の SL=0 handler を呼びます。SRH なし (reduced encap) の bare SID も USD で decap します (End(REP) は inner の FIB 転送、End.X(REP) は uA と同じ adjacency 転送)
- 転送は uN と同じ `usid_forward` です。End(REP) は置換後 DA の FIB (NO_NEIGH は kernel 渡し)、End.X(REP) は aux nexthop (uA と同じく、NO_NEIGH は tc 渡し、ほかの失敗は drop。interface を指定した link-local の nexthop は毎パケット tc 渡し。[adjacency への転送](forwarding_model.md#adjacency-への転送) を参照)
- End.X 系 (End.X / uA / End.X(REP)) の USD は SRH の有無に関わらず adjacency J へ転送します (RFC 8986 Sec.4.16.3)。SRH ありは `endpoint_handle_usd_nexthop`、SRH なしは `nosrh_decap_and_adj` で、どちらも外側パケットが残っているうちに adjacency を引きます。neighbour が未解決なら decap してから tc へ渡し、経路が無いなどほかの理由で引けなければ decap せずに drop します。露出する inner パケットの Hop Limit / TTL は redirect 前にここで 1 消費します (redirect は kernel の転送経路を通らないため)。FIB ベースの decap 経路 (End.DT4 等) も、inner パケットを redirect するときや tc へ渡すときは同じく 1 減らします ([forwarding_model.md](forwarding_model.md#decap-後の転送))
- REPLACE には uN のような同一ノード連続 C-SID の loop 内消費はありません。代わりに End(REP) と End.T(REP) は、置換後の DA が自ノードの local SID に一致すれば、その entry の slot へ tail call で re-dispatch します (`endpoint_local_redispatch`)。その SID が hold 中なら drop し、SRH の無いパケットをその action が扱えなければ kernel へ渡します (XDP_PASS)。End.X(REP) は adjacency へ転送するので re-dispatch しません
- End.T(REP) は API の仮想 action `END_T_REPLACE` (104) です。VRF binding が及ぶのはこの entry 自身の advance と USD decap の lookup で、advance 先が自ノードの別 local SID だったときの re-dispatch には引き継ぎません。着地した entry の挙動はその entry 自身の登録が決めます (VRF を通したければ次の C-SID も END_T_REPLACE で登録します)。これは uT の loop 内 re-dispatch と同じ意図設計で、攻撃者はその local SID を /128 で直撃できるため VRF の迂回にはなりません。また VRF 束縛の実体は uT と同じく、VRF device を ifindex にした bpf_fib_lookup で、`BPF_FIB_LOOKUP_DIRECT` によりその VRF の table だけを引きます。ip rule はたどりません ([vrf.md](vrf.md#ip-rule-と-fib-lookup-のコスト))。uT や LBS と同じ property 方式で、実体は END_REPLACE + aux 先頭 4 byte への VRF ifindex の aliasing として格納し、新しい tail-call slot を消費しません。data plane は End(REP) の 2 つの転送点と USD decap の FIB context を `aux_vrf_or_ingress_ifindex` に置き換えるだけで、素の End(REP) は先頭 word が零なので ingress に fallback します (End.X(REP) の先頭 16 byte は実 nexthop なので aliasing の対象外)。vrf_name は必須で実在の VRF device を検証し、List は先頭 word 非零の END_REPLACE entry を END_T_REPLACE + VRF 名として逆引きします (`examples/end-t-replace/` が main table blackhole で VRF lookup を構造証明します)

REPLACE の R03/R14 では引き続き不正なパケットを応答せずに drop し、segment list の上限は `MAX_SEGMENTS` とします。

verifier の教訓を 2 つ helper に焼き込んでいます。値の範囲チェックを clang が subtract-and-mask 形に書き換えると元 register が narrow されないので、block 長は使用直前に mask してから比較します。また可変 offset の packet pointer は、固定 offset で行った data_end チェックを引き継がないため、導出した pointer 自身を data_end と比較します。

## End.LBS / End.XLBS (Locator-Block Swap)

RFC 9800 Sec.7 の Locator-Block Swap を、NEXT-C-SID (Sec.7.1.1 / 7.2.1) と REPLACE-CSID (Sec.7.1.2 / 7.2.2) の両 flavor で実装しています。routing domain の境界で、残りの C-SID 列を target block B2/m の上へ載せ替える behavior です。

- 新しい tail call slot は使いません。target block は aux の usid variant に追加した local property (`target_block[16]` + byte 単位の長さ) で、非ゼロなら uN / uA / End(REP) / End.X(REP) の advance が in place でなく target block 上に新 DA を合成します。API の 4 action (`END_LBS` / `END_XLBS` / `END_LBS_REPLACE` / `END_XLBS_REPLACE`、enum 値は plugin action 範囲を避けて 100 番台) は登録時に base action へ写像され、List は aux から逆写像して返します
- NEXT 系は N05-N06 の置換です。A = B2 とし、DA の Argument を A の bits [m..m+AL-1] へ copy して DA にします。terminal (Argument ゼロ) は無変更で、swap 後は同一 entry に再 match しないため、新 block 側の local SID は既存の re-dispatch が拾います
- REPLACE 系は R20 の置換です。A = B2 に C-SID を [m..m+LNFL-1]、index を下位 bit に書き、旧 Argument は持ち越しません。stack 上で合成して固定 offset の 16 byte copy 1 回で書くため、可変 offset の packet write は発生しません
- m は byte 境界で、NEXT では m <= base SID の block+node(+function) 幅、REPLACE では m + LNFL/8 <= 15 (index byte を残す) を登録時に検証します。target の m より後ろの bit はゼロであることも検証します

## headend 側

H.Encaps.Red は segment が 1 つのとき SRH なしの encap を出すので、pre-packed の container を segment list として渡せばそのまま uSID のパケットになります。

SR Policy の transport list は、segment に segment metadata (endpoint behavior と SID structure) が付いていれば C-SID の container に詰めます (`pkg/headend/csid_pack.go`、RFC 9800 Sec.6.2 に沿う)。metadata は `--segment-meta` で渡すか、BGP の Type B segment の SRv6 Endpoint Behavior and SID Structure で受け取ります。segment が run を始めるか run に加わるかは behavior で決まります。NEXT-CSID か REPLACE-CSID の codepoint、または NEXT-C-SID の structure を持つ behavior 0 です。structure の形だけでは足りません。32/16/16 の structure を持つ classic End SID は uSID と同じ形でも shift しないからです。そのため `0x0001` のような classic の behavior で並べた uN の node は詰めずに送ります。ただし NEXT の run の直後の 1 つだけは、表のとおり run に畳み込みます。NEXT-CSID の codepoint (か AL 0 の behavior 0) を付けてください。そうしないと、segment 数の上限を超える長い list は受け付けられません。classic の SID を詰めるのは、表のとおり run の最後に置くときだけです。

| segment | 詰め方 |
|---|---|
| NEXT-CSID の codepoint、F3216 / F4816 / F3232 の layout、AL が 0 か 128-LBL-LNL-FL | uSID として詰める。block と node 長が同じものが続けば同じ container に入れる。End.LBS か End.XLBS があればそこまで |
| behavior が 0 (未指定)、F3216 / F4816 / F3232 の layout、AL が 0 | 同上 |
| uSID に分けられない NEXT-C-SID の segment (node か function が 0、詰め済みの container のように function より後ろに bit がある) | そのまま |
| NEXT の run に続く同じ block の classic SID で、構造が分かり、node、function、argument が空きに収まるもの | 3 つとも残りの領域に写す (RFC 9800 §6.2 S10–S15)。直前の shift で argument まで元の SID に戻る。次の segment は新しい entry から始める。 |
| REPLACE-CSID の codepoint | 先頭の SID は 128 bit のまま、続く block と C-SID 長が同じものは位置 K-1 から順に packed container へ。End.LBS か End.XLBS があればそこまで。endpoint が使えない structure (block が byte 境界にない、LNL+FL が 16 でも 32 でもない、LBL+LNL+FL が 120 を超える、index の bit が立っている) なら list を受け付けない |
| REPLACE の run の直後にある segment で、behavior が argument を読まないもの (End、End.X、End.T とその PSP / USP / USD flavor、End.B6.Encaps(.Red)、End.DX6 / DX4 / DT6 / DT4 / DT46 / DX2 / DX2V / DT2U)、先頭の SID と block も structure も同じ、structure が圧縮に使える (Sec.6.1。両方とも AL = 128-LBL-LNL-FL)、argument が 0。ただし run が End.LBS か End.XLBS で終わったときは除く | run の最後の C-SID (Sec.4.2) |
| それ以外 (metadata なし、classic の behavior、ほかの layout) | そのまま |

更新後は、node 長が異なる SID や argument が 0 でない SID も NEXT の container に入ることがあります。
広告された構造の外の bit はすべて 0 で、直前の endpoint が shift するように block より後ろの bit は少なくとも 1 つが 1 である必要があります。
End.LBS と End.XLBS で container を閉じます。
従来どおり、表の REPLACE の末尾の行に挙げた behavior で、node 長が一致し、node が 0 でなく、byte 境界で終わる node と function が収まる場合は、全 bit が 0 の argument を省略できます。
SRH の index 0 にある最後の container が複数の segment を表す場合、その container の直前の endpoint に PSP が付いていれば、そこで container を読み込むときに SRH を外します ([RFC 9800 §6.3 の規則 2](https://www.rfc-editor.org/rfc/rfc9800.html#section-6.3))。
残りの NEXT の shift は SRH がなくても進みます。

VPN 経路の service SID が 1 つなら、headend はパケットごとに SR Policy の最後の container に入るかを調べます。
たとえば F3216 で、uN を 2 つ詰めた `fd00:1:1:2::` に service SID `fd00:1:3:4::` を続けると、宛先は `fd00:1:1:2:3:4::` になります。
これで全体が 1 個の container に収まるので、H.Encaps.Red は SRH を付けません。
H.Encaps は SRH を付けます。
複数の container にまたがる場合は、service SID を含む最後の NEXT container にも上の PSP の規則が適用されます。

畳み込むには、block の長さと値、C-SID 長が一致し、コピーした container の空き領域がすべて 0 である必要があります。
NEXT では、広告された node、function、argument が整数個の slot に収まり、その後の bit がすべて 0 なら、これらをまとめて末尾に写します。
REPLACE では、列の先頭の完全な SID で block を照合し、次の空き slot に node と function を入れます。
末尾が `::` なら位置 K-1 に入ります。
対象は index を受け取れる End.DT4、End.DT6、End.DT46 で、AL が残り全体を占め、argument の値が 0 のものです。
条件を満たさないときは従来どおり service SID を 128 bit のまま続けます。

REPLACE の列が 1+mK 個の SID からなるとき、最後の SID は index 0 に来ます。
その後に 128 bit の SID を続けるには、末尾から 2 番目の SID で列を始め直し、最後の C-SID を新しい container の K-1 に入れる方法があります。
K=4 で A から E までの 5 個なら、転送順に A、[0,0,C,B]、D、[0,0,0,E] となります。
endpoint は 0 の slot を読むと次の entry を丸ごと宛先アドレスに写します ([RFC 9800 §4.2.1 の R06–R10](https://www.rfc-editor.org/rfc/rfc9800.html#section-4.2.1))。
そのため D は 128 bit で置きます。

列を始め直すと、従来より entry が 1 つ多く必要です。
Vinbero は同じ list 内で NEXT の末尾に新たに SID を詰めて 1 entry 空き、元の先頭の SID と再開位置の SID の argument がどちらも 0 のときにこの方法を使います。
条件を満たさない場合や REPLACE の SID が 1 つだけの場合は、従来どおり全 bit が 0 の終端 (`::`) を送ります。
古い headend から届いた終端も引き続き受け付けます。
これを「次の 128 bit のアドレスを読み込む」と解釈するのは Vinbero 独自の拡張です。
他の実装を通る場合は、表の条件を満たす通常の SID を末尾に置くか、終端が要らない長さにしてください。

REPLACE の run の最後の C-SID として詰めた SID には、argument の下位 bit に container の index が入って届きます (0 になるのは位置 0 に入ったときだけです)。そのためその SID の node は、RFC 9800 Sec.5.3 が勧めるとおり locator と function の長さ (prefix 長 LBL+LNL+FL) で SID を設置しておく必要があり、/128 の entry に一致するのは位置 0 のときだけです。AL = 128-LBL-LNL-FL の metadata は SID が argument を取ることを表すので、この形で設置した SID にだけ付けてください。Vinbero は `--locator-ref` や /128 の `--trigger-prefix` で作った classic の SID を /128 で設置し、classic の service SID を AL 0 で advertise します。metadata の AL が 0 の segment は REPLACE の run の最後の C-SID として詰めないので、こうした SID は 128 bit の entry のまま、これまでどおり届きます。

## BGP 統合

L3VPN の advertise 側は、RFC 9252 の SID Structure Sub-Sub-TLV を VPNv4 / VPNv6 経路に付けます。構造は SID を払い出した locator から取るので、F3216 の uSID locator の経路は 32/16/16/0 を運びます。auto-advertise (`pkg/bgp/export`) は binding の default locator から、operator-explicit の `BgpAdvertiseVpn` は SID を含む locator の検索から構造を得ます。構造を持たない経路は従来どおり Sub-Sub-TLV なしで出るため、wire 互換は保たれます。

`replace_csid` locator では、auto-advertise は End.DT4、End.DT6、End.DT46、End.DT2U、End.DT2M を function の末尾までの prefix で登録します。locator の設定で `argument_len` を 0 にしても、SID Structure には残りの bit 数を argument 長として載せます。例えば 48/16/16 なら /80 で登録し、48/16/16/48 で広告します。下位 bit に 0 以外の container index が入っていても同じ entry に一致します。範囲内に運用者や plugin が登録した長い prefix があれば、最長一致でそちらを使います。新しい entry が container index のいずれかに一致すると、SID を圧縮する peer からその index で新しい entry に届くため、`vinberod` は登録時に service SID とその VRF または bridge domain を示す警告を 1 回出します。新規割り当てではほかの所有者の SID を含む function を飛ばします。

End.DT2M の argument には RFC 9800 [§4.2.7](https://www.rfc-editor.org/rfc/rfc9800.html#section-4.2.7) が別の用途を定めています。Vinbero は split horizon に Local Bias を使います。argument 長を広告しても Arg.FE2 による filtering は行いません。

受信側は peer の SID Structure を decode して経路に載せ、applier は uSID 形状の経路を H.Encaps.Red として設置します (`buildHeadendEntryFrom` の `reduced`)。経路が uSID 形状かどうかは `SIDStructure.Classification` が `SIDClassNextCSID` を返すかで決まり、その条件は、endpoint behavior が REPLACE-C-SID の codepoint でない、Argument なし、function 長が 0 か node 長と同じ、block と node の長さが 32/16、48/16、32/32 のどれか、の 4 つです。ECMP member の fingerprint にもこのフラグが入るので、flavor が変わると group が reconcile されます。

transposition は判定から除外しません。FRR は `format usid-f3216` でも function uSID を VPN label に転置して送るため、転置の有無を uSID の印にはできません。decoder が label を畳み戻してから applier が走るので、設置される SID は常にフルの micro-SID です。この緩和により classic の 32/16/16/0 転置経路 (FRR の classic locator も同形) も H.Encaps.Red になりますが、RFC 8986 は単一 segment の SRH 省略を SID の由来によらず許しており、FRR の End.DT4 が SRH なしの encap を decap することは interop lab で確認済みです。

第三者実装との interop は `examples/interop-clab/scenarios/usid-l3vpn-2site/` で検証します。FRR 10.2.1 の usid-f3216 locator と Vinbero の uSID locator を iBGP で対向させ、label fold、H.Encaps.Red の設置、双方向 ping、Vinbero → FRR 方向の wire に SRH が無いことを tcpdump で確認します。

[usid-te-3node](../../../examples/interop-clab/scenarios/usid-te-3node/README.ja.md) では SR Policy の中継点に Linux の uN を置きます。
service SID を畳み込んだ場合と SRH に載せた場合について、uN の両側で IPv6 の宛先とパケット長を確かめます。

## C-SID のパケット数

`settings.enable_stats: true` にして `vinbero stats show` を実行します。tail call をまたいでも、各カウンタが同じパケットを数えるのは 1 回までです。その後に転送が失敗しても、それまでの処理は数えます。

shift 回数の目安には `vinbero stats slot show` の uN、uT、uA、REPLACE の実行回数を使えますが、1 回の実行で shift しないことも、複数回 shift することもあります。

| カウンタ | 数える条件 |
|---|---|
| `CSID_END` | NEXT の argument が 0 になり、元の behavior に処理を渡した。SRH が無いときの上位層の処理も含む。REPLACE の index が 0 でも次の container に進めるので、こちらは数えない。 |
| `CSID_FOLD` | L3 headend が SR Policy の転送列の最後の container に service SID を畳み込んだ。 |
| `CSID_FOLD_FALLBACK` | 最初の検査には通ったが、policy の版を確認できなかったか、コピーした container が検査に通らず、service SID を独立した segment として末尾に足した。 |
| `HOP_LIMIT_PASS` | NEXT の shift または REPLACE の更新後、hop limit 切れのパケットを XDP が Linux に渡した。 |

policy が無い場合や、block の不一致や空き不足が最初の検査で分かった場合は、畳み込みのカウンタはどちらも増えません。バイト数には各処理を最初に行った時点のフレーム長を使います。畳み込みの 2 項目では encap 前の長さです。

## 運用上の制約

- trigger prefix は uSID 専用にしてください。uN の /48 と uA の /64 は wildcard なので、その prefix に入るアドレスは SID 自身を除いてすべて container とみなされ、upper-layer protocol に関係なく shift されて転送されます。classic SRv6 でよくある、locator の中にノードの loopback も採番する構成にすると、そのアドレス宛の BGP や SSH が data path 側で書き換えられて到達しなくなります
- uN / uA / uT の SID 自身はノードのローカルアドレスとして設定してください
- uA の nexthop は、入口の interface から経路で引ける必要があります。経路が無い、ノード自身のアドレスである、などの nexthop へのパケットは drop します。neighbour は事前に解決しておく必要はありません
- flavor は単一値のみです。PSP と USP の組み合わせのような複数 flavor の同時指定は、既存の classic 実装と同じく未対応です
- IPv6 拡張ヘッダを挟んだ NEXT-C-SID 処理は未対応です。dispatcher は IPv6 ヘッダの直後にある SRH しか認識しないので、Hop-by-Hop や Destination Options を挟んだパケットは SRH 無しの経路に入ります。uN / uA / uT はそれを container として shift して転送し、Hop-by-Hop の option は処理しません。RFC 9800 は SRH と Hop-by-Hop と Destination Options をたどった後にも NEXT-C-SID を実行するよう求めているので、ここは仕様との差です
- shift 経路は SRH を検証しないので、壊れた routing header を持つパケットもそのまま中継します。RFC 9800 の疑似コードは Argument が非ゼロのとき SRH を見ないため、この点は仕様どおりです。変更前は kernel が受け取って落としていました
- upper-layer checksum について、RFC 9800 Sec.6.5 は最終宛先を pseudo-header の DA として計算するよう定めています。これに従わず途中の container のアドレスで計算した送信元のパケットは、最終到達点で不一致になります。TCP と UDP に限らず ICMPv6 も同じです。実運用の uSID は H.Encaps 経由の encap トラフィックなので問題になりません

## 検証

データプレーンの単体テストは `pkg/bpf/xdp_b6_csid_test.go` (uB6), `pkg/bpf/xdp_usid_test.go` (NEXT-C-SID)、`pkg/bpf/xdp_replace_test.go` (REPLACE-C-SID)、`pkg/bpf/xdp_lbs_test.go` (End.LBS / End.XLBS) です。`BPF_PROG_TEST_RUN` の素の環境では FIB lookup が転送先を返さないため、戻り値だけでは正しい shift と guard による drop を区別できず、出力パケットの DA と hop limit を直接 assert しています。adjacency 転送の decap を実際に観測するテストだけは、veth pair と permanent neighbour entry を作って lookup を成功させ、redirect と宛先 MAC まで assert します。adjacency の neighbour が未解決のときの tc への受け渡しは、`pkg/bpf/adjacency_handoff_test.go` が metadata を、`pkg/bpf/adjacency_handoff_kernel_test.go` が veth と netns で流したパケットの到着を確かめます。

E2E の netns example は 7 本です。end-un / end-ua / end-udt4 は Linux kernel の seg6local を oracle にした 2 phase、end-ut と end-un-usd と end-replace と end-lbs は kernel に対応する native 実装がないため Vinbero 側で完結する検証です (uT: next-csid flavor は End / End.X のみ。USD: seg6local End は `flavors usd` を拒否します。REPLACE-CSID: seg6local に実装がありません)。

| example | 対象 | Linux 側の設定 | kernel 要件 |
|---|---|---|---|
| `examples/end-un/` | uN | `action End flavors next-csid lblen 32 nflen 16` | 6.1 以上 |
| `examples/end-ua/` | uA | `action End.X flavors next-csid lblen 32 nflen 32` | 6.6 以上 |
| `examples/end-udt4/` | terminal uDT4 | `action End.DT4 vrftable 100` (/128) + next-csid uN | 6.1 以上 |
| `examples/end-ut/` | uT | oracle なし (main table blackhole で VRF lookup を証明) | VRF 対応 |
| `examples/end-un-usd/` | uN + USD | oracle なし (到達自体が decap の証明) | - |
| `examples/end-replace/` | End(REP) | oracle なし (2 台の Vinbero を 4 hop 往復する walk) | - |
| `examples/end-lbs/` | End.LBS | oracle なし (block A を blackhole して swap を構造証明) | - |

Linux の seg6local で 1 回の実行が消費する幅は `nflen` です。`lblen` は shift せずに残す locator block の長さで、SID の prefix 長は `lblen + nflen` になります。uA は node と function を同時に消費するので、prefix が /64 になる `nflen 32` が正しく、`nflen 16` は function CSID を DA に残す uN の形になります。

end-ua の router2 は terminal SID への経路を持たないので、uA が設定した nexthop を使わずに shift 後の DA を FIB で引いた場合は転送できません。phase 2 の疎通自体が adjacency 転送の確認になります。end-un の phase 2 は neighbour table を flush してから traffic を流すので、NO_NEIGH を drop する実装に戻ると失敗します。

## 未対応

- EVPN の uSID service SID は扱えます (`pkg/bgp/export/evpn.go` が SID Structure を付け、`pkg/bgp/apply/evpn.go` が NEXT-C-SID 形状の経路を H.Encaps.L2.Red で設置します)。ただし `pkg/bgp/gobgp/decode.go` の `remoteSrcOf` は、相手 PE の encap source が SID の locator base (SID Structure の locator 長、無ければ /48) と同じだと仮定しています
- End.BM は SR-MPLS の binding SID で、Vinbero に MPLS data plane 自体が無いため対象外です (classic の End.BM も未実装)
- NEXT-C-SID は F3216、F4816、F3232 以外の SID 構造に対応していません。shift の offset は構造ごとのコンパイル時定数なので、ほかの構造を足すには `pkg/locator/csid_format.go` の一覧だけでなく `src/endpoint/srv6_endpoint_usid.h` の定数も増やす必要があります (REPLACE-C-SID は block 可変・C-SID 32/16 に対応済みです)
- 上記の Vinbero 独自の終端が必要な REPLACE の列では、境界の endpoint に Vinbero が必要です。
- flavor は単一値のみで、PSP+USP のような組合せは classic と同じく未対応です
- USP は End.X 系も classic 実装も、SRH を pop した後のパケットを kernel に渡し、次のヘッダの処理を任せます (RFC 8986 Sec.4.16.2 S03.4)。DA はまだこのノードの SID なので、XDP では FIB を引きません。kernel が次のヘッダを処理するのは、SID がノードのアドレスとして登録されているときです。登録されていなければ、kernel は経路に従って転送するか drop します
- SRH なし終端の USD は nexthdr が直接 IPIP / IPv6 の場合だけ decap します。Hop-by-Hop や Destination Options を挟むパケットは既存 dispatcher 全体の方針どおり extension header 非対応で、kernel への local delivery に fall through します (DA は自ノードの SID なので情報漏洩にはなりません)
