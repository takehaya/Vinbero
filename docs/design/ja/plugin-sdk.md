# Vinbero Plugin SDK

Vinberoのtail callベースのプラガブルアーキテクチャを利用して、カスタムXDPプログラムを plugin として登録する方法を説明します。

plugin 作者向けの公開APIは `sdk/c/include/vinbero/` に集約されています。新規 plugin は `#include <vinbero/plugin.h>` だけで書き始められます。

## アーキテクチャと PROG_ARRAY slot

Vinbero は XDP メインから各処理ステージの PROG_ARRAY へ `bpf_tail_call` でディスパッチします。plugin は plugin 用の範囲の空き slot に登録します。それより下の index は組み込みの behavior (enum の値と同じ index) とその予約で、登録できません。

| PROG_ARRAY | `--type` | ディスパッチ元 | 組み込みと予約 | plugin |
|---|---|---|---|---|
| `sid_endpoint_progs` | `endpoint`   | localsid + nosrh | 0-31 | **32-63** |
| `headend_v4_progs`   | `headend_v4` | headend IPv4     | 0-15 | **16-31** |
| `headend_v6_progs`   | `headend_v6` | headend IPv6     | 0-15 | **16-31** |
| `headend_l2_progs`   | `headend_l2` | headend L2       | 0-15 | **16-31** |

L2 headend の dispatcher が扱うのは、mode が H.Encaps.L2 か H.Encaps.L2.Red の circuit のフレームだけです (`src/headend/srv6_headend.h` の `headend_should_encaps_l2_any`)。tail call の index には encap 先に選んだ entry の mode を使います (`src/dispatch/l2_headend.c`)。このため dispatcher が `headend_l2` の slot に登録した plugin を呼ぶのは、mode にその slot の番号を指定した BD peer を経由するときだけで、宛先 MAC の FDB entry がその peer を指す unicast のフレームで呼ばれます。headend の plugin が tail call で渡すこともできます (「戻りの契約」を参照)。

## SDK ヘッダ

| ヘッダ | 内容 |
|---|---|
| `<vinbero/plugin.h>` | 主エントリ。`VINBERO_PLUGIN(name)`、`tailcall_ctx_read()`、`tailcall_epilogue()` |
| `<vinbero/maps.h>`   | 共有eBPF map 宣言 (`sid_function_map`, `fdb_map`, `stats_map`, ...) |
| `<vinbero/types.h>`  | `sid_function_entry`、`headend_entry`、`sid_aux_entry`、`headend_v4_key` / `headend_v6_key` の公開型 |
| `<vinbero/csid.h>` | NEXT の function SID の argument が 0 かどうかの判定と shift |
| `<vinbero/helpers.h>` | verifier対策マクロ (`TAILCALL_BOUND_L3OFF`, `CALL_WITH_CONST_L3`, `TAILCALL_PARSE_SRH`, `TAILCALL_AUX_LOOKUP`) |

`<vinbero/plugin.h>` は他の必要ヘッダを間接 include するので、普通は `<vinbero/plugin.h>` と `<vinbero/maps.h>` だけで十分です。

## plugin を書く

### 最小サンプル: パケットカウンタ

`VINBERO_PLUGIN(name)` マクロが `SEC("xdp")` ラッパーを生成します。本体は `return XDP_PASS;` のように普通の int を返せば、ラッパーが `tailcall_epilogue` を経由して最終 return します。

```c
#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include <vinbero/plugin.h>
#include <vinbero/maps.h>

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} packet_counter_map SEC(".maps");

VINBERO_PLUGIN(packet_counter)
{
    if (tctx->l3_offset > 22)
        return XDP_DROP;

    __u32 key = 0;
    __u64 *counter = bpf_map_lookup_elem(&packet_counter_map, &key);
    if (counter)
        __sync_fetch_and_add(counter, 1);

    // Hand the packet to the built-in End.
    bpf_tail_call(ctx, &sid_endpoint_progs, SRV6_LOCAL_ACTION_END);
    return XDP_DROP;
}

char _license[] SEC("license") = "GPL";
```

この counter は、数えたパケットに `XDP_PASS` を返しません。`XDP_PASS` を返すと、パケットは SID を宛先にしたままカーネルへ渡り、その SID を持たないカーネルは処理しません。代わりに built-in の End に tail call し、End が segment list を進めて転送するので、SID はパケットを数える End として働きます。その後の `return XDP_DROP;` は、End の slot が空のときだけ実行されます。`sdk/examples/plugin-counter/` は、この plugin に aux で増分を設定できるようにしたものです。

`tctx` はディスパッチャが渡すコンテキスト、`ctx` は `struct xdp_md *`。どちらも本体引数として受け取れます。

### コンテキスト (`struct tailcall_ctx`)

```c
struct tailcall_ctx {
    __u16 l3_offset;        // Ethからの距離 (14=タグなし, 18=VLAN, 22=QinQ)。DISPATCH_HEADEND_L2 では 0
    __u8  dispatch_type;    // DISPATCH_LOCALSID / DISPATCH_NOSRH / DISPATCH_HEADEND_V4/V6 / DISPATCH_HEADEND_L2 など
    __u8  inner_proto;      // DISPATCH_NOSRH時: nexthdr (IPIP/IPV6/ETHERNET)
    __u8  slot;             // tail call 先の slot (tailcall_epilogue が統計に使う)
    __u8  _pad;
    __u16 svc_vlan_id;      // DISPATCH_SERVICE_RETURN 時のみ
    __u32 vrf_id;           // 入口の VRF
    __u32 flow_hash;        // 内側の 5-tuple の hash (headend の dispatch 時)
    union {                 // 先頭から 16 byte の位置
        struct sid_function_entry sid_entry;  // Endpoint時
        struct headend_entry headend;         // Headend時
    };
};
```

定義は `src/core/xdp_tailcall.h` にあります。union は先頭から 16 byte の位置にあり、どちらの型として書かれたかは `dispatch_type` で分かります。

主な用途:

- `l3_offset`: verifier 対策にバウンドする。`VINBERO_PLUGIN` の本体では `if (l3_off > 22) return XDP_DROP;` と書く。素の `SEC("xdp")` の entry では `TAILCALL_BOUND_L3OFF(tctx, l3_off)` がこれを行い、自分で `tailcall_epilogue` を通して return する。`VINBERO_PLUGIN` の本体で使うと、ラッパーの epilogue がその drop した packet をもう一度数える
- `sid_entry.aux_index != 0` なら `aux_index` で `sid_aux_map` を再 lookup (0 は "aux なし" sentinel)
- Headend 系なら `headend` に segments/flavor 等が入る

### NEXT-C-SID の宛先を shift する

[NEXT を宣言した local SID](cplane-plugin.md) では、IPv6 ヘッダ全体がパケット内に収まることを確認し、宛先の 16 byte を `<vinbero/csid.h>` の helper に渡します。
パケットへの書き込みを entry 関数の外に置くため、helper は `__noinline` 関数の中で呼びます。
F3216 ではまず `vinbero_csid_f3216_arg_is_zero(da)` で argument を調べます。
0 なら終端の処理を行います。
0 以外なら `vinbero_csid_f3216_shift(da)` で node と function を取り除き、後続の C-SID を block の直後に詰め、空いた末尾を 0 で埋めます。
F4816 と F3232 では両方の関数名の `f3216` をそれぞれ `f4816`、`f3232` に替えます。

shift 後に `XDP_PASS` を返すと、Linux が新しい宛先で FIB を引き、転送時に Hop Limit を減らします。
IPv6 転送を有効にし、次の node への経路を設定してください。
helper は plugin に組み込まれ、次の SID が自ノード宛てでも再 dispatch しません。
SRH がない場合、dispatcher が plugin slot に渡すのは tunnel の payload（IPv4、IPv6、Ethernet）を持つパケットに限られます。

### 戻りの契約

plugin は以下のいずれかで終わる必要があります:

1. **リーフ**: `tailcall_epilogue(ctx, action)` を経由して return
2. **ディスパッチャへの戻し**: 登録した slot と同じ種類の PROG_ARRAY へ `bpf_tail_call`。`endpoint` の slot からは `sid_endpoint_progs`、`headend_v4` / `headend_v6` / `headend_l2` の slot からは `headend_v4_progs` / `headend_v6_progs` / `headend_l2_progs` (`service_return_progs` へはどの slot からも不可)

```c
/* OK — リーフ */
return tailcall_epilogue(ctx, XDP_PASS);

/* OK — 別 slot に委譲してフォールバック */
bpf_tail_call(ctx, &sid_endpoint_progs, next_action);
return tailcall_epilogue(ctx, XDP_DROP);

/* NG — 統計が記録されない (検査では見つからないことがある) */
return XDP_DROP;

/* NG — 自作 PROG_ARRAY へは脱出できない */
bpf_tail_call(ctx, &my_private_progs, 0);
```

組み込みの endpoint (`sid_endpoint_progs` の組み込み slot) は、`tailcall_ctx.vrf_id` が 0 でなければ処理せずに drop します。local SID は global VRF の入口にだけ使えるためです。

`endpoint` の plugin が `sid_endpoint_progs` の組み込み slot にパケットを渡すとき、組み込み側は `tctx->sid_entry` (`action` は plugin 範囲の `32..63`) に対して動き、plugin の SID の `sid_aux_entry` は読みません。

- 固有の aux を要する組み込み behavior は aux が `NULL` になります。次の behavior はパケットを drop します: `End.X`、`End.DX2`、`End.DX2V`、`End.DT2`、`End.DT2M`、`End.M.GTP4.E`、`End.M.GTP6.E`、`End.AS`、`End.AD`、`End.AM`、`uN`、`uA`、`uT`、`REPLACE-CSID`、`End.LBS` / `End.XLBS`。`End.B6` と `End.B6.Encaps` は SRH があるときだけパケットを drop し、SRH が無ければ kernel に渡します。ただし kernel が転送する tunnel の payload は `DECAP_PROTO_DROP` として drop します。`End.M.GTP6.D` は SRH があれば `args_offset` 0 で動き、SRH が無ければ `End.B6` と同じ扱いになります。
- 組み込みの L3 decapsulation (`End.DT4`、`End.DT6`、`End.DT46`、`End.DX4`、`End.DX6`、SRH の有無を問わない) は、decapsulation 先の VRF を `plugin_endt_vrf_map[sid_entry.aux_index]` だけから読みます。この grant を書くのは `decap_vrf` 付きで local SID を確保した control plane plugin だけで、grant が無ければ `vinbero sid create` で作った plugin の SID も含めて入口の table にフォールバックせず drop します。
- SRH が正しく `Segments Left > 0` のとき、組み込みの `End`、`End.AN`、`End.T` は Hop Limit が 1 以下ならパケットを drop し、2 以上なら segment list を進めます。`USD` flavor の plugin SID で segment list の終端に達したときは、SRH 無し (reduced encap) では IPv4 / IPv6 の payload に `plugin_endt_vrf_map` の VRF grant が必要で、無ければ drop します。Ethernet の payload は変えずに kernel へ渡します。ただし kernel が転送するときは `DECAP_PROTO_DROP` として drop します。SRH あり (`Segments Left == 0`) では VRF grant 無しに入口 interface の table で IPv4 / IPv6 の payload を decapsulate します。`USD` flavor と grant を同時に設定する API はありません。`vinbero sid create` は flavor だけを、control plane plugin の `LocalSID` は grant だけを設定できます。

種類をまたぐ tail call を拒否するのは、`struct tailcall_ctx` の union を endpoint と headend の program が別の型として読むためです。endpoint の plugin から H.Encaps に渡すと、SID の flavor が segment 数として読まれ、segment は同じ CPU が直前に処理した別のパケットのものになります。組み込みの program の側でも `dispatch_type` を確かめ、種類の合わない context なら drop します。headend の 3 つの PROG_ARRAY の間では tail call できますが、渡す先の program が読む形のパケットであることは plugin が確かめてください。たとえば `headend_l2` の slot では `l3_offset` が 0 なので、VLAN タグの付いたフレームを `headend_v4_progs` の H.Encaps に渡すと、IPv4 ヘッダを誤った位置から読みます。

`VINBERO_PLUGIN` を使う場合は `return XDP_DROP;` のように素の return で OK — ラッパーが必ず `tailcall_epilogue` を通します。`TAILCALL_PARSE_SRH` など直書きしたい高度なケースでは `SEC("xdp") int name(...)` を自分で書き、手動で `tailcall_epilogue` を呼んでください。

サーバーは登録時に静的検証を行い、上記契約を満たさない ELF と、上の PROG_ARRAY 以外を指し得る `bpf_tail_call` は拒否します。条件によって呼び出し先の map が変わる場合は、どの経路の map も許可されたものでなければなりません。service の復路の `service_return_progs` には tail call できません。ELF が宣言していない map を使う命令 (map の fd 番号を直接書いたものなど) と、間接ジャンプのように制御フローを追えない命令を含む ELF も拒否します。

次の helper を呼ぶ ELF も拒否します。パケットの送り先は、`tailcall_epilogue` か vinbero の PROG_ARRAY を通じてだけ決められます。

- `bpf_redirect`、`bpf_redirect_map`、`bpf_redirect_neigh`、`bpf_redirect_peer`、`bpf_xdp_output`
- `bpf_xdp_adjust_meta`。同じ port の tc ingress の program は、XDP の metadata に書かれた出口の device と next hop へパケットを送ります ([forwarding_model.md](forwarding_model.md#decap-後の転送))。plugin が metadata を書けると、grant の無い VRF の interface にも送れてしまいます。plugin から tc の program へ値を渡す用途にも使えません

静的検証はほかの helper を拒否しません。`bpf_probe_read_kernel`、`bpf_probe_read_kernel_str`、`bpf_probe_read_user`、`bpf_probe_read_user_str` も静的検証では拒否しません。これらが書き込む先の引数も、ほかの書き込みと同じく read-only の検査を受けます。

プログラムは `SEC("xdp")` でなければなりません。型を示さない section 名 (`SEC("plugin")` など) の program は、XDP として検査し load します。cilium/ebpf は section 名を前方一致で型に結び付けるので、`SEC("tc_acl")` や `SEC("socket_filter")` のように別の型の名前で始まる section はその型になり、拒否します。`SEC("tc")` などのほかの型と、`SEC("xdp/devmap")`、`SEC("xdp/cpumap")`、`SEC("xdp.frags")` は拒否します。ELF が宣言する map の型も、XDP の program が使えるもの (`HASH`、`ARRAY`、`LPM_TRIE`、`RINGBUF` などと、それらの per-CPU 版や LRU 版、map-in-map) と、作られるだけで XDP の program からは使えない `STACK_TRACE` に限ります。`STRUCT_OPS`、`SK_STORAGE`、`CGROUP_ARRAY` などは、使っていなくても拒否します。map-in-map の内側の map も同じです。

確実に統計を数えるには `VINBERO_PLUGIN` を使ってください。`tailcall_epilogue` を通らない return の静的検査は、entry 関数の各 exit 命令の手前 64 命令以内に `tailcall_epilogue` か `bpf_tail_call` の呼び出しがあるかだけを命令の並び順で見ます。

- 数えずに通る例: 別の経路の呼び出しから 64 命令以内にある素の return や、`bpf_tail_call` が失敗した後の素の return は検査を通り、その経路のパケットは action と slot のカウンタに入りません (`RX_PACKETS` には入ります)。
- epilogue を通るのに拒否される例: `tailcall_epilogue` を呼ぶ `__noinline` の関数で return する entry (`return finish(ctx, action);`) は、entry 関数の中の呼び出ししか見ないため、64 命令以内に別経路の呼び出しが無ければ拒否されます。`finish` を `__always_inline` にするか、`finish` では epilogue を呼ばずに action だけ返して entry で `return tailcall_epilogue(ctx, finish(ctx, action));` と書いてください。両方で epilogue を呼ぶと 1 パケットを 2 回数えます。

CLI で事前チェック可能:

```bash
vinbero plugin validate --prog plugin.o --program my_plugin --type endpoint
# --type は登録先の slot の種類。省略すると tail call の種類は、endpoint と headend が混ざっていないことだけを確かめる
# exit 0 = OK, 1 = 契約違反, 2 = ファイル/パースエラー、または --type の値が不正
```

サーバーと `plugin validate` は、ELF を parser に渡す前に大きさを調べます (`pkg/bpf/plugin_elf.go::LoadPluginCollectionSpec`)。parser は section header や BTF が宣言する大きさのとおりにメモリを確保するので、数 KB の ELF でも daemon を out of memory で終了させられるためです。次の上限を超える ELF は拒否します。

| 対象 | 上限 |
|---|---|
| ELF ファイル | 4 MiB |
| 全 section の宣言サイズの合計 (`.bss` を含む)、`.kconfig` の変数の合計 | 16 MiB |
| `.BTF` | 512 KiB |
| `.maps` | 1 MiB |
| section の数 | 512 |
| `.BTF` で、名前で引かれる名前 (section の名前、`.kconfig`、`.ksyms`、`.maps`、`<program>_aux`) を持つ型の数 (CO-RE の flavour を表す最後の `___` 以降は除いて比べる) | 512 |
| `.kconfig` の変数の数 | 1024 |
| `.kconfig` の変数の名前 (1 個あたり、kernel の symbol 名と同じ) | 512 byte |
| parser が参照のたびに複製するものの合計 (展開後の大きさ) | 128 MiB |
| parser が名前で引く symbol と `.kconfig` の変数名の合計 ((relocation と命令の数) × 最も長い symbol 名、relocation の数 × `.kconfig` の変数名の合計) | 4 GiB |

展開後の大きさの上限は、parser が参照ごとに複製するものを見積もります。section 名、symbol 名、型名、`.BTF.ext` の section 名、CO-RE の access 文字列、各 program のコード、各グローバル変数の型です。section 名と symbol 名は最も長いものを、型名、`.BTF.ext` の section 名、CO-RE の access 文字列は参照先の長さを、コードは実行可能な section の大きさを、型は `.BTF` を型・member・引数の数から decode した大きさを数えます。型・member・引数が多い `.BTF` ほど、置けるグローバル変数は減り、18 KB の `.BTF` では 1 個あたり約 60 KB に相当します。文字列 table だけが長くなった `.BTF` でも、1 個あたりのこの量は変わりません。変数にならない `static` や hidden の変数は数えません。名前検索の見積もりは、`SHT_REL` の 16 byte を再配置 1 件、実行可能な section の 8 byte を 1 命令と数えます。見積もりの係数は `pkg/bpf/plugin_elf.go` のコメントにあります。同じ名前の型を 512 個までに限るのは、parser・validator・server が名前で引く型だけです (Linux 7.0 の kernel 全体の BTF でも最大 272 個)。clang が関数 `f` の中の `bpf_printk` の書式文字列に付ける `f.____fmt.N` (`f._`) のように、名前で引かれない型は制限対象外です。

次の ELF も拒否します。

- map の定義が `.maps` に収まらない、または実際より多い line info を宣言している。
- `.values` を持つ map があるのに、`.maps` の alignment が 0 である (parser は `.values` の長さをこの値で割ります)。
- データの section (`.data`、`.rodata`、`.bss` など) にある symbol が、global か local かを問わず section の外を指している。
- debug 情報以外の section を圧縮している。
- `.BTF`、`.BTF.ext`、`.maps` のどれかが 2 つ以上ある。
- 64 bit の ELF でない。

付属のサンプルは ELF が 100 KB 未満、`.BTF` が 18 KB 未満、複製の合計が 2 MiB 未満です。上限の範囲で最も重くなるように作った ELF は、深い型の連鎖でも 16 MiB の relocation でも、それぞれ parse に約 250 MB のメモリを使い、さらに最大 128 MiB の複製が加わります。これらをすべて組み合わせた ELF は測定していません。サーバーは登録を 1 件ずつ処理します。

#### 静的解析の上限

ELF の parse が通った後、制御フローと pointer の dataflow 解析 (`pkg/bpf/plugin_dataflow.go`) は、kernel または解析器の上限を超える program を拒否します。

| 対象 | 上限 | 拒否時のメッセージ |
|---|---|---|
| program が参照する map の数 | 64 | `it uses more than 64 maps, which the kernel does not load` |
| program の命令数 | 1,000,000 | `it has more than 1000000 instructions, which the kernel does not load` |
| program の関数数 (entry と subprogram の合計) | 256 | `it has more than 256 functions, which the kernel does not load` |
| basic block の数 | 65,536 | `its control flow is too complex to analyse (more than 65536 basic blocks)` |
| dataflow 解析の step 数 (BTF の `kptr` 走査と外側 frame の追跡を含む) | 8,000,000 | `its control flow is too complex to analyse (more than 8000000 steps)` |

### 利用可能な共有 map

`sr_policy_map` の key は従来どおり 32 bit の policy ID で、value は 164 byte です。
旧版の header でビルドした plugin もそのまま登録でき、再起動時に復元できます。
plugin が読めるのは、入力順で最初に採用した segment list です。
weight による選択に使う `sr_policy_lists_map` は組み込みの headend 専用で、SDK の header には宣言がありません。

plugin が同名で宣言するとロード時に vinbero の実 map に差し替えられます。map は **アクセス意図** で 2 カテゴリに分かれ、`vinbero plugin list -v` に分類が表示されます:

| カテゴリ | map 例 | 用途 | plugin の扱い |
|---|---|---|---|
| **Read-Only** (28 本) | `sid_function_map`, `sid_aux_map`, `headend_v4_map`, `headend_v6_map`, `mup_uplink_v4_map`, `mup_uplink_v6_map`, `headend_l2_map`, `fdb_map`, `bd_peer_map`, `bd_peer_reverse_map`, `esi_map`, `esi_peer_map`, `bd_peer_l2_ext_map`, `headend_l2_ext_map`, `bd_local_esi_map`, `dx2v_map`, `tailcall_ctx_map`, `ingress_vrf_map`, `ingress_policy_map`, `irb_policy_map`, `bd_irb_gw_map`, `svi_to_bd_map`, `ecmp_group_map`, `ecmp_path_map`, `ecmp_live_map`, `service_ingress_map`, `plugin_endt_vrf_map`, `sr_policy_map` | ルーティング / BD / ESI / SR Policy などの制御状態 | 読み取りのみ。`fdb_map`、`headend_l2_ext_map`、`tailcall_ctx_map` 以外の 25 本は kernel が書き込みを拒否する (下記) |
| **Read-Write** (13 本) | `scratch_map`, `stats_map`, `slot_stats_endpoint`, `slot_stats_headend_v4`, `slot_stats_headend_v6`, `slot_stats_headend_l2`, `slot_stats_service_return`, `sid_endpoint_progs`, `headend_v4_progs`, `headend_v6_progs`, `headend_l2_progs`, `ad_cache_map`, `service_return_progs` | 統計 / scratch / cache / PROG_ARRAY | `scratch_map` は 1 パケットの処理中の作業領域として書き込み可。`stats_map` と `slot_stats_*` は vinbero 全体の統計で、書くのは `tailcall_epilogue` だけ (検査は通るが、直接書くと `vinbero stats show` の値が壊れる)。PROG_ARRAY は `bpf_tail_call` 専用で、`service_return_progs` へは tail call できない。plugin の状態は独自の map に置く |

`<vinbero/maps.h>` が宣言する map のうち、owner tag (`aux_owner_map` と `*_owner_map`) は差し替えません。control plane が entry の持ち主を記録する map で、plugin の中では plugin 自身の空の map になるので、読まないでください。

以前の版は `sr_policy_map` も plugin 自身の空の map にしていました。今は実際の map なので、その複製に書き込んでいた plugin は、`ro_enforce=warn` でも登録で拒否されます。起動時に登録の記録から plugin を読み込み直すときも同じです。

#### RO map への書き込みの検査

plugin を load する前に、validator は plugin が RO カテゴリの map に書けないことを確かめます (`pkg/bpf/plugin_validate.go::checkROWrites`)。`vinbero plugin validate` は同じ検査を server なしで行います。拒否するのは次のものです。

- どれか 1 つの経路で RO map を指し得る pointer を通した store (`BPF_ST`、`BPF_STX`、`BPF_ATOMIC`)
- そのような pointer を、helper が書き込む引数に渡す呼び出し (下の helper の段落を参照)
- entry の本体で、書き込み先を既知の map か stack に絞れない store。パケットに直接書き込む処理は `sdk/examples/plugin-end/` の `plugin_end_process` のように `__noinline` の関数に入れてください。
- entry の本体で、一覧にある helper の出力先を特定できない呼び出し。`bpf_xdp_load_bytes` の出力先がパケット内だと分かれば、この検査は通ります。

RO map の値を読むこと、読むだけの helper の引数 (lookup の key や `bpf_xdp_store_bytes` の入力) に渡すこと、program 自身の stack (`R10`) に書くことは拒否しません。RO map の値を変えて使うときは、先に stack か plugin 自身の map に写してください。

pointer がどこを指し得るかは、制御フローに沿って追います。`bpf_map_lookup_elem` の戻り値、register 間の移動と pointer の加減算、stack への退避、BPF-to-BPF 関数の引数と戻り値です。経路が合流する点では、両方の map を合わせます。定数は値として追うので、定数どうしを比べる分岐は成り立つ側だけをたどります。lookup の結果を 64 bit の `JEQ` か `JNE` で 0 と比べたときだけ、NULL と非 NULL の経路を分けます。同じ値として追っている stack 上の写しにもこの判定が及びます。symbol や CO-RE の再配置を持つ即値、符号拡張する `mov`、符号付き除算は定数として扱いません。

この検査は kernel の verifier より粗いところがあり、RO map に書かないコードを拒否することがあります。

- `__noinline` の関数は、すべての呼び出し元で 1 つの解析状態を共有します。各呼び出しの引数と戻り値をそこに合わせ、状態が変わると関数の block を解析し直します。
- 関数自身の stack frame で書き込み先が 1 か所に定まると、store はその位置の値を置き換えます。そこに退避した pointer の一部を書き換えると数値になります。呼び出し元の stack frame への store では、新旧両方の値を考慮します。8 byte 未満の値は単なる数値です。offset が不明な store (変数の添字や CO-RE の再配置) は、store より前も含め、stack のどの読み込みにも影響し得ます。
- helper が stack に書く範囲は、長さが定数ならその長さまで、固定の出力ならその大きさまで、`bpf_map_peek_elem` / `bpf_map_pop_elem` なら queue や stack の map の値の大きさまでです。
- context から読んだ値と、helper が stack に書いた byte は、pointer かもしれないものとして扱います。
- callback として区別するのは、program が address を取る関数のうち、命令の順で最初の 63 個だけです。それより後の関数はどれでもあり得るものとして扱うので、64 個目以降の関数を callback にして呼び出し元の stack の pointer を渡すと、自分自身を呼ぶ関数として拒否されることがあります。
- pointer 同士の差、kfunc が返した整数、kptr を含まないと判定できた map からの 8 byte の読み取りは数値として扱い、ring buffer の予約領域はその map に属します。呼び出した helper が使わない引数に残った address は、関数を呼んだことを意味しません。

`vinbero plugin validate` は、報告した RO 違反があれば必ず失敗します。server では `settings.validate.ro_enforce` で、書き込みを log に残して load を試みる `warn` (既定) と、登録を拒否する `enforce` を選びます。`warn` の後の load も kernel の verifier を通るので、program が拒否されることがあります。**integrity map** に届き得る書き込みは `warn` でも登録を拒否します。entry の本体で store の書き込み先や一覧にある helper の出力先が不明な場合も同じです。integrity map は dispatch と scope の検査が中身を信頼する read-only の共有 map (`pkg/bpf/plugin_validate.go`) です。該当するのは `fdb_map`、`bd_peer_map`、`bd_peer_reverse_map`、`esi_peer_map`、`mup_uplink_v4_map`、`mup_uplink_v6_map`、`tailcall_ctx_map`、`sid_aux_map`、`sid_function_map`、`sr_policy_map` です。4 本の plugin 用 `PROG_ARRAY` は read-only ではないので、この検査の対象外です。宣言した中身と tail call は別に検査します。

この検査が拒否する書き方と、その代わりの書き方を次の表に挙げます。pointer が別の経路や別の呼び出し元では別のメモリを指し得るときは、エラーがそのことを示します。検査はそれらを区別しません。厳密な規則は `pkg/bpf/plugin_dataflow.go` のコメントにあります。

| 拒否される書き方 | 代わりの書き方 |
|---|---|
| 条件によって自分の map か RO map を指す 1 つの pointer 変数を通して書く | 変数を分ける |
| map を引数で受け取って lookup の結果を返す `__noinline` の関数を、RO map と自分の map の両方に使い、返った pointer に書く (関数の引数と戻り値は、すべての呼び出し元のものを合わせて扱う) | 関数を `__always_inline` にするか、map ごとに分ける |
| `__noinline` の関数に、ある呼び出しでは RO map の値を、別の呼び出しでは自分のバッファを同じ引数で渡し、関数が引数を通して書く (引数どうしの関係や、引数と一緒に渡したフラグは追わない) | 関数を用途ごとに分けるか `__always_inline` にする |
| 関数に stack の構造体を渡して pointer を書かせ、clang がその構造体と、RO map の pointer を入れた別の構造体を同じ位置に置く (関数が呼び出し元の stack に書いた値は、前の値に足したものとして扱う) | pointer は戻り値で返すか、関数を `__always_inline` にする |
| stack の `__u64` の配列を変数の添字で読んだ値を、自分の map の offset に足して書く (stack に退避したどの pointer でもあり得るものとして扱う) | 添字が変数になる配列は `__u32` にするか、自分の map に置く |
| 1 つの `bpf_map_peek_elem` の呼び出しに、ある経路では Bloom filter と RO map の値を、別の経路では queue や stack の map と自分のバッファを渡す (map と値の組を経路ごとには区別しない) | 経路ごとに、その map で `bpf_map_peek_elem` を呼ぶ |
| lookup に失敗した NULL を stack に退避し、読み戻して数値として使う。lookup の結果と、NULL か別の lookup の結果が経路の合流で合わさった後に退避した場合、退避した位置まで届く長さか定数でない長さで、それより低いアドレスの stack を helper の出力先に渡した場合、退避した位置を `__noinline` の関数に渡して関数の中で比べて読み戻す場合は、0 との比較が退避した写しに及ばない | NULL の代わりに定数の 0 を使う |
| 添字が変数の stack の配列に書く program で、helper の長さを stack に退避して読み戻し、その出力のすぐ上に pointer を退避する (どこか分からない位置への store は、その前の読み取りにも届くものとして扱う) | 長さは定数のまま、または register に入れたまま渡す |
| helper を包む `__noinline` の関数を違う定数の長さで呼び、出力先より上の stack に pointer や定数を退避する (関数の引数はすべての呼び出しを合わせて扱うので、長さは定数でなくなる) | 長さごとに関数を分けるか、関数を `__always_inline` にする |
| context の field や helper が stack に書いた値を、添字が変数の stack の `__u64` の配列に書き、退避した pointer を読み戻して書く | その配列を `__u32` にするか (8 byte 未満の store は数値です)、自分の map に置く |
| 初期化していない `p` を `__noinline` の関数に `&p` で渡して pointer を入れさせ、NULL を確かめた後の `p` を、0 と比べる別の関数に渡して helper の長さを決める (書いていなかった位置の値が数値として残り、NULL の確認で消えない) | `p` を先に `NULL` で初期化する |
| `__noinline` の関数が、呼び出し元の stack にある pointer を読んで書き込み、その後で同じ位置に RO map の pointer を書く (関数が呼び出し元の stack に書く値は、関数の中のどの読み取りにも届くものとして扱う) | 新しい pointer は戻り値で返すか、関数を `__always_inline` にする |

helper の呼び出しは、書き込む引数ごとに検査します (`pkg/bpf/plugin_validate_helpers.go`)。書き込む引数に RO map の値を渡したいときは、先に stack か plugin 自身の map に写してください。`bpf_map_update_elem` などの map を書き換える helper だけでなく、`bpf_xdp_load_bytes` の出力先、`bpf_fib_lookup` の `params`、`bpf_check_mtu` の `mtu_len` のような出力引数に RO map の値の pointer を渡す呼び出しも拒否します。lookup の key や `bpf_xdp_store_bytes` の入力など、読むだけの引数には渡せます。`bpf_map_peek_elem` の値の引数は、queue や stack の map では出力先なので拒否し、Bloom filter (Bloom filter の map-in-map から引いたものを含む) では検索入力なので許可します。一覧に無い helper と kfunc は全引数に書き込むものとして扱いますが、引数を解決できない場合も、RO map を指し得るときだけ拒否します。kfunc の引数の数は ELF の `.ksyms` に 1 つだけある宣言から決め、宣言が無い場合、重複する場合、引数が 8 byte を超えるなど宣言から引数を決められない場合も全引数 register を書き込み扱いにします。`bpf_for_each_map_elem` は callback の中もたどり、RO map の key と値を読むだけの callback は通して書き込みは拒否します。

#### 共有 map の中身は宣言できない

ELF が共有 map (RO と RW の両方) に `.values` などで中身を宣言していると、`ro_enforce` の設定に関係なく登録を拒否します。PROG_ARRAY の中身は、program ではなく loader が差し替え後の実 map に書き込むので、登録した slot とは別の slot にある組み込みの program まで置き換わります。それ以外の共有 map も、中身は vinbero が管理するので宣言できません。`<vinbero/maps.h>` の宣言は中身を持たないので、そのまま使えます。

plugin 独自の map-in-map (`ARRAY_OF_MAPS` / `HASH_OF_MAPS`) の `.values` に共有 map を入れた ELF も、同じく拒否します。静的検査は内側の map への書き込みを外側の map への書き込みとみなすので、共有 map への書き込みを見落とすためです。plugin 独自の map は入れられます。plugin 独自の `PROG_ARRAY` の `.values` に `--program` 以外の program を入れた ELF も拒否します。load と検査の対象は `--program` だけだからです。

1 つの ELF に複数の program を入れて別々の slot に名前で登録できますが、load と検査の対象は `--program` の 1 本だけです。複数の program が共有する `__noinline` の関数で引数から tail call 先の `PROG_ARRAY` を選ぶときは、1 つの program の中ではどの経路でも同じ定数を引数に直接渡し、関数の中でその引数によって分岐してください。そうすれば検査は program ごとに選ばれる側だけをたどります。引数が実行時に決まる値とみなされると、検査が到達する `bpf_tail_call` のたびに、その引数が持ち得るすべての `PROG_ARRAY` を宛先とし得るものとして扱います。endpoint と headend の `PROG_ARRAY` が混ざればどの種類の slot でも拒否し、headend の 3 本の間だけなら headend の slot で通ります。次の値は実行時に決まる値として扱われます。

- 8 byte より短い stack の変数 (`volatile __u32` など) に入れた定数
- 別の `__noinline` の関数が pointer を通して呼び出し元の stack に書き、その位置の前の値と合わさった定数 (`set_kind(&slot, 1)` など)
- その関数がいずれかの呼び出し (読んだ後の呼び出しを含む) で書き込む stack の位置から読んだ定数
- 定数と実行時の値を組み合わせた値 (`kind & x` など)
- 実行時に決まる stack の位置 (添字が変数の配列など) に数値を書く program で stack に退避した定数
- 長さが定数でない helper の出力先より上に退避した定数 (helper を包む `__noinline` の関数を異なる定数の長さで呼ぶ場合を含む)
- 1 つの program の中で経路ごとに異なる定数 (`if (x) return pick(ctx, 1); return pick(ctx, 2);` を clang が 1 つの呼び出しにまとめた場合など)

以前の版で登録し、記録が残っている plugin も、起動時に同じ検査を受けます。拒否された plugin の slot は空のままになり、その理由が warn のログに出ます。

#### kernel が拒否する RO map

RO の 28 本のうち 25 本は `BPF_F_RDONLY_PROG` 付きで作ります。この flag の map には、どの BPF program も書けません。verifier が map の値への store と atomic、値を書く helper の引数、`bpf_map_update_elem` / `bpf_map_delete_elem` を拒否します (`write into map forbidden`)。pointer の出どころは verifier が正確に追うので、上の静的検査が解決できない書き方 (kfunc が返した pointer を subprogram で書くなど) でも止まります。control plane の syscall からの書き込みは今までどおりできます。

例外があります。結果を書き込む引数を、読み取りの引数として宣言している helper です。kernel はこの引数に上の flag の map の値が渡されても拒否せず、helper が map の値に書きます。

| helper | 書き込む引数 | 読み取りと宣言している kernel |
|---|---|---|
| `bpf_fib_lookup` | `params` (lookup が成り立つ値のとき) | 6.18 まで |
| `bpf_snprintf`、`bpf_snprintf_btf` | `str` | 6.18 まで |
| `bpf_check_mtu` | `mtu_len` | 6.6 |
| `bpf_strtol`、`bpf_strtoul` | `res` | 6.6 |

これを止めるのは上の静的検査で、RO の 28 本のどれかの値をこれらの引数に渡す plugin を拒否します。integrity map でない map については、ほかの書き込みと同じく `ro_enforce=warn` では log に残すだけです。

残る 3 本のうち、vinbero 自身の program が書くのは `fdb_map` と `tailcall_ctx_map` だけです。`headend_l2_ext_map` を書くのは control plane で、vinbero 自身の program は書きませんが、読んで値の pointer を global 関数の `tc_bum_clone_slot` に渡すので、これにも flag がありません。3 本とも、plugin の書き込みを止めるのは静的検査だけです。このうち integrity map の 2 本 (`tailcall_ctx_map`、`fdb_map`) への書き込みは、見つかれば `ro_enforce` によらず validator が拒否します。

**破壊的な変更**: 25 本への書き込みは、`ro_enforce=warn` でも登録で失敗します (kernel の verifier が `write into map forbidden` で拒否します)。`warn` が通すのは、残る 3 本のうち integrity map でない `headend_l2_ext_map` への書き込みと、上の表の helper による書き込みだけになります。out-of-tree の plugin は次のように直します。

- 25 本の map に書かない。plugin 自身の状態は、ELF で独自に宣言した map (controller に割り当てなければ登録時に新規作成されます) に置きます。
- control plane に変えてほしい状態は、cplane plugin の宣言や RPC で control plane に渡します。
- 古い SDK の header で build した plugin も、そのまま登録できます。loader が共有 map の宣言の flag と容量を実 map に合わせてから差し替えるためです。書き込みを含む plugin だけが拒否されます。verifier は、こうした map の値の pointer を global 関数 (static でない `__noinline` 関数) に渡すことも書き込みとみなすことがあるので、そうした plugin も拒否されることがあります。

**起動時の load**: 登録の記録から load し直すときにも、この節と「戻りの契約」の規則 (RO map への書き込み、種類をまたぐ tail call、`SEC("xdp")` 以外の program など) を検査します。更新の前に、記録してある plugin を `vinbero plugin validate --type <種類>` で確かめてください。

**既知の残る穴**: `tailcall_ctx_map` (SID の action が入り、組み込みの処理は aux を読むかどうかを決めるためにその action を読みます)、`fdb_map`、`headend_l2_ext_map` への書き込みは静的検査だけに頼ります。静的検査は subprogram の中の解決できない書き込みを通すので、kfunc や dynptr から得た pointer と、kfunc に渡した callback の引数を通じた書き込みは止まりません。vinbero 自身の program が書かない `headend_l2_ext_map` は、`tc_bum_clone_slot` に map の値の pointer でなく ESI の写しを渡した上で `BPF_F_RDONLY_PROG` を付ければ閉じます。`fdb_map` と `tailcall_ctx_map` には構造の変更が要ります (たとえば plugin から戻った後の組み込み側が `tailcall_ctx_map` の action を信用せず `sid_function_map` を引き直す)。別の課題として扱います。

### headend map の key

`headend_v4_map` / `headend_v6_map` は `{vrf_id, prefix}` を key にする LPM trie です。key の型は `struct headend_v4_key` (12 byte) と `struct headend_v6_key` (24 byte) です。

```c
struct headend_v4_key {
    __u32 prefixlen;   // HEADEND_KEY_VRF_BITS (32) + IPv4 prefix 長
    __u8 instance[4];  // vrf_id, big-endian
    __u8 addr[4];
} __attribute__((packed));
// headend_v6_key は addr[16]、prefixlen は 32 + IPv6 prefix 長
```

LPM の比較対象は `instance` から始まるので、vrf_id の 32 bit が必ず先に完全一致し、その後で宛先の prefix を比べます。`/p` の entry は `prefixlen = 32 + p` で格納されます。data plane は、front door が入口の AC から決めた vrf_id (`tailcall_ctx.vrf_id`、AC の無い入口は 0 = global VRF) で引きます。その VRF に一致する entry が無ければ、global VRF を引き直しません。plugin がパケットの宛先で引く場合も、context の vrf_id で引きます。

```c
struct tailcall_ctx *tctx = tailcall_ctx_read();
if (!tctx)
    return XDP_PASS;
struct headend_v4_key key = { .prefixlen = HEADEND_KEY_VRF_BITS + 32 };
__u32 vrf = bpf_htonl(tctx->vrf_id);
__builtin_memcpy(key.instance, &vrf, sizeof(key.instance));
__builtin_memcpy(key.addr, &iph->daddr, sizeof(key.addr));
struct headend_entry *he = bpf_map_lookup_elem(&headend_v4_map, &key);
```

`bpftool map dump` で見える raw key もこの形です。little-endian のホストで vrf_id 0 の `10.1.2.0/24` は `38 00 00 00 00 00 00 00 0a 01 02 00` (prefixlen 56)、`2001:db8::/64` は prefixlen 96 です。`vinbero headend-v4 list` などの API は prefix 長をそのまま (`/24`、`/64`) 表示し、VRF は別の列 (`vrf_name` と `vrf_id`) に出します。

この key は `VINBERO_SDK_VERSION` 5 以降の header で定義されています。登録時の検証は、plugin が宣言した `headend_v4_map` / `headend_v6_map` の BTF key 型名が `headend_v4_key` / `headend_v6_key` であることを確かめ、違えば header の更新を促すエラーで拒否します。BTF の無い ELF でも、key サイズが合わなければロード時の map 差し替え (`MapReplacements`) が拒否します。`<vinbero/maps.h>` は共有 map をすべて宣言するので、これを include する plugin は v5 以降の header でビルドし直してください。

SDK v8 では、`struct headend_entry` を作るときに padding を含めて全体を 0 で初期化してください。
組み込みの headend に tail call で渡す場合も同じです。
旧 `_pad_policy` の 2 byte を `fold_csid_len` と `fold_slots` に使います。
0 のままなら service SID を畳み込みません。
ここに値が残ると、その plugin が渡したパケットのカプセル化が変わることがあります。
共有する SR Policy は書き換えません。
構造体の大きさとほかの field の位置は v7 と同じです。

SDK v8 から、共有 map の値の構造体 `struct headend_entry`、`struct sid_aux_entry`、`struct service_ingress_entry` と、`struct tailcall_ctx` は 4 バイト境界に揃います (以前は 1 バイト)。大きさとオフセットは変わりません。自分の構造体の中で、大きさが 4 の倍数でないメンバー (たとえば `__u8` 1 個) の後ろにこれらを置いている場合は、ビルドし直すと手前に padding が入ります。その map にユーザー空間から書くプログラムのオフセットも確かめてください。

plugin や map を直接書く処理で `policy_id` を設定する場合は、その entry が転送に使われる間、policy への参照を保持してください。
BGP 経路から ID を写すだけでは参照数は増えません。
最後の候補を取り下げて最後の経路が参照を手放すと、BGP の applier はその ID を再利用できます。

### plugin 固有 map

ELF 内で `BPF_MAP_TYPE_HASH` / `PERCPU_ARRAY` などを独自に宣言すると、controller に割り当てたものを除き、登録時に ELF の宣言する初期値で新規作成されます。`sdk/examples/simple-acl/` の `acl_deny_map` 参照。登録時の分類結果 (owned / shared RO / shared RW) は `vinbero plugin list -v` で確認できます。

[controller](cplane-plugin.md) に割り当てられるのは、ELF で初期値を指定していない `HASH`、`ARRAY`、`PERCPU_HASH`、`PERCPU_ARRAY`、`LPM_TRIE` です。
user space から読み書きできるようにします。
LRU は宣言した key を追い出すことがあるため対象外です。
選択した program が直接参照する map なら、別の map の内側でも使えます。
XDP program もこの map に書き込めます。
登録時の検査で書き込みが見つかると、host は controller に map を割り当てるときに一度だけ、map 名を添えて警告を出します。
外側の map を経由した書き込みなど、検査で見つからない場合もあります。
program が読むだけなら `BPF_F_RDONLY_PROG` を付けてください。

[controller の宣言](cplane-plugin.md#xdp-program-の-map-に書き込む) で値が変わらない行はそのまま残ります。
値が変わった行は packet 数なども含めて丸ごと書き換えます。
差し替え先の program には slot に入れる前に同じ map を渡します。
map の名前、種類、flag、容量は変えられません。
key と value のサイズや BTF の型名も同じにしてください。
これらを変える差し替えや program の登録解除は、controller 名を示して `FAILED_PRECONDITION` で断ります。
形を変えるときは先に controller の登録を解除してください。

### plugin aux (SID 単位の設定値)

SID ごとに異なる設定値を plugin へ渡したい場合、`sid_aux_entry.plugin_raw` (256 バイト) に任意の構造体を置けます。共有 map を増やさず、SID と 1:1 で構成を持てるのが利点です。aux の index を持つのは `endpoint` の SID (`sid_function_entry.aux_index`) だけです。`vinbero plugin aux` は `--map-type headend_v4|headend_v6|headend_l2` も受け付けますが、`headend_entry` には `aux_index` が無いため、headend の plugin に aux の index は渡らず、headend entry や BD peer から aux は参照できません。headend の plugin も `sid_aux_map` を宣言して index で読むことはできますが、どの index がどの entry のものかは分かりません。headend の設定は plugin 固有の map に置いてください。

plugin 作者は `struct <program>_aux` という名前で構造体を宣言し、`VINBERO_PLUGIN_AUX_TYPE` マクロで BTF に残します:

```c
#include <vinbero/types.h>

struct my_plugin_aux {
    __u32                        limit;
    vinbero_mac_t                match_mac;
    struct vinbero_ipv6_prefix_t source;
};
VINBERO_PLUGIN_AUX_TYPE(my_plugin, my_plugin_aux);

VINBERO_PLUGIN(my_plugin)
{
    TAILCALL_AUX_LOOKUP(tctx, aux);
    if (aux) {
        struct my_plugin_aux *cfg =
            VINBERO_PLUGIN_AUX_CAST(struct my_plugin_aux, aux);
        // cfg->limit, cfg->match_mac, cfg->source.prefix_len / addr
    }
    return XDP_PASS;
}
```

CLI からは aux の払い出し経路が 3 つあり、SID 1 件あたりでどれか 1 つだけ指定できます。2 つ以上指定すると CLI は送信前に拒否し、RPC の `SidFunctionCreate` はその SID を応答の `errors` (`plugin_aux_raw / plugin_aux_json / plugin_aux_index are mutually exclusive`) に入れて同じリクエストのほかの SID の処理を続けます。リクエスト全体に関わるエラー (locator service が設定されていない `locator_ref` など) は、その SID 以降を処理せずに RPC を終わらせます。

| フラグ | 挙動 | 用途 |
|---|---|---|
| `--plugin-aux-json '<json>'` | サーバが BTF レイアウトに encode して SID の aux index を自動払い出し。SID 削除で aux も解放 | 一番シンプル。SID と aux を 1:1 で扱う場合 |
| `--plugin-aux-hex <hex>` | 作者自身が encode した 256 バイト以下の byte 列を直接渡す | BTF に `*_aux` 型が無い plugin、テスト用途 |
| `--plugin-aux-index <idx>` | 事前に `vinbero plugin aux alloc` で払い出した index を参照。SID 削除で aux は消えない | 複数の SID で同じ aux を共有する / aux を長寿命にしたい |

```bash
# パターン A: SID 内包 (旧来)
vinbero sid create --trigger-prefix fc00::100/128 --action 32 \
  --plugin-aux-json '{"limit": 100,
                      "match_mac": "aa:bb:cc:dd:ee:ff",
                      "source": "fc00:1::/64"}'

# パターン B: 独立アロケート (Phase 1d, 新規)
IDX=$(vinbero plugin aux alloc --map-type endpoint --slot 32 \
        --json '{"limit": 200}' | cut -d= -f2)
vinbero sid create --trigger-prefix fc00::200/128 --action 32 \
  --plugin-aux-index "$IDX"
vinbero sid create --trigger-prefix fc00::201/128 --action 32 \
  --plugin-aux-index "$IDX"   # 同 aux を別 SID からも参照
```

SDK は次の well-known typedef/struct を提供しており、encoder はこれらを判別して人間が読み書きしやすい文字列フォーマットを受け付けます (`sdk/c/include/vinbero/types.h`):

| 型 | JSON での書き方 | バイナリ |
|---|---|---|
| `vinbero_mac_t` | `"aa:bb:cc:dd:ee:ff"` (`:` / `-` / 連続 hex 可) | `[6]u8` |
| `vinbero_ipv4_t` | `"10.0.0.1"` | `[4]u8` (network order) |
| `vinbero_ipv6_t` | `"fc00::1"` | `[16]u8` (network order) |
| `struct vinbero_ipv4_prefix_t` | `"10.0.0.0/24"` | `{prefix_len u8, _pad[3], addr [4]u8}` |
| `struct vinbero_ipv6_prefix_t` | `"fc00::/48"` | `{prefix_len u8, _pad[7], addr [16]u8}` |
| プレーン整数 | `42` または `"42"` / `"0x2a"` (JSON の数は `1.5e3` や `2.0` のように小数や指数で書いてもよいが、整数をちょうど表すものに限る。field の範囲を超える値は拒否。`__u64` の負の値だけは 2 の補数のまま入る) | native endian |
| `__u8[N]` 配列 | `"aabbccdd..."` (hex 短縮) or `[170, 187, ...]` / `["0xaa", "0xbb", ...]` | そのままバイト列 |

SDK の prefix 型には `{"prefix_len": 24, "addr": "10.0.0.0"}` の形も使えます。両方の field が必須で、`prefix_len` は IPv4 で 32、IPv6 で 128 までです。`addr` は field の型のとおりに書くので、`vinbero_ipv4_t` / `vinbero_ipv6_t` でなく `__u8` の配列で宣言した `addr` には hex で書きます (`"0a000000"`)。

JSON の payload は 1 つの object です。`null` と、object の後ろに続くデータは拒否します。省いた field は 0 になるので、すべて 0 に戻すときは `{}` を渡します。BTF の JSON encoder が扱うのは struct、配列、typedef、`const` / `volatile`、1・2・4・8 byte の整数、上の SDK 型です (`pkg/server/plugin_aux_encode.go`)。`enum`、`union`、pointer、bitfield の member は拒否しますが、省いた `enum`、`union`、pointer の member は encode しないので、それらを省いておけば JSON でも使えます。encode の対象になる struct の bitfield の member は、省いても失敗するため、そのような aux は raw bytes (`--plugin-aux-hex`) で渡してください。`enum`、`union`、pointer を持つ aux の struct も登録は通ります。`enum` を JSON で設定するには、固定幅の整数 (`__u8`、`__u32`) で宣言してください。

登録時の検証は `<program>_aux` の型もたどり、次の ELF を拒否します (`pkg/bpf/plugin_aux_layout.go`)。`plugin validate` でも確かめられます。

- 型の入れ子が 32 段を超えるか、型が自分自身を含む。struct、配列、typedef、`const` / `volatile` をそれぞれ 1 段と数えます。
- member が、それを含む構造体の範囲に収まらない。
- 上の表の well-known 型と同じ名前の型を、SDK と違う形で定義している。MAC とアドレスの型は同じ長さの `__u8` の配列、prefix の型は `__u8` の `prefix_len` と、アドレスの長さの `__u8` の配列 `addr` が必要です (どちらも bitfield でなく、byte の境界から始まる必要があります。`addr` の位置と padding は問いません)。encoder は名前で型を判別し、アドレス全体を書き込みます。

BTF に `<program>_aux` 型が無い場合は raw / index 経路だけが使えます。`plugin_aux_raw` / `plugin_aux_json` / `plugin_aux_index` は 3-way mutually exclusive で、どれも plugin の slot (32..63) の action でだけ受け付けます。

`SidFunctionGet` と `SidFunctionList` は、誰の所有かによらず出力専用の `aux_index` に SID の aux の index を返し、作成用の aux field は index の所有者に応じて返します。

| SID の aux の作り方 | `Get` / `List` が返す入力用 field | `SidFunctionCreate` にそのまま渡せるか |
|---|---|---|
| SID の plugin slot が所有する独立 index (`PluginAuxAlloc` + `plugin_aux_index`) | `plugin_aux_index` | そのまま渡せる |
| `plugin_aux_raw` または `plugin_aux_json` から daemon が確保した aux | `plugin_aux_raw` (末尾の 0 の byte を省き、最低 1 byte) | 渡せる。ただし保留中のアドレスで元の作成が JSON または末尾 0 の bytes だった場合は別のリクエストとして扱われる |
| control plane plugin (`LocalSID.AuxRaw`) | `plugin_aux_raw` (末尾の 0 の byte を省き、最低 1 byte) | 渡せない。control plane plugin が所有する SID は `SidFunctionCreate` が拒否する |

### 独立 aux のライフサイクル (`vinbero plugin aux`)

`plugin aux alloc/update` は `--json-file PATH` で JSON ファイルを受け取れます。
`--json-file`、inline の `--json`、`--raw` は同時指定できません。
Cplane が `LocalSID.AuxRaw` で作成した aux は host 管理であり、この独立 aux コマンドでは更新できません。
Cplane plugin の設定を変更し、同名で再登録して反映します。

`--plugin-aux-index` で SID から参照される aux は `sid_aux_map` 上で所有者タグ (`plugin:v1:<mapType>:<slot>` 形式) により保護されており、払い出した slot からしか書き換え / 解放できません。別 slot 経由で触ろうとすると `PermissionDenied` が返ります。`plugin unregister` は slot の index を解放しません。SID が参照している間は解放できず、`free` は `FailedPrecondition` を返し、`purge` はその index を残して知らせます。`purge` はその slot に plugin が登録されていないときだけ実行でき、登録中は `FailedPrecondition` を返すので、`plugin unregister` の後に実行してください。解放または `purge` されるまでは、その slot に次に登録した plugin が引き継ぎます。

```bash
# alloc: slot 32 の owner タグで aux を 1 件払い出し
IDX=$(vinbero plugin aux alloc --map-type endpoint --slot 32 \
        --json '{"limit":100}' | cut -d= -f2)

# update: payload 差し替え (owner は alloc 時と一致している必要)
vinbero plugin aux update --map-type endpoint --slot 32 --index "$IDX" \
  --json '{"limit":200}'

# get: raw bytes を hex ダンプ + owner / has_aux_type を表示
vinbero plugin aux get --map-type endpoint --slot 32 --index "$IDX"

# free: 参照している SID をすべて削除してから解放 (残っていれば拒否)
vinbero plugin aux free --map-type endpoint --slot 32 --index "$IDX"
```

独立 aux は、`settings.pin_maps.enabled: false` (既定) では daemon の再起動で消えます。`settings.pin_maps.enabled: true` では `aux_owner_map` が pin されるので、`RecoverAuxIndices` が owner と index の使用状況を復元し、独立 aux も再起動を跨いで残ります。不要になった index は `vinbero plugin aux free` か、slot の登録を解除した後の `vinbero plugin aux purge` で解放します。詳しくは [`persistence.md`](persistence.md) を参照してください。

### Go SDK からのタイプ付アクセス (`sdk/go/plugin`)

カスタムコントローラから使う場合、`github.com/takehaya/vinbero/sdk/go/plugin` パッケージの `PluginAux[T]` generic wrapper で RPC をラップできます:

```go
import "github.com/takehaya/vinbero/sdk/go/plugin"

// C: struct my_plugin_aux { __u8 flag; __u32 limit; };
type MyPluginAux struct {
    Flag  uint8   `json:"flag"`
    _     [3]byte // limit の前にある C の padding
    Limit uint32  `json:"limit"`
}

aux := plugin.NewPluginAux[MyPluginAux](client, "endpoint", 32)
idx, _ := aux.Alloc(ctx, MyPluginAux{Flag: 1, Limit: 100})
_    = aux.Update(ctx, idx, MyPluginAux{Limit: 200})
v, _ := aux.Get(ctx, idx)  // binary.Read で復元
_    = aux.Free(ctx, idx)
```

`Alloc` / `Update` は `json.Marshal` → サーバ BTF で C レイアウトに encode、`Get` は raw bytes を `binary.Read(NativeEndian)` で復元します。T は次の 4 つの規則に従います。

- 固定サイズであること。slice、map、pointer、string は使えず、`int`、`uint`、`uintptr` も使えません。
- field は C struct と同じ順に並べ、JSON tag は BTF の member 名に合わせ、padding の field の名前は `_` にすること。`binary.Read` は名前の付いた非公開の field を設定できません。
- C が member の前に置く padding は、上の例のように `_` field として宣言すること。サーバは各 member を C の offset に書き込みますが、`binary.Read` は field を詰めて読みます。入れ子の struct や配列の要素が padding で終わるときは、その型の末尾で宣言します。`__attribute__((packed))` を付けた C struct に対応する型は、代わりに `_ plugin.Packed` field を宣言します。その中に入れ子にした struct は padding を保ちます。
- 256 byte (`SidAuxPluginRawMax`) 以下であること。`_ plugin.Packed` を宣言した型では field の大きさの合計で判定します。超えると `NewPluginAux` が panic します。

固定サイズでない T、名前の付いた非公開の field を持つ T、C の padding を宣言していない T には、`Get` が RPC の前にエラーを返します。padding の宣言漏れは、Go の layout での各 field の offset と、`binary.Read` が読む offset を比べて見つけます。controller が動く 64 bit の host では、Go の layout は C の layout と同じです。制約は `sdk/go/plugin/doc.go` にも書いてあります。

### 制約事項

| 項目 | 制約 |
|---|---|
| tail call 深度 | main(0) → plugin(1) = 深度 1。残り 32 まで利用可 |
| BPF スタック | 512 バイト/プログラム。大きなデータは `scratch_map` 等の per-CPU map へ |
| l3_offset | 必ず 22 以下にバウンドしてからパケットアクセス (verifier 要件) |
| l3_offset の定数化 | ヘルパー関数呼び出し時は `CALL_WITH_CONST_L3` か `switch(l3_off)` で定数化 |
| プログラムタイプ | XDP (`SEC("xdp")`) のみ |
| slot 範囲 | Endpoint 32-63、Headend (`headend_v4`、`headend_v6`、`headend_l2`) 16-31。範囲より小さい番号は組み込みの予約で `ErrReservedSlot`、範囲を超える番号は `ErrIndexTooHigh` |

## ビルド

```bash
sudo make install-sdk          # /usr/local/include/vinbero/ にヘッダを配置
```

plugin のディレクトリの Makefile は `sdk/c/Makefile.plugin` をテンプレートとして使えます:

```makefile
VINBERO_SDK_ROOT ?= /usr/local/include
include $(VINBERO_SDK_ROOT)/vinbero/Makefile.plugin
```

もしくは `sdk/examples/*/Makefile` をコピーして改造してください。

## 登録

```bash
# 1. ローカル検証 (サーバー不要)。--type は登録する slot の種類
vinbero plugin validate --prog plugin.o --program my_plugin --type endpoint

# 2. サーバーに登録
vinbero -s http://127.0.0.1:8080 \
    plugin register --type endpoint --index 32 \
    --prog plugin.o --program my_plugin

# 3. SID を plugin slot に向ける
vinbero -s http://127.0.0.1:8080 \
    sid create --trigger-prefix fc00:2::32/128 --action 32

# 4. この SID 宛ての送信を止め、SID を削除してから登録を解除する
vinbero -s http://127.0.0.1:8080 \
    sid delete --trigger-prefix fc00:2::32/128

vinbero -s http://127.0.0.1:8080 \
    plugin unregister --type endpoint --index 32
```

登録は state file と同じ directory の `xdp-plugins/` に記録し、daemon は起動のたびに同じ ELF を同じ slot に load し直します。解除すると記録も消えます ([persistence.md](persistence.md#plugin-登録))。

### 登録済み plugin の差し替え

すでに登録されている slot に登録すると、`plugin unregister` を挟まずにその場で program が差し替わります (`BPF_ANY`)。

1. 新しい ELF を `vinbero plugin validate --prog plugin.o --program <name> --type <kind>` で検証する。
2. 同じ `--type` と `--index` で `vinbero plugin register` を実行する。
3. `vinbero plugin list -v` で稼働中の program と map を確かめる。

その slot を指す SID、headend entry、BD peer と、slot が所有する独立 aux の index はそのまま残ります。controller に割り当てていない plugin 固有の map は新しく作られ、新しい ELF の初期値から始まります。前の program が書いたカウンタや table の entry は引き継ぎません。`xdp-plugins/` の記録は書き込みごとに原子的に置き換わります。load がエラーを返すと daemon は前の記録に戻します。復元に失敗した場合と、program を差し替えた後に記録を完了する書き込みに失敗した場合は、`vinbero plugin list -v` で稼働中の slot を確かめ、再起動の前に登録し直してください。slot を変えている途中で登録が panic すると、その slot は一覧に出ず、記録も未完了のまま残るので、再起動の前に登録し直してください。起動時は、完了していない記録を読み飛ばします。

### 空の slot に向かうパケット

plugin を登録する前、`plugin unregister` の後、または起動時に記録からの再 load に失敗したときは、plugin の slot は空になります。再 load に失敗すると、`could not load a recorded XDP plugin again; its slot stays empty`、`an XDP plugin record could not be read; its slot stays empty`、または `an XDP plugin registration did not complete before the daemon stopped; its slot stays empty until it is registered again` がログに出ます。BGP の auto-advertise が有効な場合、`endpoint` の slot への `plugin unregister` は program 削除の前に、その slot に向かう claimed SID を持つ VRF の広告経路を撤回します。

SRH の無いパケットが plugin の `endpoint` slot に届くのは、中身が IPv4、IPv6、Ethernet のときだけです。それ以外は入口では headend の判定に進み、再 dispatch では kernel へ戻り、slot は呼ばれません。

空の slot を指す entry に一致したパケットの扱いは次のとおりです。

| entry / dispatch | slot が空のときの扱い |
|---|---|
| `endpoint` の SID (入口からの dispatch、SRH の有無を問わない) | 到着したままのパケットを kernel が転送する場合は drop (`SLOT_EMPTY_DROP`)。それ以外は続く global VRF の headend 判定に進み、encap する entry に一致すれば encap し (その entry の slot も空なら headend の行に従います)、一致しなければ `XDP_PASS` で kernel へ渡します |
| `endpoint` の SID (前の local SID からの再 dispatch) | drop (`LOCAL_HANDOFF_DROP`) |
| `headend_v4` / `headend_v6` (global VRF) | encap 無しのパケットを kernel が転送する場合は drop (`SLOT_EMPTY_DROP`)。それ以外は `XDP_PASS` で kernel へ |
| `headend_v4` / `headend_v6` (tenant VRF) | `XDP_PASS` で kernel へ渡し、kernel が受信デバイスと ip rule に従って経路を引きます。AC が VRF device に enslave されていない場合や、l3mdev rule より前の rule がある場合は、main table やその rule が選ぶ table を引くことがあります。`irb_routed` のパケットは drop (`PKT_PARSE_DROP`) し、asymmetric IRB から L3 転送に切り替わったパケットも対象です |
| `headend_l2` (mode がその slot の BD peer への既知 unicast) | drop (`PKT_PARSE_DROP`)。同じ peer への BUM の複製は組み込みの H.Encaps.L2 で送られる |

### 登録済み plugin の一覧 (`plugin list`)

```bash
vinbero plugin list                       # MAP_TYPE / SLOT / PROGRAM / AUX_TYPE / REGISTERED
vinbero plugin list --type endpoint       # endpoint PROG_ARRAY のみ
vinbero plugin list -v                    # owned / shared RO / shared RW map を展開表示
```

verbose 出力例:

```
MAP_TYPE  SLOT  PROGRAM         AUX_TYPE            REGISTERED
endpoint  32    plugin_counter  plugin_counter_aux  2026-04-23T10:15:00Z
  endpoint/32:
    shared_ro: [sid_aux_map, tailcall_ctx_map]
    shared_rw: [stats_map, slot_stats_endpoint, scratch_map]
    owned:     [plugin_counter_map]
```

`shared_ro` / `shared_rw` / `owned` は plugin ELF が参照した map の分類で、「plugin 固有 map」節の通り `owned` には controller が管理する map も含まれます。

## 観測

パケットキャプチャやデバッグには外部ツール [xdp-ninja](https://github.com/takehaya/xdp-ninja) を推奨します。

### `stats_map` (vinbero 全体のカウンタ)

`vinbero.yml` で `enable_stats: true` にすると、`vinbero stats show` は `stats_map` の全カウンタを表示します。`RX_PACKETS` は入口で 1 回数え、続く 4 件が action ごとの合計 (`PASS` / `DROP` / `REDIRECT` / `ABORTED`) です。その後に split horizon、BUM、decapsulation、adjacency、hand-over、[C-SID の処理](usid.md)、drop 理由ごとの全体カウンタが並びます。

```bash
vinbero stats show
# COUNTER            PACKETS  BYTES
# RX_PACKETS         ...
# PASS               ...
# DROP               ...
# REDIRECT           ...
# ABORTED            ...
# SPLIT_HORIZON_TX   ...
# ...
```

`RX_PACKETS` は入口でパケットを 1 回数えます。4 つの action のカウンタはパケットの最終的な action を、残りのカウンタは事象を数えるので、同じパケットが複数に計上されます。**plugin ごとの呼び出し回数ではありません**。NDP / RA / MLD 等の背景 IPv6 パケットも同じ counter に加算されます。plugin 経由で `XDP_PASS` 等した場合もここに乗ります (plugin ELF の `enable_stats` もロード時に書き換えられます)。

### Per-slot invocation counter (builtin + plugin)

`vinbero stats slot show` で各 tail-call target slot が何回呼ばれたかを確認できます。builtin は enum 名、plugin は `plugin:<program_name>` でラベル付けされます。

```bash
vinbero stats slot show                     # 全 map、packets>0 のみ
vinbero stats slot show --all               # packets=0 も含めて表示
vinbero stats slot show --type endpoint     # endpoint PROG_ARRAY のみ
vinbero stats slot show --plugin-only       # plugin slot のみ
vinbero stats slot show --top 10            # packets 降順で上位 N 件
vinbero stats slot reset                    # 全リセット
vinbero stats slot reset --type endpoint    # 指定 map のみリセット
```

出力例 (ping -c 3 で plugin slot 32 に到達した場合):

```
MAP       SLOT  NAME                   PACKETS  BYTES
endpoint  1     End                    0        0
endpoint  32    plugin:plugin_counter  3        594
```

内部では 5 本の PERCPU_ARRAY (`slot_stats_endpoint` / `slot_stats_headend_v4` / `slot_stats_headend_v6` / `slot_stats_headend_l2` / `slot_stats_service_return`) に `tailcall_epilogue` がインクリメントしています。`enable_stats` gate で on/off され、無効時は分岐 1 つで早期 return します。

### plugin 固有カウンタ

「この plugin 内で deny した回数」「src IP 別の集計」など plugin のロジック固有の計数は、plugin ELF 内で独自の `BPF_MAP_TYPE_PERCPU_ARRAY` / `HASH` を宣言してそこに書きます。`sdk/examples/plugin-counter/plugin.c` の `plugin_counter_map` が最小例で、bpftool から userspace 経由で読めます:

```bash
MAP_ID=$(sudo bpftool map show | awk '/name plugin_counter/ { sub(":","",$1); print $1; exit }')
sudo bpftool map dump id "$MAP_ID"
```

Phase 1c で `PluginList` RPC が plugin ELF 内で宣言された owned map 名を返すようになったので、`vinbero plugin list -v` から名前を取って `bpftool map show name <owned>` で直接読めます。Go SDK から owned map の FD を取得する経路 (Map[K,V] generic wrapper 復活) は Phase 2 の課題。

## サンプル plugin

- `sdk/examples/plugin-counter/` : per-CPU カウンタ。aux の `increment` 値を JSON で指定して増分を可変にできる三台ルータ E2E デモ
- `sdk/examples/plugin-acl-prefix/` : 外側 IPv6 src の prefix マッチ ACL。`vinbero_ipv6_prefix_t` を aux で渡し、同一 plugin slot を複数 SID で使い分ける E2E デモ
- `sdk/examples/simple-acl/` : IPv6 ソースアドレス deny-list (hash map)。`CALL_WITH_CONST_L3` のヘルパーマクロ使用例。通すパケットを builtin の End に渡すことを `pkg/bpf/plugin_slot_forward_test.go` が確かめます
- `sdk/examples/plugin-end/` : SRv6 End を endpoint plugin として書いたもの。パケットの書き換えを subprogram に置く例。`pkg/bpf/plugin_slot_bench_test.go` が builtin の End と出力を比べ、時間を測ります。FIB が解決するときにカーネルへ渡すパケットは `pkg/bpf/plugin_slot_forward_test.go` が確かめます
- `sdk/examples/plugin-h-encaps/` : IPv4 の H.Encaps を headend_v4 plugin として書いたもの。同じ 2 つの test が組み込みの H.Encaps と比べます
- `sdk/examples/plugin-counter-l2/` : `headend_l2` の slot で BD ごとにフレームを数え、組み込みの H.Encaps.L2 に渡す例
- `sdk/examples/plugin-custom-sh/` : `<vinbero/headend_l2_helpers.h>` を使い、`headend_l2` の slot で送信側の EVPN split horizon を行う例
- `sdk/examples/plugin-custom-behavior/` : `sdk/examples/cplane-custom-behavior/` と対になる独自 SRv6 endpoint behavior の data plane 側で、NEXT の container を shift するか、VRF grant を通じて組み込みの End.DT4 に渡す例
- `sdk/examples/plugin-custom-cdplane-behavior/` : `sdk/examples/cplane-custom-cdplane-behavior/` と対になり、BTF aux の外側 IPv6 送信元 prefix の条件を通ったパケットを組み込みの End.DT4 に渡す例
- `sdk/examples/plugin-opaque-session/` : `sdk/examples/cplane-opaque-session/` と対になり、raw aux の session 引数と一致する 32 bit の SID 引数を持つパケットを組み込みの End.DT4 に渡す例
- `sdk/examples/plugin-counter-evil/`、`sdk/examples/plugin-slot-evil/` : `make sdk-test-negative` が検証する負の例
