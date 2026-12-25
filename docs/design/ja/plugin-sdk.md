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

- 固有の aux を要する組み込み behavior (`End.X`、`End.DX2`、`End.DX2V`、`End.DT2`、`End.DT2M`、`End.B6`、`End.B6.Encaps`、`End.M.GTP6.D`、`End.M.GTP4.E`、`End.M.GTP6.E`、`End.AS`、`End.AD`、`End.AM`、`uN`、`uA`、`uT`、`REPLACE-CSID`、`End.LBS` / `End.XLBS`) は aux が `NULL` になるためパケットを drop します。
- 組み込みの L3 decapsulation (`End.DT4`、`End.DT6`、`End.DT46`、`End.DX4`、`End.DX6`、SRH の有無を問わない) は、decapsulation 先の VRF を `plugin_endt_vrf_map[sid_entry.aux_index]` だけから読みます。この grant を書くのは `decap_vrf` 付きで local SID を確保した control plane plugin だけで、grant が無ければ `vinbero sid create` で作った SID も含めて入口の table には戻さず drop します。
- 組み込みの `End`、`End.AN`、`End.T` は `Segments Left > 0` のとき segment list を進めます。`USD` flavor の plugin SID で segment list の終端に達したときは、SRH 無し (reduced encap) では `plugin_endt_vrf_map` の VRF grant が無ければ drop しますが、SRH あり (`Segments Left == 0`) では VRF grant 無しに入口 interface の table で IPv4 / IPv6 の payload を decapsulate します。

種類をまたぐ tail call を拒否するのは、`struct tailcall_ctx` の union を endpoint と headend の program が別の型として読むためです。endpoint の plugin から H.Encaps に渡すと、SID の flavor が segment 数として読まれ、segment は同じ CPU が直前に処理した別のパケットのものになります。組み込みの program の側でも `dispatch_type` を確かめ、種類の合わない context なら drop します。headend の 3 つの PROG_ARRAY の間では tail call できますが、渡す先の program が読む形のパケットであることは plugin が確かめてください。たとえば `headend_l2` の slot では `l3_offset` が 0 なので、VLAN タグの付いたフレームを `headend_v4_progs` の H.Encaps に渡すと、IPv4 ヘッダを誤った位置から読みます。

`VINBERO_PLUGIN` を使う場合は `return XDP_DROP;` のように素の return で OK — ラッパーが必ず `tailcall_epilogue` を通します。`TAILCALL_PARSE_SRH` など直書きしたい高度なケースでは `SEC("xdp") int name(...)` を自分で書き、手動で `tailcall_epilogue` を呼んでください。

サーバーは登録時に静的検証を行い、上記契約を満たさない ELF と、上の PROG_ARRAY 以外を指し得る `bpf_tail_call` は拒否します。条件によって呼び出し先の map が変わる場合は、どの経路の map も許可されたものでなければなりません。service の復路の `service_return_progs` には tail call できません。ELF が宣言していない map を使う命令 (map の fd 番号を直接書いたものなど) と、間接ジャンプのように制御フローを追えない命令を含む ELF も拒否します。

次の helper を呼ぶ ELF も拒否します。パケットの送り先は、`tailcall_epilogue` か vinbero の PROG_ARRAY を通じてだけ決められます。

- `bpf_redirect`、`bpf_redirect_map`、`bpf_redirect_neigh`、`bpf_redirect_peer`、`bpf_xdp_output`
- `bpf_xdp_adjust_meta`。同じ port の tc ingress の program は、XDP の metadata に書かれた出口の device と next hop へパケットを送ります ([forwarding_model.md](forwarding_model.md#decap-後の転送))。plugin が metadata を書けると、grant の無い VRF の interface にも送れてしまいます。plugin から tc の program へ値を渡す用途にも使えません

プログラムは `SEC("xdp")` でなければなりません。型を示さない section 名 (`SEC("plugin")` など) の program は、XDP として検査し load します。cilium/ebpf は section 名を前方一致で型に結び付けるので、`SEC("tc_acl")` や `SEC("socket_filter")` のように別の型の名前で始まる section はその型になり、拒否します。`SEC("tc")` などのほかの型と、`SEC("xdp/devmap")`、`SEC("xdp/cpumap")`、`SEC("xdp.frags")` は拒否します。ELF が宣言する map の型も、XDP の program が使えるもの (`HASH`、`ARRAY`、`LPM_TRIE`、`RINGBUF` などと、それらの per-CPU 版や LRU 版、map-in-map) と、作られるだけで XDP の program からは使えない `STACK_TRACE` に限ります。`STRUCT_OPS`、`SK_STORAGE`、`CGROUP_ARRAY` などは、使っていなくても拒否します。map-in-map の内側の map も同じです。

確実に統計を数えるには `VINBERO_PLUGIN` を使ってください。`tailcall_epilogue` を通らない return の静的検査は、entry 関数の各 exit 命令の手前 64 命令以内に `tailcall_epilogue` か `bpf_tail_call` の呼び出しがあるかだけを命令の並び順で見ます。

- 数えずに通る例: 別の経路の呼び出しから 64 命令以内にある素の return や、`bpf_tail_call` が失敗した後の素の return は検査を通り、その経路のパケットは統計に入りません。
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

複製されるのは、section・symbol・型の名前、`.BTF.ext` の見出しごとの section 名、CO-RE の access string、program ごとのコード、グローバル変数ごとの型です。parser が変数にしない `static` や hidden の変数は数えません。section と symbol の名前は最も長いもの、型の名前、`.BTF.ext` の section 名と CO-RE の access string は参照する文字列の長さ、コードは実行可能な section の大きさの合計、型は `.BTF` を展開したときの大きさ (型、member、引数の数から求めます) で見積もります。line info のソース行は 1 回しか複製されないので数えません。parser は relocation ごとと、section の中の関数呼び出し (relocation を持たずに呼び出し先の名前を引きます) ごとに symbol の名前で表を引き、未定義の symbol を読む命令ではその名前を `.kconfig` のすべての変数の名前と比べます。長い名前と多くの relocation を組み合わせた ELF は parser を数十秒から数分止めるので、その積を制限し、`.kconfig` の変数の名前の長さも制限します。relocation の数は `SHT_REL` の section の大きさを 16 byte で、命令の数は実行可能な section の大きさを 8 byte で割って数えます。このため、BTF の大きい ELF ほど置けるグローバル変数は減ります (`.BTF` が 18 KB なら 1 個あたり 60 KB 前後)。parser はデータ section ごとにその BTF の型を名前で引きます。1 回引くたびに同じ名前の型をすべてたどり、ほかの flavour を 1 個ずつ取り除くので、1 つの名前に数万個の flavour があると 1 回ごとに 0.1 秒以上止まります。Linux 7.0 の kernel 全体の BTF でも、同じ名前の型は多くて 272 個です。名前で引かれない名前は制限しません。clang は関数 `f` の中の `bpf_printk` ごとに書式文字列を `f.____fmt.N` と名付け、これらはすべて `f._` として数えられるためです。

次の ELF も拒否します。

- map の定義が `.maps` に収まらない、または実際より多い line info を宣言している。
- `.values` を持つ map があるのに、`.maps` の alignment が 0 である (parser は `.values` の長さをこの値で割ります)。
- データの section (`.data`、`.rodata`、`.bss` など) にある symbol が、global か local かを問わず section の外を指している。
- debug 情報以外の section を圧縮している。
- `.BTF`、`.BTF.ext`、`.maps` のどれかが 2 つ以上ある。
- 64 bit の ELF でない。

付属のサンプルは ELF が 100 KB 未満、`.BTF` が 18 KB 未満、複製の合計が 2 MiB 未満です。上限の範囲で最も重くなるように作った ELF は、深い型の連鎖でも 16 MiB の relocation でも、それぞれ parse に 250 MB 前後のメモリを使いました。これに上限 128 MiB の複製が加わります。これらを 1 つにまとめた ELF は測っていません。サーバーは登録を 1 件ずつ処理します。

### 利用可能な共有 map

plugin が同名で宣言するとロード時に vinbero の実 map に差し替えられます。map は **アクセス意図** で 2 カテゴリに分かれ、`vinbero plugin list -v` に分類が表示されます:

| カテゴリ | map 例 | 用途 | plugin の扱い |
|---|---|---|---|
| **Read-Only** (28 本) | `sid_function_map`, `sid_aux_map`, `headend_v4_map`, `headend_v6_map`, `mup_uplink_v4_map`, `mup_uplink_v6_map`, `headend_l2_map`, `fdb_map`, `bd_peer_map`, `bd_peer_reverse_map`, `esi_map`, `esi_peer_map`, `bd_peer_l2_ext_map`, `headend_l2_ext_map`, `bd_local_esi_map`, `dx2v_map`, `tailcall_ctx_map`, `ingress_vrf_map`, `ingress_policy_map`, `irb_policy_map`, `bd_irb_gw_map`, `svi_to_bd_map`, `ecmp_group_map`, `ecmp_path_map`, `ecmp_live_map`, `service_ingress_map`, `plugin_endt_vrf_map`, `sr_policy_map` | ルーティング / BD / ESI / SR Policy などの制御状態 | 読み取りのみ。`fdb_map`、`headend_l2_ext_map`、`tailcall_ctx_map`、`sr_policy_map` 以外の 24 本は kernel が書き込みを拒否する (下記) |
| **Read-Write** (13 本) | `scratch_map`, `stats_map`, `slot_stats_endpoint`, `slot_stats_headend_v4`, `slot_stats_headend_v6`, `slot_stats_headend_l2`, `slot_stats_service_return`, `sid_endpoint_progs`, `headend_v4_progs`, `headend_v6_progs`, `headend_l2_progs`, `ad_cache_map`, `service_return_progs` | 統計 / scratch / cache / PROG_ARRAY | `scratch_map` は 1 パケットの処理中の作業領域として書き込み可。`stats_map` と `slot_stats_*` は vinbero 全体の統計で、書くのは `tailcall_epilogue` だけ (検査は通るが、直接書くと `vinbero stats show` の値が壊れる)。PROG_ARRAY は `bpf_tail_call` 専用で、`service_return_progs` へは tail call できない。plugin の状態は独自の map に置く |

`<vinbero/maps.h>` が宣言する map のうち、owner tag (`aux_owner_map` と `*_owner_map`) は差し替えません。control plane が entry の持ち主を記録する map で、plugin の中では plugin 自身の空の map になるので、読まないでください。

以前の版は `sr_policy_map` も plugin 自身の空の map にしていました。今は実際の map なので、その複製に書き込んでいた plugin は、`ro_enforce=warn` でも登録で拒否されます。起動時に登録の記録から plugin を読み込み直すときも同じです。

plugin ELF が RO カテゴリの map に write 命令 (`BPF_ST` / `BPF_STX` / `BPF_ATOMIC`) か、map に書く helper の呼び出しを含んでいると、Phase 2 の asm レベル静的検証 (`pkg/bpf/plugin_validate.go::checkROWrites`) が **load 前に検出**します。検査は、pointer がどの map を指し得るかを制御フローに沿って求めます (`pkg/bpf/plugin_dataflow.go`)。`bpf_map_lookup_elem` の戻り値、register 間の移動と加減算、stack への退避、BPF-to-BPF 関数の引数と戻り値を追い、分岐の合流点では両方の経路の map を合わせます。どれか 1 つの経路でも RO map を指し得る書き込みは拒否します。loader が CO-RE の再配置で offset を書き換える stack の読み書きは、どの位置か分からないものとして扱います。定数は値として追い (64 bit の即値も、symbol や CO-RE の再配置が付いていなければ定数です。定数どうしの四則演算、shift、論理演算の結果も定数です。符号拡張の `mov` と符号付きの除算は値を追いません)、定数どうしを比べる分岐は通る側だけを見ます。8 byte より短い単位で stack に退避した定数と、経路によって違う定数が合流した後の値は、定数として追いません。`bpf_map_lookup_elem` の結果を 0 と比べた分岐では、stack に退避した同じ値の写しも 0 か pointer かが決まります。stack の 1 つの位置にしか向かない pointer を通した store は、`R10` からの store と同じくその位置の前の値を置き換えます。pointer の入った位置の一部 (`__u32` の半分など) に書くと、kernel と同じくその位置は数値になります。pointer どうしの差、整数の `__kconfig` 変数、`.ksyms` の宣言で整数を返す kfunc の戻り値、pointer を返す helper (lookup、`bpf_ringbuf_reserve`、socket や storage を返すものなど) 以外の helper の戻り値、kptr を持たない値の map から 8 byte で読んだ値は数値です。`bpf_map_lookup_elem` の結果を 0 と比べた後の pointer と、stack や関数への pointer は 0 ではないので、`__noinline` の関数に渡した先でも、0 と比べる分岐は 0 でない側だけを見ます。callback を受け取る helper (`bpf_loop`、`bpf_for_each_map_elem`、`bpf_timer_set_callback`、`bpf_find_vma`、`bpf_user_ringbuf_drain`) のほかは、引数の register に関数のアドレスが残っていても、その関数を呼ばないものとして扱います。kernel が数値にする演算 (加減算と `mov` 以外の演算、32 bit の演算、byte order の変換) の結果も数値で、pointer から値の分からない数値を引いた結果は元の map を指す pointer です。byte order の変換は定数を定数のまま変えます。helper が stack に書く範囲は、長さの引数が定数なら、その長さまでです。大きさの決まった出力 (`bpf_check_mtu` の `mtu_len`、`bpf_strtol` の結果、dynptr) は、その大きさまでです。queue や stack の map の `bpf_map_peek_elem` / `bpf_map_pop_elem` は、map の値の大きさまで書きます (map-in-map なら中の map の値の大きさ。大きさが分からなければ、退避した pointer をすべて未解決にします)。一度も書いていない stack の位置から読む値は、kernel と同じく数値です。このため、`__noinline` の関数に `&p` を渡して pointer を入れさせる書き方を通します。map や stack から 8 byte より短い単位で読んだ値は数値です。どこか分からない stack の位置に書いた数値は、stack から読むどの値にも数値として加わるだけで、退避した pointer を未解決にはしません。加わるのは、その store より前に読む値にもです。context から読んだ値と、helper が stack に書いた byte は pointer でもあり得るものとして扱うので、どこか分からない位置に書くと、退避した pointer を未解決にします。このため、そのような store のある program では、stack に退避して読み戻した定数を定数として追いません。`bpf_ringbuf_reserve` が返すのは、渡した ring buffer の中の memory です。callback は、どの呼び出しにどの関数が渡り得るかを関数ごとに区別します。区別するのは、program がアドレスを取る関数のうち、命令の並びで先に出てくる 63 個までです。それより後の関数は、どの callback にもなり得るものとして扱います。このため、64 個目以降の関数を callback にして呼び出し元の関数の stack への pointer を渡すと、callback が呼び出し元の関数自身でもあり得るので、呼び出し元の関数を、自分の stack への pointer を渡して自分を呼ぶ関数として拒否することがあります。

次の書き方は、実際には RO map に書かないとしても検査が区別できないので拒否します。pointer が integrity map を指し得る場合は、`ro_enforce=warn` でも登録できません。integrity map でない RO map なら、`warn` では log に残して load に進みます。error は、pointer が経路や呼び出し元によって別の memory も指し得ることを示します。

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

entry body で書き込み先を解決できない場合 (kfunc が返した pointer など) は保守的に reject しますが、subprogram 内で未解決の書き込みは対象外です。パケットへの書き込みも entry body では解決できない書き込みになるため、パケットを書き換える処理は `__noinline` の subprogram に置きます (`sdk/examples/plugin-end/` の `plugin_end_process`)。CLI (`vinbero plugin validate`) は常に enforce で動き、サーバー側は段階導入のため `settings.validate.ro_enforce` で `warn` (audit ログのみ、デフォルト) と `enforce` (RPC 拒否) を切替できます。BPF stack (`R10` = frame pointer) への書き込みはローカル変数のためのもので map 書込ではないので除外されます。

helper の呼び出しは、helper が書き込む引数ごとに検査します (`pkg/bpf/plugin_validate_helpers.go` の一覧)。`bpf_map_update_elem` などが変える map だけでなく、`bpf_xdp_load_bytes` の出力先、`bpf_fib_lookup` の `params`、`bpf_check_mtu` の `mtu_len` のような memory 引数に RO map の値の pointer を渡すと拒否します。読むだけの引数 (lookup の key、`bpf_xdp_store_bytes` の入力など) には渡せます。`bpf_map_peek_elem` の値の引数は、map が queue や stack なら取り出した値の書き込み先なので拒否し、Bloom filter (Bloom filter を入れた map-in-map から lookup したものを含む) なら探す値の読み取りなので渡せます。一覧に無い helper と kfunc は、どの引数にも書き込むものとして扱います。kfunc の引数の数は、ELF の `.ksyms` にある宣言で決めます。loader が kernel の宣言と照らし合わせるのはこの宣言です。`.ksyms` で 2 回宣言した kfunc と、`.ksyms` で宣言していない名前の呼び出しは、どの引数にも書き込むものとして扱います。`__noinline` の関数の引数は、すべての呼び出しのものを合わせて扱います。1 つの関数を、RO map の値を読む呼び出しと、自分のバッファに `bpf_xdp_load_bytes` で書き込ませる呼び出しの両方に使い、同じ引数で pointer を渡すと、RO map への書き込みとみなして拒否します。関数を用途ごとに分けるか `__always_inline` にしてください。RO map の値を書き込む引数に使いたいときは、stack の変数か plugin 自身の map に写してから渡します。`bpf_for_each_map_elem` の callback は、渡した map の key と値への pointer を引数に受け取ります。検査は callback の中もたどり、RO map の値を読むだけの callback は通し、その値に書く callback は拒否します。

ある経路で書き込み先を解決できない register (kfunc が返した pointer など) は、entry body では、ほかの経路で map を指していても解決できない書き込みとして拒否します。RO map のうち integrity map を指し得る書き込みは、ほかの経路で別の RO map を指していても `ro_enforce=warn` で登録できない書き込みとして扱います。

#### 共有 map の中身は宣言できない

ELF が共有 map (RO と RW の両方) に `.values` などで中身を宣言していると、`ro_enforce` の設定に関係なく登録を拒否します。PROG_ARRAY の中身は、program ではなく loader が差し替え後の実 map に書き込むので、登録した slot とは別の slot にある組み込みの program まで置き換わります。それ以外の共有 map も、中身は vinbero が管理するので宣言できません。`<vinbero/maps.h>` の宣言は中身を持たないので、そのまま使えます。

plugin 独自の map-in-map (`ARRAY_OF_MAPS` / `HASH_OF_MAPS`) の `.values` に共有 map を入れた ELF も、同じく拒否します。静的検査は内側の map への書き込みを外側の map への書き込みとみなすので、共有 map への書き込みを見落とすためです。plugin 独自の map は入れられます。

1 つの ELF に複数の program を入れて、別々の slot に名前で登録できます。kernel に load するのは `--program` で指定した 1 本だけで、検査もその program に対して行います。program どうしが同じ `__noinline` の関数を使い、引数で tail call 先の PROG_ARRAY を選ぶ場合、引数が定数なら、検査は program ごとに選ばれる側だけを見ます。パケットなど実行時に決まる値で選ぶと、どちらの PROG_ARRAY にも tail call し得るものとして扱います。選ぶ先が endpoint と headend の PROG_ARRAY にまたがると、どの種類の slot でも拒否します。headend の 3 つの PROG_ARRAY の間で選ぶ関数は、headend の slot なら通ります。8 byte より短い stack の変数 (`volatile __u32` など) に入れた定数、別の `__noinline` の関数が pointer を通して呼び出し元の stack に書いた定数 (`set_kind(&slot, 1)` など。関数が呼び出し元の stack に書いた値は前の値に足したものとして扱います)、その関数がどこかの呼び出しで書く位置から読んだ定数 (書くのが読んだ後の呼び出しでも、関数が書く位置は、その関数のどの呼び出しでも書かれ得るものとして扱います)、定数と実行時に決まる値を組み合わせた値 (`kind & x` など)、実行時に決まる stack の位置 (添字が変数の stack の配列など) に数値を書く program で stack に退避した定数 (その位置がどこか分からないので、stack から読むどの値にもその数値が加わります)、長さが定数でない helper の出力先より上に退避した定数 (helper を包む `__noinline` の関数を違う定数の長さで呼ぶと、引数はすべての呼び出しを合わせて扱うので長さは定数でなくなり、出力先から frame の上端までが書き換わり得るものとして扱います)、1 つの program の中で経路によって違う定数 (`if (x) return pick(ctx, 1); return pick(ctx, 2);` を clang が 1 つの呼び出しにまとめたものなど) は、実行時に決まる値として扱います。1 つの program からは、どの経路でも同じ定数を引数そのものとして直接渡し、関数の中でもその引数で選んでください。plugin 独自の PROG_ARRAY に、指定した program 以外の program を `.values` で入れた ELF は、その program を load しないので拒否します。

以前の版で登録し、記録が残っている plugin も、起動時に同じ検査を受けます。拒否された plugin の slot は空のままになり、その理由が warn のログに出ます。

#### kernel が拒否する RO map

RO の 28 本のうち 24 本は `BPF_F_RDONLY_PROG` 付きで作ります。この flag の map には、どの BPF program も書けません。verifier が map の値への store と atomic、値を書く helper の引数、`bpf_map_update_elem` / `bpf_map_delete_elem` を拒否します (`write into map forbidden`)。pointer の出どころは verifier が正確に追うので、上の静的検査が解決できない書き方 (kfunc が返した pointer を subprogram で書くなど) でも止まります。control plane の syscall からの書き込みは今までどおりできます。

例外があります。結果を書き込む引数を、読み取りの引数として宣言している helper です。kernel はこの引数に上の flag の map の値が渡されても拒否せず、helper が map の値に書きます。

| helper | 書き込む引数 | 読み取りと宣言している kernel |
|---|---|---|
| `bpf_fib_lookup` | `params` (lookup が成り立つ値のとき) | 6.18 まで |
| `bpf_snprintf`、`bpf_snprintf_btf` | `str` | 6.18 まで |
| `bpf_check_mtu` | `mtu_len` | 6.6 |
| `bpf_strtol`、`bpf_strtoul` | `res` | 6.6 |

これを止めるのは上の静的検査で、RO の 28 本のどれかの値をこれらの引数に渡す plugin を拒否します。integrity map でない map については、ほかの書き込みと同じく `ro_enforce=warn` では log に残すだけです。

残る 4 本のうち `fdb_map`、`headend_l2_ext_map`、`tailcall_ctx_map` は vinbero 自身の program が書くので flag を付けられません。`sr_policy_map` はどの program も書きませんが、data plane の定義にはまだ flag が付いていません。4 本とも、plugin の書き込みを止めるのは静的検査だけです。このうち integrity map の 3 本 (`tailcall_ctx_map`、`fdb_map`、`sr_policy_map`) への書き込みは、見つかれば `ro_enforce` によらず validator が拒否します。

**破壊的な変更**: 24 本への書き込みは、`ro_enforce=warn` でも登録で失敗します (kernel の verifier が `write into map forbidden` で拒否します)。`warn` が通すのは、残る 4 本のうち integrity map でない `headend_l2_ext_map` への書き込みと、上の表の helper による書き込みだけになります。out-of-tree の plugin は次のように直します。

- 24 本の map に書かない。plugin 自身の状態は、ELF で独自に宣言した map (登録時に新規作成されます) に置きます。
- control plane に変えてほしい状態は、cplane plugin の宣言や RPC で control plane に渡します。
- 古い SDK の header で build した plugin も、そのまま登録できます。loader が共有 map の宣言の flag と容量を実 map に合わせてから差し替えるためです。書き込みを含む plugin だけが拒否されます。

**起動時の load**: 登録の記録から load し直すときにも、この節と「戻りの契約」の規則 (RO map への書き込み、種類をまたぐ tail call、`SEC("xdp")` 以外の program など) を検査します。更新の前に、記録してある plugin を `vinbero plugin validate --type <種類>` で確かめてください。

**既知の残る穴**: `tailcall_ctx_map` (SID の action が入り、aux の判別が読みます)、`fdb_map`、`headend_l2_ext_map`、`sr_policy_map` への書き込みは静的検査だけに頼ります。静的検査は subprogram の中の解決できない書き込みを通すので、kfunc や dynptr から得た pointer と、kfunc に渡した callback の引数を通じた書き込みは止まりません。どの program も書かない `sr_policy_map` は、定義に `BPF_F_RDONLY_PROG` を付ければ閉じます。ほかの map では構造の変更が要ります (たとえば plugin から戻った後の built-in が `tailcall_ctx_map` の action を信用せず `sid_function_map` を引き直す)。別の課題として扱います。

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

### plugin 固有 map

ELF 内で `BPF_MAP_TYPE_HASH` / `PERCPU_ARRAY` などを独自に宣言すると、登録時に新規作成されます。`sdk/examples/simple-acl/` の `acl_deny_map` 参照。登録時の分類結果 (owned / shared RO / shared RW) は `vinbero plugin list -v` で確認できます。

### plugin aux (SID 単位の設定値)

SID ごとに異なる設定値を plugin へ渡したい場合、`sid_aux_entry.plugin_raw` (256 バイト) に任意の構造体を置けます。共有 map を増やさず、SID と 1:1 で構成を持てるのが利点です。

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

CLI からは aux の払い出し経路が 3 つあり、SID 1 件あたりで **どれか 1 つだけ** 指定できます (3-way mutually exclusive、2 つ以上指定すると `InvalidArgument`):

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

JSON の payload は 1 つの object です。`null` と、object の後ろに続くデータは拒否します。省いた field は 0 になるので、すべて 0 に戻すときは `{}` を渡します。

登録時の検証は `<program>_aux` の型もたどり、次の ELF を拒否します (`pkg/bpf/plugin_aux_layout.go`)。`plugin validate` でも確かめられます。

- 型の入れ子が 32 段を超えるか、型が自分自身を含む。struct、配列、typedef、`const` / `volatile` をそれぞれ 1 段と数えます。
- member が、それを含む構造体の範囲に収まらない。
- 上の表の well-known 型と同じ名前の型を、SDK と違う形で定義している。MAC とアドレスの型は同じ長さの `__u8` の配列、prefix の型は `__u8` の `prefix_len` と、アドレスの長さの `__u8` の配列 `addr` が必要です (どちらも bitfield でなく、byte の境界から始まる必要があります。`addr` の位置と padding は問いません)。encoder は名前で型を判別し、アドレス全体を書き込みます。

BTF に `<program>_aux` 型が無い場合は raw / index 経路だけが使えます。`plugin_aux_raw` / `plugin_aux_json` / `plugin_aux_index` は 3-way mutually exclusive で、どれも plugin の slot (32..63) の action でだけ受け付けます。

`SidFunctionGet` と `SidFunctionList` は、SID の aux の index を誰の所有かによらず出力専用の `aux_index` で返します。`plugin_aux_index` を返すのは、その SID の plugin の slot が所有する index (`PluginAuxAlloc` が返したもの) のときだけです。`plugin_aux_raw` / `plugin_aux_json` から daemon が割り当てた aux は、index を作成に渡しても所有者の検査で失敗するので、中身を `plugin_aux_raw` で返します (JSON で渡したものも bytes で返ります。渡した長さは記録していないので末尾の 0 の byte は省き、少なくとも 1 byte は返します)。どちらの場合も、この API で作った SID なら Get の結果をそのまま作成に渡せます (control-plane plugin が所有する SID は、これまでどおり所有者の検査で拒否します)。保留中の address では、元の作成が JSON か末尾に 0 の byte を持つ bytes だったとき、Get の結果は別の要求として扱います。

### 独立 aux のライフサイクル (`vinbero plugin aux`)

`plugin aux alloc/update` は `--json-file PATH` で JSON ファイルを受け取れます。
`--json-file`、inline の `--json`、`--raw` は同時指定できません。
Cplane が `LocalSID.AuxRaw` で作成した aux は host 管理であり、この独立 aux コマンドでは更新できません。
Cplane plugin の設定を変更し、同名で再登録して反映します。

`--plugin-aux-index` で SID から参照される aux は `sid_aux_map` 上で所有者タグ (`plugin:v1:<mapType>:<slot>` 形式) により保護されており、払い出した slot からしか書き換え / 解放できません。別 slot 経由で触ろうとすると `PermissionDenied` が返ります。SID が参照している間は解放できず、`free` は `FailedPrecondition` を返し、`purge` はその index を残して知らせます。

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

独立 aux は、`pin_maps: false` では **daemon 再起動で消失**します。`pin_maps: true` では `aux_owner_map` が pin されるので、`RecoverAuxIndices` が owner と index の使用状況を復元し、独立 aux も再起動を跨いで残ります。不要になった index は `vinbero plugin aux free` か `plugin aux purge` で解放します。詳しくは [`persistence.md`](persistence.md) を参照。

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

# 4. 解除
vinbero -s http://127.0.0.1:8080 \
    plugin unregister --type endpoint --index 32
```

登録は state file と同じ directory の `xdp-plugins/` に記録し、daemon は起動のたびに同じ ELF を同じ slot に load し直します。解除すると記録も消えます ([persistence.md](persistence.md#plugin-登録))。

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

`shared_ro` / `shared_rw` / `owned` は plugin ELF が参照した map の分類で、「plugin 固有 map」節の通り `owned` 側は登録時に新規作成された vinbero の管理外 map です。

## 観測

パケットキャプチャやデバッグには外部ツール [xdp-ninja](https://github.com/takehaya/xdp-ninja) を推奨します。

### `stats_map` (vinbero 全体の per-action 集計)

`vinbero.yml` で `enable_stats: true` にすると `stats_map` に per-action 統計 (`RX_PACKETS` / `PASS` / `DROP` / `REDIRECT` / `ABORTED`) が蓄積されます。`vinbero stats show` で参照:

```bash
vinbero stats show
# COUNTER     PACKETS  BYTES
# RX_PACKETS  ...
# PASS        ...
# DROP        ...
# REDIRECT    ...
# ABORTED     ...
```

これは「XDP 入口を抜けた全パケットの per-action 合計」で、**plugin ごとの呼び出し回数ではありません**。NDP / RA / MLD 等の背景 IPv6 パケットも同じ counter に加算されます。plugin 経由で `XDP_PASS` 等した場合もここに乗ります (plugin ELF の `enable_stats` もロード時に書き換えられます)。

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
- `sdk/examples/plugin-h-encaps/` : IPv4 の H.Encaps を headend_v4 plugin として書いたもの。同じ 2 つの test が builtin の H.Encaps と比べます
