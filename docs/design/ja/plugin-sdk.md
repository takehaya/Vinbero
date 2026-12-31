# Vinbero Plugin SDK

Vinbero の tail call ベースのプラガブルアーキテクチャを利用して、カスタム XDP プログラムを plugin として登録する方法を説明します。

plugin 作者向けの公開 API は `sdk/c/include/vinbero/` に集約されています。新規 plugin は `#include <vinbero/plugin.h>` だけで書き始められます。

## アーキテクチャと PROG_ARRAY slot

Vinbero は XDP メインから各処理ステージの PROG_ARRAY へ `bpf_tail_call` でディスパッチします。plugin は plugin 用の範囲の空き slot に登録します。それより下の index は組み込みの behavior（enum の値と同じ index）とその予約領域であり、登録できません。

| PROG_ARRAY | `--type` | ディスパッチ元 | 組み込みと予約 | plugin |
|---|---|---|---|---|
| `sid_endpoint_progs` | `endpoint`   | localsid + nosrh | 0-31 | 32-63 |
| `headend_v4_progs`   | `headend_v4` | headend IPv4     | 0-15 | 16-31 |
| `headend_v6_progs`   | `headend_v6` | headend IPv6     | 0-15 | 16-31 |
| `headend_l2_progs`   | `headend_l2` | headend L2       | 0-15 | 16-31 |

L2 headend の dispatcher が扱うのは、mode が H.Encaps.L2 または H.Encaps.L2.Red の circuit のフレームだけです。この判定は `src/headend/srv6_headend.h` の `headend_should_encaps_l2_any` が担い、`src/dispatch/l2_headend.c` の dispatcher は encap 先に選んだ entry の mode を tail call の index に使います。そのため、dispatcher が `headend_l2` の slot の plugin を呼ぶのは、mode にその slot 番号を指定した BD peer を経由するときだけです。具体的には、宛先 MAC の FDB entry がその peer を指す unicast フレームで呼ばれます。なお、別の headend plugin から tail call で渡すこともできます。詳しくは [戻りの契約](#戻りの契約) を参照してください。

## SDK ヘッダ

| ヘッダ | 内容 |
|---|---|
| `<vinbero/plugin.h>` | 主エントリ。`VINBERO_PLUGIN(name)`、`tailcall_ctx_read()`、`tailcall_epilogue()` |
| `<vinbero/maps.h>`   | 共有 eBPF map 宣言（`sid_function_map`、`fdb_map`、`stats_map` など） |
| `<vinbero/types.h>`  | `sid_function_entry`、`headend_entry`、`sid_aux_entry`、`headend_v4_key` / `headend_v6_key` の公開型 |
| `<vinbero/csid.h>` | NEXT の function SID の argument が 0 かどうかの判定と shift |
| `<vinbero/helpers.h>` | verifier 対策マクロ（`TAILCALL_BOUND_L3OFF`、`CALL_WITH_CONST_L3`、`TAILCALL_PARSE_SRH`、`TAILCALL_AUX_LOOKUP`） |
| `<vinbero/headend_l2_helpers.h>` | L2 回線と FDB の検索、split horizon と DF の判定 |

`<vinbero/plugin.h>` は共有 map の宣言を読み込みます。aux に SDK の BTF 型を使う場合は `<vinbero/types.h>`、C-SID の helper を使う場合は `<vinbero/csid.h>` も include します。

## plugin を書く

### 最小サンプル（パケットカウンタ）

`VINBERO_PLUGIN(name)` マクロが `SEC("xdp")` ラッパーを生成します。本体から `return XDP_PASS;` のように通常の int を返せば、ラッパーが `tailcall_epilogue` を経由して最終 return します。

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

この counter は、数えたパケットに `XDP_PASS` を返しません。`XDP_PASS` を返すと、パケットは SID を宛先にしたままカーネルへ渡ります。kernel がその SID をローカルに持たず、IPv6 forwarding が有効なら、SID を含む経路に従ってそのまま転送されることがあります。代わりに built-in の End へ tail call すると、End が segment list を進めて転送します。これにより、SID はパケットを数える End として動作します。その後の `return XDP_DROP;` は、End の slot が空のときだけ実行されます。`sdk/examples/plugin-counter/` は、この plugin に aux で増分を設定できるように拡張した例です。

`tctx` はディスパッチャが渡すコンテキスト、`ctx` は `struct xdp_md *` です。どちらも本体引数として受け取れます。

### コンテキスト (`struct tailcall_ctx`)

```c
struct tailcall_ctx {
    __u16 l3_offset;        // Ethからの距離 (14=タグなし, 18=VLAN, 22=QinQ)。DISPATCH_HEADEND_L2 では 0
    __u8  dispatch_type;    // DISPATCH_LOCALSID / DISPATCH_NOSRH / DISPATCH_HEADEND_V4/V6 / DISPATCH_HEADEND_L2 など
    __u8  inner_proto;      // DISPATCH_NOSRH時: nexthdr (IPIP/IPV6/ETHERNET)
    __u8  slot;             // tail call 先の slot (tailcall_epilogue が統計に使う)
    __u8  irb_routed;       // Symmetric IRB からの引き渡し
    union {
        __u16 svc_vlan_id;  // DISPATCH_SERVICE_RETURN 時のみ
        __u8  csid_end_seen;
    };
    __u32 vrf_id;           // 入口の VRF
    __u32 flow_hash;        // 内側の 5-tuple の hash (headend の dispatch 時)
    union {                 // 先頭から 16 byte の位置
        struct sid_function_entry sid_entry;  // Endpoint時
        struct headend_entry headend;         // Headend時
    };
};
```

定義は `src/core/xdp_tailcall.h` にあります。SID と headend の union は先頭から 16 byte の位置にあり、どちらの型として書かれたかは `dispatch_type` で判別できます。

各フィールドの主な用途は次のとおりです。

- `l3_offset` は verifier 対策として範囲をバウンドします。`VINBERO_PLUGIN` の本体では `if (l3_off > 22) return XDP_DROP;` と書きます。素の `SEC("xdp")` の entry では `TAILCALL_BOUND_L3OFF(tctx, l3_off)` がこのチェックを行い、自分で `tailcall_epilogue` を通して return します。`VINBERO_PLUGIN` の本体でこのマクロを使うと、ラッパーの epilogue が drop したパケットを二重に数えてしまいます。
- `sid_entry.aux_index != 0` の場合は `aux_index` で `sid_aux_map` を再 lookup します。0 は aux が未設定であることを示す sentinel 値です。
- headend 側では `headend` に `mode`、`num_segments`、`segments`、`src_addr`、`policy_id`、`group_id` などが入ります。

### NEXT-C-SID の宛先を shift する

[NEXT を宣言した local SID](cplane-plugin.md) では、IPv6 ヘッダ全体がパケット内に収まることを確認したうえで、宛先の 16 byte を `<vinbero/csid.h>` の helper に渡します。
パケットへの書き込みを entry 関数の外に置くため、helper は `__noinline` 関数の中で呼び出してください。
F3216 ではまず `vinbero_csid_f3216_arg_is_zero(da)` で argument を調べ、0 であれば終端の処理を行います。
0 以外であれば `vinbero_csid_f3216_shift(da)` で node と function を取り除き、後続の C-SID を block の直後に詰めて空いた末尾を 0 で埋めます。
F4816 と F3232 では両方の関数名の `f3216` をそれぞれ `f4816`、`f3232` に置き換えます。

shift 後に `XDP_PASS` を返すと、Linux が新しい宛先で FIB を引き、転送時に Hop Limit を減らします。
IPv6 転送を有効にし、次の node への経路を設定してください。
helper は plugin に組み込まれるため、次の SID が自ノード宛てであっても再 dispatch は行われません。
SRH がない場合、dispatcher は tunnel payload が IPv4・IPv6・Ethernet のパケットだけを plugin slot へ渡します。

### 戻りの契約

plugin は次のいずれかの方法で終了する必要があります。

1. リーフとして終了する場合は、`tailcall_epilogue(ctx, action)` を経由して return します。
2. ディスパッチャへ戻す場合は、登録した slot と同じ種類の PROG_ARRAY へ `bpf_tail_call` で渡します。`endpoint` の slot からは `sid_endpoint_progs`、`headend_v4`・`headend_v6`・`headend_l2` の slot からは `headend_v4_progs`・`headend_v6_progs`・`headend_l2_progs` を指定します。`service_return_progs` へはどの slot からも tail call できません。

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

組み込みの endpoint（`sid_endpoint_progs` の組み込み slot）は、`tailcall_ctx.vrf_id` が 0 でなければ処理せずに drop します。local SID は global VRF の入口にだけ使えるためです。

`endpoint` の plugin が `sid_endpoint_progs` の組み込み slot にパケットを渡すとき、組み込み側は `tctx->sid_entry`（`action` は plugin 範囲の `32..63`）に対して動き、plugin の SID の `sid_aux_entry` は読みません。

- 固有の aux を要する組み込み behavior は aux が `NULL` になります。`End.X`、`End.DX2`、`End.DX2V`、`End.DT2`、`End.DT2M`、`End.M.GTP4.E`、`End.M.GTP6.E`、`End.AS`、`End.AD`、`End.AM`、`uN`、`uA`、`uT`、`REPLACE-CSID`、`End.LBS` / `End.XLBS` はパケットを drop します。`End.B6` と `End.B6.Encaps` は SRH があるときだけパケットを drop し、SRH が無ければ kernel に渡します。ただし、送り返されるだけの tunnel の payload は `DECAP_PROTO_DROP` として drop します ([usid.md](usid.md#container-の終端処理))。
- 有効な SRH があり `Segments Left > 0` なら、`End.M.GTP6.D` は `args_offset` 0 で GTP-U を変換します。`End.M.GTP6.D.Di`（slot 19）は packet をそのまま Linux に渡します。どちらも、変換しない packet を Linux が送信元へ送り返すときは `SEGMENTS_LEFT_DROP` として破棄します。ただし `End.M.GTP6.D.Di` の UDP は破棄しません。
  `Segments Left = 0` または SRH がない場合、どちらも送り返されるだけの IPv4、IPv6、Ethernet の tunnel payload を `DECAP_PROTO_DROP` で破棄し、ほかは Linux に渡します。aux がないとき、SRH のない UDP は Linux に渡ります。
- 組み込みの L3 decapsulation（`End.DT4`、`End.DT6`、`End.DT46`、`End.DX4`、`End.DX6`、SRH の有無を問わない）は、decapsulation 先の VRF を `plugin_endt_vrf_map[sid_entry.aux_index]` だけから読みます。この grant を書けるのは `decap_vrf` 付きで local SID を確保した control plane plugin だけです。grant が無ければ `vinbero sid create` で作った plugin の SID も含め、入口の table へフォールバックせず drop します。
- SRH が正しく `Segments Left > 0` のとき、組み込みの `End`、`End.AN`、`End.T` は Hop Limit が 1 以下ならパケットを drop し、2 以上なら segment list を進めます。`USD` flavor の plugin SID で segment list の終端に達したとき、SRH 無し（reduced encap）では IPv4 / IPv6 payload に `plugin_endt_vrf_map` の VRF grant が必要で、無ければ drop します。Ethernet payload は変えずに kernel へ渡しますが、送り返されるだけのときは `DECAP_PROTO_DROP` として drop します。SRH あり（`Segments Left == 0`）では VRF grant 無しに入口 interface の table で IPv4 / IPv6 payload を decapsulate します。なお、`USD` flavor と grant を同時に設定する API はなく、`vinbero sid create` は flavor だけを、control plane plugin の `LocalSID` は grant だけを設定できます。

種類をまたぐ tail call を拒否するのは、`struct tailcall_ctx` の union を endpoint と headend の program が別々の型として解釈するためです。endpoint の plugin から H.Encaps へ渡すと、SID の flavor が segment 数として読まれてしまいます。その場合、segment には同じ CPU が直前に処理した別パケットの内容が使われます。組み込みの program の側でも `dispatch_type` を確認し、種類が合わない context は drop します。headend の 3 つの PROG_ARRAY の間では tail call できます。ただし、渡し先の program が想定するパケット形式であることは plugin 側で保証してください。たとえば `headend_l2` の slot では `l3_offset` が 0 になるため、VLAN タグ付きのフレームを `headend_v4_progs` の H.Encaps へそのまま渡すと IPv4 ヘッダを誤った位置から読んでしまいます。

`VINBERO_PLUGIN` を使う場合は、`return XDP_DROP;` のように通常の return を書くだけで構いません。ラッパーが必ず `tailcall_epilogue` を通して終了します。`TAILCALL_PARSE_SRH` などを直接書きたい高度なケースでは、`SEC("xdp") int name(...)` を自分で定義し、手動で `tailcall_epilogue` を呼んでください。

サーバーは登録時に静的検証を行い、上記契約を満たさない ELF と、許可された PROG_ARRAY 以外を指し得る `bpf_tail_call` を拒否します。条件によって呼び出し先の map が変わる場合は、どの経路の map も許可対象でなければなりません。service の復路用である `service_return_progs` には tail call できません。ELF が宣言していない map を使う命令（map の fd 番号を直接指定するものなど）や、間接ジャンプのように制御フローを追えない命令を含む ELF も拒否します。

パケットの送り先は、`tailcall_epilogue` か vinbero の PROG_ARRAY を通じてだけ決められます。そのため、次の helper を呼ぶ ELF も拒否します。

- `bpf_redirect`、`bpf_redirect_map`、`bpf_redirect_neigh`、`bpf_redirect_peer`、`bpf_xdp_output`
- `bpf_xdp_adjust_meta`。同じ port の tc ingress の program は、XDP の metadata に書かれた出口の device と next hop へパケットを送ります。詳細は [forwarding_model.md](forwarding_model.md#decap-後の転送) を参照してください。plugin が metadata を書き換えられると、grant の無い VRF の interface にも送信できてしまうため、plugin から tc の program へ値を渡す用途にも使えません。

静的検証はこれら以外の helper を拒否しません。`bpf_probe_read_kernel`、`bpf_probe_read_kernel_str`、`bpf_probe_read_user`、`bpf_probe_read_user_str` も使用できますが、書き込み先となる引数はほかの書き込みと同様に read-only 検査の対象になります。

プログラムは `SEC("xdp")` でなければなりません。型を示さない section 名（`SEC("plugin")` など）の program は XDP として検査し load します。cilium/ebpf は section 名を前方一致で型に結び付けるため、`SEC("tc_acl")` や `SEC("socket_filter")` のように別タイプの名前で始まる section はその型とみなされ拒否されます。`SEC("tc")` などのほかの型に加え、`SEC("xdp/devmap")`、`SEC("xdp/cpumap")`、`SEC("xdp.frags")` も拒否します。

ELF の検査で宣言を許可する map の型は次のとおりです。map-in-map の内側も同じです。

`HASH`、`PERCPU_HASH`、`LRU_HASH`、`LRU_PERCPU_HASH`、`ARRAY`、`PERCPU_ARRAY`、`LPM_TRIE`、`BLOOM_FILTER`、`QUEUE`、`STACK`、`RINGBUF`、`USER_RINGBUF`、`PERF_EVENT_ARRAY`、`STACK_TRACE`、`PROG_ARRAY`、`ARRAY_OF_MAPS`、`HASH_OF_MAPS`、`DEVMAP`、`DEVMAP_HASH`、`CPUMAP`、`XSKMAP`、`SOCKMAP`、`SOCKHASH`、`TASK_STORAGE`、`CGROUP_STORAGE`、`ARENA`。

`STRUCT_OPS`、`SK_STORAGE`、`CGROUP_ARRAY` など、この一覧にない型は未使用でも拒否します。実際の利用には kernel の制限もあります。たとえば `STACK_TRACE` は宣言できますが、XDP program からは使えません。

確実に統計を数えるには `VINBERO_PLUGIN` を使ってください。`tailcall_epilogue` を通らない return の静的検査は、entry 関数の各 exit 命令の手前 64 命令以内に `tailcall_epilogue` か `bpf_tail_call` の呼び出しがあるかだけを命令の並び順で見ています。

- 数えずに通る例として、別経路の呼び出しから 64 命令以内にある素の return や、`bpf_tail_call` が失敗した後の素の return は検査を通ります。ただし、その経路のパケットは `RX_PACKETS` には数えられますが、action と slot のカウンタには入りません。
- epilogue を通るのに拒否される例として、`tailcall_epilogue` を呼ぶ `__noinline` 関数で return する entry（`return finish(ctx, action);`）は、entry 関数内の呼び出しだけを見るため、64 命令以内に別経路の呼び出しが無ければ拒否されます。`finish` を `__always_inline` にするか、`finish` では action だけを返して entry で `return tailcall_epilogue(ctx, finish(ctx, action));` と書いてください。両方で epilogue を呼ぶと 1 パケットが二重に数えられます。

CLI から次のように事前チェックを実行できます。

```bash
vinbero plugin validate --prog plugin.o --program my_plugin --type endpoint
# --type は登録先の slot の種類。省略すると tail call の種類は、endpoint と headend が混ざっていないことだけを確かめる
# exit 0 = OK, 1 = 契約違反, 2 = ファイル/パースエラー、または --type の値が不正
```

サーバーと `vinbero plugin validate` は、過大なメモリ確保を防ぐため、ELF を parser に渡す前にサイズと構造を検査します。次の上限を超える ELF は拒否します。

| 対象 | 上限 |
|---|---|
| ELF ファイル | 4 MiB |
| 全 section の宣言サイズの合計（`.bss` を含む）、`.kconfig` の変数の合計 | 16 MiB |
| `.BTF` | 512 KiB |
| `.maps` | 1 MiB |
| section の数 | 512 |
| `.BTF` 内で名前引きの対象となる型の同名数（section 名、`.kconfig`、`.ksyms`、`.maps`、`<program>_aux`、CO-RE flavour の末尾 `___` 以降を除いて比較） | 512 |
| `.kconfig` の変数の数 | 1024 |
| `.kconfig` の変数名（1 個あたり） | 512 byte |
| parser が展開するデータの見積もり合計 | 128 MiB |
| symbol と `.kconfig` の名前検索の見積もり合計 | 4 GiB |

通常の plugin はこれらの上限を大きく下回ります。付属のサンプルはいずれも ELF が 100 KB 未満、`.BTF` が 18 KB 未満、展開後の見積もりが 2 MiB 未満です。同名型の上限は名前引きの対象となる型だけに適用されるため、clang が `bpf_printk` の書式文字列に生成する `f.____fmt.N` のような内部型は対象外です。

また、次の構造違反がある ELF も拒否します。

- map の定義が `.maps` に収まっていないか、実際より多い line info を宣言しています。
- `.values` を持つ map があるのに、`.maps` の alignment が 0 になっています。
- データ section（`.data`、`.rodata`、`.bss` など）内の symbol が section の外を指しています。
- debug 情報以外の section が圧縮されています。
- `.BTF`、`.BTF.ext`、`.maps` のいずれかが 2 つ以上含まれています。
- ELF が 64 bit 形式ではありません。

#### 静的解析の上限

ELF の parse が通った後、制御フローと pointer の dataflow 解析が kernel または解析器の上限を超える program を拒否します。

| 対象 | 上限 | 拒否時のメッセージ |
|---|---|---|
| program が参照する map の数 | 64 | `it uses more than 64 maps, which the kernel does not load` |
| program の命令数 | 1,000,000 | `it has more than 1000000 instructions, which the kernel does not load` |
| program の関数数（entry と subprogram の合計） | 256 | `it has more than 256 functions, which the kernel does not load` |
| basic block の数 | 65,536 | `its control flow is too complex to analyse (more than 65536 basic blocks)` |
| dataflow 解析の step 数 | 8,000,000 | `its control flow is too complex to analyse (more than 8000000 steps)` |

### 共有 map

`sr_policy_map` の key は従来どおり 32 bit の policy ID、value は 164 byte です。
旧版の header でビルドした plugin もそのまま登録でき、再起動時に復元できます。
plugin が読めるのは、入力順で最初に採用した segment list です。
weight による選択に使う `sr_policy_lists_map` は組み込みの headend 専用であり、SDK の header には宣言がありません。

plugin が同名で宣言すると、ロード時に vinbero の実 map に差し替えられます。共有 map はアクセス意図に応じて 2 カテゴリに分かれており、分類は `vinbero plugin list -v` で確認できます。

| カテゴリ | map 例 | 用途 | plugin の扱い |
|---|---|---|---|
| Read-Only (28 本) | `sid_function_map`, `sid_aux_map`, `headend_v4_map`, `headend_v6_map`, `mup_uplink_v4_map`, `mup_uplink_v6_map`, `headend_l2_map`, `fdb_map`, `bd_peer_map`, `bd_peer_reverse_map`, `esi_map`, `esi_peer_map`, `bd_peer_l2_ext_map`, `headend_l2_ext_map`, `bd_local_esi_map`, `dx2v_map`, `tailcall_ctx_map`, `ingress_vrf_map`, `ingress_policy_map`, `irb_policy_map`, `bd_irb_gw_map`, `svi_to_bd_map`, `ecmp_group_map`, `ecmp_path_map`, `ecmp_live_map`, `service_ingress_map`, `plugin_endt_vrf_map`, `sr_policy_map` | ルーティング / BD / ESI / SR Policy などの制御状態 | 読み取りのみ。`fdb_map`、`headend_l2_ext_map`、`tailcall_ctx_map` 以外の 25 本は kernel が書き込みを拒否します |
| Read-Write (13 本) | `scratch_map`, `stats_map`, `slot_stats_endpoint`, `slot_stats_headend_v4`, `slot_stats_headend_v6`, `slot_stats_headend_l2`, `slot_stats_service_return`, `sid_endpoint_progs`, `headend_v4_progs`, `headend_v6_progs`, `headend_l2_progs`, `ad_cache_map`, `service_return_progs` | 統計 / scratch / cache / PROG_ARRAY | `scratch_map` は 1 パケットの処理中の作業領域として書き込み可能です。`stats_map` と `slot_stats_*` は vinbero 全体の統計であり、`tailcall_epilogue` だけが書き込みます（直接書くと `vinbero stats show` の値が壊れます）。PROG_ARRAY は `bpf_tail_call` 専用で、`service_return_progs` へは tail call できません。plugin の状態は独自の map に置きます |

`<vinbero/maps.h>` が宣言する map のうち、owner tag（`aux_owner_map` と `*_owner_map`）は差し替えません。control plane が entry の持ち主を記録するための map であり、plugin 内では空の map になるため読まないでください。

以前の版では `sr_policy_map` も plugin 自身の空の map にしていましたが、現在は実 map に差し替わります。その複製に書き込んでいた plugin は `ro_enforce=warn` でも登録を拒否されます。起動時に登録記録から再ロードする場合も同様です。

#### RO map への書き込みを検査する

plugin を load する前に、validator は plugin が RO カテゴリの map に書き込めないことを静的解析で確かめます。`vinbero plugin validate` は同じ検査を server なしで実行します。拒否するパターンは次のとおりです。

- いずれかの経路で RO map を指し得る pointer を通じた `BPF_ST`、`BPF_STX`、`BPF_ATOMIC` の store は拒否します。
- そのような pointer を、helper の書き込み先引数へ渡す呼び出しは拒否します。
- entry 関数の本体で、書き込み先を既知の map か stack に絞り込めない store は拒否します。パケットに直接書き込む処理は、`sdk/examples/plugin-end/` の `plugin_end_process` のように `__noinline` 関数へ分離してください。
- entry 関数の本体で、helper の出力先を特定できない呼び出しは拒否します。ただし `bpf_xdp_load_bytes` の出力先がパケット内と判明する場合は通過します。

RO map の読み取りや、読み取り専用引数（lookup の key や `bpf_xdp_store_bytes` の入力など）への受け渡し、program 自身の stack（`R10`）への書き込みは許可されます。RO map の値を加工して使う場合は、先に stack か plugin 独自の map へ複製してください。

コマンド `vinbero plugin validate` は、RO 違反が 1 件でもあれば失敗します。server では `settings.validate.ro_enforce` により、ログに記録して load を続行する `warn`（既定）と、登録を拒否する `enforce` を切り替えられます。ただし、integrity map に届き得る書き込みは `warn` でも登録を拒否します。entry 本体での書き込み先不明な store や helper 呼び出しも同様です。integrity map とは dispatch や scope 検査が内容を信頼する共有 map であり、`fdb_map`、`bd_peer_map`、`bd_peer_reverse_map`、`esi_peer_map`、`mup_uplink_v4_map`、`mup_uplink_v6_map`、`tailcall_ctx_map`、`sid_aux_map`、`sid_function_map`、`sr_policy_map` の 10 本を指します。4 本の plugin 用 `PROG_ARRAY` は read-only ではないため、この検査の対象外として別途検証します。

静的解析は kernel の verifier より保守的であり、経路や `__noinline` 関数の呼び出し元を合流させて pointer の出どころを追跡します。そのため、RO map へ実際に書き込まないコードであっても、次の表のようにポインタや関数を共有する書き方は拒否されることがあります。

| 拒否される書き方 | 代わりの書き方 |
|---|---|
| 条件によって自分の map か RO map を指す 1 つの pointer 変数を通して書き込む | pointer 変数を分ける |
| RO map と自分の map の両方で同じ `__noinline` の lookup / 書き込み関数を共有する | 関数を `__always_inline` にするか、map・用途ごとに分ける |
| `__noinline` 関数に呼び出し元の stack 構造体を渡して pointer を書かせ、RO map の pointer と stack 領域が重なる | pointer は戻り値で返すか、関数を `__always_inline` にする |
| 変数の添字で読み書きする stack の `__u64` 配列と pointer を同じ関数内で混在させる | 添字が変数の配列は `__u32` にするか、自分の map に置く |
| 1 つの `bpf_map_peek_elem` 呼び出しに、経路ごとに Bloom filter（RO 値）と queue / stack（自前バッファ）を切り替えて渡す | 経路ごとに個別の `bpf_map_peek_elem` を呼ぶ |
| lookup 失敗時の NULL や未初期化変数を stack 経由で使い回して数値や長さの判定に使う | 定数の 0 を使うか、変数を先に `NULL` で初期化する |
| 長さの異なる定数で helper ラッパーの `__noinline` 関数を呼び、出力先より上の stack に pointer を退避する | 長さごとに関数を分けるか、`__always_inline` にする |

helper の呼び出しでは、書き込み先となる引数ごとに検査します。`bpf_map_update_elem` などの map 更新系だけでなく、`bpf_xdp_load_bytes` の出力先、`bpf_fib_lookup` の `params`、`bpf_check_mtu` の `mtu_len` のような出力引数へ RO map の pointer を渡す呼び出しも拒否します。`bpf_map_peek_elem` の値引数は、queue や stack の map では書き込み先として拒否し、Bloom filter（map-in-map から取得したものを含む）では検索入力として許可します。一覧にない helper や kfunc は保守的に全引数を書き込み先として扱います。kfunc の引数数は ELF の `.ksyms` 宣言から決定し、宣言が特定できない場合は全引数レジスタを書き込み扱いとします。なお、`bpf_for_each_map_elem` では callback 内部も検証し、RO map の key と値を読むだけの callback は許可して書き込みだけを拒否します。

#### 共有 map の中身は宣言できない

ELF が共有 map（RO と RW の両方）に `.values` などで初期値を宣言している場合、`ro_enforce` の設定によらず登録を拒否します。PROG_ARRAY の中身は loader が実 map に書き込むため、登録先の slot 以外にある組み込み program まで上書きしてしまう恐れがあります。その他の共有 map も vinbero が管理するため、初期値は宣言できません。`<vinbero/maps.h>` の宣言は初期値を持たないため、そのまま利用できます。

plugin 独自の map-in-map（`ARRAY_OF_MAPS` / `HASH_OF_MAPS`）の `.values` に共有 map を入れることも禁止します。内側の map への書き込みが共有 map への書き込みとして検知できなくなるためです。plugin 独自の map は入れられます。また、plugin 独自の `PROG_ARRAY` の `.values` に `--program` 以外の program を入れた ELF も拒否します。ロードと検査の対象は `--program` の 1 本だけだからです。

1 つの ELF に複数の program を含めて別々の slot に名前で登録できますが、検査対象は常に `--program` で指定した 1 本だけです。複数 program が共有する `__noinline` 関数で引数から tail call 先の `PROG_ARRAY` を選ぶ場合は、1 つの program 内のすべての経路で同じコンパイル時定数を引数に直接渡してください。引数が実行時値（スタック経由、変数演算、経路ごとの異なる定数など）とみなされると、到達可能なすべての `PROG_ARRAY` が宛先候補として扱われます。endpoint と headend の `PROG_ARRAY` が混在すればどの slot 種別でも拒否され、headend の 3 本の間であれば headend slot として通過します。

以前の版で登録して記録が残っている plugin も、起動時に同じ検査を受けます。拒否された plugin の slot は空のままとなり、理由が警告ログに出力されます。

#### kernel が拒否する RO map

RO カテゴリの 28 本のうち 25 本は `BPF_F_RDONLY_PROG` 付きで作成します。この flag を持つ map には、どの BPF program も書き込めません。verifier が map の値への store と atomic、値を書き換える helper の引数、`bpf_map_update_elem` / `bpf_map_delete_elem` を `write into map forbidden` で拒否します。verifier はポインタの出どころを正確に追跡します。そのため、kfunc が返した pointer を subprogram で書くなど、静的検査では追えない書き込みも確実に止まります。control plane の syscall からの書き込みは従来どおり行えます。

ただし、結果を書き込む引数を読み取り専用として宣言している一部の helper には例外があります。対象となる kernel バージョンでは、次の引数へ RO map の値を渡しても verifier が拒否しません。

| helper | 書き込む引数 | 読み取りと宣言している kernel |
|---|---|---|
| `bpf_fib_lookup` | `params`（lookup が成り立つ値のとき） | 6.18 まで |
| `bpf_snprintf`、`bpf_snprintf_btf` | `str` | 6.18 まで |
| `bpf_check_mtu` | `mtu_len` | 6.6 |
| `bpf_strtol`、`bpf_strtoul` | `res` | 6.6 |

これらについては静的検査が RO の 28 本のいずれかの値を渡す plugin を検出して拒否します。integrity map 以外の map では、`ro_enforce=warn` のときにログ出力だけで続行します。

残る 3 本のうち、vinbero 自身の program が書き込むのは `fdb_map` と `tailcall_ctx_map` だけです。一方、`headend_l2_ext_map` は control plane だけが書き込みますが、値の pointer を global 関数へ渡す都合で `BPF_F_RDONLY_PROG` が付いていません。この 3 本への plugin からの書き込みを防ぐのは静的検査だけです。このうち integrity map である `tailcall_ctx_map` と `fdb_map` への書き込みは、`ro_enforce` の設定によらず validator が拒否します。

25 本の `BPF_F_RDONLY_PROG` 付き map への書き込みは破壊的な変更となり、`ro_enforce=warn` でも登録時に kernel の verifier が `write into map forbidden` で失敗させます。`warn` で通過するのは、integrity map ではない `headend_l2_ext_map` への書き込みと、上の表の helper 経由の書き込みだけです。既存の out-of-tree plugin は次のように修正してください。

- 25 本の共有 RO map に書き込まないでください。plugin 自身の状態は ELF で独自に宣言した map に置きます。
- control plane に変更を反映したい状態は、cplane plugin の宣言や RPC 経由で渡してください。
- 古い SDK の header でビルドした plugin も、loader が共有 map の flag と容量を実 map に合わせて差し替えるためそのまま登録できます。書き込みを含む plugin と、RO map の値 pointer を非 static な `__noinline` 関数へ渡して verifier に書き込みとみなされる plugin だけが拒否されます。

起動時に登録記録から再ロードする際にも、この節および [戻りの契約](#戻りの契約) の規則を検査します。RO map への書き込み、種類をまたぐ tail call、`SEC("xdp")` 以外の program などが対象です。更新前に、記録済みの plugin を `vinbero plugin validate --type <種類>` で確認してください。

なお、`tailcall_ctx_map`、`fdb_map`、`headend_l2_ext_map` の 3 本は `BPF_F_RDONLY_PROG` を持たないため、書き込み防止は静的検査に依存しています。subprogram 内で kfunc や dynptr、callback 引数から得た pointer への書き込みは、静的検査では検出できません。

### headend map の key

headend 用の LPM trie である `headend_v4_map` と `headend_v6_map` は、`{vrf_id, prefix}` を key に持ちます。key の型は `struct headend_v4_key`（12 byte）と `struct headend_v6_key`（24 byte）です。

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

`bpftool map dump` で見える raw key もこの形です。little-endian のホストで vrf_id 0 の `10.1.2.0/24` は `38 00 00 00 00 00 00 00 0a 01 02 00` (prefixlen 56)、`2001:db8::/64` は prefixlen 96 です。CLI は元の prefix 長を表示し、`vinbero headend-v4 list` は VRF を 1 列の `VRF` にまとめます。JSON と RPC では `vrf_name` と `vrf_id` が別の field です。

この key は `VINBERO_SDK_VERSION` 5 以降の header で定義されています。登録時の検証は、plugin が宣言した `headend_v4_map` / `headend_v6_map` の BTF key 型名が `headend_v4_key` / `headend_v6_key` であることを確かめ、違えば header の更新を促すエラーで拒否します。BTF の無い ELF でも、key サイズが合わなければロード時の map 差し替え (`MapReplacements`) が拒否します。`<vinbero/maps.h>` は共有 map をすべて宣言するので、これを include する plugin は v5 以降の header でビルドし直してください。

SDK v8 では、`struct headend_entry` を作るときに padding を含めて全体を 0 で初期化してください。
組み込みの headend に tail call で渡す場合も同じです。
旧 `_pad_policy` の 2 byte を `fold_csid_len` と `fold_slots` に使います。
0 のままなら service SID を畳み込みません。
ここに値が残ると、その plugin が渡したパケットのカプセル化が変わることがあります。
共有する SR Policy は書き換えません。
構造体の大きさとほかの field の位置は v7 と同じです。

SDK v8 から、共有 map の値の構造体 `struct headend_entry`、`struct sid_aux_entry`、`struct service_ingress_entry` と `struct tailcall_ctx` のアライメントは、従来の 1 バイト境界から 4 バイト境界に変わりました。全体の大きさとオフセットは変わりません。自分の構造体の中で、大きさが 4 の倍数でないメンバー（たとえば `__u8` 1 個）の後ろにこれらを置いている場合は、ビルドし直すと手前に padding が入ります。その map にユーザー空間から書き込むプログラムのオフセットも確認してください。

plugin や map を直接書く処理で `policy_id` を設定する場合は、その entry が転送に使われる間、policy への参照を保持してください。
BGP 経路から ID を写すだけでは参照数は増えません。
最後の候補を取り下げて最後の経路が参照を手放すと、BGP の applier はその ID を再利用できます。

### plugin 固有 map

ELF 内で `BPF_MAP_TYPE_HASH` / `PERCPU_ARRAY` などを独自に宣言すると、controller に割り当てたものを除き、登録時に ELF が宣言する初期値で新規作成されます。例として `sdk/examples/simple-acl/` の `acl_deny_map` を参照してください。登録時の分類結果（owned / shared RO / shared RW）は `vinbero plugin list -v` で確認できます。

[controller](cplane-plugin.md) に割り当てられるのは、ELF で初期値を指定していない `HASH`、`ARRAY`、`PERCPU_HASH`、`PERCPU_ARRAY`、`LPM_TRIE` です。
controller に紐付けられる slot は `endpoint`、`headend_v4`、`headend_v6` に限ります。map 名は `[A-Za-z_][A-Za-z0-9_]{0,63}` に一致する必要があります。
user space から読み書きできる設定にします。
LRU は宣言した key を追い出すことがあるため対象外です。
選択した program が直接参照する map であれば、別の map の内側でも使えます。
XDP program もこの map に書き込めます。
登録時の検査で書き込みが見つかると、host は controller に map を割り当てるときに一度だけ、map 名を添えて警告を出します。
外側の map を経由した書き込みなど、検査で見つからない場合もあります。
program が読むだけなら `BPF_F_RDONLY_PROG` を付けてください。

[controller の宣言](cplane-plugin.md#xdp-program-の-map-に書き込む) で値が変わらない行はそのまま残ります。
値が変わった行は packet 数なども含めて丸ごと書き換えます。
差し替え先の program には slot に入れる前に同じ map を渡します。
map の名前、種類、flag、容量は変えられません。
key と value のサイズや BTF の型名も同じにしてください。
これらを変える差し替えや program の登録解除は、controller 名を示して `FAILED_PRECONDITION` で拒否されます。
形を変えるときは先に controller の登録を解除してください。

### plugin aux (SID 単位の設定値)

SID ごとに異なる設定値を plugin へ渡したい場合、`sid_aux_entry.plugin_raw` (256 バイト) に任意の構造体を置けます。共有 map を増やさず、SID と 1:1 で構成を持てるのが利点です。aux の index を持つのは `endpoint` の SID（`sid_function_entry.aux_index`）だけです。CLI の `vinbero plugin aux` は `--map-type headend_v4|headend_v6|headend_l2` も受け付けますが、`headend_entry` には `aux_index` が無いため headend plugin へは index が渡りません。headend entry や BD peer から aux を参照することもできません。headend plugin から `sid_aux_map` を宣言して任意の index を参照すること自体は可能です。しかし、どの index がどの entry のものかを判別できないため、headend の設定は plugin 固有の map に置いてください。

plugin 作者は `struct <program>_aux` という名前で構造体を宣言し、`VINBERO_PLUGIN_AUX_TYPE` マクロで BTF に残します。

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

CLI で aux を指定するフラグは 4 つあり、SID 1 件あたりでどれか 1 つだけ指定できます。2 つ以上指定すると CLI は送信前に拒否し、RPC の `SidFunctionCreate` はその SID を応答の `errors` (`plugin_aux_raw / plugin_aux_json / plugin_aux_index are mutually exclusive`) に入れて同じリクエストのほかの SID の処理を続けます。リクエスト全体に関わるエラー (locator service が設定されていない `locator_ref` など) は、その SID 以降を処理せずに RPC を終わらせます。

| フラグ | 挙動 | 用途 |
|---|---|---|
| `--plugin-aux-json '<json>'` | サーバが BTF レイアウトに encode して SID の aux index を自動払い出し。SID 削除で aux も解放 | 一番シンプル。SID と aux を 1:1 で扱う場合 |
| `--plugin-aux-json-file <path>` | ファイルから JSON を読み込み、上と同様に index を自動で払い出す | JSON をファイルで管理する場合 |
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

SDK は `sdk/c/include/vinbero/types.h` で次の well-known 型を提供しています。encoder はこれらの型を判別し、人間が読み書きしやすい文字列形式を受け付けます。

| 型 | JSON での書き方 | バイナリ |
|---|---|---|
| `vinbero_mac_t` | `"aa:bb:cc:dd:ee:ff"` (`:` / `-` / 連続 hex 可) | `[6]u8` |
| `vinbero_ipv4_t` | `"10.0.0.1"` | `[4]u8` (network order) |
| `vinbero_ipv6_t` | `"fc00::1"` | `[16]u8` (network order) |
| `struct vinbero_ipv4_prefix_t` | `"10.0.0.0/24"` | `{prefix_len u8, _pad[3], addr [4]u8}` |
| `struct vinbero_ipv6_prefix_t` | `"fc00::/48"` | `{prefix_len u8, _pad[7], addr [16]u8}` |
| プレーン整数 | `42` または `"42"` / `"0x2a"` (JSON の数は `1.5e3` や `2.0` のように小数や指数で書いてもよいが、整数をちょうど表すものに限る。field の範囲を超える値は拒否。`__u64` の負の値だけは 2 の補数のまま入る) | native endian |
| `__u8[N]` 配列 | `"aabbccdd..."` (hex 短縮) or `[170, 187, ...]` / `["0xaa", "0xbb", ...]` | そのままバイト列 |

SDK の prefix 型には `{"prefix_len": 24, "addr": "10.0.0.0"}` の形も使えます。両方の field が必須であり、`prefix_len` は IPv4 で 32、IPv6 で 128 までです。`addr` は field の型に合わせて記述するため、`vinbero_ipv4_t` / `vinbero_ipv6_t` ではなく `__u8` の配列で宣言した `addr` には `"0a000000"` のような hex 文字列を指定します。

JSON の payload は 1 つの object です。`null` や、object の後ろに続くデータは拒否します。省略した field は 0 になるため、すべて 0 に戻すときは `{}` を渡します。BTF の JSON encoder が対応する型は、struct・配列・typedef・`const` / `volatile`・1/2/4/8 byte の整数と、上の SDK 型です。`enum`・`union`・pointer・bitfield の member は JSON での encode を拒否します。ただし省略した `enum`・`union`・pointer の member は encode されないため、それらを省略すれば JSON でも利用できます。bitfield の member は省略しても失敗するため、そのような aux は raw bytes（`--plugin-aux-hex`）で渡してください。なお、`enum`・`union`・pointer を含む aux struct であっても plugin の登録自体は通ります。`enum` を JSON で設定したい場合は、固定幅整数（`__u8`、`__u32`）で宣言してください。

登録時の検証および `vinbero plugin validate` は `<program>_aux` の型レイアウトも検査し、次の ELF を拒否します。

- 型の入れ子が 32 段を超えているか、型が自分自身を含んでいます。struct、配列、typedef、`const` / `volatile` をそれぞれ 1 段として数えます。
- member が、それを含む構造体の範囲に収まっていません。
- 上の表の well-known 型と同じ名前の型が、SDK と異なる形で定義されています。MAC とアドレスの型は同じ長さの `__u8` 配列が必要です。prefix の型は `__u8` の `prefix_len` とアドレス長の `__u8` 配列 `addr` が必要であり、どちらも bitfield ではなく byte 境界から始まる必要があります。なお、`addr` の位置と padding は問いません。encoder は名前で型を判別し、アドレス全体を書き込みます。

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

独立 aux、組み込み SID、control-plane plugin の SID は `sid_aux_map` を共有します。
`settings.entries.sid_function.capacity` は既定で 1,024 枠です。index 0 は予約済みなので使えるのは既定で 1,023 枠、map を大きくしても最大 65,535 枠です。
使用中の index と owner は `vinbero plugin aux list` で確認できます。

### Go SDK (`sdk/go/plugin`)

カスタムコントローラから使う場合、`github.com/takehaya/vinbero/sdk/go/plugin` パッケージの `PluginAux[T]` generic wrapper で RPC をラップできます。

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

`Alloc` / `Update` は `json.Marshal` の結果をサーバの BTF で C レイアウトに encode し、`Get` は raw bytes を `binary.Read(NativeEndian)` で復元します。型引数 `T` は次の 4 つの規則に従う必要があります。

- 固定サイズである必要があります。slice、map、pointer、string に加え、`int`、`uint`、`uintptr` も使えません。
- field は C struct と同じ順に並べ、JSON tag は BTF の member 名に合わせ、padding の field 名は `_` にしてください。`binary.Read` は名前の付いた非公開 field を設定できません。
- C が member の前に置く padding は、上の例のように `_` field として宣言してください。サーバは各 member を C の offset に書き込みますが、`binary.Read` は field を詰めて読みます。入れ子の struct や配列の要素が padding で終わるときは、その型の末尾で宣言します。`__attribute__((packed))` を付けた C struct に対応する型では、代わりに `_ plugin.Packed` field を宣言します。その中に入れ子にした struct は padding を保ちます。
- サイズは 256 byte（`SidAuxPluginRawMax`）以下である必要があります。`_ plugin.Packed` を宣言した型では field の大きさの合計で判定します。上限を超えると `NewPluginAux` が panic します。

固定サイズでない `T`、名前の付いた非公開 field を持つ `T`、C の padding を宣言していない `T` に対しては、`Get` が RPC の前にエラーを返します。padding の宣言漏れは、Go の layout での各 field の offset と `binary.Read` が読む offset を比べて検出します。controller が動く 64 bit の host では、Go の layout は C の layout と一致します。制約の詳細は `sdk/go/plugin/doc.go` にも記載しています。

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

plugin のディレクトリの Makefile は `sdk/c/Makefile.plugin` をテンプレートとして使えます。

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

登録は state file と同じ directory の `xdp-plugins/` に記録し、daemon は起動のたびに同じ ELF を同じ slot へ再ロードします。登録を解除すると記録も削除されます。詳細は [persistence.md](persistence.md#plugin-登録) を参照してください。

### 登録済み plugin の差し替え

すでに登録されている slot へ再度登録すると、`plugin unregister` を挟まずに `BPF_ANY` でその場に program が差し替わります。

1. 新しい ELF を `vinbero plugin validate --prog plugin.o --program <name> --type <kind>` で検証します。
2. 同じ `--type` と `--index` で `vinbero plugin register` を実行します。
3. `vinbero plugin list -v` で稼働中の program と map を確認します。

その slot を指す SID、headend entry、BD peer と、slot が所有する独立 aux の index はそのまま残ります。controller に割り当てていない plugin 固有の map は新しく作られ、新しい ELF の初期値から始まります。前の program が書いたカウンタや table の entry は引き継ぎません。`xdp-plugins/` の記録は書き込みごとに原子的に置き換わります。load がエラーを返すと daemon は前の記録に戻します。復元に失敗した場合や、program を差し替えた後の記録完了に失敗した場合は、`vinbero plugin list -v` で稼働中の slot を確認し、再起動の前に登録し直してください。slot の更新途中で登録が panic すると、その slot は一覧に出ず記録も未完了のまま残るため、再起動前に登録し直してください。起動時は未完了の記録を読み飛ばします。

### 空の slot の扱い

plugin を登録する前、`plugin unregister` の後、または起動時に記録からの再 load に失敗したときは、plugin の slot は空になります。再 load に失敗すると、`could not load a recorded XDP plugin again; its slot stays empty`、`an XDP plugin record could not be read; its slot stays empty`、または `an XDP plugin registration did not complete before the daemon stopped; its slot stays empty until it is registered again` がログに出力されます。BGP の auto-advertise が有効な場合、`endpoint` slot への `plugin unregister` は program 削除に先立って経路広告を撤回します。対象は、その slot に向かう claimed SID を持つ VRF です。

SRH の無いパケットが plugin の `endpoint` slot に届くのは、中身が IPv4、IPv6、Ethernet のときだけです。それ以外は入口では headend の判定に進み、再 dispatch では kernel へ戻り、slot は呼ばれません。

稼働中の plugin を差し替えるときは、先に登録を解除せず、同じ slot に登録し直してください。
plugin の処理が必須なら `drop` を選びます。`linux` を選べるのは、その slot を共有するすべての entry でホストの経路を使っても安全な場合だけです。

[設定](configuration.md#settingsempty_plugin_slots) の `settings.empty_plugin_slots` で、入口の SID と IRB 以外の L3 headend の動作を選べます。`drop` は常に破棄し、`linux` は後続の headend 判定もせず Linux に渡します。どちらも FIB を引かないので、受信ポートから VLAN device、bridge、macvlan の先の VRF が見えなくても指定どおりに動作します。context の書き込みに失敗した場合は常に `PKT_PARSE_DROP` で破棄します。

次の表は既定の `auto` の動作です。L2、IRB、別のローカル SID への引き渡しはどの設定でも同じです。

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

map の一覧を省略した verbose モードの出力例です。

```
MAP_TYPE  SLOT  PROGRAM         AUX_TYPE            REGISTERED
endpoint  32    plugin_counter  plugin_counter_aux  2026-04-23T10:15:00Z
  endpoint/32:
    shared_ro: [bd_irb_gw_map, ..., sid_aux_map, ..., tailcall_ctx_map]
    shared_rw: [ad_cache_map, ..., scratch_map, ..., slot_stats_endpoint, ..., stats_map]
    owned:     [.rodata, aux_owner_map, ..., plugin_counter_map, sid_function_owner_map]
```

`shared_ro` / `shared_rw` / `owned` は plugin ELF が宣言した全 map の分類で、未使用の宣言も含みます。SDK のヘッダでビルドした counter の例では、共有の読み取り専用 map が 28 個、読み書き可能な map が 13 個です。`owned` には `.rodata`、`plugin_counter_map` と、差し替えずに残った 9 個の `*_owner_map` が入ります。[plugin 固有 map](#plugin-固有-map) のとおり、`owned` には controller が管理する map も含まれます。

## 観測

パケットキャプチャやデバッグには外部ツール [bpf-ninja](https://github.com/takehaya/bpf-ninja) を推奨します。

### `stats_map` (vinbero 全体のカウンタ)

`vinbero.yml` で `enable_stats: true` にすると、`vinbero stats show` は `stats_map` の全カウンタを表示します。`RX_PACKETS` は入口で 1 回数え、続く 4 件が action ごとの合計（`PASS` / `DROP` / `REDIRECT` / `ABORTED`）です。その後ろには、EVPN の split horizon や BUM 転送、decapsulation や adjacency の全体カウンタが並びます。さらに hand-over、[C-SID の処理](usid.md)、各種 drop 理由のカウンタも表示されます。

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

`RX_PACKETS` は入口でパケットを 1 回数えます。4 つの action カウンタは最終的な action を、残りのカウンタは各事象を数えるため、同じパケットが複数に計上されます。これらは plugin ごとの呼び出し回数ではありません。NDP / RA / MLD などの背景 IPv6 パケットも同じカウンタに加算されます。plugin 経由で `XDP_PASS` などを返した場合も計上されます。なお、plugin ELF の `enable_stats` もロード時に書き換えられます。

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

ping が 3 回 plugin slot 32 に届いた例です。packet 数が 0 の行も表示するには `--all` を付けます。

```
MAP       SLOT  NAME                   PACKETS  BYTES
endpoint  32    plugin:plugin_counter  3        594
```

内部では 5 本の PERCPU_ARRAY（`slot_stats_endpoint` / `slot_stats_headend_v4` / `slot_stats_headend_v6` / `slot_stats_headend_l2` / `slot_stats_service_return`）を `tailcall_epilogue` がインクリメントしています。`enable_stats` gate で on/off され、無効時は分岐 1 つで早期 return します。

### plugin 固有カウンタ

plugin 内で deny した回数や送信元 IP 別の集計など、ロジック固有の計数は plugin ELF 内で独自の `BPF_MAP_TYPE_PERCPU_ARRAY` や `HASH` を宣言して記録します。最小例は `sdk/examples/plugin-counter/plugin.c` の `plugin_counter_map` であり、次のように bpftool を使ってユーザー空間から読み取れます。

```bash
MAP_ID=$(sudo bpftool map show | awk '/name plugin_counter/ { sub(":","",$1); print $1; exit }')
sudo bpftool map dump id "$MAP_ID"
```

`vinbero plugin list -v` は `PluginList` RPC が返した ELF の map 名をそのまま表示します。Linux が保持するのは先頭 15 byte までです。
`plugin_counter_map` なら `bpftool map show name plugin_counter_` を実行し、同名の map が複数あれば ID を確認してください。Go SDK から owned map の FD を取得する経路（`Map[K,V]` generic wrapper）は今後の課題です。

## サンプル plugin

- `sdk/examples/plugin-counter/` は per-CPU カウンタです。aux の `increment` 値を JSON で指定して増分を可変にできる三台ルータ E2E デモです。
- `sdk/examples/plugin-acl-prefix/` は外側 IPv6 送信元の prefix マッチ ACL です。`vinbero_ipv6_prefix_t` を aux で渡し、同一 plugin slot を複数 SID で使い分ける E2E デモです。
- `sdk/examples/simple-acl/` は hash map による IPv6 ソースアドレス deny-list であり、`CALL_WITH_CONST_L3` マクロの使用例です。通過パケットを built-in の End に渡す挙動を `pkg/bpf/plugin_slot_forward_test.go` が検証します。
- `sdk/examples/plugin-end/` は SRv6 End を endpoint plugin として実装し、パケット書き換えを subprogram に置いた例です。`pkg/bpf/plugin_slot_bench_test.go` が built-in の End と出力・性能を比較し、FIB 解決時にカーネルへ渡すパケットを `pkg/bpf/plugin_slot_forward_test.go` が検証します。
- `sdk/examples/plugin-h-encaps/` は IPv4 の H.Encaps を `headend_v4` plugin として実装した例です。同じ 2 つのテストが組み込みの H.Encaps と比較します。
- `sdk/examples/plugin-l4lb/` は controller が管理する Maglev table を使い、`headend_v4` slot で IPv4 の負荷を分散します。
- `sdk/examples/plugin-counter-l2/` は `headend_l2` の slot で BD ごとにフレームを数え、組み込みの H.Encaps.L2 に渡す例です。
- `sdk/examples/plugin-custom-sh/` は `<vinbero/headend_l2_helpers.h>` を使い、`headend_l2` の slot で送信側の EVPN split horizon を行う例です。
- `sdk/examples/plugin-custom-behavior/` は `sdk/examples/cplane-custom-behavior/` と対になる独自 SRv6 endpoint behavior の data plane 側です。NEXT の container を shift するか、VRF grant を通じて組み込みの End.DT4 に渡します。
- `sdk/examples/plugin-custom-cdplane-behavior/` は `sdk/examples/cplane-custom-cdplane-behavior/` と対になり、BTF aux の外側 IPv6 送信元 prefix の条件を通ったパケットを組み込みの End.DT4 に渡します。
- `sdk/examples/plugin-opaque-session/` は `sdk/examples/cplane-opaque-session/` と対になり、raw aux の session 引数と一致する 32 bit の SID 引数を持つパケットを組み込みの End.DT4 に渡します。
- `sdk/examples/plugin-counter-evil/` と `sdk/examples/plugin-slot-evil/` は、`make sdk-test-negative` が検証する負の例です。
