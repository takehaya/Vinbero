# Vinbero Plugin SDK

Vinberoのtail callベースのプラガブルアーキテクチャを利用して、カスタムXDPプログラムをプラグインとして登録する方法を説明します。

プラグイン作者向けの公開APIは `sdk/c/include/vinbero/` に集約されています。新規プラグインは `#include <vinbero/plugin.h>` だけで書き始められます。

## アーキテクチャと PROG_ARRAY スロット

Vinbero は XDP メインから各処理ステージの PROG_ARRAY へ `bpf_tail_call` でディスパッチします。プラグインは組み込みと予約を避けた範囲の空きスロットに登録します。

| PROG_ARRAY | ディスパッチ元 | 組み込み | RFC予約 | プラグイン |
|---|---|---|---|---|
| `sid_endpoint_progs` | localsid + nosrh | 0-21 | 22-31 | **32-63** |
| `headend_v4_progs`   | headend IPv4    | 0-7  | 8-15  | **16-31** |
| `headend_v6_progs`   | headend IPv6    | 0-7  | 8-15  | **16-31** |

## SDK ヘッダ

| ヘッダ | 内容 |
|---|---|
| `<vinbero/plugin.h>` | 主エントリ。`VINBERO_PLUGIN(name)`、`tailcall_ctx_read()`、`tailcall_epilogue()` |
| `<vinbero/maps.h>`   | 共有eBPFマップ宣言 (`sid_function_map`, `fdb_map`, `stats_map`, ...) |
| `<vinbero/types.h>`  | `sid_function_entry`、`headend_entry`、`sid_aux_entry`、`headend_v4_key` / `headend_v6_key` の公開型 |
| `<vinbero/helpers.h>` | verifier対策マクロ (`TAILCALL_BOUND_L3OFF`, `CALL_WITH_CONST_L3`, `TAILCALL_PARSE_SRH`, `TAILCALL_AUX_LOOKUP`) |

`<vinbero/plugin.h>` は他の必要ヘッダを間接 include するので、普通は `<vinbero/plugin.h>` と `<vinbero/maps.h>` だけで十分です。

## プラグインを書く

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

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
```

`tctx` はディスパッチャが渡すコンテキスト、`ctx` は `struct xdp_md *`。どちらも本体引数として受け取れます。

### コンテキスト (`struct tailcall_ctx`)

```c
struct tailcall_ctx {
    __u16 l3_offset;        // Ethからの距離 (14=タグなし, 18=VLAN, 22=QinQ)
    __u8  dispatch_type;    // DISPATCH_LOCALSID / DISPATCH_NOSRH / DISPATCH_HEADEND
    __u8  inner_proto;      // DISPATCH_NOSRH時: nexthdr (IPIP/IPV6/ETHERNET)
    union {
        struct sid_function_entry sid_entry;  // Endpoint時
        struct headend_entry headend;         // Headend時
    };
};
```

主な用途:

- `l3_offset`: verifier 対策に `TAILCALL_BOUND_L3OFF(tctx, l3_off)` か `if (l3_off > 22)` でバウンドする
- `sid_entry.aux_index != 0` なら `aux_index` で `sid_aux_map` を再 lookup (0 は "aux なし" sentinel)
- Headend 系なら `headend` に segments/flavor 等が入る

### 戻りの契約

プラグインは以下のいずれかで終わる必要があります:

1. **リーフ**: `tailcall_epilogue(ctx, action)` を経由して return
2. **ディスパッチャへの戻し**: `sid_endpoint_progs` / `headend_v4_progs` / `headend_v6_progs` のいずれかへ `bpf_tail_call`

```c
/* OK — リーフ */
return tailcall_epilogue(ctx, XDP_PASS);

/* OK — 別スロットに委譲してフォールバック */
bpf_tail_call(ctx, &sid_endpoint_progs, next_action);
return tailcall_epilogue(ctx, XDP_DROP);

/* NG — 統計が記録されない */
return XDP_DROP;

/* NG — 自作 PROG_ARRAY へは脱出できない */
bpf_tail_call(ctx, &my_private_progs, 0);
```

組み込みの endpoint (`sid_endpoint_progs` の組み込みスロット) は、`tailcall_ctx.vrf_id` が 0 でなければ処理せずに drop します。local SID は global VRF の入口にだけ使えるので、tenant の AC から来たパケットを扱う headend プラグインがそこへ委譲しても、組み込みの behavior は動きません。

`VINBERO_PLUGIN` を使う場合は `return XDP_DROP;` のように素の return で OK — ラッパーが必ず `tailcall_epilogue` を通します。`TAILCALL_PARSE_SRH` など直書きしたい高度なケースでは `SEC("xdp") int name(...)` を自分で書き、手動で `tailcall_epilogue` を呼んでください。

サーバーは登録時に静的検証を行い、上記契約を満たさない ELF と vinbero 管理外の PROG_ARRAY を指す `bpf_tail_call` は拒否します。CLI で事前チェック可能:

```bash
vinbero plugin validate --prog plugin.o --program my_plugin
# exit 0 = OK, 1 = 契約違反, 2 = ファイル/パースエラー
```

サーバーと `plugin validate` は、ELF を parser に渡す前に大きさを調べます (`pkg/bpf/plugin_elf.go::LoadPluginCollectionSpec`)。parser は section header や BTF が宣言する大きさのとおりにメモリを確保するので、数 KB の ELF でも daemon を out of memory で終了させられるためです。次の上限を超える ELF は拒否します。

| 対象 | 上限 |
|---|---|
| ELF ファイル | 4 MiB |
| 全 section の宣言サイズの合計 (`.bss` を含む)、`.kconfig` の変数の合計 | 16 MiB |
| `.BTF` | 512 KiB |
| `.maps` | 1 MiB |
| section の数 | 512 |
| `.kconfig` の変数の数 | 1024 |
| `.kconfig` の変数の名前 (1 個あたり、kernel の symbol 名と同じ) | 512 byte |
| parser が参照のたびに複製するものの合計 (展開後の大きさ) | 128 MiB |
| parser が名前で引く symbol と `.kconfig` の変数名の合計 ((relocation と命令の数) × 最も長い symbol 名、relocation の数 × `.kconfig` の変数名の合計) | 4 GiB |

複製されるのは、section・symbol・型の名前、`.BTF.ext` の見出しごとの section 名、CO-RE の access string、program ごとのコード、グローバル変数ごとの型です。parser が変数にしない `static` や hidden の変数は数えません。section と symbol の名前は最も長いもの、型の名前、`.BTF.ext` の section 名と CO-RE の access string は参照する文字列の長さ、コードは実行可能な section の大きさの合計、型は `.BTF` を展開したときの大きさ (型、member、引数の数から求めます) で見積もります。line info のソース行は 1 回しか複製されないので数えません。parser は relocation ごとと、section の中の関数呼び出し (relocation を持たずに呼び出し先の名前を引きます) ごとに symbol の名前で表を引き、未定義の symbol を読む命令ではその名前を `.kconfig` のすべての変数の名前と比べます。長い名前と多くの relocation を組み合わせた ELF は parser を数十秒から数分止めるので、その積を制限し、`.kconfig` の変数の名前の長さも制限します。relocation の数は `SHT_REL` の section の大きさを 16 byte で、命令の数は実行可能な section の大きさを 8 byte で割って数えます。このため、BTF の大きい ELF ほど置けるグローバル変数は減ります (`.BTF` が 18 KB なら 1 個あたり 60 KB 前後)。

次の ELF も拒否します。

- map の定義が `.maps` に収まらない、または実際より多い line info を宣言している。
- `.values` を持つ map があるのに、`.maps` の alignment が 0 である (parser は `.values` の長さをこの値で割ります)。
- データの section (`.data`、`.rodata`、`.bss` など) にある symbol が、global か local かを問わず section の外を指している。
- debug 情報以外の section を圧縮している。
- `.BTF`、`.BTF.ext`、`.maps` のどれかが 2 つ以上ある。
- 64 bit の ELF でない。

付属のサンプルは ELF が 100 KB 未満、`.BTF` が 18 KB 未満、複製の合計が 2 MiB 未満です。上限の範囲で最も重くなるように作った ELF は、深い型の連鎖でも 16 MiB の relocation でも、それぞれ parse に 250 MB 前後のメモリを使いました。これに上限 128 MiB の複製が加わります。これらを 1 つにまとめた ELF は測っていません。サーバーは登録を 1 件ずつ処理します。

### 利用可能な共有マップ

プラグインが同名で宣言するとロード時に vinbero の実マップに差し替えられます。マップは **アクセス意図** で 2 カテゴリに分かれ、`vbctl plugin list -v` に分類が表示されます:

| カテゴリ | マップ例 | 用途 | プラグインの扱い |
|---|---|---|---|
| **Read-Only** (24 本) | `sid_function_map`, `sid_aux_map`, `headend_v4_map`, `headend_v6_map`, `mup_uplink_v4_map`, `mup_uplink_v6_map`, `headend_l2_map`, `fdb_map`, `bd_peer_map`, `bd_peer_reverse_map`, `esi_map`, `esi_peer_map`, `bd_peer_l2_ext_map`, `headend_l2_ext_map`, `bd_local_esi_map`, `dx2v_map`, `tailcall_ctx_map`, `ingress_vrf_map`, `ingress_policy_map`, `ecmp_group_map`, `ecmp_path_map`, `ecmp_live_map`, `service_ingress_map`, `plugin_endt_vrf_map` | ルーティング / BD / ESI などの制御状態 | 読み取りのみ。`fdb_map`、`headend_l2_ext_map`、`tailcall_ctx_map` 以外の 21 本は kernel が書き込みを拒否する (下記) |
| **Read-Write** (13 本) | `scratch_map`, `stats_map`, `slot_stats_endpoint`, `slot_stats_headend_v4`, `slot_stats_headend_v6`, `slot_stats_headend_l2`, `slot_stats_service_return`, `sid_endpoint_progs`, `headend_v4_progs`, `headend_v6_progs`, `headend_l2_progs`, `ad_cache_map`, `service_return_progs` | 統計 / scratch / cache / PROG_ARRAY | 書き込み可 (ただし `slot_stats_*` は epilogue 経由、PROG_ARRAY は `bpf_tail_call` 専用) |

プラグイン ELF が RO カテゴリのマップに write 命令 (`BPF_ST` / `BPF_STX` / `BPF_ATOMIC`) を含んでいると、Phase 2 の asm レベル静的検証 (`pkg/bpf/plugin_validate.go::checkROWrites`) が **load 前に検出**します。検査は `bpf_map_lookup_elem` の戻り値と register 間の移動に加え、BPF-to-BPF の helper 関数へ register 引数として直接渡した pointer を callee の straight-line code 内で追跡し、分岐先で追跡を止めます。entry body で書き込み先レジスタを解決できない場合は保守的に reject しますが、subprogram 内で未解決の書き込みは対象外です。パケットへの書き込みも entry body では解決できない書き込みになるため、パケットを書き換える処理は `__noinline` の subprogram に置きます (`sdk/examples/plugin-end/` の `plugin_end_process`)。CLI (`vbctl plugin validate`) は常に enforce で動き、サーバー側は段階導入のため `settings.validate.ro_enforce` で `warn` (audit ログのみ、デフォルト) と `enforce` (RPC 拒否) を切替できます。BPF stack (`R10` = frame pointer) への書き込みはローカル変数のためのもので map 書込ではないので除外されます。

#### 共有マップの中身は宣言できない

ELF が共有マップ (RO と RW の両方) に `.values` などで中身を宣言していると、`ro_enforce` の設定に関係なく登録を拒否します。PROG_ARRAY の中身は、program ではなく loader が差し替え後の実マップに書き込むので、登録した slot とは別の slot にある組み込みの program まで置き換わります。それ以外の共有マップも、中身は vinbero が管理するので宣言できません。`<vinbero/maps.h>` の宣言は中身を持たないので、そのまま使えます。

プラグイン独自の map-in-map (`ARRAY_OF_MAPS` / `HASH_OF_MAPS`) の `.values` に共有マップを入れた ELF も、同じく拒否します。静的検査は内側のマップへの書き込みを外側のマップへの書き込みとみなすので、共有マップへの書き込みを見落とすためです。プラグイン独自のマップは入れられます。

1 つの ELF に複数の program を入れて、別々の slot に名前で登録できます。kernel に load するのは `--program` で指定した 1 本だけで、検査もその program に対して行います。プラグイン独自の PROG_ARRAY に、指定した program 以外の program を `.values` で入れた ELF は、その program を load しないので拒否します。

以前の版で登録し、記録が残っているプラグインも、起動時に同じ検査を受けます。拒否されたプラグインの slot は空のままになり、その理由が warn のログに出ます。

#### kernel が拒否する RO マップ

RO の 24 本のうち、vinbero 自身の program が書かない 21 本は `BPF_F_RDONLY_PROG` 付きで作ります。この flag の map には、どの BPF program も書けません。verifier が map の値への store と atomic、値を書く helper の引数、`bpf_map_update_elem` / `bpf_map_delete_elem` を拒否します (`write into map forbidden`)。pointer の出どころは verifier が subprogram の呼び出しと戻り値、stack への退避まで正確に追うので、上の静的検査が追えない書き方 (subprogram が返した pointer を別の subprogram で書くなど) でも止まります。control plane の syscall からの書き込みは今までどおりできます。

残る 3 本 (`fdb_map`、`headend_l2_ext_map`、`tailcall_ctx_map`) は vinbero 自身の program が書くので flag を付けられず、plugin の書き込みを止めるのは静的検査だけです。

**破壊的な変更**: 21 本への書き込みは、`ro_enforce=warn` でも登録で失敗します (kernel の verifier が `write into map forbidden` で拒否します)。`warn` が通すのは、残る 3 本のうち integrity map でない `headend_l2_ext_map` への書き込みだけになります。out-of-tree の plugin は次のように直します。

- 21 本の map に書かない。plugin 自身の状態は、ELF で独自に宣言した map (登録時に新規作成されます) か `scratch_map` に置きます。
- control plane に変えてほしい状態は、cplane plugin の宣言や RPC で control plane に渡します。
- 古い SDK の header で build した plugin も、そのまま登録できます。loader が共有 map の宣言の flag と容量を実 map に合わせてから差し替えるためです。書き込みを含む plugin だけが拒否されます。

**既知の残る穴**: `tailcall_ctx_map` (SID の action が入り、aux の判別が読みます)、`fdb_map`、`headend_l2_ext_map` への書き込みは静的検査だけに頼ります。静的検査は subprogram の中の解決できない書き込みを通すので、subprogram が返した pointer を通じた書き込みは止まりません。閉じるには構造の変更が要ります (たとえば plugin から戻った後の built-in が `tailcall_ctx_map` の action を信用せず `sid_function_map` を引き直す)。別の課題として扱います。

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

LPM の比較対象は `instance` から始まるので、vrf_id の 32 bit が必ず先に完全一致し、その後で宛先の prefix を比べます。`/p` の entry は `prefixlen = 32 + p` で格納されます。data plane は、front door が入口の AC から決めた vrf_id (`tailcall_ctx.vrf_id`、AC の無い入口は 0 = global VRF) で引きます。その VRF に一致する entry が無ければ、global VRF を引き直しません。プラグインがパケットの宛先で引く場合も、context の vrf_id で引きます。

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

`bpftool map dump` で見える raw key もこの形です。little-endian のホストで vrf_id 0 の `10.1.2.0/24` は `38 00 00 00 00 00 00 00 0a 01 02 00` (prefixlen 56)、`2001:db8::/64` は prefixlen 96 です。`vbctl headend-v4 list` などの API は prefix 長をそのまま (`/24`、`/64`) 表示し、VRF は別の列 (`vrf_name` と `vrf_id`) に出します。

この key は `VINBERO_SDK_VERSION` 5 の header で定義されています。登録時の検証は、プラグインが宣言した `headend_v4_map` / `headend_v6_map` の BTF key 型名が `headend_v4_key` / `headend_v6_key` であることを確かめ、違えば header の更新を促すエラーで拒否します。BTF の無い ELF でも、key サイズが合わなければロード時の map 差し替え (`MapReplacements`) が拒否します。`<vinbero/maps.h>` は共有マップをすべて宣言するので、これを include するプラグインは v5 の header でビルドし直してください。

### プラグイン固有マップ

ELF 内で `BPF_MAP_TYPE_HASH` / `PERCPU_ARRAY` などを独自に宣言すると、登録時に新規作成されます。`sdk/examples/simple-acl/` の `acl_deny_map` 参照。登録時の分類結果 (owned / shared RO / shared RW) は `vbctl plugin list -v` で確認できます。

### プラグイン aux (SID 単位の設定値)

SID ごとに異なる設定値をプラグインへ渡したい場合、`sid_aux_entry.plugin_raw` (256 バイト) に任意の構造体を置けます。共有マップを増やさず、SID と 1:1 で構成を持てるのが利点です。

プラグイン作者は `struct <program>_aux` という名前で構造体を宣言し、`VINBERO_PLUGIN_AUX_TYPE` マクロで BTF に残します:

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
| `--plugin-aux-hex <hex>` | 作者自身が encode した 256 バイト以下の byte 列を直接渡す | BTF に `*_aux` 型が無いプラグイン、テスト用途 |
| `--plugin-aux-index <idx>` | 事前に `vbctl plugin aux alloc` で払い出した index を参照。SID 削除で aux は消えない | 複数の SID で同じ aux を共有する / aux を長寿命にしたい |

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

BTF に `<program>_aux` 型が無い場合は raw / index 経路だけが使えます。`plugin_aux_raw` / `plugin_aux_json` / `plugin_aux_index` は 3-way mutually exclusive。

### 独立 aux のライフサイクル (`vbctl plugin aux`)

`plugin aux alloc/update` は `--json-file PATH` で JSON ファイルを受け取れます。
`--json-file`、inline の `--json`、`--raw` は同時指定できません。
Cplane が `LocalSID.AuxRaw` で作成した aux は host 管理であり、この独立 aux コマンドでは更新できません。
Cplane プラグインの設定を変更し、同名で再登録して反映します。

`--plugin-aux-index` で SID から参照される aux は `sid_aux_map` 上で所有者タグ (`plugin:<mapType>:<slot>` 形式) により保護されており、払い出したスロットからしか書き換え / 解放できません。別スロット経由で触ろうとすると `PermissionDenied` が返ります。

```bash
# alloc: スロット 32 の owner タグで aux を 1 件払い出し
IDX=$(vinbero plugin aux alloc --map-type endpoint --slot 32 \
        --json '{"limit":100}' | cut -d= -f2)

# update: payload 差し替え (owner は alloc 時と一致している必要)
vinbero plugin aux update --map-type endpoint --slot 32 --index "$IDX" \
  --json '{"limit":200}'

# get: raw bytes を hex ダンプ + owner / has_aux_type を表示
vinbero plugin aux get --map-type endpoint --slot 32 --index "$IDX"

# free: 参照している SID が無い (または削除済み) 状態で解放
vinbero plugin aux free --map-type endpoint --slot 32 --index "$IDX"
```

独立 aux は、`pin_maps: false` では **daemon 再起動で消失**します。`pin_maps: true` では `aux_owner_map` が pin されるので、`RecoverAuxIndices` が owner と index の使用状況を復元し、独立 aux も再起動を跨いで残ります。不要になった index は `vbctl plugin aux free` か `plugin aux purge` で解放します。詳しくは [`persistence.md`](persistence.md) を参照。

### Go SDK からのタイプ付アクセス (`sdk/go/plugin`)

カスタムコントローラから使う場合、`github.com/takehaya/vinbero/sdk/go/plugin` パッケージの `PluginAux[T]` generic wrapper で RPC をラップできます:

```go
import "github.com/takehaya/vinbero/sdk/go/plugin"

type MyPluginAux struct {
    Limit uint32
    _     [4]byte
    // (C struct と同じ固定長レイアウト・LittleEndian)
}

aux := plugin.NewPluginAux[MyPluginAux](client, "endpoint", 32)
idx, _ := aux.Alloc(ctx, MyPluginAux{Limit: 100})
_    = aux.Update(ctx, idx, MyPluginAux{Limit: 200})
v, _ := aux.Get(ctx, idx)  // binary.Read で復元
_    = aux.Free(ctx, idx)
```

`Alloc` / `Update` は `json.Marshal` → サーバ BTF で C レイアウトに encode、`Get` は raw bytes を `binary.Read(LittleEndian)` で復元します。T は BTF 型と同じ **固定サイズ・LittleEndian・C 互換** のレイアウトである必要があります (`sdk/go/plugin/doc.go` に制約明記)。

### 制約事項

| 項目 | 制約 |
|---|---|
| tail call 深度 | main(0) → プラグイン(1) = 深度 1。残り 32 まで利用可 |
| BPF スタック | 512 バイト/プログラム。大きなデータは `scratch_map` 等の per-CPU マップへ |
| l3_offset | 必ず 22 以下にバウンドしてからパケットアクセス (verifier 要件) |
| l3_offset の定数化 | ヘルパー関数呼び出し時は `CALL_WITH_CONST_L3` か `switch(l3_off)` で定数化 |
| プログラムタイプ | XDP (`SEC("xdp")`) のみ |
| スロット範囲 | Endpoint 32-63、Headend 16-31。それ以外は `ErrReservedSlot` |

## ビルド

```bash
sudo make install-sdk          # /usr/local/include/vinbero/ にヘッダを配置
```

プラグインディレクトリの Makefile は `sdk/c/Makefile.plugin` をテンプレートとして使えます:

```makefile
VINBERO_SDK_ROOT ?= /usr/local/include
include $(VINBERO_SDK_ROOT)/vinbero/Makefile.plugin
```

もしくは `sdk/examples/*/Makefile` をコピーして改造してください。

## 登録

```bash
# 1. ローカル検証 (サーバー不要)
vinbero plugin validate --prog plugin.o --program my_plugin

# 2. サーバーに登録
vinbero -s http://127.0.0.1:8080 \
    plugin register --type endpoint --index 32 \
    --prog plugin.o --program my_plugin

# 3. SID をプラグインスロットに向ける
vinbero -s http://127.0.0.1:8080 \
    sid create --trigger-prefix fc00:2::32/128 --action 32

# 4. 解除
vinbero -s http://127.0.0.1:8080 \
    plugin unregister --type endpoint --index 32
```

登録は state file と同じ directory の `xdp-plugins/` に記録し、daemon は起動のたびに同じ ELF を同じ slot に load し直します。解除すると記録も消えます ([persistence.md](persistence.md#plugin-登録))。

### 登録済みプラグインの一覧 (`plugin list`)

```bash
vinbero plugin list                       # MAP_TYPE / SLOT / PROGRAM / AUX_TYPE / REGISTERED
vinbero plugin list --type endpoint       # endpoint PROG_ARRAY のみ
vinbero plugin list -v                    # owned / shared RO / shared RW マップを展開表示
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

`shared_ro` / `shared_rw` / `owned` はプラグイン ELF が参照したマップの分類で、「プラグイン固有マップ」節の通り `owned` 側は登録時に新規作成された vinbero の管理外マップです。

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

これは「XDP 入口を抜けた全パケットの per-action 合計」で、**プラグインごとの呼び出し回数ではありません**。NDP / RA / MLD 等の背景 IPv6 パケットも同じ counter に加算されます。プラグイン経由で `XDP_PASS` 等した場合もここに乗ります (plugin ELF の `enable_stats` もロード時に書き換えられます)。

### Per-slot invocation counter (builtin + plugin)

`vinbero stats slot show` で各 tail-call target slot が何回呼ばれたかを確認できます。builtin は enum 名、plugin は `plugin:<program_name>` でラベル付けされます。

```bash
vinbero stats slot show                     # 全 map、packets>0 のみ
vinbero stats slot show --all               # packets=0 も含めて表示
vinbero stats slot show --type endpoint     # endpoint PROG_ARRAY のみ
vinbero stats slot show --plugin-only       # plugin スロットのみ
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

内部では 3 本の PERCPU_ARRAY (`slot_stats_endpoint` / `slot_stats_headend_v4` / `slot_stats_headend_v6`) に `tailcall_epilogue` がインクリメントしています。`enable_stats` gate で on/off され、無効時は分岐 1 つで早期 return します。

### プラグイン固有カウンタ

「この plugin 内で deny した回数」「src IP 別の集計」などプラグインロジック固有の計数は、plugin ELF 内で独自の `BPF_MAP_TYPE_PERCPU_ARRAY` / `HASH` を宣言してそこに書きます。`sdk/examples/plugin-counter/plugin.c` の `plugin_counter_map` が最小例で、bpftool から userspace 経由で読めます:

```bash
MAP_ID=$(sudo bpftool map show | awk '/name plugin_counter/ { sub(":","",$1); print $1; exit }')
sudo bpftool map dump id "$MAP_ID"
```

Phase 1c で `PluginList` RPC がプラグイン ELF 内で宣言された owned map 名を返すようになったので、`vbctl plugin list -v` から名前を取って `bpftool map show name <owned>` で直接読めます。Go SDK から owned map の FD を取得する経路 (Map[K,V] generic wrapper 復活) は Phase 2 の課題。

## サンプルプラグイン

- `sdk/examples/plugin-counter/` : per-CPU カウンタ。aux の `increment` 値を JSON で指定して増分を可変にできる三台ルータ E2E デモ
- `sdk/examples/plugin-acl-prefix/` : 外側 IPv6 src の prefix マッチ ACL。`vinbero_ipv6_prefix_t` を aux で渡し、同一プラグインスロットを複数 SID で使い分ける E2E デモ
- `sdk/examples/simple-acl/` : IPv6 ソースアドレス deny-list (ハッシュマップ)。`CALL_WITH_CONST_L3` のヘルパーマクロ使用例 (ビルド確認のみ)
- `sdk/examples/plugin-end/` : SRv6 End を endpoint プラグインとして書いたもの。パケットの書き換えを subprogram に置く例。`pkg/bpf/plugin_slot_bench_test.go` が builtin の End と出力を比べ、時間を測ります
- `sdk/examples/plugin-h-encaps/` : IPv4 の H.Encaps を headend_v4 プラグインとして書いたもの。同じ test が builtin の H.Encaps と比べます
