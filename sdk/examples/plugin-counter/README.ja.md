# パケットカウンタの plugin の例

Vinbero の plugin による拡張のデモです。
独自の BPF program をコンパイルし、CLI から tail call の slot に登録して、動的に機能を追加します。

## 概要

この example では次のことを行います。
1. パケットカウンタの plugin (`plugin.c`) を SDK ヘッダ (`<vinbero/plugin.h>`) でコンパイルします。
2. `vinbero plugin register` の CLI で Vinbero に動的に登録します。
3. SID の entry の action を plugin の slot 32 に設定します。
4. その SID 宛のパケットが plugin に dispatch されることを検証します。

SDK ヘッダの使い方と、`VINBERO_PLUGIN` マクロを含む契約の詳細は、[Plugin SDK ドキュメント](../../../docs/design/ja/plugin-sdk.md) を参照してください。

## トポロジ

```mermaid
graph LR
    host1[host1<br/>fc00:101::1] -->|IPv6| router1[router1<br/>H.Encaps]
    router1 -->|SRv6| router2[router2 / Vinbero XDP<br/>SID: fc00:2::32<br/>Plugin Counter + End]
    router2 -->|SRv6| router3[router3<br/>fc00:3::3, decap]
```

パケットは次の順に流れます。
1. host1 が fc00:3::3 へ ping6 を送信します。
2. router1 が Linux の native の H.Encaps でカプセル化します。Segment List は [fc00:2::32, fc00:3::3] です。
3. router2 (Vinbero XDP) が、fc00:2::32 で plugin に tail call します。
   - `plugin_counter` がパケットを数え、`sid_endpoint_progs` にある vinbero の built-in の End に tail call します。
   - End が segment list を fc00:3::3 に進め、パケットを router3 へ転送します。
4. router3 は fc00:3::3 を持ち、segment list も終わっているので、カーネルがパケットを decap して ping に応答します。

plugin は `XDP_PASS` を返しません。返すと、パケットは fc00:2::32 を宛先にしたまま router2 のカーネルへ渡り、その SID を持たないカーネルは処理しません。

## plugin の実装

```c
// plugin.c (抜粋)
#include <vinbero/plugin.h>
#include <vinbero/maps.h>

VINBERO_PLUGIN(plugin_counter)
{
    if (tctx->l3_offset > 22)
        return XDP_DROP;

    __u32 key = 0;
    __u64 *counter = bpf_map_lookup_elem(&plugin_counter_map, &key);
    if (counter)
        __sync_fetch_and_add(counter, 1);

    // Hand the packet to the built-in End.
    bpf_tail_call(ctx, &sid_endpoint_progs, SRV6_LOCAL_ACTION_END);
    return XDP_DROP;
}
```

`VINBERO_PLUGIN` マクロは `SEC("xdp")` のラッパーを生成し、すべての `return` が `tailcall_epilogue` を通る構造を強制します。
本体は普通の int を返すだけで、統計の記録が保証されます。
上の抜粋では aux の読み取りを省いています。実際の `plugin.c` は `plugin_counter_aux.increment` も読み、SID に aux が無ければ 1 ずつ加算します。`test.sh` は `--plugin-aux-json '{"increment": 10}'` を渡します。

## クイックスタート

```bash
sudo ./setup.sh    # 環境構築
sudo ./test.sh     # plugin のコンパイル → 登録 → テスト
sudo ./teardown.sh # クリーンアップ
```

`test.sh` は `plugin_counter_map` を bpftool で読むので、実行中のカーネルで動く bpftool が必要です。
Ubuntu では `linux-tools-generic` を入れます。
Ubuntu の `/usr/sbin/bpftool` は実行中のカーネルに合う tools パッケージしか探さないため、見つからないときは `/usr/lib/linux-tools/*/bpftool` を使います。
別の場所にある場合は、`BPFTOOL_BIN` にパスを指定します。

## 手動実行

### 1. plugin のコンパイル

```bash
make                        # plugin.o 生成
```

内部では `sdk/c/Makefile.plugin` を include し、SDK ヘッダの include パスを `../../c/include` に、コアのヘッダを `../../../src` に向けて clang を実行します。

### 2. Vinbero の起動と plugin の登録

```bash
# Vinbero起動
sudo ip netns exec plgcnt-router2 ../../../out/bin/vinberod -c vinbero_config.yaml &

# plugin を slot 32 に登録
sudo ip netns exec plgcnt-router2 ../../../out/bin/vinbero -s http://127.0.0.1:8082 \
  plugin register --type endpoint --index 32 --prog plugin.o --program plugin_counter

# SID を plugin に向ける
sudo ip netns exec plgcnt-router2 ../../../out/bin/vinbero -s http://127.0.0.1:8082 \
  sid create --trigger-prefix fc00:2::32/128 --action 32

# router1 の encap の経路を plugin の SID に向ける
sudo ip netns exec plgcnt-router1 ip -6 route replace fc00:3::/64 \
  encap seg6 mode encap segs fc00:2::32,fc00:3::3 dev plgcnt-rt1rt2
```

### 3. テスト

```bash
sudo ip netns exec plgcnt-host1 ping6 -c 3 fc00:3::3
```

### 4. plugin が呼ばれた回数を確認する

`enable_stats: true` を設定してあれば、`vinbero stats slot show` で slot ごとの呼び出しカウンタを見られます。

```bash
sudo ip netns exec plgcnt-router2 ../../../out/bin/vinbero -s http://127.0.0.1:8082 \
  stats slot show --type endpoint --plugin-only
# MAP       SLOT  NAME                   PACKETS  BYTES
# endpoint  32    plugin:plugin_counter  3        594
```

plugin の ELF が独自の map (`plugin_counter_map`) を持っている場合は、bpftool で直接読むこともできます。

```bash
MAP_ID=$(sudo ip netns exec plgcnt-router2 bpftool map show \
    | awk '/name plugin_counter/ { sub(":","",$1); print $1; exit }')
sudo ip netns exec plgcnt-router2 bpftool map dump id "$MAP_ID"
```

## plugin の開発について

独自の plugin の開発方法は、[Plugin SDK ドキュメント](../../../docs/design/ja/plugin-sdk.md) を参照してください。

### plugin の slot の範囲

| PROG_ARRAY | 組み込みと予約 | plugin |
|---|---|---|
| `sid_endpoint_progs` | 0-31 | 32-63 |
| `headend_v4_progs` | 0-15 | 16-31 |
| `headend_v6_progs` | 0-15 | 16-31 |
| `headend_l2_progs` | 0-15 | 16-31 |
