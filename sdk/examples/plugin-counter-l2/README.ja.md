# plugin-counter-l2

L2 headend plugin の最小の例です。`headend_l2` の slot は Vinbero SDK v3 で加わりましたが、ビルドには現行の header (v5 以降、`VINBERO_SDK_VERSION` 8) を使ってください。古い header は共有 map を前の key や値の大きさで宣言するため、登録で拒否されます。
`headend_l2_progs` の plugin slot (16-31 の範囲で、慣例では 16) に登録されます。
BD の転送が remote peer に encap すると決めた直後、その peer の mode がこの slot のときに呼ばれます。

## 何をするか

- `tctx->headend.bd_id` を key にして、per-CPU のカウンタ map に加算します。
- 続けて `bpf_tail_call(ctx, &headend_l2_progs, SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)` で built-in の `do_h_encaps_l2` (slot 3) に dispatch を戻し、通常の encap の path を続けます。

## 使い方

```bash
# ビルド
make

# 登録 (slot 16 = HEADEND_PLUGIN_BASE)
vinbero plugin register --type headend_l2 --index 16 \
    --prog plugin.o --program plugin_counter_l2
```

### plugin slot を BD peer に結びつける

`src/dispatch/l2_headend.c` の L2 headend dispatcher は、encap 先に選んだ entry の `mode` を `headend_l2_progs` の tail call の index として使います。
plugin を呼ぶのは、BD の転送が unicast の宛先に選んだ BD peer の mode です。
peer を作るときに、mode に slot の値 (上で指定した index で、ここでは 16) を渡します。

```bash
vinbero bd-peer create --bd-id 100 --src-addr fc00:1::1 \
    --segments fc00:3::3 --mode 16
```

plugin を通るのは、宛先 MAC の FDB entry がこの peer を指すフレームだけです。
その entry は、End.DT2 で受けたフレームの外側の送信元が peer の `--src-addr` と一致したときに学習されます。
一致しない間は unknown unicast として BUM の複製になり、plugin は呼ばれません。
同じ BD に `--src-addr` が同じ peer を複数作ると、その後に学習する entry は最後に作った peer を指し、それまでに学習した entry は前の peer を指したままになります。
plugin を通す peer の `--src-addr` は、BD の中で重ねないようにします。

HL2 回線 (`hl2 create`) の mode は `H_ENCAPS_L2` か `H_ENCAPS_L2_RED` だけを受け付け、slot の値は拒否します。
dispatcher はこの 2 つ以外の mode の回線を回線なしとして扱うためです。
そのフレームはこの回線では encap されずに L3 の処理へ渡されるか、回線だけが使う VLAN なら捨てられ、BUM の複製もされません。
BD を使わない encap、つまり `bd_id` が 0 の回線では、plugin は呼ばれません。

### 観測

PluginRegister は owned map を bpffs に pin しません。
`bpftool map show` で ID を調べてから dump します。

```bash
MAP_ID=$(sudo bpftool map show \
    | awk '/name plugin_counter_l2/ { sub(":","",$1); print $1; exit }')
# PERCPU_HASH なので bpftool が自動で per-CPU を集計
sudo bpftool map dump id "$MAP_ID"
```

## SDK helper の例

この example が参照しているのは `bd_id` だけですが、`vinbero/headend_l2_helpers.h` には次の helper もあります。
実装例は `plugin-custom-sh` の example にあります。

- `vinbero_l2_vlan_id(ctx)` は、パケットのヘッダから VLAN ID を取り出します。
- `vinbero_l2_frame_len(ctx)` は、encap 前の内側の L2 フレームの長さを返します。
- `vinbero_l2_lookup_esi(ifindex, vlan_id, out_esi)` は、自分の AC の source ESI を引きます。
- `vinbero_l2_dst_peer_esi(ctx, bd_id, out_esi)` は、宛先 peer の ESI を、FDB、bd_peer_l2_ext_map の順にたどって引きます。
- `vinbero_l2_is_df(bd_id)` は、自分の PE が BD の local ES の DF かどうかを返します (RFC 7432 §8.5)。
  `rfc7432` に切り替える前に plugin を再ビルドしてください。helper が先頭の segment の順位と BD の選出用 ID で判定するようになります。

## 仕様メモ

- plugin は post-BD-forwarding (HOOK BETA) の位置にあります。BUM と dst==LOCAL の処理では呼ばれません。mode が slot の値の peer への BUM の複製は、vinbero が H.Encaps.L2 で encap します。
- aux (PluginAux) には Phase 2 では対応していません。instance ごとの設定を持ちたいときは、この example がカウンタを持つのと同じように、plugin が持つ map を使います。
- `tctx->headend` は L3 plugin と同じ union の variant です。`tctx->l3_offset` は L2 では使わず、dispatcher が 0 を書きます。
