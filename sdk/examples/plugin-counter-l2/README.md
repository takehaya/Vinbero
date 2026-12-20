# plugin-counter-l2

L2 headend plugin の最小例 (Vinbero SDK v3+)。`headend_l2_progs` のプラグインスロット
(16-31 の範囲、慣例的に 16) に register され、BD forwarding が「remote peer に encap
する」と決定した直後、その peer の mode がこのスロットであるときに呼ばれる。

## 何をするか

- `tctx->headend.bd_id` をキーに per-CPU counter map を加算する
- 続けて `bpf_tail_call(ctx, &headend_l2_progs, SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)`
  で built-in `do_h_encaps_l2` (slot 3) に dispatch を戻し、通常の encap path を継続

## 使い方

```bash
# Build
make

# Register (slot 16 = HEADEND_PLUGIN_BASE)
vinbero plugin register --type headend_l2 --index 16 \
    --prog plugin.o --program plugin_counter_l2
```

### Plugin slot を BD peer に紐付ける

L2 headend dispatcher は、encap 先に選んだ entry の `mode` を `headend_l2_progs` の
tail-call index として使う (`src/dispatch/l2_headend.c`)。plugin を呼ぶのは、
BD forwarding が unicast の宛先に選んだ BD peer の mode である。peer を作るときに
mode にスロット値 (上で指定した index、ここでは 16) を渡す:

```bash
vinbero bd-peer create --bd-id 100 --src-addr fc00:1::1 \
    --segments fc00:3::3 --mode 16
```

plugin を通るのは、宛先 MAC の FDB entry がこの peer を指すフレームだけである。その entry は、
End.DT2 で受けたフレームの外側の送信元が peer の `--src-addr` と一致したときに学習される。
一致しない間は unknown unicast として BUM の複製になり、plugin は呼ばれない。同じ BD に
`--src-addr` が同じ peer を複数作ると、その後に学習する entry は最後に作った peer を指し、
それまでに学習した entry は前の peer を指したままになる。plugin を通す peer の `--src-addr` は
BD の中で重ねない。

HL2 回線 (`hl2 create`) の mode は `H_ENCAPS_L2` か `H_ENCAPS_L2_RED` だけを受け付け、
スロット値は拒否する。dispatcher はこの 2 つ以外の mode の回線を回線なしとして扱い、
そのフレームをこの回線では encap せずに L3 の処理へ渡し (回線だけが使う VLAN では捨て)、
BUM の複製もしないためである。`bd_id` が 0 の回線
(BD を使わない encap) では plugin は呼ばれない。

### 観測

PluginRegister は owned map を bpffs に pin しない。`bpftool map show` で
ID を引いてから dump する:

```bash
MAP_ID=$(sudo bpftool map show \
    | awk '/name plugin_counter_l2/ { sub(":","",$1); print $1; exit }')
# PERCPU_HASH なので bpftool が自動で per-CPU を集計
sudo bpftool map dump id "$MAP_ID"
```

## SDK helper の例

このサンプルは `bd_id` だけ参照しているが、`vinbero/headend_l2_helpers.h` には
以下も用意されている (実装は `plugin-custom-sh` 例を参照):

- `vinbero_l2_vlan_id(ctx)` — packet header から VLAN ID
- `vinbero_l2_frame_len(ctx)` — pre-encap の inner L2 frame 長
- `vinbero_l2_lookup_esi(ifindex, vlan_id, out_esi)` — 自 AC の source ESI
- `vinbero_l2_dst_peer_esi(ctx, bd_id, out_esi)` — dst peer の ESI (FDB → bd_peer_l2_ext_map)
- `vinbero_l2_is_df(bd_id)` — 自 PE が BD の local ES の DF か (RFC 7432 §8.5)

## 仕様メモ

- plugin は **post-BD-forwarding (HOOK BETA)** に位置する。BUM / dst==LOCAL
  経路には呼ばれない。mode がスロットの peer への BUM の複製は、vinbero が
  H.Encaps.L2 で encap する。
- aux (PluginAux) は Phase 2 では未対応。per-instance config を持ちたければ
  plugin-owned map を使う (このサンプルが counter を持っているのと同じ要領)。
- `tctx->headend` は L3 plugin と同じ union variant。`tctx->l3_offset` は L2
  では使用しない (dispatcher が 0 を書く)。
