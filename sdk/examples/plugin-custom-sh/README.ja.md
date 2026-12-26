# plugin-custom-sh

EVPN multi-homing の参考実装で、TX 側の独自の Split-Horizon filter です。
headend L2 の plugin (`headend_l2` slot、SDK v3 で追加) が、送信元の AC の ESI と宛先の peer の ESI を比べます。ビルドには v5 以降の header (`VINBERO_SDK_VERSION` 7) を使ってください。
両方が同じ非ゼロの ESI なら、frame を drop します。
用途は、built-in の RFC 7432 §8.3 の SH (`NON_DF_DROP` の処理、RX 側) に加えて、TX 側でより厳しい rule を適用することです。

## SDK helper の使い方

`vinbero/headend_l2_helpers.h` の helper を使い、2 段階で ESI を引きます。

```c
__u8 src_esi[ESI_LEN], dst_esi[ESI_LEN];
vinbero_l2_lookup_esi(ifindex, vlan_id, src_esi);   // local AC の ESI
vinbero_l2_dst_peer_esi(ctx, bd_id, dst_esi);       // dst peer の ESI (FDB → bd_peer_l2_ext_map)
```

両方が非ゼロで一致すれば drop します。
それ以外は `bpf_tail_call(ctx, &headend_l2_progs, SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)` で built-in の encap に戻します。

## ビルドと登録

```bash
make
vinbero plugin register --type headend_l2 --index 17 \
    --prog plugin.o --program plugin_custom_sh
```

## 観測

plugin が所有する map は bpffs に pin されないので、`bpftool map show` で ID を取得して dump します。

```bash
# Plugin が drop した frame の per-BD カウント (PERCPU_HASH)
MAP_ID=$(sudo bpftool map show \
    | awk '/name plugin_custom_sh_drops/ { sub(":","",$1); print $1; exit }')
sudo bpftool map dump id "$MAP_ID"

# Vinbero の組込み NON_DF_DROP カウンタとの比較
vinbero stats show
```

## 制約

- 呼ばれるのは HOOK BETA (post-BD-forwarding) だけです。`dst==LOCAL` や BUM の処理では呼ばれません。HOOK ALPHA は Phase 3 以降の対応待ちです。
- `vinbero_l2_dst_peer_esi` の答えは MAC ごとではなく peer ごとです。dispatcher が plugin を呼ぶのは mode がその slot の peer に対してだけで、BGP はその mode を付けない (operator が `bd-peer create --mode` で付ける) ので、返るのはその peer に `bd-peer create --esi` で付けた ESI です。この ESI は、その peer の BD の port がすべてその segment にあることを宣言します。
  そのため plugin は、その segment の AC から peer の後ろのどの MAC へ向かう既知 unicast も drop します。built-in の BUM の処理がその peer への複製を省くのと同じ rule です。peer に ESI を付けるのは、その peer の BD の port がすべてその segment にあるときだけにしてください。
- `vinbero_l2_dst_peer_esi` は、内側の Ethernet ヘッダと FDB があることを前提とします。
  FDB を引けない場合、つまり学習前の flow では dst_esi がすべて 0 で返り、filter は pass します。
- DF election の処理を上書きしたい場合は、この example の対象外です。それには Phase 3 の HOOK ALPHA と control plane plugin が必要です。

## 関連設計

- `sdk/c/include/vinbero/headend_l2_helpers.h` の 5 つの SDK helper
