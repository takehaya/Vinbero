# plugin-end

SRv6 の End (RFC 8986 Section 4.1) を endpoint の plugin として書いたものです。
built-in の End がパケットごとに行う手順を、同じ順に実行します。
Segments Left を検査して hop limit を減らし、次の segment を destination address にコピーします。その後、新しい destination を FIB で引き、パケットをカーネルへ渡す場合は hop limit を元に戻します。

この plugin は、同じ処理で plugin の slot と built-in の program を比べるためにあります。
`pkg/bpf/plugin_slot_bench_test.go` は、FIB が解決しないときの出力が built-in の End と byte 単位で一致することを確かめ、両方の時間を測ります。
FIB が解決するときにカーネルへ渡すパケットは、`pkg/bpf/plugin_slot_forward_test.go` が確かめます。

built-in の End との違いは次のとおりです。

- flavor はありません。PSP、USP、USD を持つ SID は drop されます。
- redirect はしません。
  plugin は `bpf_redirect` を呼べないので、FIB が次の segment を解決すると、パケットはカーネルへ渡り、カーネルが転送します。
  built-in は next hop の MAC address を書いて XDP から redirect します。
  plugin は frame の MAC address を変えません。自分宛てでない frame はカーネルが捨てるからです。
- 再 dispatch はしません。built-in は、次の segment がその node の別の SID なら、その segment の behavior を実行します。plugin はその segment を FIB で引きます。
- パケットは subprogram (`plugin_end_process`) の中で書き換えます。
  plugin の validator は、entry の本体にある store のうち、書き込み先を map に解決できないものを拒否します。
  パケットへの store はこれに当たります。
  built-in の End は entry に inline 展開されているので、plugin では BPF-to-BPF の呼び出しが 1 回多くなります。

## ビルドと登録

```sh
make -C sdk/examples/plugin-end BPF_CLANG=clang-18
out/bin/vinbero plugin validate \
  --prog sdk/examples/plugin-end/plugin.o --program plugin_end
vinbero plugin register --type endpoint --index 32 \
  --prog sdk/examples/plugin-end/plugin.o --program plugin_end
vinbero sid create --trigger-prefix fc00:1::1/128 --action 32
```
