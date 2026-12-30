# plugin-h-encaps

IPv4 パケットに対する SRv6 の H.Encaps (RFC 8986 Section 5.1) を、headend_v4 の plugin として書いたものです。
built-in の H.Encaps がパケットごとに行う手順を、同じ順に実行します。
パケットの先頭に領域を空け、外側の IPv6 ヘッダと、segment list を末尾から順に並べた SRH を書き込みます。その後、Ethernet ヘッダを戻して最初の segment を FIB で引きます。
外側の IPv6 ヘッダの flow label は、dispatcher の flow hash から取ります。
built-in と同じく、encap は subprogram の中で行います。

この plugin は、同じ処理で plugin の slot と built-in の program を比べるためにあります。
`pkg/bpf/plugin_slot_bench_test.go` は、FIB が解決しないときの出力が built-in の H.Encaps と byte 単位で一致することを確かめ、両方の時間を測ります。
FIB が解決するときにカーネルへ渡すパケットは、`pkg/bpf/plugin_slot_forward_test.go` が確かめます。

built-in の H.Encaps との違いは次のとおりです。

- SR Policy の steering はしません。policy (color) を持つ headend の entry は drop されます。ただし tenant の AC から来たパケットは、後述の tenant の VRF の項目のとおり built-in に渡します。
- redirect はしません。
  plugin は `bpf_redirect` を呼べないので、FIB が最初の segment を解決すると、パケットはカーネルへ渡り、カーネルが転送します。
  built-in は next hop の MAC address を書いて XDP から redirect します。
  plugin は frame の MAC address を変えません。自分宛てでない frame はカーネルが捨てるからです。
- tenant の VRF は扱いません。tenant の AC (入口の VRF が 0 でないもの) から来たパケットは、policy の有無によらず `bpf_tail_call` で built-in の H.Encaps に渡します。
  built-in が tenant のパケットに行う処理、つまり外側のヘッダの main table での lookup と、通常は XDP からの redirect を受けます。
  カーネルへ渡すと、入口の port が VRF device に enslave されているとき、外側のヘッダはその VRF の table で引かれます。その table の末尾は unreachable の default route になっており、SID を含む tenant の経路が入っていることもあります。
- 寿命が尽きるパケット (TTL が 1 以下) は、カーネルにどんな経路があっても、そのままカーネルへ渡します。built-in は先にカーネルと同じ lookup をして、カーネルが転送しないパケットは捨てます。カーネルの ICMP unreachable では traceroute がこのノードで終わってしまうためです。それ以外では、どちらもルータと同じく TTL を 1 hop 使います。

## ビルドと登録

```sh
make -C sdk/examples/plugin-h-encaps BPF_CLANG=clang-18
out/bin/vinbero plugin validate \
  --prog sdk/examples/plugin-h-encaps/plugin.o --program plugin_h_encaps
vinbero plugin register --type headend_v4 --index 16 \
  --prog sdk/examples/plugin-h-encaps/plugin.o --program plugin_h_encaps
vinbero hv4 create --trigger-prefix 192.0.2.0/24 --src-addr fc00::1 \
  --segments fc00::200 --mode 16
```
