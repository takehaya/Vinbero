# end-lbs (End.LBS / Locator-Block Swap)

*(English: [README.md](./README.md))*

End.LBS (RFC 9800 Sec.7.1) を検証します。routing domain の境界で、残りの C-SID 列をひとつの locator block から別の block へ載せ替える behavior です。実体は uN slot で動作し、target block は SID の local property (`--target-block`) として保持します。shift は in place ではなく、target block の上に新しい DA を合成します。

Linux oracle phase はありません。seg6local は End.LBS もその土台の compressed-SID flavor も実装していないためです。代わりに構造で証明します。block A は境界ノードより先で blackhole にされているため、swap された DA だけが block B にしか存在しない terminal に到達できます。

## トポロジ

```mermaid
graph LR
    host1 --- router1
    router1 --- router2
    router2 --- router3
    router3 --- host2
```

- block A は `fd00:aaaa/32` (r1 側、r2 より先は blackhole)、block B は `fd77:7777:7777/48` (r3 側) です。
- router1 は H.Encaps.Red で単一 container `fd00:aaaa:b002:d004::` を付与し、返り方向を `fc00:1::1` で終端します。
- router2 (Vinbero) は `fd00:aaaa:b002::/48` の End.LBS を持ちます。target block は `fd77:7777:7777::/48` で、argument の `d004` 以降が target block 上にコピーされて `fd77:7777:7777:d004::` になります。
- router3 は `fd77:7777:7777:d004::/128` を Linux End.DX4 で終端します。

## 使い方

```bash
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

## 検証内容

1. forward の ping が block swap を通って届きます。素の uN shift であれば block A の DA `fd00:aaaa:d004::` になり router2 の blackhole で落ちるため、到達自体が swap の動作を証明します。
2. 返り方向が native の baseline として動作します。

End.XLBS と REPLACE-CSID variant は同じ aux property を共有しており、data plane の単体テスト (`pkg/bpf/xdp_lbs_test.go`) で検証しています。
