# end-ut (uT / NEXT-C-SID の End.T)

*(English: [README.md](./README.md))*

End.T の NEXT-C-SID flavor である uT (RFC 9800 Sec.4.1.3、F3216) を検証します。shift は uN と同じ 16 bit です。違いは、shift 後の転送 lookup を default FIB ではなく SID に bind した VRF table で行う点だけです。

Linux oracle phase はありません。seg6local の next-csid flavor は End と End.X にしかなく、uT に相当する native 実装が存在しないためです。代わりに VRF binding を直接証明します。main table では shift 後の宛先を blackhole にしているため、ping が届くのは table 100 経由の場合だけです。

設計は [`docs/design/ja/usid.md`](../../docs/design/ja/usid.md) を参照してください。

## トポロジ

```mermaid
graph LR
    host1 --- router1
    router1 --- router2
    router2 --- router3
    router3 --- host2
```

- router1 は H.Encaps.Red で forward container `fd00:aaaa:b002:b003:d004::` を付与します。単一 container は SRH を出さないため、router2 の uT は SRH なしの dispatch 経路で動作します。返り方向は `fc00:1::1` (End.DX4) で終端します。
- router2 は Vinbero で `fd00:aaaa:b002::/48` の uT を提供し、`vrf100` に bind します。`fd00:aaaa:b003::/48` への経路は table 100 にのみあり、main table では blackhole です。
- router3 は forward 方向を `fd00:aaaa:b003:d004::/128` (Linux End.DX4) で終端し、返り container を付与します。

## 必要条件

- VRF をサポートする Linux kernel が必要です。
- `encap.red` をサポートする iproute2 6.0 以上が必要です。

## 使い方

```bash
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

## 検証内容

1. SRH なしの container が router2 で shift され、table 100 経由で転送されます。main table の blackhole により、VRF table を引いたことが保証されます。素の uN の挙動 (default FIB) であればパケットは落ちます。
2. 返り方向が native の baseline として動作します。

uT は uN と異なり `NO_NEIGH` で fail-closed になります。VRF に属さない interface に届いたパケットに対して kernel は VRF-scoped lookup を再現できないためです。そのため `setup.sh` と `test.sh` は通信前に NDP を事前解決します。
