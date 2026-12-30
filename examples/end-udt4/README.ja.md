# end-udt4 (uDT4 / container 最終 uSID の End.DT4)

*(English: [README.md](./README.md))*

NEXT-C-SID container (RFC 9800、F3216) の最終 uSID として配置した End.DT4 を検証します。Vinbero に uDT4 専用の action はありません。zero-padded な `/128` (`fd00:aaaa:b003:d004::`) に既存の `END_DT4` を登録すると、同一ノードの `uN /48` に longest-prefix match で勝ちます。この例はその性質を end-to-end で実証するもので、まず Linux kernel を oracle として確認し、次に Vinbero XDP で確認します。

設計は [`docs/design/ja/usid.md`](../../docs/design/ja/usid.md) を参照してください。

## トポロジ

```mermaid
graph LR
    host1 --- router1
    router1 --- router2
    router2 --- router3
    router3 --- host2
    router3 -.vrf100.- host2
```

- router1 は Linux seg6 encap で forward container を付与し、返り方向を `fc00:1::1` (End.DX4) で終端します。
- router2 は素の IPv6 転送を行います。
- router3 は `uN /48` (`fd00:aaaa:b003::/48`) と `uDT4 /128` (`fd00:aaaa:b003:d004::`、`vrf100` への End.DT4) の両方を持ちます。Phase 1 は Linux seg6local、Phase 2 は Vinbero が同じ SID を担当します。

## 必要条件

- seg6local next-csid flavor と VRF をサポートする Linux kernel 6.1 以上が必要です。
- iproute2 6.0 以上が必要です。

## 使い方

```bash
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

## 検証内容

1. Linux oracle のフェーズでは、`/48` と `/128` を両方登録した状態で container `fd00:aaaa:b003:d004::` が `vrf100` に届くことを確認します。zero-padded `/128` が `uN /48` に longest-prefix match で勝つことの確認です。
2. Vinbero のフェーズでは、native route を削除し、API で `END_UN` (`/48`) と `END_DT4` (`/128`、`vrf100`) を登録して同じ container が届くことを確認します。
3. Vinbero のみの検証として、2 uSID の container `fd00:aaaa:b003:b003:d004::` を使います。uN が 1 回 shift すると、shift 後の DA が同一ノードの `uDT4 /128` に着地します。Vinbero は XDP loop 内でこの引き継ぎを re-dispatch します。一方、Linux seg6local は shift 後の DA を自ノードの local SID へ転送できないため、oracle phase ではこの container を使いません。

## 補足

uDT6 と uDT46 は inner の address family が異なるだけです。uDX4 と uDX6 は VRF table の代わりに設定済み nexthop を使います。いずれもこの `END_DT4` と同様に、既存の `End.*` behavior を zero-padded `/128` に登録する形で動作します。
