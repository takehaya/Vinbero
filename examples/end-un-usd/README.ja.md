# end-un-usd (uN + USD / SRH なし decap)

*(English: [README.md](./README.md))*

SRH なし container の終端における uN (RFC 9800、F3216) の USD flavor を検証します。H.Encaps.Red は単一 container のとき SRH を出さないため、従来の USD 処理 (SRH あり、`SL=0`) は適用されません。この状態でパケットの DA が bare uN SID であり、エントリが USD flavor を持つ場合、Vinbero は外側 IPv6 ヘッダを剥がします。そして inner パケットを転送します。

Linux oracle phase はありません。kernel の seg6local End は `flavors usd` を受け付けず、実装済みなのは PSP と NEXT-C-SID のみのためです。パケットが到達すること自体が証明になります。USD がなければ encap されたままのパケットが kernel に渡され、宛先には届きません。

設計は [`docs/design/ja/usid.md`](../../docs/design/ja/usid.md) を参照してください。

## トポロジ

```mermaid
graph LR
    host1 --- router1
    router1 --- router2
    router2 --- router3
    router3 --- host2
```

- router1 は H.Encaps.Red で単一 uSID の container `fd00:aaaa:b003::` を付与し (bare uN SID、SRH なし、IPIP payload)、返り方向を `fc00:1::1` (End.DX4) で終端します。
- router2 は素の IPv6 転送を行います。
- router3 は Vinbero で `fd00:aaaa:b003::/48` に USD flavor 付きの uN を設定します。外側 IPv6 ヘッダを剥がして inner IPv4 を host2 へ転送します。

## 必要条件

- `encap.red` をサポートする iproute2 6.0 以上が必要です。

## 使い方

```bash
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

## 検証内容

1. bare SID かつ SRH なしのパケットが router3 で decap され、inner IPv4 が host2 に届きます。
2. 返り方向が native の baseline として動作します。

PSP と USP には SRH なしの対応物がありません。pop すべき SRH が存在しないためです。したがって、この経路で専用処理を持つ flavor は USD だけです。SRH がある場合は 3 つの flavor すべてが従来の End への fall-through で適用されます。詳細は `examples/end-un/` を参照してください。
