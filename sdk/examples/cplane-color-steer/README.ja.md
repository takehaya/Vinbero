# Algorithm 128 の locator を使って color 128 の経路を転送する

この plugin で VPN 経路の transport SID を選べます。
VPN 経路を設定し、末尾に service SID を付けるのは組み込みの applier です。
この node の全 VRF で color 128 を予約し、vinberod の BGP を有効にしてから、リポジトリのルートで次のコマンドを実行します。

```sh
make cplane-color-steer
vinbero plugin cplane register --name color-steer \
  --wasm out/cplane-color-steer.wasm --family ipv6_unicast \
  --capability sr_policy --sr-policy-color 128 \
  --sr-policy-endpoint 2001:db8:ffff::/64
vinbero sr-policy list
```

native で動かす場合は native の実行を有効にし、登録名はそのままで `--wasm out/cplane-color-steer.wasm` を省きます。

たとえば PE が next hop を `2001:db8:ffff::2` とし、Large Community `65000:128:1` を付けて `2001:db8:80::/64` を広告します。
この例では、この community が algorithm 128 を表し、PE が locator の先頭から 1 番目のアドレスを End SID に割り当てると仮定します。
plugin は color 128、endpoint `2001:db8:ffff::2` に対し、`2001:db8:80::1` を preference 100 で宣言します。
next hop が許可された endpoint の prefix に含まれない場合、その locator は使いません。
条件に合う locator が同じ next hop に複数あれば、数値が最も小さい SID を選びます。

`vinbero sr-policy list` で plugin の candidate を確認します。
優先する candidate がなければ、この color と next hop を持つ VPN 経路は service SID の前に `2001:db8:80::1` を通ります。
preference を比べる前に、`LLGR_STALE` が付いた BGP の candidate よりも、この plugin の fresh な candidate を優先します。
preference が同じ 100 なら、LOCAL の candidate や再広告で fresh になった BGP の candidate が plugin に勝ちます。
locator の広告を取り下げるか community を外すと、plugin が選び直します。
`vinbero plugin cplane unregister --name color-steer` を実行すると、plugin の candidate をすべて取り下げます。

native と WASM の動作を比較するテストでも[共通の controller](../../go/cplane/colorsteer/controller.go) を使います。
このテストで module をビルドする間は、この例を残してください。
