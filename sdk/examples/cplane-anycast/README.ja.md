# Link が up の間だけサービスのアドレスを広告する

anycast controller は、サービス用の interface が `up` の間だけ IPv6 の `/128` を 1 本広告します。
interface が down になったとき、消えたとき、名前が変わったときには、広告する経路を空集合にして撤回します。
サービスの稼働に合わせて状態が変わる interface を選んでください。
プロセスが止まっても link が up のままなら、広告も続きます。

`vinberod` で BGP を有効にし、リポジトリのルートで次のコマンドを実行します。
`svc0`、next hop、サービスのアドレスはこの node に合わせて置き換えてください。
next hop にはほかの router から到達できるアドレスを、サービスには登録済みのどの locator にも含まれないアドレスを使います。

```sh
make cplane-anycast
printf '%s\n' 2001:db8::1 > out/anycast-next-hop
vinbero plugin cplane register --name edge-service \
  --wasm out/cplane-anycast.wasm --config out/anycast-next-hop \
  --capability advertise --advertise-prefix 2001:db8:10::1/128 \
  --observe link:svc0 --tick-ms 1000
vinbero plugin cplane stats --name edge-service
```

scope の表で grant を確認し、統計情報で広告中の経路数を確認します。
`ip -br link show svc0` が示す operational state が `UP` なら、広告中の経路は 1 本です。
dummy interface では、`ip link set svc0 up` を実行しても `UNKNOWN` のままのことがあります。
この場合、controller は link の状態を log に記録し、経路を広告しません。
link が down になって撤回が済むと、広告中の経路は 0 本になります。
同じ controller を native で動かすには、`--wasm out/cplane-anycast.wasm` を `--native anycast` に置き換えます。

サービスが準備を終えたときに kernel に経路を追加する構成なら、`link:svc0` を `route:global:192.0.2.1/32` に置き換えます。
稼働の判定には、広告するアドレスと独立した経路を使ってください。
controller は topic の replay が終わるまで、key がないことを理由に経路を撤回しません。
宣言を拒否されたときは tick で再試行します。

両方の backend が同じ [controller](../../go/cplane/anycast/controller.go) を使います。
WASM のビルドと parity test がこの例を参照する間は、このディレクトリを残してください。

## 後片付け

```sh
vinbero plugin cplane unregister --name edge-service
```
