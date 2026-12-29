# BGP で受け取った転送先に IPv4 の通信を分散する

BGP 経路を受信する専用の実験環境で、`vinberod` を `--bgp-enabled` 付きで起動し、CLI を PATH に置きます。
まず、次の 3 点がどれも使われていないことを確認してください。
[Makefile](../../../Makefile) は登録名 `l4lb`、`headend_v4` の slot 16、global VRF の `198.51.100.1/32` を指定します。
同じ slot や同じ登録名を使うと、すでに動いている plugin を置き換えます。

```sh
vinbero plugin list --type headend_v4
vinbero plugin cplane list
vinbero headend-v4 list
```

[Go の controller](../../go/cplane/l4lb/controller.go) も `headend_v4:16/maglev` を指定します。
slot を変える場合は、controller の定義と登録時の指定をそろえてビルドし直します。
3 点とも空いていれば、リポジトリのルートで次を実行します。

```sh
make l4lb
```

[XDP program](../plugin-l4lb/README.ja.md) と WASM controller をビルドして登録し、198.51.100.1/32 を headend_v4 の slot 16 に向けます。
対象の BGP 経路を受信するまで、転送先がないためパケットを破棄します。
native でも同じ controller が動きます。
native を有効にしてから、`vinbero plugin cplane register --name l4lb --family ipv6_unicast --tick-ms 1000 --capability map --headend-v4-slot 16 --map headend_v4:16/maglev` で差し替えます。

信頼できる BGP peer から、転送先ごとに 2001:db8:7::/120 の中の IPv6 /128 を一つ広告します。
IPv6 address の末尾 1 byte を 02:00:00:00:00:xx の xx に使います。サービスの address は IPv4 のままです。
2001:db8:7::7 なら受信側の link で MAC address を 02:00:00:00:00:07 に設定し、サービスの IP address 宛ての packet を受け取れるようにします。
この IP address に対する ARP には応答しないでください。
この例には専用の interface を使います。
XDP program は XDP_TX で受信した interface から frame を送り出し、転送先が client に直接応答します。
controller は replay の終わりと、経路が変わった後の tick で、重複を除いた転送先から 257 要素の Maglev の表を作ります。
最後の経路が取り消されると、その転送先は表から消えます。
転送先が一つもなければ program は packet を破棄します。

既定では各転送先に順番に一つずつ bucket を割り当てます。
tick ごとに重みを調整するには、読み取りの grant を一つ加えて登録し直します。

```sh
vinbero plugin cplane register --name l4lb --wasm out/cplane-l4lb.wasm --family ipv6_unicast --tick-ms 1000 --capability map --headend-v4-slot 16 --map headend_v4:16/maglev --observe map:headend_v4:16/maglev
```

経路に変更がない tick で、controller は bucket ごとの packet 数を読みます。
増分が転送先全体の平均を超えた転送先には、次の表では 2 回に 1 回だけ bucket を割り当てます。
bucket を書き直すと counter がリセットされることがあるので、増分は概算です。
native では `--wasm out/cplane-l4lb.wasm` を省きます。

## 後片付け

```sh
vinbero headend-v4 delete --trigger-prefix 198.51.100.1/32
vinbero plugin cplane unregister --name l4lb
vinbero plugin unregister --type headend_v4 --index 16
```

<!-- この例のビルドと native と WASM の比較試験に使うため、どちらも不要になるまでこの directory を残してください。 -->
