# BGP observer

この read-only の control plane plugin は、受信した経路を GoBGP の native な NLRI と属性の型に decode します。
log には経路の family、source、属性の数を出します。
転送の宣言も BGP の広告もせず、書き込みの capability も要りません。
共有の [`bgpobserver`](../../go/cplane/bgpobserver) package が、WASM と native のどちらで実行するときも使う controller を実装しています。

repository の root で、Go 1.25.5 を使って次のようにビルドします。

```sh
make cplane-bgp-observer
```

daemon が動いていて、目的の family の peer が設定されている状態で、WASM の build を次のように動的にロードします。

```sh
vinbero plugin cplane register --name bgp-observer \
    --wasm out/cplane-bgp-observer.wasm --family mup_ipv4 --family evpn
```

この module をロードすると、daemon を再ビルドも再起動もせずに、稼働中の daemon にそのコードが加わります。
新しい WASM の build に置き換えるには、同じ名前で登録し直します。
同じ controller は native の実装 ID `bgp-observer` で静的にもリンクされており、次のように登録できます。

```sh
vinbero plugin cplane register --name bgp-observer --family mup_ipv4 --family evpn
```

既定の backend は native です。
実装 ID を省くと登録名を使い、version を省くと daemon の catalog の version を選びます。
別の名前で登録するときは `--native bgp-observer` を使います。

登録は受信した経路を購読します。
BGP の peer の設定や、peer での新しい address family の有効化は行いません。
この例は `guest.InputFeatures()` を呼び、`cplane.FeatureBGPPath` を必須とします。
この import を持たない古い host は、admission の段階で module を拒否します。
この import は入力の対応状況を報告し、opaque な `Configure` の payload は変えません。

Go module の依存の replace は引き継がれないので、guest の module は host と同じ GoBGP の MUP fork を固定しています。
codec と識別子の契約は [SDK の文書](../../go/cplane/README.ja.md#gobgp-のパケットモデルを読む) を参照してください。
標準の Go の build は、既定の memory 上限を設けた実際の WASM runtime で動かして試しています。
この例は経路の view を保持せず、大きな RIB での性能も測りません。

native の実行は既定で有効です。
WASM の plugin だけを許すには `settings.cplane_plugins.native_enabled: false` を設定します。
native の実装の version を厳密に指定するには `--native-version 1` を使います。
family は同じものにし、書き込みの capability は省きます。
どちらの adapter も BGP の完全な入力を必要とし、opaque な設定の payload を無視します。
不正な BGP path は、元の sequence number を持つ quarantine の event 結果になります。
key だけで path を示す withdraw は、NLRI 無しで log に出ます。input policy があるときの withdraw はどれもそうです。

native の実行は静的にリンクされ、WASM の memory の隔離も強制中断も無しに daemon の中で動きます。
実装を更新するときは daemon を再ビルドし、保存された登録の native の identity が合わなくなったときは、その登録を明示的に更新します。
native と WASM の差分テストは、encode した event の status、経路と withdraw の log、出力の transaction が無いことを比べます。

## 後片付け

```sh
vinbero plugin cplane unregister --name bgp-observer
```
