# BGP observer

この読み取り専用の control plane plugin は、受信した経路を GoBGP のネイティブな NLRI と属性の型にデコードします。
ログには経路の family、送信元、属性の数を出力します。
転送の宣言も BGP の広告も行わず、書き込みの capability も不要です。
共有の [`bgpobserver`](../../go/cplane/bgpobserver) パッケージが、WASM と native のどちらで実行するときも共通の controller を実装しています。

リポジトリのルートで、Go 1.26.0 を使って次のようにビルドします。

```sh
make cplane-bgp-observer
```

daemon が起動しており、対象の family の peer が設定されている状態で、WASM ビルドを次のように動的にロードします。

```sh
vinbero plugin cplane register --name bgp-observer \
    --wasm out/cplane-bgp-observer.wasm --family mup_ipv4 --family evpn
```

このモジュールをロードすると、daemon の再ビルドや再起動なしで、稼働中の daemon に処理が組み込まれます。
新しい WASM ビルドへ置き換えるには、同じ名前で再登録します。
同じ controller は native の実装 ID `bgp-observer` として静的にリンクされており、次のように登録できます。

```sh
vinbero plugin cplane register --name bgp-observer --family mup_ipv4 --family evpn
```

既定の backend は native です。
実装 ID を省略すると登録名が使われ、バージョンを省略すると daemon のカタログ上のバージョンが選ばれます。
別の名前で登録するときは `--native bgp-observer` を指定します。

登録によって受信した経路を購読します。
BGP peer の設定や、peer での新しいアドレスファミリの有効化は行いません。
この例は `guest.InputFeatures()` を呼び出し、`cplane.FeatureBGPPath` を必須とします。
この import に対応していない古い host は、admission 段階でモジュールを拒否します。
この import は入力の対応状況を報告するだけで、不透明な `Configure` のペイロードは変更しません。

Go モジュールの依存関係における `replace` は引き継がれないため、guest モジュールでも host と同じ GoBGP の MUP fork を固定しています。
codec と識別子の契約は [SDK の文書](../../go/cplane/README.ja.md#gobgp-のパケットモデルを読む) を参照してください。
標準 Go によるビルドは、既定のメモリ上限を設けた実際の WASM ランタイム上で動作確認しています。
この例は経路の view を保持せず、大規模な RIB での性能測定も行いません。

native 実行は既定で有効です。
WASM plugin のみを許可するには `settings.cplane_plugins.native_enabled: false` を設定します。
native 実装のバージョンを厳密に指定するには `--native-version 1` を使います。
family は同じものを指定し、書き込みの capability は省略します。
どちらの adapter も完全な BGP 入力を必要とし、不透明な設定ペイロードは無視します。
不正な BGP path は、元の sequence number を持つ quarantine のイベント結果になります。
キーだけで path を示す withdraw は NLRI なしでログに出力されます。input policy があるときの withdraw もすべて同様です。

native 実装は静的にリンクされ、WASM のメモリ隔離や強制中断なしで daemon 内で動作します。
実装を更新するときは daemon を再ビルドします。保存された登録の native identity が一致しなくなった場合は、その登録を明示的に更新してください。
native と WASM の差分テストでは、エンコード後のイベント status と、経路および withdraw のログを比較します。また、出力トランザクションが発生しないことも検証します。

## 後片付け

```sh
vinbero plugin cplane unregister --name bgp-observer
```
