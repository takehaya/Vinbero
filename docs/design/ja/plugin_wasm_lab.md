# Go で EVPN 経路を観測する WASM plugin を作る

<nav class="lab-nav" aria-label="plugin 実習">

[選び方](plugin_walk.md) [登録体験](plugin_start.md) [C / XDP](plugin_xdp_lab.md) **Go / WASM** [併用例](plugin_pair.md) [診断](plugin_debug.md) [稼働状態](plugin_status.md)

</nav>

大阪のルーターが広告した MAC アドレスを、東京のルーターで読み取ります。
[同梱の BGP observer](../../../sdk/examples/cplane-bgp-observer/README.ja.md) を東京の `vinberod` に登録し、Go のコードを変えてログに印を付けます。
この plugin は経路を読むだけなので、書き込み権限も追加の XDP plugin も要りません。

## BGP を起動せずにコードを試す

Go 1.25.5 と、`-race` 用に cgo と C コンパイラを使える環境を用意します。リポジトリのルートで実行します。

```sh
make cplane-bgp-observer
VINBERO_CPLANE_PARITY=1 go test -race -timeout 35m -count=1 -v \
  -run '^TestBGPObserverBackendReplay$' ./pkg/cplane
```

[Makefile](../../../Makefile) は `GOOS=wasip1 GOARCH=wasm` と `-buildmode=c-shared` を指定して、`out/cplane-bgp-observer.wasm` を作ります。
[テスト](../../../pkg/cplane/observer_backend_test.go) は、用意した MUP IPv4 経路を 1 件、native と WASM の両方に渡します。
両方で `BGP family=` を含むログが 1 件出て、IPv4 の headend 表に何も追加されないことを検査します。
ここまでは Docker も実際の BGP peer も不要です。

## 東京側で大阪の MAC アドレスを確かめる

ここからは Docker、containerlab、sudo を使える専用の Linux 環境で、[EVPN の 2 拠点構成](../../../examples/interop-clab/scenarios/evpn-2site/README.ja.md) を起動します。
以降も同じシェルで、リポジトリのルートから操作します。

```sh
make -C examples/interop-clab build-vinbero SCENARIO=evpn-2site
make -C examples/interop-clab deploy SCENARIO=evpn-2site
pe=clab-evpn-2site-pe-tokyo
docker exec "$pe" vinbero fdb list
docker exec "$pe" vinbero plugin cplane stats
```

[東京側の設定](../../../examples/interop-clab/scenarios/evpn-2site/pe-tokyo/vinbero.yml) では、BGP peer `2001:db8:ff::2` との間で `evpn` を有効にしています。
[大阪の起動スクリプト](../../../examples/interop-clab/scenarios/evpn-2site/pe-osaka/start.sh) が広告する MAC アドレスは `aa:bb:cc:00:00:20` です。
東京の転送表（FDB）にこのアドレスが現れるまで `fdb list` を繰り返します。
両端が同時に起動すると、[経路の反映に約 100 秒かかることがあります](../../../examples/interop-clab/scenarios/evpn-2site/test.sh)。
150 秒ほど待っても現れなければ、`docker exec "$pe" tail -n 50 /var/log/vinberod.log` で東京側のログを確認します。
この時点で経路を転送表に反映したのは組み込みの処理です。

## WASM を登録して受信経路を読む

`stats` に `lab-evpn` がないことを確かめます。同名の登録は既存の plugin を置き換えます。
`--wasm` のファイルを読むのは CLI なので、先に東京のコンテナへコピーします。

```sh
docker cp out/cplane-bgp-observer.wasm "$pe":/observer.wasm
docker exec "$pe" vinbero plugin cplane register --name lab-evpn \
  --wasm /observer.wasm --family evpn
docker exec "$pe" vinbero plugin cplane stats --name lab-evpn
docker exec "$pe" grep -F 'BGP family=25/70' /var/log/vinberod.log
```

`--family evpn` は plugin に届ける経路の種類を選びます。BGP peer の設定は変わりません。
登録後、`vinberod` は [経路表から受信済みの経路を再送](../../../pkg/bgp/demux/demux.go) し、自分で広告した経路は除きます。
再送は非同期なので、直後にログがなければ少し待って `grep` を繰り返します。

| 見る場所 | 確認すること |
|---|---|
| `stats` の `STATE`、`BACKEND`、`CAPABILITIES` | 順に `running`、`wasm`、`-` となります。ビルドしたコードが書き込み権限なしで動いています。 |
| ログの `family=25/70` と `peer=` | 25 と 70 は EVPN の AFI と SAFI です。大阪側のアドレスを探します。 |
| `withdraw=false` の行の `nlri=` | 経路の宛先情報です。タイプ 2 の経路で FDB と同じ MAC アドレスを探します。 |
| `stats` の `QUARANTINED` | 解読できなかった経路を plugin が隔離すると増えます。 |

[WASM のログには出力制限](../../../pkg/cplane/wasm/host.go) があります。ログの行数から受信経路の総数は求められません。

## ログに自分の印を付ける

[main.go](../../../sdk/examples/cplane-bgp-observer/main.go) は `init` でコールバックを登録します。`main` は空です。
`Configure` は host が完全な BGP path を渡せるかを `FeatureBGPPath` で確認します。この例は設定ファイルの内容を使わないので `--config` は省きます。
`Events` が呼ぶ [Controller.Update](../../../sdk/go/cplane/bgpobserver/controller.go) は受信経路を GoBGP の型に変換します。
経路の撤回が識別子だけで届く場合は、宛先情報の代わりに `route_key=` を記録します。

`main.go` で `next, err := bgpobserver.New(...)` の 1 行を次の 3 行に置き換えます。
これで controller がログを出すたびに、渡した関数がメッセージの先頭に `lab-v2` を付けます。

```go
next, err := bgpobserver.New(guest.InputFeatures(), func(level cplane.LogLevel, message string) {
    guest.Log(level, "lab-v2 "+message)
})
```

```sh
make cplane-bgp-observer
docker cp out/cplane-bgp-observer.wasm "$pe":/observer.wasm
docker exec "$pe" vinbero plugin cplane register --name lab-evpn \
  --wasm /observer.wasm --family evpn
docker exec "$pe" grep -F 'lab-v2 BGP family=25/70' /var/log/vinberod.log
```

再送された経路に `lab-v2` が付けば、稼働中の daemon が変更後のコードを呼んでいます。
再登録でも `--wasm` を指定します。省くと CLI は native の実装を選びます。

## 登録を解除して元に戻す

```sh
docker exec "$pe" vinbero plugin cplane unregister --name lab-evpn
docker exec "$pe" vinbero plugin cplane list
docker exec "$pe" vinbero fdb list
```

一覧から `lab-evpn` が消え、大阪の MAC アドレスが FDB に残ることを確認してから、実習用の環境を削除します。

```sh
make -C examples/interop-clab destroy SCENARIO=evpn-2site
```

`main.go` の変更箇所を `next, err := bgpobserver.New(guest.InputFeatures(), guest.Log)` に戻し、`make cplane-bgp-observer` で元の WASM を作り直します。

次に、[Go SDK](../../../sdk/go/cplane/README.ja.md) で経路を保持する方法や、[XDP plugin と組み合わせる例](plugin_walk.md) でパケットごとに判断する処理を確認できます。
