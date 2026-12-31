# Go で EVPN 経路を観測する WASM plugin を作る

<nav class="lab-nav" aria-label="plugin 実習">

[選び方](plugin_walk.md) [登録体験](plugin_start.md) [C / XDP](plugin_xdp_lab.md) **Go / WASM** [併用例](plugin_pair.md) [診断](plugin_debug.md) [稼働状態](plugin_status.md)

</nav>

東京のルーターを止めずに、大阪から受け取った経路をログに残せます。
「差し替え後」を選んで、同じ端末の MAC アドレスが転送表とログにどう表示されるかを見比べてください。

<div data-lab="observer">
大阪が広告した <code>aa:bb:cc:00:00:20</code> は東京の転送表に残ります。
登録後はログにも同じアドレスが現れ、差し替え後はメッセージの先頭に <code>lab-v2</code> が付きます。
登録を解除すると、この plugin からの出力が止まります。
</div>

この例で使う [BGP observer](../../../sdk/examples/cplane-bgp-observer/README.ja.md) は経路を読むだけなので、書き込み権限も XDP plugin も不要です。
経路制御を変えたい場合は、[回線が up の間だけアドレスを広告する例](../../../sdk/examples/cplane-anycast/README.ja.md)や[主系と予備の転送経路を設定する例](../../../sdk/examples/cplane-service-chain/README.ja.md)で、WASM plugin に必要な権限と Go のコードを確認できます。

## BGP を起動せずにコードを試す

[BGP observer をビルド](../../../Makefile)し、テスト用の経路を 1 件渡してログを出せるか確かめます。
Docker も BGP peer も不要です。
Go 1.26.0 以上と、テストの `-race` 用に cgo と C コンパイラを用意し、リポジトリのルートで実行します。

```sh
make cplane-bgp-observer
VINBERO_CPLANE_PARITY=1 go test -race -timeout 35m -count=1 -v \
  -run '^TestBGPObserverBackendReplay$' ./pkg/cplane
```

`TestBGPObserverBackendReplay/native` と `TestBGPObserverBackendReplay/wasm` の両方に `PASS` が付けば成功です。
ログはテスト内で検査するため、端末には出ません。

<details>
<summary>テストで使う経路と検査項目</summary>

[このテスト](../../../pkg/cplane/observer_backend_test.go)は、あらかじめ用意した MUP IPv4 経路を native 版と WASM 版の両方に渡します。
それぞれで `BGP family=` を含むログが 1 件出て、IPv4 の headend 表が空のままであることを確認します。

</details>

## 東京側で大阪の MAC アドレスを確かめる

実際の EVPN 経路をログに出すには、[東京と大阪の 2 拠点構成](../../../examples/interop-clab/scenarios/evpn-2site/README.ja.md)を使います。
Docker、containerlab、sudo を使える専用の Linux 環境を用意します。
別のマシンでテストした場合は、この環境でも `make cplane-bgp-observer` を実行してください。
以降はリポジトリのルートで、同じシェルから操作します。

まず東京で、plugin を登録する前の転送表（FDB）を確認します。

```sh
make -C examples/interop-clab build-vinbero SCENARIO=evpn-2site
make -C examples/interop-clab deploy SCENARIO=evpn-2site
pe=clab-evpn-2site-pe-tokyo
docker exec "$pe" vinbero fdb list
docker exec "$pe" vinbero plugin cplane stats
```

[東京側の設定](../../../examples/interop-clab/scenarios/evpn-2site/pe-tokyo/vinbero.yml) では、BGP peer `2001:db8:ff::2` との間で `evpn` を有効にしています。
[大阪の起動スクリプト](../../../examples/interop-clab/scenarios/evpn-2site/pe-osaka/start.sh) が広告する MAC アドレスは `aa:bb:cc:00:00:20` です。
東京の FDB にこのアドレスが現れるまで `fdb list` を繰り返します。
両端が同時に起動すると、[経路の反映に約 100 秒かかることがあります](../../../examples/interop-clab/scenarios/evpn-2site/test.sh)。
150 秒ほど待っても現れなければ、`docker exec "$pe" tail -n 50 /var/log/vinberod.log` で東京側のログを確認します。

ここで見つけた MAC アドレスは、東京の組み込みの EVPN 処理が FDB に登録したものです。

## WASM を登録して受信経路を読む

同名の登録は既存の plugin を置き換えるので、先ほどの `stats` に `lab-evpn` がないことを確かめます。

Makefile は `GOOS=wasip1 GOARCH=wasm` と `-buildmode=c-shared` を指定して `out/cplane-bgp-observer.wasm` を作ります。
`--wasm` で指定したファイルを CLI が読み込めるように、東京のコンテナへコピーします。

```sh
docker cp out/cplane-bgp-observer.wasm "$pe":/observer.wasm
docker exec "$pe" vinbero plugin cplane register --name lab-evpn \
  --wasm /observer.wasm --family evpn
docker exec "$pe" vinbero plugin cplane stats --name lab-evpn
docker exec "$pe" grep -F 'BGP family=25/70' /var/log/vinberod.log
```

ログで **`[mac:aa:bb:cc:00:00:20]`** を探し、FDB と照らし合わせます。
大阪がもう一度広告するのを待つ必要はありません。
登録後に `vinberod` が[受信済みの経路を plugin に渡す](../../../pkg/bgp/demux/demux.go)ためです。
この処理は非同期なので、直後にログがなければ少し待って `grep` を繰り返します。

`--family evpn` は plugin に届ける経路の種類を選びます。
BGP peer の設定は変わりません。
東京自身が広告した経路は対象外です。

- **送信元**の `peer=2001:db8:ff::2` は大阪のルーターです。
  `family=25/70` の 25 と 70 は EVPN の AFI と SAFI です。
- **宛先**を調べるには、`withdraw=false` の行で `nlri=` を見ます。
  タイプ 2 の経路には端末の MAC アドレスが含まれます。
- **稼働状態**は `stats` で確認します。
  `STATE` が `running`、`BACKEND` が `wasm`、`CAPABILITIES` が `-` なら、WASM が書き込み権限なしで動いています。
- plugin が読み取れなかった経路を**隔離**すると、`stats` の `QUARANTINED` が増えます。

[WASM のログには出力制限](../../../pkg/cplane/wasm/host.go) があります。
ログの行数から受信経路の総数は求められません。

## ログに自分の印を付ける

[main.go](../../../sdk/examples/cplane-bgp-observer/main.go) で `next, err := bgpobserver.New(...)` の 1 行を次の 3 行に置き換えます。
この関数は、受け取ったメッセージの先頭に `lab-v2` を付けてから `guest.Log` を呼びます。

```go
next, err := bgpobserver.New(guest.InputFeatures(), func(level cplane.LogLevel, message string) {
    guest.Log(level, "lab-v2 "+message)
})
```

ビルドし直し、同じ名前で登録します。
再登録でも `--wasm` を指定します。
省くと CLI は native の実装を選びます。

```sh
make cplane-bgp-observer
docker cp out/cplane-bgp-observer.wasm "$pe":/observer.wasm
docker exec "$pe" vinbero plugin cplane register --name lab-evpn \
  --wasm /observer.wasm --family evpn
docker exec "$pe" grep -F 'lab-v2 BGP family=25/70' /var/log/vinberod.log
```

`lab-v2 BGP family=25/70` と先ほどの MAC アドレスが同じ行にあれば、再起動せずにコードを差し替えられました。
まだ行が見つからなければ少し待って `grep` を繰り返します。

<details>
<summary>Go のコードが経路を受け取る仕組み</summary>

`main.go` は `init` でコールバックを登録します。
`main` は空です。
`Configure` は host が完全な BGP path を渡せるかを `FeatureBGPPath` で確認します。
この例は設定ファイルの内容を使わないので `--config` は省きます。

`Events` が呼ぶ [Controller.Update](../../../sdk/go/cplane/bgpobserver/controller.go) は受信経路を GoBGP の型に変換し、先ほどの関数にメッセージを渡します。
経路の撤回が識別子だけで届く場合は、宛先情報の代わりに `route_key=` を記録します。

</details>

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

受信経路を保持して次の更新と比較するには、[Go SDK](../../../sdk/go/cplane/README.ja.md) を参照してください。
個々のパケットも調べたい場合は、[XDP plugin と組み合わせる実習](plugin_pair.md)で、許可する送信元を変えて試せます。
