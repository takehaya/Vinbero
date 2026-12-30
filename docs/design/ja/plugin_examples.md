# 目的から plugin のサンプルを探す

使いたい処理を選ぶと、リポジトリのルートから実行できるコマンドが開きます。
まず [ビルド環境](getting_started.md) を用意し、XDP の例を試すときは `make build` で CLI を作ります。
以下のコマンドは sudo 権限や起動中の daemon がなくても実行できます。

<div class="plugin-catalog">

## C でパケットを処理する

Clang 18 で `plugin.o` をビルドし、`plugin validate` で ELF 内の関数を指定します。
この検査は、指定した種類の slot で許される tail call などを調べます。
`passes plugin contract` と表示されたら、[カウンタの実習](plugin_xdp_lab.md)で登録と転送の手順を確認できます。

<details class="recipe" data-kind="xdp">
<summary><span>SID 宛てのパケットを数える</span><code>plugin-counter</code><small>endpoint</small></summary>

```sh
make -C sdk/examples/plugin-counter BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-counter/plugin.o --program plugin_counter
```

[使い方](../../../sdk/examples/plugin-counter/README.ja.md)　[plugin.c](../../../sdk/examples/plugin-counter/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>L2 のカプセル化前にフレームを数える</span><code>plugin-counter-l2</code><small>headend_l2</small></summary>

```sh
make -C sdk/examples/plugin-counter-l2 BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type headend_l2 \
  --prog sdk/examples/plugin-counter-l2/plugin.o --program plugin_counter_l2
```

[使い方](../../../sdk/examples/plugin-counter-l2/README.ja.md)　[plugin.c](../../../sdk/examples/plugin-counter-l2/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>SID ごとに送信元 prefix を照合する</span><code>plugin-acl-prefix</code><small>endpoint</small></summary>

```sh
make -C sdk/examples/plugin-acl-prefix BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-acl-prefix/plugin.o --program plugin_acl_prefix
```

[使い方](../../../sdk/examples/plugin-acl-prefix/README.ja.md)　[plugin.c](../../../sdk/examples/plugin-acl-prefix/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>IPv6 送信元を拒否リストと照合する</span><code>simple-acl</code><small>endpoint</small></summary>

```sh
make -C sdk/examples/simple-acl BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/simple-acl/plugin.o --program simple_acl
```

[使い方](../../../sdk/examples/simple-acl/README.ja.md)　[plugin.c](../../../sdk/examples/simple-acl/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>End の処理を C で実装する</span><code>plugin-end</code><small>endpoint</small></summary>

```sh
make -C sdk/examples/plugin-end BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-end/plugin.o --program plugin_end
```

[使い方](../../../sdk/examples/plugin-end/README.ja.md)　[plugin.c](../../../sdk/examples/plugin-end/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>IPv4 を SRv6 でカプセル化する</span><code>plugin-h-encaps</code><small>headend_v4</small></summary>

```sh
make -C sdk/examples/plugin-h-encaps BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type headend_v4 \
  --prog sdk/examples/plugin-h-encaps/plugin.o --program plugin_h_encaps
```

[使い方](../../../sdk/examples/plugin-h-encaps/README.ja.md)　[plugin.c](../../../sdk/examples/plugin-h-encaps/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>EVPN で送信元と宛先の ESI を比較する</span><code>plugin-custom-sh</code><small>headend_l2</small></summary>

```sh
make -C sdk/examples/plugin-custom-sh BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type headend_l2 \
  --prog sdk/examples/plugin-custom-sh/plugin.o --program plugin_custom_sh
```

[使い方](../../../sdk/examples/plugin-custom-sh/README.ja.md)　[plugin.c](../../../sdk/examples/plugin-custom-sh/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>独自の SID から End.DT4 を呼ぶ</span><code>plugin-custom-behavior</code><small>endpoint</small></summary>

```sh
make -C sdk/examples/plugin-custom-behavior BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-custom-behavior/plugin.o --program plugin_custom_behavior
```

[使い方](../../../sdk/examples/plugin-custom-behavior/README.ja.md)　[plugin.c](../../../sdk/examples/plugin-custom-behavior/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>外側の IPv6 送信元を照合して VRF に渡す</span><code>plugin-custom-cdplane-behavior</code><small>endpoint</small></summary>

```sh
make -C sdk/examples/plugin-custom-cdplane-behavior BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-custom-cdplane-behavior/plugin.o --program plugin_custom_cdplane_behavior
```

[使い方](../../../sdk/examples/plugin-custom-cdplane-behavior/README.ja.md)　[plugin.c](../../../sdk/examples/plugin-custom-cdplane-behavior/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>SID の引数をセッション情報と照合する</span><code>plugin-opaque-session</code><small>endpoint</small></summary>

```sh
make -C sdk/examples/plugin-opaque-session BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-opaque-session/plugin.o --program plugin_opaque_session
```

[使い方](../../../sdk/examples/plugin-opaque-session/README.ja.md)　[plugin.c](../../../sdk/examples/plugin-opaque-session/plugin.c)

</details>

<details class="recipe" data-kind="xdp">
<summary><span>L4 負荷分散の転送先を選ぶ</span><code>plugin-l4lb</code><small>headend_v4</small></summary>

```sh
make -C sdk/examples/plugin-l4lb BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type headend_v4 \
  --prog sdk/examples/plugin-l4lb/plugin.o --program plugin_l4lb
```

[使い方](../../../sdk/examples/plugin-l4lb/README.ja.md)　[plugin.c](../../../sdk/examples/plugin-l4lb/plugin.c)

</details>

## Go で経路を扱う

`make` で WASM をビルドし、`test -s` で出力ファイルが存在し、空でないことを確認します。
成功時に `test` は何も表示しません。
動作の確認には [BGP 経路を再生する実習](plugin_wasm_lab.md) を使います。

`make cplane-example` はリポジトリが管理する `plugin.wasm` を再生成します。
また、L4 負荷分散をビルドだけ試す場合は `make cplane-l4lb` を使います。
`make l4lb` は XDP と WASM の両方を登録し、IPv4 の headend エントリも作成します。
転送先は [BGP で別途受信します](../../../sdk/examples/cplane-l4lb/README.ja.md)。

<details class="recipe" data-kind="wasm">
<summary><span>BGP 経路をログに出す</span><code>cplane-bgp-observer</code><small>WASM</small></summary>

```sh
make cplane-bgp-observer
test -s out/cplane-bgp-observer.wasm
```

[使い方](../../../sdk/examples/cplane-bgp-observer/README.ja.md)　[main.go](../../../sdk/examples/cplane-bgp-observer/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>回線の状態に応じてサービスを広告する</span><code>cplane-anycast</code><small>WASM</small></summary>

```sh
make cplane-anycast
test -s out/cplane-anycast.wasm
```

[使い方](../../../sdk/examples/cplane-anycast/README.ja.md)　[main.go](../../../sdk/examples/cplane-anycast/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>Color 128 の経路に SR Policy を適用する</span><code>cplane-color-steer</code><small>WASM</small></summary>

```sh
make cplane-color-steer
test -s out/cplane-color-steer.wasm
```

[使い方](../../../sdk/examples/cplane-color-steer/README.ja.md)　[main.go](../../../sdk/examples/cplane-color-steer/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>独自の endpoint behavior を経路と結ぶ</span><code>cplane-custom-behavior</code><small>WASM</small></summary>

```sh
make cplane-example
test -s sdk/examples/cplane-custom-behavior/plugin.wasm
```

[使い方](../../../sdk/examples/cplane-custom-behavior/README.ja.md)　[main.go](../../../sdk/examples/cplane-custom-behavior/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>サービス用の SID に送信元の条件を渡す</span><code>cplane-custom-cdplane-behavior</code><small>WASM</small></summary>

```sh
make cplane-custom-cdplane-behavior
test -s out/cplane-custom-cdplane-behavior.wasm
```

[使い方](../../../sdk/examples/cplane-custom-cdplane-behavior/README.ja.md)　[main.go](../../../sdk/examples/cplane-custom-cdplane-behavior/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>IMET 経路と照合して EVPN のリモート MAC を FDB に登録する</span><code>cplane-evpn-imet</code><small>WASM</small></summary>

```sh
make cplane-evpn-imet
test -s out/cplane-evpn-imet.wasm
```

[使い方](../../../sdk/examples/cplane-evpn-imet/README.ja.md)　[main.go](../../../sdk/examples/cplane-evpn-imet/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>BGP の宛先から L4 負荷分散表を作る</span><code>cplane-l4lb</code><small>WASM</small></summary>

```sh
make cplane-l4lb
test -s out/cplane-l4lb.wasm
```

[使い方](../../../sdk/examples/cplane-l4lb/README.ja.md)　[main.go](../../../sdk/examples/cplane-l4lb/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>独自の BGP 情報でセッションを調整する</span><code>cplane-opaque-session</code><small>WASM</small></summary>

```sh
make cplane-opaque-session
test -s out/cplane-opaque-session.wasm
```

[使い方](../../../sdk/examples/cplane-opaque-session/README.ja.md)　[main.go](../../../sdk/examples/cplane-opaque-session/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>MUP の経路を組み合わせる</span><code>cplane-route-composition</code><small>WASM</small></summary>

```sh
make cplane-route-composition
test -s out/cplane-route-composition.wasm
make cplane-route-composition-observer
test -s out/cplane-route-composition-observer.wasm
```

[使い方](../../../sdk/examples/cplane-route-composition/README.ja.md)　[main.go](../../../sdk/examples/cplane-route-composition/main.go)

経路を観測する手順では `cplane-route-composition-observer.wasm` を使います。
転送状態を書き込む手順では `cplane-route-composition.wasm` と書き込み権限が必要です。

</details>

<details class="recipe" data-kind="wasm">
<summary><span>サービスチェーンを予備経路に切り替える</span><code>cplane-service-chain</code><small>WASM</small></summary>

```sh
make cplane-service-chain
test -s out/cplane-service-chain.wasm
```

[使い方](../../../sdk/examples/cplane-service-chain/README.ja.md)　[main.go](../../../sdk/examples/cplane-service-chain/main.go)

</details>

<details class="recipe" data-kind="wasm">
<summary><span>BGP-LS から最短経路を計算する</span><code>cplane-srpce</code><small>WASM</small></summary>

```sh
make cplane-srpce
test -s out/cplane-srpce.wasm
test -s out/cplane-srpce-policies.wasm
```

[使い方](../../../sdk/examples/cplane-srpce/README.ja.md)　[main.go](../../../sdk/examples/cplane-srpce/main.go)

</details>

</div>

## XDP と制御プレーンを組み合わせる

| 目的 | XDP | 制御プレーン |
|---|---|---|
| [独自の SID で終端する](../../../sdk/examples/plugin-custom-behavior/README.ja.md) | `plugin-custom-behavior` | `cplane-custom-behavior` |
| [送信元を照合して終端する](plugin_pair.md) | `plugin-custom-cdplane-behavior` | `cplane-custom-cdplane-behavior` |
| [セッションの引数を照合する](../../../examples/custom-bgp-opaque/README.ja.md) | `plugin-opaque-session` | `cplane-opaque-session` |
| [L4 負荷分散](../../../sdk/examples/cplane-l4lb/README.ja.md) | `plugin-l4lb` | `cplane-l4lb` |

上の 3 組では、`End.DT4` を呼ぶ拠点に XDP plugin を登録します。
制御プレーンは同じ endpoint slot と `decap_vrf` を指定して local SID を要求します。
`sid create` で手動設定しただけでは、[終端する VRF の許可](../../../src/endpoint/srv6_endpoint_decap.h) がないため、組み込みの `End.DT4` がパケットを破棄します。
対向の経路を受け取って headend エントリを作るだけの拠点には、これらの endpoint plugin は要りません。

L4 負荷分散では、Go の controller が XDP の `maglev` に転送先を書き込みます。
`--map` で書き込みを許可し、カウンタを読んで重みも調整する場合は `--observe` を追加します。
登録を解除するときは headend エントリを削除し、controller が map を手放してから XDP plugin の登録を解除します。
