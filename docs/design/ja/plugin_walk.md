# XDP と制御プレーンの plugin の選び方

<nav class="lab-nav" aria-label="plugin 実習">

**選び方** [登録体験](plugin_start.md) [C / XDP](plugin_xdp_lab.md) [Go / WASM](plugin_wasm_lab.md) [併用例](plugin_pair.md) [診断](plugin_debug.md) [稼働状態](plugin_status.md)

</nav>

初めて試す場合は、[ブラウザで登録を体験](plugin_start.md)してから、[C の実習](plugin_xdp_lab.md)か [Go の実習](plugin_wasm_lab.md)に進めます。
実装したい機能が決まっていれば、[目的別のサンプル集](plugin_examples.md)で同梱の 22 例から探せます。

拠点のルーター PE2 で、顧客のネットワーク `10.2.0.0/24` を BGP で広告します。
このネットワーク宛てのパケットは、対向ルーター PE1 が付けた外側の IPv6 送信元が `fd00:100::` のときだけ受け付けたいとします。
経路の広告とパケットの判定では、必要な情報が手に入る時点が違います。

## どの時点で判断できるか

**制御プレーンの plugin** は、設定や経路の変化に応じて、広告する経路や転送表に置くエントリを `vinberod` に伝えます。
**XDP plugin** は、パケットが届くたびにカーネル内でヘッダーを読み、そのパケットの処理を決めます。

| 追加したい処理 | 判断に使う情報 | 同梱例 |
|---|---|---|
| 回線が up の間だけアドレスを広告する | リンクの状態 | 制御プレーンの [Anycast](../../../sdk/examples/cplane-anycast/README.ja.md) |
| 特定の SID に届くたびにカウンタを加算する | パケットがその SID に一致したこと | XDP の [パケットカウンタ](../../../sdk/examples/plugin-counter/README.ja.md) |
| 経路を広告し、出口で送信元を制限する | 広告の設定と、受信した外側の IPv6 ヘッダー | [両方を組み合わせた例](../../../examples/custom-cdplane-behavior/README.ja.md) |

たとえば Anycast の例では、サービスのプロセスが停止しても、監視している回線が up のままなら広告は続きます。
サービスの稼働に合わせて経路を追加、撤去する構成なら、その経路の有無を監視できます。

## PE2 の設定からパケットの判定まで

[PE2 の設定](../../../examples/custom-cdplane-behavior/pe2.json) のうち、`routing.prefix` は広告する顧客の宛先、`endpoint.allowed_underlay_prefix` は PE2 が受け付ける外側の送信元です。
後者は PE2 のローカルな設定で、BGP の広告には含めません。

1. **広告を準備する**。[Go の制御プレーン](../../../sdk/examples/cplane-custom-cdplane-behavior/README.ja.md) は、許可する送信元を 32 バイトの設定データ（aux）に変換し、サービス用の SID を要求します。
   SID が割り当てられると、その SID を付けて顧客の経路を広告します。
2. **PE1 から送る**。PE1 は受信した経路を `vrf-cust` の headend 表に書き込みます。
   `10.2.0.10` 宛てのパケットが届くと、PE1 は外側の宛先に PE2 の SID、送信元に `fd00:100::` を設定します。
3. **PE2 で照合する**。[XDP の実装](../../../sdk/examples/plugin-custom-cdplane-behavior/plugin.c) は外側の送信元を aux と照合します。
   一致したら、組み込みの `End.DT4` に処理を渡します。
   取り出した IPv4 パケットの転送に使う VRF は、`vinberod` が別に許可した `vrf-cust` です。

この例では、Go の制御プレーンを native と WASM のどちらで実行しても、PE2 がパケットごとに呼ぶ XDP プログラムは同じです。

## 登録前の検査と疎通の確認

[ビルド手順](getting_started.md)で CLI を用意し、Clang 18 と BPF の開発用ヘッダーを入れた環境で、リポジトリのルートから実行します。

```sh
make -C sdk/examples/plugin-custom-cdplane-behavior BPF_CLANG=clang-18
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-custom-cdplane-behavior/plugin.o \
  --program plugin_custom_cdplane_behavior
```

`plugin validate` はデーモンに接続せず、ビルドしたファイルが endpoint の規約に従うかを検査します。
カーネルへのロードや転送の成否は、専用の実験環境で [2 拠点のテスト](../../../examples/custom-cdplane-behavior/test.sh) を使って確認できます。

このテストは送信元を許可したときに、許可カウンタの増加と `ping` の応答を両方確かめます。
許可カウンタは `End.DT4` に渡す前に増えるため、応答がなければ、出口の VRF の経路や復路も調べます。
許可する送信元を変えたときは、経路と SID が残ったまま拒否カウンタが増えることを確認します。

## 次に試すこと

[2 拠点の演習](plugin_pair.md)で `/128` と `/64` を切り替えると、Go で設定した条件がどのような 32 バイトになり、C の判定結果がどう変わるかを確認できます。
[登録の診断](plugin_debug.md)では、CLI のエラー、カウンタ、再起動後の状態を順に調べます。

[稼働状態の演習](plugin_status.md)では、登録名が残っていてもイベントの配送が止まる例を試せます。
