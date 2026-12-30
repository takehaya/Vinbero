# 登録した plugin の稼働状態を調べる

<nav class="lab-nav" aria-label="plugin 実習">

[選び方](plugin_walk.md) [登録体験](plugin_start.md) [C / XDP](plugin_xdp_lab.md) [Go / WASM](plugin_wasm_lab.md) [併用例](plugin_pair.md) [診断](plugin_debug.md) **稼働状態**

</nav>

`plugin cplane list` に名前が残っていても、plugin へのイベント配送が止まっていることがあります。
`停止` と `通常` を切り替えて、`list` の名前と `stats` の `STATE` を見比べてください。
次に `復元失敗` を選び、名前が一覧から消えたときに何を調べればよいか確かめます。

<div data-lab="status">この演習では JavaScript を使います。下の表でも判定の順序を確認できます。</div>

6 つの例は、架空の登録名 `edge-demo` を使い、判定に必要な項目だけを表示します。
`input` の `あり` は、plugin に渡す経路を選ぶ設定があることを示します。

## 実際の登録を確認する

[BGP を有効にしたデーモン](plugin_wasm_lab.md)に、登録時と同じアドレスで接続します。
ここでは既定の接続先を使います。
`edge-demo` を自分の登録名に置き換えてください。

```bash
vinbero plugin cplane list
vinbero plugin cplane stats --name edge-demo
```

リポジトリ直下で `make build` した CLI を使うときは、`vinbero` を `out/bin/vinbero` に置き換えます。
[Go / WASM の実習](plugin_wasm_lab.md)では、登録を解除する前に、`pe` を設定したシェルで次のように実行します。

```bash
docker exec "$pe" vinbero plugin cplane list
docker exec "$pe" vinbero plugin cplane stats --name lab-evpn
```

`stats` の表で `STATE` を読みます。
[CLI](../../../pkg/cli/cmd_cplane_plugin.go) は上から最初に当てはまる行を表示します。
たとえば、`dead` と `cleanup_pending` が両方とも `true` なら、`stopped` になります。

| STATE | 条件 | 次に確認すること |
|---|---|---|
| `stopped` | `dead` が真 | `RESTARTS` と停止直前のログを確認します。登録は残り、新しいイベントの配送は止まっています。 |
| `cleanup-pending` | `cleanup_pending` が真 | 出力の撤去が終わるか確認します。長引く場合はデーモンのログで原因を確認します。 |
| `input-incomplete` | `input_fault` が空でない | 入力障害の理由を確認します。`max_paths` を超えたなら入力対象の経路数と上限を確認します。 |
| `replaying` | `input` があり、`input_ready` が偽 | 経路の再生が終わり、`input_ready` が真になるか確認します。 |
| `running` | 上のどれにも当てはまらない | 目的の経路が転送表や広告先のルーターにも反映されたか確認します。 |

復元できなかった登録は `Plugins that could not be restored` に出ます。
`REASON` と起動時のログを確認してください。
`plugin "edge-demo" is not registered` と出たときは、[接続先と永続化の設定](plugin_debug.md)を調べます。

## JSON から状態を読む

このページと同じ版の CLI で、`--json` を `plugin` の前に置きます。
`v0.2.1` などの旧版で表が出たときは、上の手順で確認してください。

```bash
vinbero --json plugin cplane stats
```

Go / WASM の実習中は `docker exec "$pe" vinbero --json plugin cplane stats` を使います。
`JSON を貼り付ける` を選んで、出力全体を貼り付けます。
複数の登録があれば、表示する名前を選べます。
入力はブラウザ内で処理し、外部に送信しません。
出力が大きい場合は `stats --name edge-demo` で対象を絞ります。

`stats` の [JSON の構造](../../../proto/vinbero/v1/plugin.proto) は、登録の配列 `plugins` と、復元失敗の配列 `unrestored` に分かれます。
表の `STATE` は CLI が計算するため、JSON に `state` という項目はありません。
`jq` を使うと、停止中の登録と復元失敗の理由を一度に取り出せます。

```bash
vinbero --json plugin cplane stats | jq '{
  stopped: [.plugins[] | select(.dead) | .name],
  unrestored: [.unrestored[] | {name, reason}]
}'
```

## 名前と slot を照合する

2 種類の `list` はどちらも配列を返します。
登録が 0 件なら `[]` です。
制御プレーンでは登録名を、[XDP の例](plugin_xdp_lab.md)では `endpoint` の slot 32 にあるプログラムを調べます。

```bash
vinbero --json plugin cplane list | jq -r '.[].name'
vinbero --json plugin list --type endpoint |
  jq '.[] | select(.slot == 32) | {map_type, slot, program}'
```

カウンタの実習では、端末 B で 2 番目のコマンドの `vinbero` を `router2_cli` に置き換えます。
この実習のデーモンは BGP を起動しないため、`plugin cplane` のコマンドを実行すると `control-plane plugins are not enabled on this daemon` と表示されます。
