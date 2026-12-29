# plugin の登録に失敗したときの調べ方

<nav class="lab-nav" aria-label="plugin 実習">

[選び方](plugin_walk.md) [登録体験](plugin_start.md) [C / XDP](plugin_xdp_lab.md) [Go / WASM](plugin_wasm_lab.md) [併用例](plugin_pair.md) **診断** [稼働状態](plugin_status.md)

</nav>

`plugin register` は XDP プログラムを番号付きの **slot** に登録します。
`plugin cplane register` は制御プレーンの plugin を名前で登録します。
`--prog`、`--wasm`、`--config` のファイルは CLI を実行した環境で読み、登録内容は `vinberod` が検査します。
native の実装は daemon に組み込まれています。

以下のコマンドは [CLI をビルド](getting_started.md)したリポジトリのルートから実行します。
いずれも登録内容を変更しません。
`make build` は plugin のサンプルをビルドしません。
カウンタの ELF は `make -C sdk/examples/plugin-counter BPF_CLANG=clang-18` で、Anycast の WASM と設定は [Anycast の例](../../../sdk/examples/cplane-anycast/README.ja.md) の冒頭の 2 コマンドで用意します。

## XDP のファイルや関数が見つからない

[パケットカウンタ](../../../sdk/examples/plugin-counter/README.ja.md)の例では、`--prog` にコンパイル済みのファイルを、`--program` に [C の実装](../../../sdk/examples/plugin-counter/plugin.c)で `VINBERO_PLUGIN` に渡した関数名を指定します。
次の検査はデーモンに接続せずに実行できます。

```bash
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-counter/plugin.o --program plugin_counter
```

| 表示の一部 | 次に確認すること |
|---|---|
| `failed to read BPF ELF file` | CLI の作業ディレクトリから `plugin.o` を読めるか確認します。自動テストは別の場所でビルドします。手動で登録する場合は、上の `make` を実行してください。 |
| `failed to parse BPF ELF` | `--prog` が BPF 用にコンパイルしたオブジェクトを指すか確認します。 |
| `program "counter" not found in ELF` | `available:` に続く関数名を確認します。この例の名前は `plugin_counter` です。 |

`passes plugin contract` は、指定した種類の slot で使うための [SDK の規約](plugin-sdk.md)を満たしたという意味です。
slot 番号の検査とカーネルへのロードは登録時に行います。

## XDP の検査に通っても登録できない、またはカウンタが増えない

`cannot register plugin in reserved slot` の後に `index 16 < base 32 for endpoint` とあれば、指定した番号は組み込み処理用です。
[登録できる範囲](../../../pkg/bpf/maps.go)は endpoint で 32～63、headend で 16～31 です。
`failed to load BPF program` に `rebuild with the current SDK headers` が続く場合は、共有 map の定義が一致しません。
対象の `vinberod` と同じ版の SDK ヘッダーでビルドし直します。

登録先を確認するには、カウンタの例で router2 の `vinberod` が稼働している間に、network namespace を操作できる権限で次の 2 つの表を読みます。
`127.0.0.1` は [router2 の待ち受けアドレス](../../../sdk/examples/plugin-counter/vinbero_config.yaml)です。

```bash
ip netns exec plgcnt-router2 out/bin/vinbero -s http://127.0.0.1:8082 \
  plugin list --type endpoint --verbose
ip netns exec plgcnt-router2 out/bin/vinbero -s http://127.0.0.1:8082 sid list
```

1. `plugin list` で `SLOT` が `32` の行を探し、`PROGRAM` が `plugin_counter` か確認します。
   別のプログラムがあれば、再登録するとその slot の処理が変わります。
2. `sid list` で `fc00:2::32/128` の `ACTION` が同じ `32` か確認します。
   [`END_BPF` の値は 16](../../../proto/vinbero/v1/enums.proto) です。
   この値に対応する処理は実装されておらず、[SID 作成時に拒否されます](../../../pkg/server/sid_function.go)。
   slot 32 を呼ぶ場合は `--action 32` を指定します。

両方が一致したら、router1 が外側の IPv6 宛先を `fc00:2::32` にして送っているか、[パケットの流れ](packet_walk.md)に沿って調べます。

## 制御プレーンの WASM を読み込めない

[Anycast の例](../../../sdk/examples/cplane-anycast/README.ja.md)では、`--wasm` で実行するモジュールを、`--config` で次の転送先を書いたファイルを指定します。
`read module:` や `read config:` が出たら、[CLI](../../../pkg/cli/cmd_cplane_plugin.go) を実行した環境で両方のパスを確認します。

```bash
wc -c out/cplane-anycast.wasm out/anycast-next-hop
```

| 表示の一部 | 次に確認すること |
|---|---|
| `--wasm cannot be combined with --native or --native-version` | WASM での実行には `--wasm` だけで実装を指定します。省略すると CLI は native を選びます。 |
| `module exports no "vinbero_abi_version"` | ホストが要求する関数がありません。[Go SDK](../../../sdk/go/cplane/README.ja.md) のビルド手順と `--wasm` で選んだ成果物を照合します。 |
| `module is` に続いて `bytes, limit` | モジュール単体のバイト数を [設定](configuration.md) の `settings.cplane_plugins.limits.max_module_bytes` と比べます。既定は 16 MiB です。 |
| `control-plane plugins are not enabled on this daemon` | 接続先を確認します。`vinberod` の起動時に `--bgp-enabled` が必要です。`settings.cplane_plugins.enabled` が決めるのは登録を次回起動時に復元するかどうかです。 |
| `control-plane plugins are off:` | [デーモンの起動ログ](../../../cmd/vinberod/main.go) で保存先の作成に失敗した理由を確認します。`settings.cplane_plugins.path` の既定は `/var/lib/vinbero/cplane-plugins` です。 |

## 再起動後に制御プレーンの plugin が見えない

登録時と同じデーモンを指定します。
ここでは CLI の既定の接続先と Anycast の登録名 `edge-service` を使います。

```bash
out/bin/vinbero -s http://localhost:8080 plugin cplane list
out/bin/vinbero -s http://localhost:8080 plugin cplane stats --name edge-service
```

`list` は停止中も含めた登録名を表示します。
`stats` の `BACKEND` 欄で native か WASM かを、`STATE` 欄で動作中（`running`）か停止中（`stopped`）かを確認します。
復元に失敗した登録は `list` には出ません。
`stats` の `Plugins that could not be restored` に名前があれば、保存された登録を復元できていません。
`REASON` を確認します。
`forget` は保存した登録を削除するため、診断中は実行しません。

`plugin "edge-service" is not registered` なら、接続先と登録名に加えて `settings.cplane_plugins.enabled` を確認します。
`false` なら登録を再起動後に引き継ぎません。
稼働中なら、[制御プレーンの統計](cplane-plugin.md)で `RESTARTS` が増え続けていないか確認します。
Anycast では、監視対象の `svc0` が down になって経路の撤去が済むと、正常動作中でも `ADVERTISED` の分子は 0 になります。

[稼働状態の演習](plugin_status.md)では、停止中の登録と復元に失敗した登録の見え方を比べます。
