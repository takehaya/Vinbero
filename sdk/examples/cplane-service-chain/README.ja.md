# IPv4 の service chain を予備に切り替える

`192.0.2.0/24` 宛ての通信を通常は主系の service function に通し、障害時には予備に切り替えます。
host が probe の結果に応じて切り替えるので、次に plugin が呼ばれるまで待つ必要はありません。
native 版の `service-chain` と WASM module は同じ [controller](../../go/cplane/servicechain/controller.go) を使います。
両者の動作を比較する test でこの例を build している間は残してください。

## 2 本の path を設定する

SRv6 網に合わせて [config.json](config.json) を編集します。
外側の IPv6 送信元には自ノードの address を指定し、各 chain の SID を通過順に並べます。
この例では最初の hop だけを変え、最後は同じ service SID に届けます。

```json
{
  "prefix": "192.0.2.0/24",
  "source": "2001:db8:1::1",
  "primary": {"segments": ["2001:db8:2::1", "2001:db8:4::d4"], "probe": "2001:db8:4::1"},
  "backup": {"segments": ["2001:db8:3::1", "2001:db8:4::d4"], "probe": "2001:db8:4::1"}
}
```

`prober.enable` を `true` にし、vinberod を `--bgp-enabled` 付きで起動します。
[probe の送信元](../../../docs/design/ja/configuration.md#prober) は自ノードの interface に割り当てておきます。
echo request は最初の hop を通って `2001:db8:4::1` に届きます。
応答で確認できるのは、その hop を経由して宛先に届くことです。
末尾の service SID 自体には probe を送りません。

## 登録して動作を確認する

リポジトリのルートで次のコマンドを実行します。
2 つの grant は設定した prefix と probe の宛先に合わせてください。

```sh
make cplane-service-chain
vinbero plugin cplane register --name service-chain \
  --wasm out/cplane-service-chain.wasm --capability headend \
  --headend-prefix 192.0.2.0/24 --probe-dst 2001:db8:4::1/128 \
  --config sdk/examples/cplane-service-chain/config.json
vinbero prober status
```

native plugin が有効な環境で組み込みの実装を使う場合は、`--wasm out/cplane-service-chain.wasm` を省きます。
input policy は指定しません。
probe の状態に 2 本の path が表示されます。
主系が down になると、復旧するまで host は予備を使います。
この例では `FailClosed` を指定しているため、両方とも down の間は packet を破棄します。
prober が無効なら host はどちらも up と見なし、主系を使い続けます。

## 後片付け

```sh
vinbero plugin cplane unregister --name service-chain
```
