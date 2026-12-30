# Device の実行時 attach

*(English: [README.md](./README.md))*

`vinberod` の稼働中にインターフェースをデータプレーンへ追加するデモ環境です。CNI プラグインが作成した veth を追加するときと同じ操作を検証します。トポロジーは [`end-dt4/`](../end-dt4/) と同じで、`router3` が `End.DT4` で `vrf100` にデカプセル化します。ただし `internal.devices` にはホスト側のインターフェースだけを記載し、uplink は `vinbero device attach` で動的に追加します。

テストでは次の動作を確認します。

- uplink を attach している間だけ `End.DT4` の通信が `host2` に届き、ingress AC と default-deny もその uplink に適用されます。
- 同じ mode での attach は冪等であり、mode の変更や設定ファイル記載デバイスの detach は拒否され、detach を実行するとプログラムが外れます。
- 再起動後には state file から uplink が自動的に attach し直されます。
- インターフェース削除済みのデバイスは detach でき、稼働中は link 削除イベントで自動的に除外されます。停止中に消えたデバイスも、次回起動時に起動を止めず破棄されます。
- `vinbero vrf bridge-member-add` で追加した bridge member は再起動後に enslave し直され、daemon 停止中に消えた member は破棄されます。

```bash
make build
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

設計は [docs/design/ja/device_attach.md](../../docs/design/ja/device_attach.md) を参照してください。
