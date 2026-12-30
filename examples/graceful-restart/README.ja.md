# Graceful restart

*(English: [README.md](./README.md))*

`settings.graceful_restart` を有効にした `vinberod` を通信中に再起動し、失われたパケット数を計測するデモ環境です。2 つの PE の namespace で `vinberod` を起動し、loopback 間に iBGP の VPNv4 セッションを張って auto-advertise を有効にします。各 PE の pod namespace は `vinbero` CNI プラグインで `tenant-a` に接続し、IPAM にはリファレンス実装の `host-local` プラグインを使います。両 PE は、テストが `/run` 以下にマウントする bpffs へ map と link を pin します。

`pod1` (PE1) から `pod2` (PE2) へ 2 ms 間隔で ping を送りながら、PE2 の `vinberod` を SIGTERM で 3 回、SIGKILL で 3 回再起動します。毎回、次の項目を確認します。

- ping が 1 つも失われないことを確認します。
- 新しい daemon が 2 つのデバイス (`eth1` と pod2 の veth) を attach し直さずに引き継いだことを確認します。
- PE1 からの End-of-RIB 受信後、起動から 10 秒以内に保持していた転送状態の掃除を完了したことを確認します。
- PE1 の encap 先が、新しい exporter が引き継いだ PE2 の同じ `End.DT4` SID のままであることを確認します。

再起動ごとに、送信 ping 数、損失 ping 数、daemon 起動から掃除完了までの時間を `RESULT` 行に出力します。最後に、両 PE を graceful restart 無効で起動し直して pin 済みの link を外し、PE2 を SIGTERM でもう 1 回再起動します。このときは ping が失われることを確認し、プローブが通信断を検出できることを示します。

環境変数 `GRST_TERM_RESTARTS` と `GRST_KILL_RESTARTS` で graceful restart の回数を変更でき、既定値はいずれも 3 回です。`GRST_UPGRADE_FROM=/path/to/older/vinberod` を指定するとアップグレード手順として実行します。この場合、両 PE を古いビルドで起動し、PE2 の再起動はすべて新しいビルドで行います。古いビルドが `BPF_F_RDONLY_PROG` なしで pin した map は最初の再起動で作り直されます。その際も ping を 1 つも失わず、ログに `recreated maps an earlier build pinned with BPF_F_RDONLY_PROG` が出力されることを確認します。

`host-local` は `$CNI_PLUGIN_DIR`、`/opt/cni/bin`、`/usr/lib/cni` の順に探索します。Debian と Ubuntu では `apt install containernetworking-plugins` で導入できます。

```bash
make build
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

設計は [docs/design/ja/persistence.md](../../docs/design/ja/persistence.md#graceful-restart) と [docs/design/ja/srv6_bgp.md](../../docs/design/ja/srv6_bgp.md#graceful-restart) を参照してください。
