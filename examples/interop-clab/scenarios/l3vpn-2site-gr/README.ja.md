# l3vpn-2site-gr (graceful restart interop、Vinbero ⇄ FRR)

*(English: [README.md](./README.md))*

[l3vpn-2site-auto](../l3vpn-2site-auto/) のラボで、Vinbero PE（pe-tokyo）の `settings.graceful_restart` を有効にしたシナリオです。トポロジ、アドレス、FRR PE（pe-osaka）の構成は同じです。

`test.sh` はまず `l3vpn-2site-auto` と同じ確認を実行します。その後、ce-tokyo から ce-osaka へ 2 ms ごとに `ping` を送りながら、pe-tokyo の `vinberod` を SIGTERM で 3 回、SIGKILL で 3 回再起動します。なお、ce-tokyo には起動時に `apk` で iputils の `ping` を導入します。再起動のたびに次の 5 点を確かめます。

- `vinberod` が止まっている間、FRR が pe-tokyo の経路に stale の印を付けて保持します。graceful restart の helper でない peer はこの経路を削除します。
- probe を止めた時点でまだ飛んでいる最後の 25 回（50 ms 分）を除き、`ping` が 1 つも失われないことを確認します。`RESULT` 行には、応答間の最長間隔と、新しい daemon 起動から前回状態の掃除完了までの秒数も出力します。
- 新しい `vinberod` が FRR の End-of-RIB を受けて前回の状態を掃除したことを確認します。`restart_time_sec`（60 秒）の経過による掃除は失敗とみなします。
- FRR が pe-tokyo の経路を再学習し、stale の印が消えたことを確認します。
- 掃除の後も `ping` に応答が返ることを確認します。FRR の経路から stale の印が消えるまで `ping` を続けるため、再起動の全体を通して検証できます。

`vinberod` が止まっている間も、graceful restart により両方向の転送が続きます。FRR は helper として、pe-tokyo が通知した Restart Time のあいだ pe-tokyo の経路を stale として保持します。一方、pe-tokyo は pin した link により XDP と TC のプログラムおよび map を attach したまま残します。これにより FRR の経路を保ちつつ、再起動後に同じ End.DT4 の SID を引き継ぎます。

## l3vpn-2site-auto との違い

- `vinbero/vinbero.yml`: `settings.pin_maps` と `settings.graceful_restart` を設定します。また、VRF（`vrfs.entries` で `eth2` を access circuit に指定）と `vrf_bindings` を、`start.sh` の `vbctl` ではなく設定ファイルに記述します。どの起動時にも BGP セッションより前に設定をそろえるためです。
- `vinbero/vinberod.sh`: `vinberod` を起動し、指定された signal で再起動するスクリプトです。`start.sh` と `test.sh` から呼び出します。
- `clab.yml`: ce-tokyo に `iputils` をインストールします。
