# Graceful restart

*(English: [README.md](./README.md))*

`settings.graceful_restart` を有効にした vinberod を、通信が流れている間に再起動し、失われた packet を数えます。2 つの PE の namespace で vinberod を動かし、loopback の間に iBGP の VPNv4 session を張り、auto-advertise を有効にします。各 PE の pod の namespace を `vinbero` CNI plugin で tenant-a につなぎます (IPAM は reference の `host-local` plugin です)。両 PE は、test が `/run` の下に mount する bpffs に map と link を pin します。

pod1 (PE1) から pod2 (PE2) へ 2 ms ごとに ping を送りながら、PE2 の vinberod を SIGTERM で 3 回、SIGKILL で 3 回再起動し、毎回次のことを確かめます。

- ping が 1 つも失われない
- 新しい daemon が 2 つの device (`eth1` と pod2 の veth) を attach し直さずに引き継いだ
- PE1 の End-of-RIB を受けて、保っていた転送の状態の掃除を起動から 10 s 以内に終えた
- PE1 の encap 先が、新しい exporter が引き継いだ PE2 の同じ End.DT4 の SID のまま

再起動ごとに、送った ping と失われた ping、daemon の起動から掃除までの時間を `RESULT` の行に出します。最後に両 PE を graceful restart なしで起動し直し (pin に残った link を外します)、PE2 を SIGTERM でもう 1 回再起動します。このときは ping が失われることを確かめ、probe が停止を検出できることを示します。`GRST_TERM_RESTARTS` と `GRST_KILL_RESTARTS` で graceful restart の回数を変えられます (既定はどちらも 3 回)。`GRST_UPGRADE_FROM=/path/to/older/vinberod` を付けると upgrade として回します。両 PE を古い build で起動し、PE2 の再起動はすべてこの build で起動します。古い build が `BPF_F_RDONLY_PROG` なしで pin した map は最初の再起動で作り直され、そこでも ping を 1 つも失わず、log に `recreated maps an earlier build pinned with BPF_F_RDONLY_PROG` が出ることを確かめます。

`host-local` は `$CNI_PLUGIN_DIR`、`/opt/cni/bin`、`/usr/lib/cni` の順に探します (Debian と Ubuntu では `apt install containernetworking-plugins`)。

```bash
make build
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

設計は [docs/design/ja/persistence.md](../../docs/design/ja/persistence.md#graceful-restart) と [docs/design/ja/srv6_bgp.md](../../docs/design/ja/srv6_bgp.md#graceful-restart) を参照してください。
