# l3vpn-2site-gr — graceful restart の interop (Vinbero ⇄ FRR)

*(English: [README.md](./README.md))*

[l3vpn-2site-auto](../l3vpn-2site-auto/) の lab で、Vinbero の PE (pe-tokyo) の `settings.graceful_restart` を有効にしたものです。topology、address、FRR の PE (pe-osaka) は同じです。

`test.sh` は l3vpn-2site-auto の確認を流した後、ce-tokyo から ce-osaka へ 2 ms ごとに ping を送りながら (iputils の ping を起動時に apk で入れます)、pe-tokyo の vinberod を SIGTERM で 3 回、SIGKILL で 3 回再起動します。毎回次のことを確かめます。

- vinberod が止まっている間、FRR が pe-tokyo の経路を stale の印を付けて保つ (graceful restart の helper でない peer は経路を消します)
- probe を止めた時点でまだ飛んでいる最後の 25 回（50 ms 分）を除き、ping が 1 つも失われない。`RESULT` の行には、返事の間の最長の間隔と、新しい daemon の起動から前回の状態の掃除までの秒数も出します
- 新しい vinberod が、FRR の End-of-RIB を受けてその状態を掃除した (`restart_time_sec` (60) が過ぎての掃除は失敗とします)
- FRR が pe-tokyo の経路を持ち直し、stale の印が消えた
- 掃除の後も ping に返事が来た (ping は FRR の経路が stale でなくなるまで続けるので、再起動の全体を覆います)

vinberod が止まっている間、graceful restart で両方向の転送が続きます。FRR は helper として、pe-tokyo が伝えた Restart Time の間、pe-tokyo の経路を stale として保ちます。pe-tokyo は XDP と TC の program を map とともに attach したまま残し (pin した link)、FRR の経路を保ち、起動すると End.DT4 の SID を引き継ぎます。

## l3vpn-2site-auto との違い

- **vinbero/vinbero.yml**: `settings.pin_maps` と `settings.graceful_restart`。VRF (`vrfs.entries`、eth2 を access circuit に) と `vrf_bindings` を、start.sh の `vbctl` ではなく config に書きます。どの起動でも BGP より前にそろうためです。
- **vinbero/vinberod.sh**: vinberod を起動し、指定の signal で再起動します。start.sh と test.sh が使います。
- **clab.yml**: ce-tokyo に iputils を入れます。
