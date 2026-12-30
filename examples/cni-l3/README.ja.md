# CNI plugin (L3 mode)

*(English: [README.md](./README.md))*

`vinbero` CNI plugin を container runtime と同じ形で実行します。`CNI_COMMAND` を環境変数で、network configuration を stdin で渡します。2 つの PE namespace で `vinberod` を動かし、loopback 間に iBGP の VPNv4 session を張ります。空の namespace を pod の代わりに使い、PE1 に `pod1`、`pod1b`、`pod1x` と `pod3` から `pod12` を、PE2 に `pod2` と `pod2x` を配置します。IPAM は reference plugin の `host-local` です。

`pod1`、`pod1b`、`pod2` は tenant-a（table 100、route target `65000:100`）に属します。`pod1x` と `pod2x` は tenant-b（table 200、route target `65000:200`）に属します。network configuration には tenant-a と同じ subnet を指定します。`host-local` は network 名ごとに lease を管理するため、`pod1x` は `pod1` と、`pod2x` は `pod2` と同じアドレスになります。

PE1 の network configuration は `rd` / `rts` / `locator` を持つので、tenant ごとに最初の ADD が VRF と BGP binding を作ります。PE2 は両方の VRF と binding を `vinbero_pe2.yaml` で宣言し、network configuration には VRF の名前だけを書きます。

このテストでは次を確認します。

- ADD で pod に `/32` が付き、link-local の gateway 経由の経路が入ります。host veth が VRF に入り、`/32` が static 経路として VRF table に入り、veth が data plane に attach されて AC になります。
- 各 PE が相手の pod の `/32` を相手の locator の service SID 付きで import し、PE をまたいだ pod 間と同じ PE 内の pod 間で ping が通ります。
- tenant-b の pod は tenant-a の pod と同じアドレスを持ち、各 PE は同じ `/32` を 2 つの VRF に別の service SID で持ちます。ping は送り手と同じ tenant の pod にだけ届き、同じアドレスを持つ別 tenant の pod は echo request を 1 つも受けません。PE をまたぐ場合も同じ PE 内でも同じ挙動です。
- 配線済みの pod では CHECK が通り、DEL の後は失敗します。
- PE2 の再起動後に veth が attach し直され、両 tenant の `/32` がそれぞれの VRF で再び広告されます。
- PE1 の再起動後、network configuration から作った binding が次の ADD を待たずに state file から元の内容で戻り、両 tenant の `/32` が再び広告されます。
- tenant-b の pod の DEL は、同じアドレスを持つ tenant-a の pod やその経路、lease に触れません。
- DEL の前に veth が消えても、他の pod の ADD と DEL は止まりません。
- DEL で `/32` が withdraw され、veth が detach されて削除され、AC が外れてアドレスが解放されます。2 回目の DEL も成功します。
- DEL の前に network namespace が消えた pod（`pod5`）の DEL が成功し、PE1 にも `vinberod` にも何も残らず、PE2 から `/32` が消えます。
- PE1 の `vinberod` を止めた間の DEL（`pod3`）は `vinberod` を 10 秒待ち、その後 veth、アドレス、記録を片付けて成功します。DEL が来ないまま namespace が消えた pod（`pod6`）も同じコマンドが片付けます。再起動後の `vinberod` は両方の pod の AC と attach を外しており、どちらの `/32` も再び広告しません。
- `vinberod` の再起動中の DEL（`pod4`）は `vinberod` を待ち、通常の DEL と同じく完了します。
- 同時に追加して同時に削除する 6 つの pod（`pod7` から `pod12`、別々の plugin process）は、それぞれ自分のアドレスで配線され、削除後に何も残しません。1 つの pod の ADD と DEL を競わせても同じ結果になります。

`host-local` は `$CNI_PLUGIN_DIR`、`/opt/cni/bin`、`/usr/lib/cni` の順に探します。Debian や Ubuntu では `apt install containernetworking-plugins` で導入できます。

```bash
make build
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

設計と Multus での使い方は [docs/design/ja/cni.md](../../docs/design/ja/cni.md) を参照してください。
