# l3vpn-2site-auto (auto-advertise SRv6 L3VPN interop、Vinbero ⇄ FRR)

*(English: [README.md](./README.md))*

[l3vpn-2site](../l3vpn-2site/) の auto-advertise 版です。トポロジ、アドレッシング、FRR PE の構成は同一で、違いは Vinbero PE が顧客経路を originate する方法だけです。

`l3vpn-2site` では、Vinbero は `vbctl sid create` と `vbctl bgp advertise-vpn` を明示的に呼んで `10.1.0.0/24` を広告します。このシナリオでは、`bgp.global.auto_advertise: true` と `redistribute: [static]` を持つ VRF binding（`start.sh` の `vbctl vrf-bgp bind`）により、設定から自動で広告します。exporter（`pkg/bgp/export`）が `LOC1` から End.DT4/DT6 の service SID を採番し、VRF-local な prefix を自動で広告します。広告用の `vbctl` 呼び出しは不要で、受信方向の `pkg/bgp/apply` と対になる送信方向の実装です。

## l3vpn-2site との差分

- `vinbero/vinbero.yml`: `bgp.locators` で `LOC1` を静的に宣言し、`bgp.global.auto_advertise: true` を設定します。BGP セッションが経路を受け始める前に `bgp.global.source_locator` を登録しておくためであり、exporter が bind 時に `default_locator` を解決する `start.sh` の `vrf-cust` bind 時点にも `LOC1` がそろっています。`bgp.global.next_hop` には PE の loopback を指定します。locator base を next hop にすると subnet-router anycast アドレス扱いとなり、受信側 PE が local とみなして転送が壊れるためです。
- `vinbero/start.sh`: `vbctl sid create` や `bgp advertise-vpn` は呼びません。代わりに `vrf-cust` を `vbctl vrf-bgp bind`（`--rd`、`--rt`、`--default-locator`、`--redistribute static`）で bind します。顧客経路は `proto static` 付きで追加し、`redistribute: [static]` allowlist が転送対象として拾うようにします。素の `ip route` は `RTPROT_BOOT` になるため、意図しない経路が VPN に漏れるのを防ぐ目的で除外されます。
- `vinbero/start.sh`（access circuit 設定）: `eth2`（ce-tokyo 側のポート）を `vbctl vrf ac-add` で `vrf-cust` の access circuit にも登録します。受信した VPN 経路は import 先の VRF に入り、パケットは到着した AC の VRF で引かれるため、AC がないと ce-tokyo のパケットは global VRF で引かれて miss します。`eth2` は `vrf-cust` に enslave していないため、`vrf-cust` に経路がないパケットは kernel に渡されて main table で引かれます。`test.sh` は `10.2.0.0/24` を `headend-v4 list --vrf vrf-cust` で確認し、global VRF にないことも確かめます。
- `frr/start.sh`: SID ごとの `/128` 経路は不要です。自動採番される End.DT4 SID `fd00:100:0:10::`（function `0x10`、最初の自動割り当て）も `frr.conf` の静的経路 `fd00:100::/48` に含まれるため、ルーティングの変更は要りません。

広告される SID は動的に決まるため、`test.sh` は SID をハードコードせず Vinbero の End.DT4 SID を検出して検証します。

## 実行

Docker、`containerlab`、`sudo` が必要です。`examples/interop-clab/` から次のコマンドを実行します。

```bash
make all SCENARIO=l3vpn-2site-auto
```

## test.sh の検証項目

`l3vpn-2site` と同じ 4 項目を検証します。iBGP セッションの確立と、FRR → Vinbero の SRv6 Service TLV decode（RFC 9252 §4 transposition 込み）を確かめます。Vinbero → FRR の encode と、`ce-tokyo` ⇄ `ce-osaka` 間の双方向 `ping` が SRv6 L3VPN を通ることも確認します。違いは、Vinbero → FRR の経路が operator の RPC 呼び出しなしに auto-advertise exporter から originate される点です。
