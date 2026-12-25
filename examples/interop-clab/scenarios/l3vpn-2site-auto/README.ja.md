# l3vpn-2site-auto — auto-advertise SRv6 L3VPN interop (Vinbero ⇄ FRR)

*(English: [README.md](./README.md))*

[l3vpn-2site](../l3vpn-2site/) の auto-advertise 版。トポロジ・アドレッシング・FRR PE は同一で、違いは Vinbero PE が顧客経路をどう originate するかだけ。

`l3vpn-2site` では Vinbero は `vbctl sid create` + `vbctl bgp advertise-vpn` の明示呼び出しで `10.1.0.0/24` を広告する。ここでは **config から自動的に** 広告する — `bgp.global.auto_advertise: true` と、`redistribute: [static]` を持つ VRF の binding (`start.sh` の `vbctl vrf-bgp bind`) を置く。exporter (`pkg/bgp/export`) が `LOC1` から End.DT4/DT6 service SID を採番し、VRF-local prefix を自前で広告する。広告のための `vbctl` 呼び出しは不要で、受信方向の `pkg/bgp/apply` と対になる送信方向の実装。

## l3vpn-2site との差分

- **vinbero/vinbero.yml**: `bgp.locators` が `LOC1` を静的に宣言する。BGP セッションが経路を受け始める前に `bgp.global.source_locator` を登録しておくためで、exporter が bind 時に `default_locator` を解決する `start.sh` の `vrf-cust` bind 時点にも `LOC1` がそろっている。`bgp.global.auto_advertise: true`。`bgp.global.next_hop` は PE の loopback にする。locator base を next hop にすると、subnet-router anycast アドレスなので受信側 PE が local 扱いして転送が壊れる。
- **vinbero/start.sh**: `vbctl sid create` / `bgp advertise-vpn` がない。`vrf-cust` を `vbctl vrf-bgp bind` (`--rd`、`--rt`、`--default-locator`、`--redistribute static`) で bind する。顧客経路は `proto static` で追加し、`redistribute: [static]` allowlist が転送するようにする (素の `ip route` は `RTPROT_BOOT` で、casual な経路が VPN に漏れるのを避けるため除外される)。
- **vinbero/start.sh** は `eth2` (ce-tokyo 側の口) を `vrf-cust` の access circuit にもする (`vbctl vrf ac-add`)。受信した VPN 経路は import する VRF に入り、パケットは入ってきた AC の VRF で引かれるので、AC が無いと ce-tokyo のパケットは global VRF で引かれて miss する。`eth2` は `vrf-cust` に enslave していないので、`vrf-cust` に経路が無いパケットは kernel に渡され、main table で引かれる。`test.sh` は `10.2.0.0/24` を `headend-v4 list --vrf vrf-cust` で確認し、global VRF に無いことも確認する。
- **frr/start.sh**: SID ごとの `/128` 経路は不要である。自動採番される End.DT4 SID `fd00:100:0:10::`（function `0x10`、最初の自動割り当て）も `frr.conf` の静的経路 `fd00:100::/48` に含まれるため、ルーティングの変更は要らない。

広告される SID は動的なので、`test.sh` は SID をハードコードせず Vinbero の End.DT4 SID を discover する。

## 実行

Docker・`containerlab`・`sudo` が必要。`examples/interop-clab/` から:

```bash
make all SCENARIO=l3vpn-2site-auto
```

## test.sh が検証する内容

`l3vpn-2site` と同じ 4 点 — iBGP Established、FRR → Vinbero の SRv6 Service TLV decode (RFC 9252 §4 transposition 込み)、Vinbero → FRR encode、`ce-tokyo` ⇄ `ce-osaka` 間の双方向 `ping` が SRv6 L3VPN を通ること。違いは Vinbero → FRR の経路が operator の RPC なしに auto-advertise exporter で originate される点。
