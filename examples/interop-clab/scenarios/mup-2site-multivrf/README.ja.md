# mup-2site-multivrf (単一 GW 上の 2 VRF・F-TEID 完全重複)

*(English: [README.md](./README.md))*

MUP uplink の per-VRF スコープを検証する
[containerlab](https://containerlab.dev/) シナリオです。2 つの VPN（A / B）が
1 台の Vinbero MUP-GW と 1 台の Vinbero MUP-PE を共有し、VPN として重複し得る
ものを意図的にすべて重複させます。N3 endpoint（`172.16.0.254`）、TEID
（`256`）、inner の UE（`10.1.0.1`）、DN ホスト（`10.0.0.1`）まで同一で、uplink
トラフィックを分けるのは GW のどの access interface に届いたかだけです。

## トポロジ

```mermaid
graph LR
    GNBA["gnb-a<br/>172.16.0.1"]
    GNBB["gnb-b<br/>172.16.0.1"]
    GW["mup-gw<br/>vrf_id 1 / 2"]
    CORE["core<br/>IPv6 backbone"]
    PE["mup-pe<br/>End.DT4 → vrf-a / vrf-b"]
    DNA["dn-a<br/>10.0.0.1"]
    DNB["dn-b<br/>10.0.0.1"]
    MC["mup-c<br/>MUP Controller"]

    GNBA ---|"N3-A GTP-U"| GW
    GNBB ---|"N3-B GTP-U"| GW
    GW --- CORE
    CORE --- PE
    PE ---|N6-A| DNA
    PE ---|N6-B| DNB
    MC -.iBGP SAFI 85.- CORE
```

## 検証内容

F-TEID map は uplink セッションを `{vrf_id, endpoint, TEID prefix}` でキーにします。
ingress front door（XDP 入口で `ingress_vrf_map` を `tailcall_ctx.vrf_id` に
解決）が ingress access circuit（`{interface, VLAN}`）からパケットを VRF に
分類します。per-VRF キーがなければ、下の 2 つの T2ST は同じ `{endpoint, TEID}`
で衝突して後勝ちになります。

- mup-gw は VPN ごとに VRF を runtime に定義します。`vbctl vrf ac-add --vrf
  vpn-a --interface eth1` で ingress access circuit を追加して VRF の `vrf_id`
  を割り当て、`vbctl vrf-bgp bind --vrf vpn-a --rt mup_ipv4:100:6001:import`
  で同じ VRF に BGP policy を attach します。`vpn-b` についても `eth2` で対称に設定します。import RT が
  どの T2ST をその VRF に install するかを決め、AC membership がどのパケットを
  その VRF に分類するかを決めます。
- mup-c は `{endpoint, TEID}` が同一の SID なし T2ST を 2 本 advertise します。
  違いは RD（advertiser ごと）、RT（uplink VPN ごと）、MUP segment id だけです。
- mup-pe は VPN ごとの DSD（segment id `1:1` / `1:2`、per-VPN の End.DT4
  direct SID 付き）を advertise し、同一アドレッシングの N6 を持つ kernel
  VRF `vrf-a` / `vrf-b` をホストします。

RD と RT の使い分けは次のとおりです。RD は per-advertiser（controller の
セッションは `65100:1` / `65100:2`、PE の DSD は `65100:21` / `65100:22`）で割り当てます。
VPN の所属と解決のスコープは RT（`100:6001` が A、`100:6002` が B）が決め、
segment id が各 T2ST を自 VPN の DSD と結びます。

## データ経路

対象は uplink のみで、downlink と PE 側の headend per-VRF キーは対象外です。双方向の経路は
`mup-2site` を参照してください。

- `gnb-a → dn-a`: `172.16.0.254` 宛の GTP-U（TEID 256）が mup-gw の `eth1` に
  入り、`vrf_id` 1 と F-TEID entry A を経て `fd00:d:0:1::` へ SRv6 転送されます。その後 `End.DT4`
  が `vrf-a` へ decap し、`dn-a` が inner `10.1.0.1 → 10.0.0.1` を受信します。
- `gnb-b → dn-b`: byte 単位で同一のパケットが `eth2` に入り、`vrf_id` 2 を経て
  direct SID `fd00:d:0:2::` から `vrf-b`、そして `dn-b` へ届きます。

`test.sh` は最初に、検査に使う道具が alpine のノードにあることを確かめます。
`dn-a` / `dn-b` の `tcpdump` と `gnb-a` / `gnb-b` の `python3` です。ノードは起動時に
`apk add` でこれらを取得し、失敗すると最大 5 回まで繰り返し、出力を
`/tmp/apk.log` に残します。取得は `eth1` にアドレスを付ける前に行います。Docker
の内蔵 DNS は container の中から問い合わせを転送するので、resolver が DN の
subnet の中にある runner（AWS の VPC resolver `10.0.0.2`）では、DN の `eth1` が
問い合わせを mup-pe へ送ってしまうためです。それでも道具がないノードは
start script をエラーで終えますが、containerlab はそのまま deploy を続けるため、
test がこの確認で失敗し、そのノードの `/tmp/apk.log` を表示します。

次に control plane を検証します。まず、mup-gw が VPN ごとの DSD を 2 本とも apply
したことを確認します。`65100:21` と `65100:22` のそれぞれで、最後の DSD ログ行が withdraw
ではなく apply であり、該当 VPN の direct SID を含んでいれば成功とします。行数は数えません。import
filter を変える `vrf-bgp bind` が受信済みの MUP 経路を replay し、同じ DSD を
もう一度ログに書くためです。あわせて、同一 `{endpoint, TEID}` の T2ST 2 本が別々の `vrf_id` に
install され、それぞれ自分の VRF の gate を備えることも検証します。gate は headend エントリであり、
パケットは AC が分類した VRF の headend エントリで引かれるため、`vpn-a` と `vpn-b`
に 1 本ずつ存在し、global VRF には存在しません。続いて VPN ごとに、burst が自分の
DN へ届き、byte 単位で同一の inner を受け入れてしまうはずのもう一方の DN には
何も届かないこと（cross-VRF leak なし）を検証します。各キャプチャは burst の前に
開いており（`tcpdump` が `listening on` を出力）、burst の後も継続して動作している必要が
あります。そうでなければ、そのキャプチャを読む判定は空のキャプチャで PASS せず、
FAIL になります。

CI の step が失敗すると、`diagnostics.sh` が mup-gw、mup-pe、mup-c の `vinberod`
のログ全体と `vbctl` / `ip` の状態、gNB と DN のツールの有無と `/tmp/apk.log` を
出力します。

## 実行

```bash
make all SCENARIO=mup-2site-multivrf     # image のビルド、deploy、test、destroy
```
