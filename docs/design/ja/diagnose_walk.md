# ping に応答がないときの経路診断

[2 拠点の L3VPN 実験](../../../examples/interop-clab/scenarios/l3vpn-2site/README.ja.md)で、東京の `10.1.0.10` から大阪の `10.2.0.10` に送った `ping` に応答がないとします。
要求が大阪に届いたことを確認できている場合は、最後の「大阪から東京に応答が戻らない」から調べます。

| 調べる方向 | 入口で検索する宛先 | 出口で処理する SID |
|---|---|---|
| 往路（東京発） | `10.2.0.0/24` | 大阪の `fd00:200:0:1::` |
| 復路（大阪発） | `10.1.0.0/24` | 東京の `fd00:100:0:1::` |

実験が稼働しているホストで、次の変数を設定します。
以降のコマンドは同じシェルで実行します。
東京のコンテナでは `vinbero` を `vbctl` という名前で呼び出せます。

```bash
tokyo=clab-l3vpn-2site-pe-tokyo
osaka=clab-l3vpn-2site-pe-osaka
core=clab-l3vpn-2site-core
```

[この実験の設定](../../../examples/interop-clab/scenarios/l3vpn-2site/vinbero/vinbero.yml)では `enable_stats: false` です。
`stats show` がすべて 0 でも、パケットが来ていないとは判断できません。

## BGP セッションが確立しない

```bash
docker exec "$osaka" vtysh -c 'show bgp summary json'
docker exec "$tokyo" ip -6 route get 2001:db8:ff::2
docker exec "$osaka" ip -6 route get 2001:db8:ff::1
```

大阪の `ipv4Vpn` の `peers` で、東京の `2001:db8:ff::1` が `Established` なら、次に VPN 経路を確認します。
それ以外なら両端で相手の loopback までの経路を確認します。
東京の結果には、送信元として `src 2001:db8:ff::1` が必要です。
大阪の [BGP 設定](../../../examples/interop-clab/scenarios/l3vpn-2site/frr/frr.conf)がこのアドレスを接続相手として指定しているためです。

## 東京の転送表に大阪宛ての経路がない

```bash
docker exec "$tokyo" vbctl headend-v4 list --vrf global
docker exec "$osaka" vtysh -c 'show bgp ipv4 vpn 10.2.0.0/24'
docker exec "$tokyo" vbctl locator list
```

東京の `TRIGGER PREFIX` に `10.2.0.0/24` がなければ、大阪の VPN 経路表を調べます。
大阪にも経路がなければ、FRR が `vrf-cust` の直結経路を VPN に広告する設定を確認します。
大阪に経路があれば、東京のカプセル化に使う送信元 locator `LOC1`（`fd00:100::/48`）が登録済みか調べます。

東京に経路がある場合は `SEGMENTS` が `fd00:200:0:1::` か確かめます。
大阪の BGP 表示が `fd00:200::` でも、[VPN ラベルから SID の一部を復元する](route_walk.md)ため、両方の表示が異なるのは正常です。

## 東京に経路があるのに大阪に届かない

```bash
docker exec "$tokyo" ip -6 route get fd00:200:0:1::
docker exec "$tokyo" ip -6 neigh show dev eth1
docker exec "$core" ip -6 route show
docker exec "$osaka" ip -6 route show table all
docker exec "$osaka" ip route show vrf vrf-cust
```

東京では次の転送先が `2001:db8:1::2` で、neighbour の状態が `FAILED` のままになっていないか確認します。
中継ルーターでは `fd00:200::/48` が大阪側の `eth2` に向く必要があります。
BGP 用の loopback と SID では経路表の項目が別なので、セッションが確立していても SID への経路が欠けることがあります。

大阪には、この SID を処理する `seg6local` の `End.DT4` と、取り出した IPv4 パケットを `eth1` へ送る `10.2.0.0/24` の経路が必要です。

## 大阪から東京に応答が戻らない

```bash
docker exec "$osaka" vtysh -c 'show bgp ipv4 vpn 10.1.0.0/24'
docker exec "$osaka" ip route show vrf vrf-cust 10.1.0.0/24
docker exec "$osaka" ip -6 route get fd00:100:0:1::
docker exec "$tokyo" vbctl sid list
docker exec "$tokyo" ip route show table 100
```

大阪の BGP に経路があっても、顧客の VRF に `encap seg6` の経路がなければ、経路を取り込む条件を調べます。
この実験では東京から広告する route target と大阪で取り込む値がともに `65000:200` です。

復路の SID に到達する経路があれば、東京で `fd00:100:0:1::/128` の `ACTION` が `END_DT4`、`VRF` が `vrf-cust` であり、table 100 の `10.1.0.0/24` が `eth2` に向くかを確認します。
東京の往路は global VRF で検索しますが、復路の IPv4 宛先は [東京の起動スクリプト](../../../examples/interop-clab/scenarios/l3vpn-2site/vinbero/start.sh)が設定する別の表で検索します。

経路がそろっていれば、[実験のテスト](../../../examples/interop-clab/scenarios/l3vpn-2site/test.sh)で両端の隣接解決と双方向の疎通結果を確認します。
統計を有効にした環境では、[カウンタ一覧](troubleshooting.md)でカプセル化前後の破棄を区別できます。
