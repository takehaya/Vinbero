# ECMP underlay 上の BUM 複製

*(English: [README.md](./README.md))*

Bridge Domain の peer へ複数の経路（multipath）でつながっているときの、`xdp` モードの BUM 複製を確かめます。PE は transit のルーターへ 2 本の uplink を持ち、peer は `fc00:100::/32` の locator で、両方の uplink への経路があります。

試験では `peer create` で peer を 8 個作り、Bridge Domain の flood slot 32 個のうち 8 個を使います。1 つの Bridge Domain が flood できるリモート PE は 32 台（計 33 node）までです。この slot は BGP が入れる EVPN の RT3 peer と共有されます。詳細は [bum_mode.md](../../docs/design/ja/bum_mode.md) を参照してください。

```mermaid
graph LR
    host[host<br/>VLAN 100] -->|VLAN 100| PE[PE<br/>Vinbero XDP+TC<br/>H.Encaps.L2, fc00:1::1]
    PE -->|up1| rt[transit router]
    PE -->|up2| rt
```

`BUM_MODE=tc`、`xdp`、`xdp-native` の各モードで次の内容を確認します。

1. broadcast フレームが各 peer にちょうど 1 コピー届き、すべての uplink が使われることを確認します。また、`tc` と `xdp` モードで peer ごとの経路が一致して `BUM_UPLINK_MISMATCH` が 0 であること、および `xdp` モードが各 next hop を managed の neighbour として扱うことを確認します。
2. 経路を nexthop object の group に移し、重みの変更、member の削除と復元、uplink の admin down と復元を行います。変更のたびに全 peer に 1 コピーずつ届くことを確認します。
3. gateway の neighbour が FAILED になると、netlink の通知なしに hash-threshold の group からその next hop が外れます。`xdp` モードではコピーの破棄が組み立て直しの契機になり、その後は全 peer に 1 コピーずつ届きます。neighbour を戻したときも同様に回復します。
4. `xdp` モードで iif の ip rule を使い、BD の 2 つの AC が peer の uplink について異なる答えを持つ状態を作ります。1 つの devmap では扱えないため、BD は `tc` モードで動き、全 peer に 1 コピーずつ AC ごとの table に沿って届きます。AC の答えが揃うと `xdp` モードに戻ります。
5. `xdp` モードで AC の forwarding sysctl を落とすと、全 slot が外れます。sysctl を戻しても netlink の通知は出ませんが、定期的な再試行により 30 秒以内に slot が戻ります。

## 実行

```bash
sudo ./setup.sh    # 環境を作る
sudo BUM_MODE=xdp ./test.sh
sudo ./teardown.sh
```
