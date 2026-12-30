# SRv6 End.T Playground

*(English: [README.md](./README.md))*

Vinbero XDP による SRv6 End.T（Endpoint with specific IPv6 table lookup）のデモ環境です。

End.T は End と同じく SRH 処理（DA の更新と SL の減算）を行います。ただし、転送先の FIB ルックアップは default table ではなく指定 VRF の routing table で行い、decap はしません。

## トポロジー

```mermaid
graph LR
    host1[host1<br/>172.0.1.1] -->|IPv4| router1[router1<br/>fc00:1::1<br/>H.Encaps / End.DX4]
    router1 -->|SRv6| router2[router2 / Vinbero XDP<br/>fc00:2::1, fc00:2::2<br/>End.T table 100]
    router2 -->|SRv6| router3[router3<br/>fc00:3::3<br/>End.DX4]
    router3 -->|IPv4| host2[host2<br/>172.0.2.1]
```

router2 の 2 本のインターフェース（`rt2rt1` と `rt2rt3`）は VRF `vrf100`（table 100）に enslave され、router 間経路は table 100 に置かれます。End.T は更新後の DA をこの VRF table で引きます。

host1 から host2 へのパケットの流れは次のとおりです。

1. host1 が `172.0.2.1` に IPv4 の ping を送信します。
2. router1 が Linux native の H.Encaps を実行し、Segment List `[fc00:2::1, fc00:3::3]` で SRv6 カプセル化します。
3. router2（Vinbero XDP）が `fc00:2::1` で End.T を実行します。
   - SRH 処理で DA を `fc00:3::3` に更新し、SL を減算します。
   - 更新後の DA を VRF table 100 で FIB ルックアップして転送します。
4. router3 が `fc00:3::3` で End.DX4 を実行し、内側 IPv4 パケットを host2 へ転送します。
5. 戻り方向も対称で、`fc00:2::2` の End.T が host2 から host1 への通信を処理します。

## クイックスタート

```bash
sudo ./setup.sh    # 環境構築
sudo ./test.sh     # テスト実行（Linux native → Vinbero XDP の2フェーズ）
sudo ./teardown.sh # クリーンアップ
```

`test.sh` はまず Linux native の End.T で疎通を確認し、native 経路を削除してから Vinbero XDP で再検証します。

## 手動実行

### 1. 環境構築とVinbero起動

```bash
sudo ./setup.sh

# router2のLinux native End.T経路を削除
sudo ip netns exec end-t-router2 ip -6 route del local fc00:2::1/128 2>/dev/null
sudo ip netns exec end-t-router2 ip -6 route del local fc00:2::2/128 2>/dev/null

# Vinbero起動（フォアグラウンドで動き続けるので & でバックグラウンド起動するか別ターミナルで）
sudo ip netns exec end-t-router2 ../../out/bin/vinberod -c vinbero_router2.yaml &
```

### 2. SidFunction (End.T) エントリ登録

VRFを指定して両方向のSIDを登録します。

```bash
sudo ip netns exec end-t-router2 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  sid create --trigger-prefix fc00:2::1/128 --action END_T --vrf-name vrf100
sudo ip netns exec end-t-router2 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  sid create --trigger-prefix fc00:2::2/128 --action END_T --vrf-name vrf100
```

### 3. テスト

VRF を指定した End.T は、next hop の neighbour が未解決のとき kernel に渡さず `XDP_DROP` で捨てます。また `vinberod` は End.T の neighbour を自動では保ちません。`test.sh` と同じく、`vinberod` の起動後に `vrf100` で NDP を解決してから ping を送ります。

```bash
sudo ip netns exec end-t-router2 ip vrf exec vrf100 ping6 -c 1 fc00:23::1
sudo ip netns exec end-t-router2 ip vrf exec vrf100 ping6 -c 1 fc00:12::1
sudo ip netns exec end-t-host1 ping -c 3 172.0.2.1
```

### 4. 環境のクリーンアップ

```bash
sudo ./teardown.sh
```
