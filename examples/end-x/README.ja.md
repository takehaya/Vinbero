# SRv6 End.X Playground

*(English: [README.md](./README.md))*

Vinbero XDP による SRv6 End.X（Endpoint with L3 cross-connect）のデモ環境です。

End.X は SRH 処理（DA の更新と SL の減算）のあと、更新後の DA ではなく設定した next hop を `bpf_fib_lookup` で引いて転送します。出口 interface を付けた link-local の next hop は lookup を省き、`tc` の `bpf_redirect_neigh` で送信します。global の next hop の neighbour が未解決の間、classic End.X はパケットを kernel に渡します。kernel は next hop を解決せず、更新後の DA の経路で転送します。詳細は [forwarding_model.md](../../docs/design/ja/forwarding_model.md#adjacency-への転送) を参照してください。

## トポロジー

```mermaid
graph LR
    host1[host1<br/>172.0.1.1] -->|IPv4| router1[router1<br/>fc00:1::1<br/>End.DX4 / H.Encaps]
    router1 -->|SRv6| router2[router2 / Vinbero XDP<br/>fc00:2::1, fc00:2::2<br/>End.X]
    router2 -->|SRv6| router3[router3<br/>fc00:3::3<br/>End.DX4]
    router3 -->|IPv4| host2[host2<br/>172.0.2.1]
```

host1 から host2 へのパケットの流れは次のとおりです。

1. host1 が `172.0.2.1` に IPv4 の ping を送信します。
2. router1 が Linux native の H.Encaps を実行し、Segment List `[fc00:2::1, fc00:3::3]` で SRv6 カプセル化します。
3. router2（Vinbero XDP）が `fc00:2::1` で End.X を実行します。
   - SRH 処理で DA を `fc00:3::3` に更新し、SL を減算します。
   - 更新後の DA ではなく、設定した next hop `fc00:23::1`（rt2-rt3 リンク上の router3）を `bpf_fib_lookup` で引いて転送します。
4. router3 が `fc00:3::3` で End.DX4 を実行し、内側 IPv4 パケットを host2 へ転送します。
5. 戻り方向も対称で、`fc00:2::2` の End.X が next hop `fc00:12::1`（router1）へ転送します。

## クイックスタート

```bash
sudo ./setup.sh    # 環境構築
sudo ./test.sh     # テスト実行（Linux native → Vinbero XDP の2フェーズ）
sudo ./teardown.sh # クリーンアップ
```

`test.sh` はまず Linux native の End.X で疎通を確認し、native 経路を削除してから Vinbero XDP で再検証します。

## 手動実行

### 1. 環境構築とVinbero起動

```bash
sudo ./setup.sh

# router2のLinux native End.X経路を削除
sudo ip netns exec end-x-router2 ip -6 route del local fc00:2::1/128 2>/dev/null
sudo ip netns exec end-x-router2 ip -6 route del local fc00:2::2/128 2>/dev/null

# Vinbero起動（フォアグラウンドで動き続けるので & でバックグラウンド起動するか別ターミナルで）
sudo ip netns exec end-x-router2 ../../out/bin/vinberod -c vinbero_router2.yaml &
```

### 2. SidFunction (End.X) エントリ登録

`--nexthop` で転送先を明示します。

```bash
# Forward: fc00:2::1 -> nexthop fc00:23::1 (router3)
sudo ip netns exec end-x-router2 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  sid create --trigger-prefix fc00:2::1/128 --action END_X --nexthop fc00:23::1
# Return: fc00:2::2 -> nexthop fc00:12::1 (router1)
sudo ip netns exec end-x-router2 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  sid create --trigger-prefix fc00:2::2/128 --action END_X --nexthop fc00:12::1
```

### 3. テスト

`setup.sh` は router2 の NDP を解決しません。`test.sh` では Phase 1 の Linux native End.X の ping が先に neighbour を解決しています。手動実行でも最初から XDP で redirect させるには、`vinberod` の起動後に両方の next hop の neighbour を解決してから ping を送ります。

```bash
sudo ip netns exec end-x-router2 ping6 -c 1 fc00:23::1
sudo ip netns exec end-x-router2 ping6 -c 1 fc00:12::1
sudo ip netns exec end-x-host1 ping -c 3 172.0.2.1
```

### 4. 環境のクリーンアップ

```bash
sudo ./teardown.sh
```
