# SRv6 End.DX6 Playground

*(English: [README.md](./README.md))*

Vinbero XDP による SRv6 End.DX6（Decapsulation with IPv6 Cross-connect）のデモ環境です。

## トポロジー

```mermaid
graph LR
    host1[host1<br/>2001:1::1] -->|IPv6| router1[router1<br/>2001:1::2<br/>fc00:1::1<br/>H.Encaps]
    router1 -->|SRv6| router2[router2<br/>fc00:12::2<br/>End]
    router2 -->|SRv6| router3[router3 / Vinbero XDP<br/>2001:2::2<br/>SID: fc00:3::3<br/>End.DX6]
    router3 -->|IPv6| host2[host2<br/>2001:2::1]
```

host1 から host2 へのパケットの流れは次のとおりです。

1. host1 が `2001:2::1` に IPv6 の `ping6` を送信します。
2. router1 が Linux native の H.Encaps を実行します。
   - IPv6 パケットを IPv6 + SRH でカプセル化（IPv6-in-IPv6）します。
   - Outer DA は最初のセグメント `fc00:2::1`、Segment List は `[fc00:2::1, fc00:3::3]` になります。
3. router2 が `fc00:2::1` で End 操作を実行し、SL を減算して次のセグメントへ転送します。
4. router3（Vinbero XDP）が `fc00:3::3` で End.DX6 を実行します。
   - 外側の IPv6 + SRH ヘッダを除去します。
   - 内側 IPv6 パケットを FIB ルックアップで転送します。ここでは SID に `--nexthop` を指定していないため FIB を参照しますが、指定した場合はその adjacency へ送信します。
5. host2 が `ping6` を受信します。

## クイックスタート

```bash
sudo ./setup.sh    # 環境構築
sudo ./test.sh     # テスト実行
sudo ./teardown.sh # クリーンアップ（環境削除）
```

## 手動実行

### 1. 環境構築とVinbero起動

```bash
sudo ./setup.sh

# router3のLinux native End.DX6ルートを削除
sudo ip netns exec dx6-router3 ip -6 route del local fc00:3::3/128 2>/dev/null

# Vinbero起動
sudo ip netns exec dx6-router3 ../../out/bin/vinberod -c vinbero_router3.yaml
```

### 2. SidFunction (End.DX6) エントリ登録

```bash
sudo ip netns exec dx6-router3 ../../out/bin/vinbero -s http://127.0.0.1:8082 sid create --trigger-prefix fc00:3::3/128 --action END_DX6
```

### 3. テスト

```bash
sudo ip netns exec dx6-host1 ping6 -c 3 2001:2::1
```

#### パケットキャプチャ

```bash
# router2-router3間でSRv6パケットを確認
sudo ip netns exec dx6-router3 tcpdump -i dx6-rt3rt2 -n ip6

# router3-host2間でデカプセル化後のIPv6パケットを確認
sudo ip netns exec dx6-router3 tcpdump -i dx6-rt3h2 -n ip6
```

### 4. 環境のクリーンアップ
```bash
sudo ./teardown.sh
```
