# SRv6 End.DX4 Playground

*(English: [README.md](./README.md))*

Vinbero XDP による SRv6 End.DX4（Decapsulation with IPv4 Cross-connect）のデモ環境です。

## トポロジー

```mermaid
graph LR
    host1[host1<br/>172.0.1.1] -->|IPv4| router1[router1<br/>172.0.1.2<br/>fc00:1::1<br/>H.Encaps]
    router1 -->|SRv6| router2[router2<br/>fc00:12::2<br/>End]
    router2 -->|SRv6| router3[router3 / Vinbero XDP<br/>172.0.2.2<br/>SID: fc00:3::3<br/>End.DX4]
    router3 -->|IPv4| host2[host2<br/>172.0.2.1]
```

host1 から host2 へのパケットの流れは次のとおりです。

1. host1 が `172.0.2.1` に IPv4 の ping を送信します。
2. router1 が Linux native の H.Encaps を実行します。
   - IPv4 パケットを IPv6 + SRH でカプセル化します。
   - Outer DA は最初のセグメント `fc00:2::1`、Segment List は `[fc00:2::1, fc00:3::3]` になります。
3. router2 が `fc00:2::1` で End 操作を実行し、SL を減算して次のセグメントへ転送します。
4. router3（Vinbero XDP）が `fc00:3::3` で End.DX4 を実行します。
   - 外側の IPv6 + SRH ヘッダを除去します。
   - 内側 IPv4 パケットを FIB ルックアップで転送します。ここでは SID に `--nexthop` を指定していないため FIB を参照しますが、指定した場合はその adjacency へ送信します。
5. host2 が ping を受信します。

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

# router3のLinux native End.DX4ルートを削除
sudo ip netns exec dx4-router3 ip -6 route del local fc00:3::3/128 2>/dev/null

# Vinbero起動
sudo ip netns exec dx4-router3 ../../out/bin/vinberod -c vinbero_router3.yaml
```

### 2. SidFunction (End.DX4) エントリ登録

```bash
sudo ip netns exec dx4-router3 ../../out/bin/vinbero -s http://127.0.0.1:8082 sid create --trigger-prefix fc00:3::3/128 --action END_DX4
```

### 3. テスト

```bash
sudo ip netns exec dx4-host1 ping -c 3 172.0.2.1
```

#### パケットキャプチャ

```bash
# router2-router3間でSRv6パケットを確認
sudo ip netns exec dx4-router3 tcpdump -i dx4-rt3rt2 -n ip6

# router3-host2間でデカプセル化後のIPv4パケットを確認
sudo ip netns exec dx4-router3 tcpdump -i dx4-rt3h2 -n ip
```

### 4. 環境のクリーンアップ
```bash
sudo ./teardown.sh
```
