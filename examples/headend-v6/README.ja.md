# SRv6 Headend (H.Encaps) IPv6 Playground

*(English: [README.md](./README.md))*

Vinbero XDP による IPv6 向け SRv6 H.Encaps (Headend Encapsulation) のデモ環境です。
IPv6 パケットを外側 IPv6 と SRH でカプセル化する IPv6-in-IPv6 構成を検証します。

## トポロジー

```mermaid
graph LR
    host1[host1<br/>2001:1::1] -->|IPv6| router1[router1 / Vinbero XDP<br/>2001:1::2<br/>fc00:1::1<br/>H.Encaps<br/>Trigger: 2001:2::/64<br/>Segments: fc00:2::1, fc00:3::3]
    router1 -->|SRv6| router2[router2<br/>fc00:12::2<br/>End]
    router2 -->|SRv6| router3[router3<br/>2001:2::2<br/>fc00:3::3<br/>End.DX6]
    router3 -->|IPv6| host2[host2<br/>2001:2::1]
```

`host1` から `host2` へのパケットの流れは次のとおりです。

1. `host1` が `2001:2::1` へ IPv6 で ping6 を送信します。
2. `router1` (Vinbero XDP) が `H.Encaps` を実行し、IPv6 パケットを外側 IPv6 と SRH でカプセル化します。外側宛先アドレスは最初のセグメントである `fc00:2::1`、Segment List は `[fc00:2::1, fc00:3::3]` です。
3. `router2` が `fc00:2::1` で `End` 操作を実行し、SL を減算して次のセグメントへ転送します。
4. `router3` が `fc00:3::3` で `End.DX6` を実行し、内側の IPv6 パケットを取り出します。
5. `host2` が ping6 を受信します。

## クイックスタート

```bash
sudo ./setup.sh    # 環境構築
sudo ./test.sh     # テスト実行
sudo ./teardown.sh # クリーンアップ
```

## 手動実行

### 1. 環境構築とVinbero起動

```bash
sudo ./setup.sh

# router1のLinux native SRv6ルートを削除
sudo ip netns exec hv6-router1 ip -6 route del 2001:2::/64 2>/dev/null

# Vinbero起動
sudo ip netns exec hv6-router1 ../../out/bin/vinberod -c vinbero_router1.yaml
```

### 2. HeadendV6エントリ登録

```bash
sudo ip netns exec hv6-router1 ../../out/bin/vinbero -s http://127.0.0.1:8082 hv6 create --trigger-prefix 2001:2::/64 --src-addr fc00:1::1 --segments fc00:2::1,fc00:3::3
```

### 3. テスト

```bash
sudo ip netns exec hv6-host1 ping6 -c 3 2001:2::1
```

#### パケットキャプチャ

```bash
# router1-router2間でSRv6パケットを確認
sudo ip netns exec hv6-router2 tcpdump -i hv6-rt2rt1 -n ip6
```

外側 IPv6 と SRH の内部に内側 IPv6 パケットがカプセル化されていることを確認できます。

### 4. 環境のクリーンアップ

```bash
sudo ./teardown.sh
```
