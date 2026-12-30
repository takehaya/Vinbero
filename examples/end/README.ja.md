# SRv6 End Playground

*(English: [README.md](./README.md))*

Vinbero XDP による SRv6 End 操作のデモ環境です。

## トポロジー

```mermaid
graph LR
    host1[host1<br/>172.0.1.1] -->|IPv4| router1[router1<br/>172.0.1.2<br/>fc00:1::1<br/>End.DX4]
    router1 -->|SRv6| router2[router2 / Vinbero XDP<br/>fc00:12::2, fc00:23::2<br/>SID: fc00:2::1 host1→host2用<br/>SID: fc00:2::2 host2→host1用<br/>End]
    router2 -->|SRv6| router3[router3<br/>172.0.2.2<br/>fc00:3::3<br/>End.DX4]
    router3 -->|IPv4| host2[host2<br/>172.0.2.1]
```

host1 から host2 へのパケットの流れは次のとおりです。

1. host1 が `172.0.2.1` に ping を送信します。
2. router1 が SRv6 カプセル化（T.Encaps）を行い、Segment List `[fc00:2::1, fc00:3::3]` を付与します。
3. router2（Vinbero XDP）が `fc00:2::1` で End 操作を実行し、SL を減算して次のセグメントへ転送します。
4. router3 が `fc00:3::3` で End.DX4 を実行し、IPv4 パケットに戻します。
5. host2 が ping を受信します。

## クイックスタート

```bash
sudo ./setup.sh    # 環境構築
sudo ./test.sh     # テスト実行
sudo ./teardown.sh # クリーンアップ（環境削除）
```

## 手動実行

`setup.sh` は namespace `end-router2` や veth `end-rt3rt2` のように、namespace と veth の名前に `end-` を前置します。`TOPO_NS_PREFIX` を変更した場合は、この prefix も読み替えてください。

### 1. 環境構築とVinbero起動

```bash
sudo ./setup.sh

# router2のLinux native SRv6を削除
sudo ip netns exec end-router2 ip -6 route del local fc00:2::1/128 2>/dev/null
sudo ip netns exec end-router2 ip -6 route del local fc00:2::2/128 2>/dev/null

# Vinbero起動 (バックグラウンド)
sudo ip netns exec end-router2 ../../out/bin/vinberod -c vinbero_router2.yaml &
```

### 2. SID登録

```bash
sudo ip netns exec end-router2 ../../out/bin/vinbero -s http://127.0.0.1:8082 sid create --trigger-prefix fc00:2::1/128 --action END
sudo ip netns exec end-router2 ../../out/bin/vinbero -s http://127.0.0.1:8082 sid create --trigger-prefix fc00:2::2/128 --action END
```

### 3. テスト

```bash
sudo ip netns exec end-host1 ping -c 3 172.0.2.1
sudo ip netns exec end-host2 ping -c 3 172.0.1.1
```

#### パケットキャプチャ

```bash
sudo ip netns exec end-router3 tcpdump -i end-rt3rt2 -n ip6
```

SRv6 Routing Header（RT6）で `segleft` が `1` から `0` へ、DA が `fc00:2::1` から `fc00:3::3` へ変化することを確認できます。

### 4. 環境のクリーンアップ
```bash
sudo ./teardown.sh
```
