# SRv6 Headend (H.Encaps.L2) L2VPN Playground

*(English: [README.md](./README.md))*

Vinbero XDP による L2VPN 向け SRv6 H.Encaps.L2 (Headend L2 Encapsulation) のデモ環境です。

## 概要

`H.Encaps.L2` は、Ethernet ヘッダーを含む L2 フレーム全体を SRv6 パケットにカプセル化します。
これにより、SRv6 ネットワーク経由で L2 ドメインを拡張する L2VPN を実現できます。

トリガーには VLAN ID を指定します。VLAN タグ付きフレームのほか、VLAN ID に `0` を指定するとタグなしフレームも対象にできます。

## トポロジー

```mermaid
graph LR
    host1[host1<br/>VLAN 100<br/>172.16.100.1] -->|VLAN 100| router1[router1 / Vinbero XDP<br/>fc00:1::1<br/>H.Encaps.L2<br/>Trigger: VLAN ID 100<br/>Segments: fc00:2::1, fc00:3::3]
    router1 -->|SRv6| router2[router2<br/>fc00:12::2<br/>End]
    router2 -->|SRv6| router3[router3<br/>fc00:3::3<br/>End.DX2]
    router3 -->|VLAN 100| host2[host2<br/>VLAN 100<br/>172.16.100.2]
```

`host1` から `host2` へのパケットの流れは次のとおりです。

1. `host1` が VLAN 100 タグ付きフレームを `172.16.100.1` から `172.16.100.2` へ送信します。
2. `router1` (Vinbero XDP) が `H.Encaps.L2` を実行し、L2 フレーム全体を IPv6 と SRH でカプセル化します。Next Header は `IPPROTO_ETHERNET` (143)、外側宛先アドレスは最初のセグメントである `fc00:2::1`、Segment List は `[fc00:2::1, fc00:3::3]` です。
3. `router2` が `fc00:2::1` で `End` 操作を実行し、SL を減算して次のセグメントへ転送します。
4. `router3` が `fc00:3::3` で `End.DX2` を実行し、元の L2 フレームを取り出します。
5. `host2` が L2 フレームを受信します。

## クイックスタート

```bash
sudo ./setup.sh    # 環境構築
sudo ./test.sh     # テスト実行
sudo ./teardown.sh # クリーンアップ（環境削除）
```

## 手動実行

### 1. 環境構築とVinbero起動

L2VPN は両端に headend が必要なため、Vinbero は `router1` と `router3` の両方で起動します。

```bash
sudo ./setup.sh

# 両 router で Vinbero を起動
sudo ip netns exec hl2-router1 ../../out/bin/vinberod -c vinbero_router1.yaml &
sudo ip netns exec hl2-router3 ../../out/bin/vinberod -c vinbero_router3.yaml &
```

### 2. HeadendL2エントリ登録

`--interface` は必須です。VLAN が入ってくる access port を指定します。

```bash
# 往路 (router1)
sudo ip netns exec hl2-router1 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  hl2 create --interface hl2-rt1h1 --vlan-id 100 \
  --src-addr fc00:1::1 --segments fc00:2::1,fc00:3::3

# 復路 (router3)
sudo ip netns exec hl2-router3 ../../out/bin/vinbero -s http://127.0.0.1:8083 \
  hl2 create --interface hl2-rt3h2 --vlan-id 100 \
  --src-addr fc00:3::3 --segments fc00:2::2,fc00:1::2
```

### 3. テスト

```bash
# VLAN 100経由でpingテスト
sudo ip netns exec hl2-host1 ping -c 3 -I hl2-h1rt1.100 172.16.100.2
```

### 4. パケットキャプチャ

```bash
# router1-router2間でSRv6パケットを確認
sudo ip netns exec hl2-router2 tcpdump -i hl2-rt2rt1 -n -v ip6
```

SRv6 Routing Header (RT6) と Next Header 143 (Ethernet) を確認できます。

### 再起動

各 router は作成した HeadendL2 エントリを state ファイル (`settings.state_path`、`/tmp/vinbero_headend_l2_router{1,3}_state.json`) に保存します。`vinberod` を停止または強制終了して同じ設定で起動し直しても、再登録せずにエントリが復元され、ping が通ります。`test.sh` は `router1` への SIGTERM と `router3` への SIGKILL の両方を試し、再起動前に削除したエントリが復活しないことも確認します。

### 5. 環境のクリーンアップ
```bash
sudo ./teardown.sh
```

## L2VPNユースケース

`H.Encaps.L2` は次のような L2VPN シナリオに適しています。

- VLAN 拡張として、異なるサイト間で VLAN を透過的に接続できます。
- L2 ブリッジングとして、リモートサイト間で Ethernet セグメントを拡張できます。
- L3 サービスに対応していないレガシーアプリケーションを接続できます。

## 技術詳細

### SRv6ヘッダー構造

```
+------------------+
| Outer IPv6 Header|
| (SA: fc00:1::1)  |
| (DA: fc00:2::1)  |
+------------------+
| Segment Routing  |
| Header (SRH)     |
| Segments Left: 1 |
| [fc00:2::1,      |
|  fc00:3::3]      |
| Next Header: 143 |
+------------------+
| Original L2 Frame|
| (Ethernet Header)|
| (VLAN 100 Tag)   |
| (IP Payload)     |
+------------------+
```

### End.DX2動作

`End.DX2` は SRv6 パケットから L2 フレームを取り出し、指定されたインターフェースに転送します。

```bash
# LinuxでのEnd.DX2設定例
ip -6 route add local fc00:3::3/128 encap seg6local action End.DX2 oif eth1
```
