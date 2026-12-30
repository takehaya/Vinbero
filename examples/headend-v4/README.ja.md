# SRv6 Headend (H.Encaps) IPv4 Playground

*(English: [README.md](./README.md))*

Vinbero XDP による IPv4 向け SRv6 H.Encaps (Headend Encapsulation) のデモ環境です。

## トポロジー

```mermaid
graph LR
    host1[host1<br/>172.0.1.1] -->|IPv4| router1[router1 / Vinbero XDP<br/>172.0.1.2<br/>fc00:1::1<br/>H.Encaps<br/>Trigger: 172.0.2.0/24<br/>Segments: fc00:2::1, fc00:3::3]
    router1 -->|SRv6| router2[router2<br/>fc00:12::2<br/>End]
    router2 -->|SRv6| router3[router3<br/>172.0.2.2<br/>fc00:3::3<br/>End.DX4]
    router3 -->|IPv4| host2[host2<br/>172.0.2.1]
```

`host1` から `host2` へのパケットの流れは次のとおりです。

1. `host1` が `172.0.2.1` へ IPv4 で ping を送信します。
2. `router1` (Vinbero XDP) が `H.Encaps` を実行し、IPv4 パケットを IPv6 と SRH でカプセル化します。外側宛先アドレスは最初のセグメントである `fc00:2::1`、Segment List は `[fc00:2::1, fc00:3::3]` です。
3. `router2` が `fc00:2::1` で `End` 操作を実行し、SL を減算して次のセグメントへ転送します。
4. `router3` が `fc00:3::3` で `End.DX4` を実行し、元の IPv4 パケットを取り出します。
5. `host2` が ping を受信します。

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

# router1のLinux native SRv6ルートを削除
sudo ip netns exec hv4-router1 ip route del 172.0.2.0/24 2>/dev/null

# Vinbero起動
sudo ip netns exec hv4-router1 ../../out/bin/vinberod -c vinbero_router1.yaml
```

### 2. HeadendV4エントリ登録

```bash
sudo ip netns exec hv4-router1 ../../out/bin/vinbero -s http://127.0.0.1:8082 hv4 create --trigger-prefix 172.0.2.0/24 --src-addr fc00:1::1 --segments fc00:2::1,fc00:3::3
```

### 3. テスト

```bash
sudo ip netns exec hv4-host1 ping -c 3 172.0.2.1
```

#### パケットキャプチャ

```bash
# router1-router2間でSRv6パケットを確認
sudo ip netns exec hv4-router2 tcpdump -i hv4-rt2rt1 -n ip6
```

SRv6 Routing Header (RT6) で segment list `[fc00:2::1, fc00:3::3]` を確認できます。

### VRF を指定して headend エントリを登録する

headend エントリは VRF に属します。`--vrf` を省略すると `hv4` の各コマンドは global VRF を扱い、`list` と `flush` は `--all-vrfs` で全 VRF を対象にします。同じ prefix を既存の VRF に指定して登録することもできます。存在しない VRF 名は拒否されます。データプレーンはパケットが到着した access circuit の VRF でエントリを引きます。上記の ping は access circuit が設定されていないインターフェースから到着するため、引き続き global VRF のエントリが使われます。

```bash
VB="sudo ip netns exec hv4-router1 ../../out/bin/vinbero -s http://127.0.0.1:8082"
$VB vrf create --name hv4-tenant --table-id 4242
$VB hv4 create --trigger-prefix 172.0.2.0/24 --src-addr fc00:1::1 --segments fc00:9::1 --vrf hv4-tenant
$VB hv4 list --all-vrfs
# TRIGGER PREFIX  VRF         MODE      SRC ADDR   SEGMENTS
# 172.0.2.0/24    global      H_ENCAPS  fc00:1::1  fc00:2::1,fc00:3::3
# 172.0.2.0/24    hv4-tenant  H_ENCAPS  fc00:1::1  fc00:9::1
$VB hv4 delete --trigger-prefix 172.0.2.0/24 --vrf hv4-tenant
$VB vrf delete --name hv4-tenant   # headend の entry が残っている間は拒否されます
```

`test.sh` は ping のテストの後にこの手順を実行します。

### 4. 環境のクリーンアップ
```bash
sudo ./teardown.sh
```
