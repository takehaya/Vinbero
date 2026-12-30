# SRv6 End.DX2V Playground

*(English: [README.md](./README.md))*

Vinbero XDP による SRv6 End.DX2V（Decapsulation and VLAN L2 cross-connect）のデモ環境です。

End.DX2V は外側の IPv6 + SRH を除去したあと、内側 L2 フレームの VLAN ID を見て出力ポートを選ぶ VLAN 単位のクロスコネクトです。この example では VLAN 100 と 200 を同じ物理ポートへ振り分けます。

往路と復路の H.Encaps.L2 のため、Vinbero は router1 と router3 で動きます。router1 が往路を encap し、router3 が End.DX2V で decap と VLAN クロスコネクトを行って復路も encap します。復路（`fc00:1::2`）の decap は、`setup.sh` が router1 に設定した Linux native の End.DX2 が担います。

## トポロジー

```mermaid
graph LR
    host1[host1<br/>VLAN100 172.16.100.1<br/>VLAN200 172.16.200.1] -->|L2 + VLAN| router1[router1 / Vinbero XDP<br/>fc00:1::1<br/>H.Encaps.L2]
    router1 -->|SRv6| router2[router2<br/>fc00:2::1, fc00:2::2<br/>End]
    router2 -->|SRv6| router3[router3 / Vinbero XDP<br/>fc00:3::3<br/>End.DX2V]
    router3 -->|L2 + VLAN| host2[host2<br/>VLAN100 172.16.100.2<br/>VLAN200 172.16.200.2]
```

VLAN 100 における host1 から host2 へのパケットの流れは次のとおりです。

1. host1 が VLAN 100 で `172.16.100.2` へ ping を送信します。
2. router1（Vinbero XDP）が H.Encaps.L2 を実行し、L2 フレームを Segment List `[fc00:2::1, fc00:3::3]` で SRv6 カプセル化します。
3. router2 が `fc00:2::1` で End を実行し、SL を減算して次のセグメントへ転送します。
4. router3（Vinbero XDP）が `fc00:3::3` で End.DX2V を実行します。
   - 外側の IPv6 + SRH を除去します。
   - 内側フレームの VLAN ID 100 を VLAN table で引き、対応する出力ポートへ L2 転送します。
5. host2 が VLAN 100 で ping を受信します。
6. VLAN 200 も同じ仕組みで同じポートへクロスコネクトされます。

veth pair では tx-vlan-offload が有効だと VLAN tag が `skb->vlan_tci` に退避し、XDP から見えなくなります。そのため、`setup.sh` で送信側の `txvlan` と受信側の `rxvlan` を無効にしています。

## クイックスタート

```bash
sudo ./setup.sh    # 環境構築（VLAN 100/200 + VLAN offload無効化）
sudo ./test.sh     # テスト実行（Linux native End.DX2 baseline → Vinbero End.DX2V）
sudo ./teardown.sh # クリーンアップ
```

`test.sh` は router1 と router3 で Vinbero を起動して H.Encaps.L2 を登録し、3 段階で検証します。Phase 1 で Linux native の End.DX2 を baseline として確認します。Phase 2 で router3 を End.DX2V に置き換え、VLAN 100 と 200 のクロスコネクトを検証します。最後に Phase 3 で VLAN table API を確認します。

## 手動実行

### 1. 環境構築とVinbero起動

```bash
sudo ./setup.sh

# router1 (H.Encaps.L2, port 8082)
sudo ip netns exec dx2v-router1 ../../out/bin/vinberod -c vinbero_router1.yaml &
# router3 (End.DX2V + 戻り方向H.Encaps.L2, port 8083)
sudo ip netns exec dx2v-router3 ../../out/bin/vinberod -c vinbero_router3.yaml &
```

### 2. router1 に H.Encaps.L2 を登録する（VLAN 100 / 200）

```bash
sudo ip netns exec dx2v-router1 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  hl2 create --interface dx2v-rt1h1 --vlan-id 100 --src-addr fc00:1::1 --segments fc00:2::1,fc00:3::3
sudo ip netns exec dx2v-router1 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  hl2 create --interface dx2v-rt1h1 --vlan-id 200 --src-addr fc00:1::1 --segments fc00:2::1,fc00:3::3
```

### 3. router3 に VLAN table と End.DX2V SID を登録する

```bash
# router3のLinux native End.DX2経路を削除
sudo ip netns exec dx2v-router3 ip -6 route del local fc00:3::3/128 2>/dev/null

# VLAN ID -> 出力ポートの対応をtable_id=1に登録
sudo ip netns exec dx2v-router3 ../../out/bin/vinbero -s http://127.0.0.1:8083 \
  vlan-table create --table-id 1 --vlan-id 100 --interface dx2v-rt3h2
sudo ip netns exec dx2v-router3 ../../out/bin/vinbero -s http://127.0.0.1:8083 \
  vlan-table create --table-id 1 --vlan-id 200 --interface dx2v-rt3h2

# End.DX2V SID (table_id=1 を参照)
sudo ip netns exec dx2v-router3 ../../out/bin/vinbero -s http://127.0.0.1:8083 \
  sid create --trigger-prefix fc00:3::3/128 --action END_DX2V --table-id 1

# 復路: router3 が VLAN 100 / 200 を host1 方向へ encap する
sudo ip netns exec dx2v-router3 ../../out/bin/vinbero -s http://127.0.0.1:8083 \
  hl2 create --interface dx2v-rt3h2 --vlan-id 100 \
  --src-addr fc00:3::3 --segments fc00:2::2,fc00:1::2
sudo ip netns exec dx2v-router3 ../../out/bin/vinbero -s http://127.0.0.1:8083 \
  hl2 create --interface dx2v-rt3h2 --vlan-id 200 \
  --src-addr fc00:3::3 --segments fc00:2::2,fc00:1::2
```

### 4. テスト

```bash
sudo ip netns exec dx2v-host1 ping -c 3 -I dx2v-h1rt1.100 172.16.100.2  # VLAN 100
sudo ip netns exec dx2v-host1 ping -c 3 -I dx2v-h1rt1.200 172.16.200.2  # VLAN 200

# VLAN table の確認
sudo ip netns exec dx2v-router3 ../../out/bin/vinbero -s http://127.0.0.1:8083 --json vlan-table list --table-id 1
```

### 5. 環境のクリーンアップ

```bash
sudo ./teardown.sh
```
