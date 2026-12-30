# SRv6 End.DT2 P2MP Playground

*(English: [README.md](./README.md))*

Vinbero XDP による SRv6 End.DT2 P2MP（Point-to-Multipoint）L2VPN のデモ環境です。
BUM flood による複数リモート PE への転送と、bridge の複数ポートへの flood を検証します。

## トポロジー

```mermaid
graph LR
    host1[host1<br/>VLAN100: .1] -->|VLAN 100| PE1[PE1 / router1<br/>Vinbero XDP+TC<br/>H.Encaps.L2 + TC BUM<br/>fc00:1::1]
    PE1 -->|SRv6| P[P / router2<br/>End<br/>fc00:2::1, fc00:2::2]
    P -->|SRv6| PE2[PE2 / router3<br/>Vinbero XDP<br/>End.DT2 + br100<br/>fc00:3::3]
    P -->|SRv6| PE3[PE3 / router4<br/>Vinbero XDP<br/>End.DT2 + br100<br/>fc00:4::4]
    PE2 -->|VLAN 100| host2[host2<br/>VLAN100: .2]
    PE2 -->|VLAN 100| host3[host3<br/>VLAN100: .3]
    PE3 -->|VLAN 100| host4[host4<br/>VLAN100: .4]
```

テストシナリオは次のとおりです。

1. BUM P2MP flood: host1 が ARP broadcast を送ると、PE1 の TC が copy device を通して clone し、PE2 と PE3 の両方に SRv6 encap したコピーを送出します。
2. Bridge multi-port flood: PE2 の End.DT2 が decap した後、bridge `br100` が host2 と host3 の両方に flood します。
3. ローカル L2: host2 と host3 は同じ bridge 上にあるため直接通信できます。

PE1 のアクセスポートは、どの BUM モードでも `vinbero device attach` で実行時に attach し、最後の BUM の確認の前に detach と attach をやり直します。

## クイックスタート

```bash
sudo ./setup.sh    # 環境構築
sudo ./test.sh     # テスト実行
sudo ./teardown.sh # クリーンアップ
```

`sudo BUM_MODE=xdp ./test.sh` を実行すると、BUM を XDP で複製する `settings.l2.bum_mode: xdp` で同じテストを実行します。詳細は [bum_mode.md](../../docs/design/ja/bum_mode.md) を参照してください。既定は `tc` で、`BUM_MODE=xdp-native` は同じ動作を native XDP（`device_mode: driver`）で行います。

## 手動実行

### 1. 環境構築

```bash
sudo ./setup.sh
```

### 2. Vinbero起動（3台のPE）

```bash
# PE1
sudo ip netns exec p2m-router1 ../../out/bin/vinberod -c vinbero_pe1.yaml &
# PE2
sudo ip netns exec p2m-router3 ../../out/bin/vinberod -c vinbero_pe2.yaml &
# PE3
sudo ip netns exec p2m-router4 ../../out/bin/vinberod -c vinbero_pe3.yaml &
```

### 3. PE設定

`peer create` の peer は、それぞれ Bridge Domain の flood slot 32 個のうち 1 つを使います。1 つの Bridge Domain が flood するリモート PE は 32 台（計 33 node）までです。slot は BGP が入れる EVPN の RT3 peer と共有します。詳細は [bum_mode.md](../../docs/design/ja/bum_mode.md) を参照してください。`--bd-id` を指定した回線では `hl2 create` の `--segments` ではなく BD peer の segment list で encap します。PE1（`router1`）は、`setup.sh` が設定した Linux native の End.DX2 で復路（`fc00:1::2`）を decap します。

```bash
# PE1: H.Encaps.L2 + BdPeer（PE2とPE3の2つ）
sudo ip netns exec p2m-router1 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  hl2 create --interface p2m-rt1h1 --vlan-id 100 \
  --src-addr fc00:1::1 --segments fc00:2::1,fc00:3::3 --bd-id 100

sudo ip netns exec p2m-router1 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  peer create --bd-id 100 --src-addr fc00:1::1 --remote-src-addr fc00:3::3 --segments fc00:2::1,fc00:3::3

sudo ip netns exec p2m-router1 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  peer create --bd-id 100 --src-addr fc00:1::1 --remote-src-addr fc00:4::4 --segments fc00:2::1,fc00:4::4

# PE2: End.DT2 + H.Encaps.L2 (return、access port ごと) + BdPeer
sudo ip netns exec p2m-router3 ../../out/bin/vinbero -s http://127.0.0.1:8083 \
  sid create --trigger-prefix fc00:3::3/128 --action END_DT2 --bd-id 100 --bridge-name br100

sudo ip netns exec p2m-router3 ../../out/bin/vinbero -s http://127.0.0.1:8083 \
  hl2 create --interface p2m-rt3h2 --vlan-id 100 \
  --src-addr fc00:3::3 --segments fc00:2::2,fc00:1::2 --bd-id 100
sudo ip netns exec p2m-router3 ../../out/bin/vinbero -s http://127.0.0.1:8083 \
  hl2 create --interface p2m-rt3h3 --vlan-id 100 \
  --src-addr fc00:3::3 --segments fc00:2::2,fc00:1::2 --bd-id 100

sudo ip netns exec p2m-router3 ../../out/bin/vinbero -s http://127.0.0.1:8083 \
  peer create --bd-id 100 --src-addr fc00:3::3 --remote-src-addr fc00:1::1 --segments fc00:2::2,fc00:1::2

# PE3: End.DT2 + H.Encaps.L2 (return) + BdPeer
sudo ip netns exec p2m-router4 ../../out/bin/vinbero -s http://127.0.0.1:8084 \
  sid create --trigger-prefix fc00:4::4/128 --action END_DT2 --bd-id 100 --bridge-name br100

sudo ip netns exec p2m-router4 ../../out/bin/vinbero -s http://127.0.0.1:8084 \
  hl2 create --interface p2m-rt4h4 --vlan-id 100 \
  --src-addr fc00:4::4 --segments fc00:2::2,fc00:1::2 --bd-id 100

sudo ip netns exec p2m-router4 ../../out/bin/vinbero -s http://127.0.0.1:8084 \
  peer create --bd-id 100 --src-addr fc00:4::4 --remote-src-addr fc00:1::1 --segments fc00:2::2,fc00:1::2
```

### 4. テスト

```bash
# BUM P2MP: host1 → host2 (PE2), host3 (PE2 bridge), host4 (PE3)
sudo ip netns exec p2m-host1 ping -c 3 -I p2m-h1rt1.100 172.16.100.2
sudo ip netns exec p2m-host1 ping -c 3 -I p2m-h1rt1.100 172.16.100.3
sudo ip netns exec p2m-host1 ping -c 3 -I p2m-h1rt1.100 172.16.100.4

# Bridge multi-port: host2 ↔ host3 (same bridge)
sudo ip netns exec p2m-host2 ping -c 3 -I p2m-h2rt3.100 172.16.100.3
```

### 再起動

`test.sh` は PE1 を map の pin（専用の bpffs `/run/vinbero_p2mp_bpffs/pe1`）と専用の state ファイルで動かします。最後に PE1 の `vinberod` を kill し、pin した `headend_l2_map` を消してから起動し直します。実行時に attach した AC と HeadendL2 エントリは state ファイルから、BD peer は pin した map から戻ります。永続化の詳細は [persistence.md](../../docs/design/ja/persistence.md) を参照してください。何も設定し直さずに BUM のコピーと ping が通ります。

### 5. クリーンアップ
```bash
sudo ./teardown.sh
```
