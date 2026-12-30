# SRv6 GTP-U/IPv4 (H.M.GTP4.D + End.M.GTP4.E)

*(English: [README.md](./README.md))*

RFC 9433 に基づく GTP-U/IPv4 と SRv6 の双方向変換のデモ環境です。

## トポロジー

```mermaid
graph LR
    gNB[gNB/host1<br/>172.0.1.1<br/>GTP-U/IPv4] -->|GTP-U| router1[router1 / Vinbero XDP<br/>fc00:1::1<br/>H.M.GTP4.D → SRv6<br/>End.M.GTP4.E ← SRv6]
    router1 -->|SRv6| router2[router2<br/>IPv6 transit]
    router2 -->|SRv6| router3[router3 / Vinbero XDP<br/>fc00:3::/56<br/>End.M.GTP4.E → GTP-U<br/>H.M.GTP4.D ← GTP-U]
    router3 -->|GTP-U| UPF[UPF/host2<br/>172.0.2.1<br/>GTP-U/IPv4]
```

gNB から UPF へのパケットの流れは次のとおりです。

1. gNB が TEID と QFI を付けた GTP-U/IPv4 パケットを送信します。
2. `router1` (`H.M.GTP4.D`) が GTP-U を剥離して SRv6 でカプセル化し、`Args.Mob.Session` (IPv4Dst, QFI, TEID) を `End.M.GTP4.E` SID へ single segment でエンコードします。
3. `router2` は素の IPv6 として中継します。single segment のため localsid や End hop は不要です。
4. `router3` (`End.M.GTP4.E`) が SRv6 を剥離し、SID から TEID と QFI をデコードして GTP-U/IPv4 で再カプセル化します。
5. UPF が GTP-U/IPv4 パケットを受信します。

## クイックスタート

```bash
pip3 install scapy  # GTP-Uパケット生成に必要
sudo ./setup.sh     # 環境構築
sudo ./test.sh      # テスト実行 (scapyでGTP-Uパケットを送信)
sudo ./teardown.sh  # クリーンアップ
```

### GTP-U パケットの手動送信

```bash
# QFI=9 (5G) のGTP-Uパケットを送信
sudo ip netns exec gtp4-host1 python3 send_gtpu.py --teid 0x12345678 --qfi 9

# QFI=0 (4G/LTE, 拡張ヘッダなし) のGTP-Uパケットを送信
sudo ip netns exec gtp4-host1 python3 send_gtpu.py --teid 0xCAFEBABE --qfi 0

# router2でSRv6パケットをキャプチャ
sudo ip netns exec gtp4-router2 tcpdump -i gtp4-rt2rt1 -n ip6
```

## 手動実行

### 1. 環境構築とVinbero起動

```bash
sudo ./setup.sh

# router1でVinbero起動
sudo ip netns exec gtp4-router1 ../../out/bin/vinberod -c vinbero_router1.yaml &

# router3でVinbero起動
sudo ip netns exec gtp4-router3 ../../out/bin/vinberod -c vinbero_router3.yaml &
```

### 2. エントリ登録

`router2` は素の IPv6 transit として動作するため、headend は single segment で `End.M.GTP4.E` SID へ直接カプセル化します。`End.M.GTP4.E` は `args-offset` 7 を用いるため、`Args.Mob.Session` が SID の byte 7 から 15 に入ります。したがって `/128` ではマッチせず、`/56` locator として登録します。

```bash
# Forward: gNB -> SRv6 (router1: H.M.GTP4.D)
sudo ip netns exec gtp4-router1 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  hv4 create --trigger-prefix 172.0.2.0/24 --src-addr fc00:1::1 \
  --segments fc00:3::3 --mode H_M_GTP4_D --args-offset 7

# Forward: SRv6 -> UPF (router3: End.M.GTP4.E)
sudo ip netns exec gtp4-router3 ../../out/bin/vinbero -s http://127.0.0.1:8083 \
  sid create --trigger-prefix fc00:3::/56 --action END_M_GTP4_E \
  --gtp-v4-src-addr 172.0.2.2 --args-offset 7

# Return: UPF -> SRv6 (router3: H.M.GTP4.D)
sudo ip netns exec gtp4-router3 ../../out/bin/vinbero -s http://127.0.0.1:8083 \
  hv4 create --trigger-prefix 172.0.1.0/24 --src-addr fc00:3::3 \
  --segments fc00:1::1 --mode H_M_GTP4_D --args-offset 7

# Return: SRv6 -> gNB (router1: End.M.GTP4.E)
sudo ip netns exec gtp4-router1 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  sid create --trigger-prefix fc00:1::/56 --action END_M_GTP4_E \
  --gtp-v4-src-addr 172.0.1.2 --args-offset 7
```

### 3. Args.Mob.Session

SID 内のオフセット 7 から `Args.Mob.Session` がエンコードされます。

```
SID (128 bit): [LOC:FUNCT (56 bit)][IPv4DstAddr (32 bit)][QFI(6)|R(1)|U(1)][TEID (32 bit)]
                byte 0-6              byte 7-10             byte 11            byte 12-15
```

各エントリの `--args-offset` でオフセットを指定します。
