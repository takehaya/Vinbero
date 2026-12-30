# SRv6 End.DT4 Playground

*(English: [README.md](./README.md))*

Vinbero XDP による SRv6 End.DT4（Decapsulation with IPv4 Table lookup via VRF）のデモ環境です。

## トポロジー

```mermaid
graph LR
    host1[host1<br/>172.0.1.1] -->|IPv4| router1[router1<br/>172.0.1.2<br/>fc00:1::1<br/>H.Encaps]
    router1 -->|SRv6| router2[router2<br/>fc00:12::2<br/>End]
    router2 -->|SRv6| router3[router3 / Vinbero XDP<br/>172.0.2.2<br/>SID: fc00:3::3<br/>End.DT4<br/>VRF: vrf100 table 100]
    router3 -->|IPv4| host2[host2<br/>172.0.2.1]
```

host1 から host2 へのパケットの流れは次のとおりです。

1. host1 が `172.0.2.1` に IPv4 の ping を送信します。
2. router1 が Linux native の H.Encaps を実行し、IPv4 パケットを IPv6 + SRH でカプセル化します。
3. router2 が `fc00:2::1` で End 操作を実行し、SL を減算して次のセグメントへ転送します。
4. router3（Vinbero XDP）が `fc00:3::3` で End.DT4 を実行します。
   - 外側の IPv6 + SRH ヘッダを除去します。
   - VRF `vrf100` のルーティングテーブルで FIB ルックアップし、host2 へ転送します。
5. host2 が ping を受信します。

End.DX4 との違いは、End.DT4 が VRF 内のルーティングテーブルを参照するため、複数の顧客ネットワークを VRF で分離できる点です。

## SIDとテナントのAC

local SID を引くのは、global VRF（`vrf_id 0`）の入口から来たパケットだけです。`test.sh` の 3 番目のフェーズでこれを確かめます。host2 は host1 宛ての通信を End.DT4 の SID `fc00:3::3` へ直接カプセル化して送ります。テストは router3 の End.DT4 の slot カウンター（`vinbero stats slot show --type endpoint`）を読みます。このため `vinbero_router3.yaml` では `enable_stats` を有効にしています。

- router3 の host2 側の口に AC が無い間は、その口は global VRF に属するので、End.DT4 が host2 のパケットをデカプセル化します。
- `vinbero vrf ac-add --vrf vrf100 --interface dt4-rt3h2` の後は、その口がテナントの AC になります。SID は引かれず End.DT4 は動きません。パケットは通常のテナントのパケットと同じく headend のルックアップへ進み、kernel へ渡されて `XDP_PASS` のカウンターが増えます。
- 同じパケットに AC も設定済みの circuit も無い VLAN 5 の tag を付けると、その口の untagged 側がテナントの AC のため、L3 や SID の処理の前に drop されます。
- host1 から host2 への通信は変わらず届きます。router3 の uplink には AC が無いため、そのパケットは global VRF のまま SID に届きます。

## kernelのVRF table

XDP がテナントの口から kernel へ渡したパケットは、kernel の VRF table で引かれます。`setup.sh` は `vrf100` を `ip link add` で作るため、その table には最後に当たる経路が無く、一致しなければ main table へ進みます。`test.sh` の 4 番目のフェーズで、Vinbero が VRF を管理したときの違いを確かめます。

- host2 は host1 宛ての通信を router1 の End.DX4 の SID `fc00:1::1` へカプセル化して送ります。これは別の PE の SID で、router3 では main table にしか経路がありません。Vinbero が `vrf100` を管理する前は、パケットは main table へ進んで host1 に届きます。
- `vinbero vrf create --name vrf100 --table-id 100` で device を adopt すると、table 100 に IPv4 と IPv6 の `unreachable default` が入り、同じパケットは VRF table で止まります。
- host2 から host1 への通信を運んでいた table 100 の kernel の seg6 route も外側のヘッダを main table で引く必要があるため、Vinbero が代わりにカプセル化します。パケットは入口の VRF の headend エントリで引かれるため、`vinbero hv4 create --vrf vrf100` でエントリを `vrf100` に作ると、XDP が外側のヘッダを main table で引きます。
- host1 から host2 への通信（`vrf100` への End.DT4）は変わらず届きます。
- router3 はカプセル化の外側の next hop（静的経路で届く router2）を managed の neighbour として保ちます。テストはその neighbour のエントリを消し、host2 の ping だけを送ります。他の通信が無くても ping は再び届きます。続いて経路を router2 の別のアドレス（まだエントリが無いもの）に移し、ping が再び届くことを確かめます。

5 番目のフェーズでは、`internal.bpf.fib_lookup_tbid: "off"` を付けて `vinberod` を再起動します。`bpf_fib_lookup` が `BPF_FIB_LOOKUP_TBID` を持たない kernel と同じ動きになり、カプセル化がすべて入口の device で経路を引くため、VRF の table は開いたままになります。

- `pin_maps` は無効なので、`state.json` から戻るのは `vrf100` の VRF オブジェクトとその AC だけです。再起動時に table 100 の `unreachable default` は外れます。永続化の仕組みは [persistence.md](../../docs/design/ja/persistence.md) を参照してください。
- BPF map は空で立ち上がるため、`test.sh` は End.DT4 の SID と `vrf100` の `hv4` エントリを API から登録し直します。
- host2 から host1 へのカプセル化は開いた table を通って main table で外側の経路を引いて届き、host1 から host2 への End.DT4 も動き、host2 から別の PE の SID へのパケットも再び main table へ抜けて届きます。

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

# router3のLinux native End.DT4ルートを削除
sudo ip netns exec dt4-router3 ip -6 route del local fc00:3::3/128 2>/dev/null

# Vinbero起動
sudo ip netns exec dt4-router3 ../../out/bin/vinberod -c vinbero_router3.yaml
```

### 2. SidFunction (End.DT4) エントリ登録

```bash
sudo ip netns exec dt4-router3 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  sid create --trigger-prefix fc00:3::3/128 --action END_DT4 --vrf-name vrf100
```

### 3. テスト

```bash
sudo ip netns exec dt4-host1 ping -c 3 172.0.2.1
```

#### パケットキャプチャ

```bash
# router2-router3間でSRv6パケットを確認
sudo ip netns exec dt4-router3 tcpdump -i dt4-rt3rt2 -n ip6

# router3-host2間でデカプセル化後のIPv4パケットを確認
sudo ip netns exec dt4-router3 tcpdump -i dt4-rt3h2 -n ip
```

### 4. クリーンアップ
```bash
sudo ./teardown.sh
```
