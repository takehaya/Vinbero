# End.DT2M マルチホーム Playground

*(English: [README.md](./README.md))*

RFC 9252 の split-horizon フィルタリングと静的 DF 選出を、**host1 が共有 Linux
ブリッジ経由で PE1 と PE2 にデュアルホームする** 5-namespace トポロジー上で
検証します。

- ESI: `01:00:00:00:00:00:00:00:01:00` (PE1/PE2 共に `local_attached`)
- Bridge Domain: `bd_id = 100` / VLAN 100
- host1 の MAC は MAC Pinning で `02:00:00:00:00:01` 固定
- host1 側の veth は `ethtool -K <veth> txvlan off` で VLAN タグをパケット
  データに残す (veth の VLAN offload は既知の罠)

## トポロジー

```mermaid
flowchart LR
    host1["host1<br/>172.16.100.1<br/>VLAN 100"]

    subgraph ES1["ES-1 (共有 CE / mh-h1-br)"]
      direction LR
      leg1(( )):::leg
      leg2(( )):::leg
    end

    pe1["mh-pe1<br/>fc00:1::1<br/>local_attached ES-1"]
    pe2["mh-pe2<br/>fc00:2::2<br/>local_attached ES-1"]
    p["mh-p<br/>fc00:99::1<br/>End (transit)"]
    pe3["mh-pe3<br/>fc00:3::3"]
    host2["host2<br/>172.16.100.2"]

    host1 --- leg1
    host1 --- leg2
    leg1 --- pe1
    leg2 --- pe2

    pe1 <-. SRv6 .-> p
    pe2 <-. SRv6 .-> p
    p   <-. SRv6 .-> pe3
    pe3 --- host2

    classDef leg fill:#eef,stroke:#88a,stroke-dasharray:2 2;
```

PE1 と PE2 は `mh-host1` 内の `mh-h1-br` を介して host1 と接続され、2 本の
veth レッグが生えます。split-horizon が無いと host1 からの BUM が他方の PE
経由でループバックしてきますが、RFC 9252 の split-horizon + DF 選出を入れ
ることで BUM が正しく一方向にファンアウトします。

## クイックスタート (要 sudo)

```bash
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

`setup.sh` は namespace と link を作るだけで、`vinberod` は起動しません。`test.sh` が PE1・PE2・PE3 の `vinberod` を起動するので、先に手動で起動すると port と state ファイルが衝突します。`sudo BUM_MODE=xdp ./test.sh` で、BUM を XDP で複製する `settings.l2.bum_mode: xdp`（[bum_mode.md](../../docs/design/ja/bum_mode.md)）に切り替えて同じテストを実行します。既定は `tc` です。`BUM_MODE=xdp-native` は、同じことを native XDP（`device_mode: driver`）で行います。

## テストで検証する内容

1. **Split-horizon (Phase C)**: `host1 → broadcast → PE1` が PE2 経由で
   host1 に戻ってこないこと。両 PE で `SPLIT_HORIZON_TX > 0` をアサート
   し、host1 側の pcap に自分発の ARP frame が 0 件であることを確認。
2. **DF 選出 (Phase D)**: 以下のコマンド例の `vbctl` は `test.sh` /
   `smoke_api.sh` が `vinbero -s http://127.0.0.1:<PE port>` を包んだシェル関数
   です。netns 内に `vbctl` という実バイナリはありません。`--esi` には冒頭の実
   ESI を渡します。
   - 初期状態は DF=PE1。両 PE で
     `vbctl es df-set --esi 01:00:00:00:00:00:00:00:01:00 --pe fc00:1::1` を実行して DF を一致させる。
   - リモートからの `PE3 → BUM → host1` は PE1 経由でのみ host1 に届く
     (PE2 側は `NON_DF_DROP` で落ちる)。
   - DF を PE2 に切り替え:
     `vbctl es df-set --esi 01:00:00:00:00:00:00:00:01:00 --pe fc00:2::2`
     → 以降は PE2 経由で届く。
3. **再起動 (Phase E)**: PE1 は map を pin して動かします。PE1 を kill し、
   pin した `headend_l2_map` を消してから、何も設定し直さずに起動し直します。
   ES-1 (DF は PE2) と L2 headend の回線は PE1 の state file から戻ります
   (`esi_map` は pin しないので、戻る元は state file だけです)。End.DT2M SID と
   BD peer は pin した map から戻ります（[persistence.md](../../docs/design/ja/persistence.md)）。host2 の broadcast は引き続き PE2
   経由でだけ host1 に届き、PE1 は host1 の broadcast を PE3 にだけ送ります。

## ステータス

**データプレーン** (eBPF ロジック): `pkg/bpf/split_horizon_test.go` と
`pkg/bpf/esi_map_test.go` のテストでカバー済みです。
- `TestXDPProgEndDT2MSplitHorizonRX` (`split_horizon_test.go`、Phase C: RX 側 drop)
- `TestXDPProgEndDT2MNonDFDrop` (`split_horizon_test.go`、Phase D: DF ゲート)
- `TestBdPeerReverseEsi` (`esi_map_test.go`、`bd_peer_reverse_map` への ESI 伝播)

**コントロールプレーン API** (Connect RPC): 同ディレクトリの
`smoke_api.sh` で検証。vinberod を 1 台だけ立ち上げ (データプレーントラ
フィック無し)、`es create / list / df-set / df-clear / delete` と
`bd-peer create --esi` を一通り叩きます。

**フル E2E トポロジー**: 同ディレクトリの `setup.sh` / `test.sh` で
5-namespace の shared-CE トポロジーを立ち上げます。BPF コード自体は
上記のユニットテストで検証済みですが、Linux bridge との相互作用
(veth tx-vlan offload、ARP 重複、MAC Pinning 等) の確認には E2E が有用
です。まず `smoke_api.sh` を green にしてから `setup.sh` + `test.sh`
に進むのがおすすめです。

## ファイル一覧

| ファイル | 用途 |
|---|---|
| `README.ja.md` | 本ドキュメント (英語版は `README.md`) |
| `smoke_api.sh` | API のみのスモーク (PE 1 台、データプレーン無し、10 秒以内に完走) |
| `setup.sh` | 共有 CE ブリッジを含む 5-namespace トポロジー構築 |
| `teardown.sh` | namespace / veth の撤去 |
| `test.sh` | pcap + stats アサーション付きの E2E テスト。PE1〜PE3 の起動と ES-1 登録も行う |
| `vinbero_pe1.yaml` | PE1（`mh-pe1`）の daemon 設定。ES-1 は `test.sh` が RPC で登録する |
| `vinbero_pe2.yaml` | PE2（`mh-pe2`）の daemon 設定。ES-1 は `test.sh` が RPC で登録する |
| `vinbero_pe3.yaml` | シングルホームの出口 PE（`mh-pe3`）の daemon 設定。中継の `mh-p` は Linux `End` で動く |
