# BGP で拠点をつなぐ

東京の端末 `10.1.0.10` から大阪の端末 `10.2.0.10` へパケットを送るとき、東京の Vinbero は宛先ごとに手動で SID を登録しなくても、BGP で大阪側から必要な SID を学習できます。
[2 拠点の L3VPN 実験](../../../examples/interop-clab/scenarios/l3vpn-2site/README.ja.md)では、東京側に Vinbero、大阪側に FRRouting（FRR）を配置し、iBGP で VPNv4 経路を交換します。

大阪から東京へは顧客ネットワークと SID の経路情報が流れ、東京から大阪へはその経路を使ってカプセル化したパケットが流れます。

```mermaid
flowchart LR
    T["東京<br/>Vinbero"]
    O["大阪<br/>FRR"]
    O -->|"BGP で 10.2.0.0/24 と SID を広告"| T
    T -->|"10.2.0.10 宛てのパケットを IPv6 で転送"| O
```

## 大阪から経路を受け取る

東京側で BGP 経路を受け取るには、`vinberod` を `--bgp-enabled` 付きで起動します。
設定ファイル `vinbero.yml` の `bgp` セクションでは、自ノードの AS 番号、BGP Identifier の `router_id`、カプセル化送信元の `source_locator`、および `next_hop` を指定します。
あわせて、自ノードの SRv6 locator と `vpnv4` を有効にした対向ピアを記述します。
複数の顧客を分離する運用では、さらに `vinbero vrf-bgp bind` または `bgp.vrf_bindings` で VRF と Route Target（RT）を対応付けます。

大阪の FRR は顧客ネットワーク `10.2.0.0/24` を VPNv4 経路として広告し、出口で IPv4 パケットを取り出して顧客の経路表を引くための `End.DT4` SID 情報を添えます。
FRR は RFC 9252 のラベル転置（transposition）を使い、SID の機能部分を MPLS ラベル欄へ分けて送ることがあります。
その場合も、東京の `vinberod` 内の [デコーダー](../../../pkg/bgp/gobgp/decode.go) が元の 128 ビット SID `fd00:200:0:1::` を復元して取り込みます。

## 東京の転送表を確かめる

この実験では東京側に特定のテナント向け RT バインディングを設定していないため、受信した VPNv4 経路は既定の `global` VRF に入ります。
東京のルーターのコンテナ内では、次のコマンドで XDP の転送表に書き込まれたエントリを確認できます。
なお `vbctl` は実験用コンテナイメージ内に用意した `vinbero` CLI の別名です。

```bash
vbctl headend-v4 list --vrf global
```

| 確認する列 | 期待する値 | 意味 |
|---|---|---|
| TRIGGER PREFIX | `10.2.0.0/24` | このエントリでカプセル化する宛先範囲 |
| SEGMENTS | `fd00:200:0:1::` | 大阪の出口で実行する `End.DT4` の SID |

自ノードの経路を対向へ自動で配りたい場合は、`bgp.global.auto_advertise: true` を有効にし、VRF のバインディングに `redistribute` と export RT を設定します。
この設定を入れると、`vinberod` が locator から `End.DT4` SID を自動で割り当てて登録し、VRF 内の経路を VPNv4 として広告します。

## パケットが大阪に届くまで

東京側の XDP プログラムは、内側の宛先 `10.2.0.10` が `10.2.0.0/24` に一致するため、大阪の SID `fd00:200:0:1::` を外側の IPv6 宛先に設定してカプセル化します。
途中のコアルーターは通常の IPv6 ルーターとして外側の宛先を見て大阪へ転送します。
大阪の FRR は `End.DT4` で元の IPv4 パケットを取り出し、`vrf-cust` の経路表を引いて端末 `10.2.0.10` へ届けます。

`ping` の応答を返すには、反対向きとなる東京の `10.1.0.0/24` 宛ての経路と、東京側の `End.DT4` SID も必要です。
[実験のテスト](../../../examples/interop-clab/scenarios/l3vpn-2site/test.sh)は、東京側の転送表、大阪側の経路表、双方向の疎通をこの順で確認します。
BGP セッションが確立しているのに疎通しない場合は、同じ順で確認すると往路と復路のどちらに経路が足りないかを切り分けられます。

複数の顧客を VRF ごとに分離するには、BGP 経路を取り込む先の VRF と、端末からのパケットを分類する入口の VRF をそろえます。
経路取り込みの仕組みは [SRv6 over BGP](srv6_bgp.md)、入口インターフェースと VRF の対応付けは [VRF オブジェクト](vrf.md) にまとめています。
往路と復路の切り分け手順は [ping の経路診断](diagnose_walk.md) を参照してください。
