# l3vpn-2site (2 拠点 SRv6 L3VPN interop、Vinbero ⇄ FRR)

*(English: [README.md](./README.md))*

Vinbero（テスト対象）と FRRouting の 2 台の PE で、基本構成の 2 拠点 SRv6 L3VPN を構築する [containerlab](https://containerlab.dev/) シナリオです。制御プレーンでは、RFC 9252 の SRv6 Service TLV を載せた VPNv4/VPNv6 経路を iBGP で交換します。§4 の SID-structure transposition も含めて検証します。データプレーンでは、2 つの顧客ホスト間の実 `ping` が L3VPN を end-to-end で通ることを確かめます。FRR はこのシナリオにおける peer です。ライブラリ全体については [interop-clab 概要](../../README.ja.md) を参照してください。

## トポロジ

```mermaid
graph LR
    CE_T["ce-tokyo<br/>10.1.0.10<br/>customer host"]
    PE_T["pe-tokyo<br/>Vinbero PE<br/>(under test)"]
    CORE["core<br/>IPv6 backbone<br/>(no BGP)"]
    PE_O["pe-osaka<br/>FRR 10.2.1 PE<br/>(interop peer)"]
    CE_O["ce-osaka<br/>10.2.0.10<br/>customer host"]

    CE_T ---|"10.1.0.0/24"| PE_T
    PE_T ===|"SRv6 underlay"| CORE
    CORE ===|"SRv6 underlay"| PE_O
    PE_O ---|"10.2.0.0/24"| CE_O
```

| ノード | 役割 |
|---|---|
| `ce-tokyo` / `ce-osaka` | 顧客ホスト（`10.1.0.10` / `10.2.0.10`） |
| `pe-tokyo` | テスト対象の Vinbero PE（`vinberod --bgp-enabled`、XDP） |
| `pe-osaka` | FRR 10.2.1 PE（interop 相手） |
| `core` | プロバイダ backbone（静的経路を持つ素の IPv6 ルータ） |

コンテナ名は `clab-l3vpn-2site-<node>` です。

## 設計

- iBGP・単一プロバイダ AS (65100): 両 PE は loopback（`2001:db8:ff::1` / `::2`）同士で iBGP（VPNv4 + VPNv6）をピアする、標準的な L3VPN モデルです。iBGP は標準でマルチホップに対応するため `ebgp-multihop` は不要です。`core` は BGP に関与せず、IPv6 underlay を静的経路だけでルーティングします。IGP を使わないため収束レースが起きません。
- アドレッシング: underlay に `2001:db8:1::/64` と `2001:db8:2::/64`、SRv6 locator に `fd00:100::/48`（Vinbero）と `fd00:200::/48`（FRR）を使います。顧客 subnet は `10.1.0.0/24` と `10.2.0.0/24` で、両 PE とも単一 VRF 構成です。
- データプレーン: 各 PE は顧客トラフィックを対向 PE の service SID 向けに H.Encaps し、戻り方向用に End.DT4 decap を持ちます。コアは外側 IPv6 ヘッダだけで転送します。Vinbero は両ポートに XDP を attach し、`eth2` で H.Encaps、`eth1` で End.DT4 decap を行います。

コンテナイメージは interop-clab ライブラリで共有しており、`../../images/` にあります。

## global VRF

このシナリオには import route target を持つ VRF binding がありません。そのため受信した VPN 経路はすべて default-allow で受け入れられ、global VRF に入ります。CE 側のポート（`eth2`）にも access circuit がないため、そのパケットも global VRF で引かれます。`test.sh` は `headend-v4 list --vrf global` を使って、その経路を global VRF で確認します。

テナントの VRF として動かすには、まず CE 側のポートを `vbctl vrf ac-add` でその VRF の access circuit にします。次に、経路の route target を import する binding を VRF に置きます。こうすると経路はその VRF にだけ入り、global VRF のパケットからは届かなくなります。

## 実行

Docker、`containerlab`、`sudo` が必要です。`examples/interop-clab/` から次のコマンドを実行します。

```bash
make all                        # build + deploy + test + destroy
```

`make build`、`deploy`、`test`、`destroy` で各ステップを個別に実行できます。`make status` と `logs` で BGP とデーモンの状態をダンプできます。`l3vpn-2site` がデフォルトシナリオですが、明示する場合は `make all SCENARIO=l3vpn-2site` を指定します。

## test.sh の検証項目

1. iBGP セッション ESTABLISHED: 両側の PE でセッションが確立することを確認します。
2. FRR → Vinbero (decode): FRR の `10.2.0.0/24` VPN 経路が Vinbero の `headend_v4` map に設置され、RFC 9252 §4 transposition でフル SID が復元されることを確認します。
3. Vinbero → FRR (encode): Vinbero が広告した `10.1.0.0/24` が FRR の VPN RIB に SID 付きで届き、`vrf-cust` に設置されることを確認します。
4. データプレーン: `ce-tokyo` ⇄ `ce-osaka` 間の `ping` が双方向で成功することを確認します。

XDP の attach、BGP の収束、FRR の `seg6` localsid、NDP の解決は非同期に進みます。そのため、ステップ 4 では `ping` の前にすべての readiness 条件を待ち合わせます。収束が遅れても誤った `FAIL` は起きません。成功時は `RESULT: 8 passed, 0 failed` を出力します。

## 注記

- FRR バージョンの固定: `quay.io/frrouting/frr:10.2.1` を使います。SRv6 L3VPN 構文はバージョン依存が大きいため、更新時は `frr.conf` の見直しを併せて行ってください。
- transposition: FRR は SID の function bits を VPN label に転置するため、wire 上の SID は bare locator `fd00:200::` になります。Vinbero のデコーダ（`pkg/bgp/gobgp/decode.go`）がこれを畳み戻してフル SID `fd00:200:0:1::` を復元します。`test.sh` のステップ 2 がこれをアサートします。
- XDP モード: containerlab の veth は native XDP に非対応のため、XDP は generic モードで attach します。
- その他のセットアップ: `core/`、`frr/`、`vinbero/` の `start.sh` と `frr/frr.conf` が、VRF 作成順、source locator 登録、loopback ソースの iBGP、`net.vrf.strict_mode` を設定します。FRR が SRv6 nexthop validation に使う静的な `fd00:100::/48` 経路は `frr.conf` 側で定義しています。詳細は各ファイルのインラインコメントを参照してください。
