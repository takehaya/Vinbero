# usid-l3vpn-2site (uSID 2 拠点 SRv6 L3VPN interop、Vinbero ⇄ FRR)

*(English: [README.md](./README.md))*

[`l3vpn-2site`](../l3vpn-2site/) の uSID（NEXT-C-SID F3216、RFC 9800）版で、両 PE が uSID locator を使います。FRR は `format usid-f3216` を使い、Vinbero は `vinbero.yml` の `bgp.locators` で `behavior: usid` の locator を宣言します。

制御プレーンでは、RFC 9252 の SID Structure 32/16/16/0 を載せた micro-SID VPN 経路の交換を検証します。FRR は `usid-f3216` でも function uSID を VPN label に転置するため、Vinbero がそれを畳み戻します。あわせて、Vinbero が uSID 形状を認識して経路を H.Encaps.Red で設置することも確かめます。データプレーンでは双方向の実 `ping` に加え、Vinbero → FRR 方向の wire に SRH がないことを `tcpdump` でアサートします。単一 uSID の reduced encapsulation は素の IPv4-in-IPv6 になるためです。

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

コンテナ名は `clab-usid-l3vpn-2site-<node>` です。

## 設計

- iBGP・単一プロバイダ AS (65100): 両 PE は loopback（`2001:db8:ff::1` / `::2`）同士で iBGP（VPNv4 + VPNv6）をピアする、標準的な L3VPN モデルです。iBGP は標準でマルチホップに対応するため `ebgp-multihop` は不要です。`core` は BGP に関与せず、IPv6 underlay を静的経路だけでルーティングします。IGP を使わないため収束レースが起きません。
- アドレッシング: underlay に `2001:db8:1::/64` と `2001:db8:2::/64` を使います。uSID locator は `fd00:100:1::/48`（Vinbero、node uSID 0x0001）と `fd00:200:2::/48`（FRR、node uSID 0x0002）で、いずれも F3216（block 32 / node 16 / function 16）です。顧客 subnet は `10.1.0.0/24` と `10.2.0.0/24` で、両 PE とも単一 VRF 構成です。
- データプレーン: 各 PE は顧客トラフィックを対向 PE の service SID 向けに encap し、戻り方向用に End.DT4 decap を持ちます。コアは外側 IPv6 ヘッダだけで転送します。Vinbero は両ポートに XDP を attach し、`eth2` で encap、`eth1` で End.DT4 decap を行います。

コンテナイメージは interop-clab ライブラリで共有しており、`../../images/` にあります。

## global VRF

このシナリオには import route target を持つ VRF binding がありません。そのため受信した VPN 経路は default-allow で受け入れられ、global VRF に入ります。CE 側のポート（`eth2`）にも access circuit がないため、そのパケットも global VRF で引かれます。`test.sh` は `headend-v4 list --vrf global` を使って、その経路を global VRF で確認します。

テナントの VRF として動かすには次の 2 つを設定します。

1. `vbctl vrf ac-add` で CE 側のポート（`eth2`）をその VRF の access circuit にします。
2. `vbctl vrf-bgp bind` で、経路の route target を import する binding を VRF に置きます。こうすると経路はその VRF にだけ入り、global VRF のパケットからは届かなくなります。

## 実行

Docker、`containerlab`、`sudo` が必要です。`examples/interop-clab/` から次のコマンドを実行します。

```bash
make all SCENARIO=usid-l3vpn-2site   # build + deploy + test + destroy
```

`make build`、`deploy`、`test`、`destroy` で各ステップを個別に実行できます。`make status` と `logs` で BGP とデーモンの状態をダンプできます。このシナリオでは `SCENARIO=usid-l3vpn-2site` の明示が必要です。

## test.sh の検証項目

1. iBGP セッション ESTABLISHED: 両側の PE でセッションが確立することを確認します。
2. FRR → Vinbero (decode): FRR の `10.2.0.0/24` uSID VPN 経路が Vinbero の `headend_v4` map に設置されることを確認します。転置された label からフル micro-SID `fd00:200:2:1::` が畳み戻され、SID Structure が uSID 形状であるため H.Encaps.Red で設置されます。
3. Vinbero → FRR (encode): Vinbero が広告した `10.1.0.0/24` が FRR の VPN RIB に micro-SID `fd00:100:1:1::` 付きで届き、`vrf-cust` に設置されることを確認します。さらに route refresh 中の BGP キャプチャにより、UPDATE が SID Structure Sub-Sub-TLV 32/16/16/0 を運ぶことを wire 上で検証します。FRR は structure の有無に関わらず経路を受理するため、wire キャプチャで確認する必要があります。
4. データプレーン: `ping` が双方向で成功し、FRR PE のコア側リンクの `tcpdump` で Vinbero → FRR 方向に SRH がないこと（reduced encapsulation）を確認します。

XDP の attach、BGP の収束、FRR の `seg6` localsid、NDP の解決は非同期に進みます。そのため、ステップ 4 では `ping` の前にすべての readiness 条件を待ち合わせます。収束が遅れても誤った `FAIL` は起きません。成功時は `RESULT: 13 passed, 0 failed` を出力します。

## 注記

- FRR バージョンの固定: `quay.io/frrouting/frr:10.2.1` を使います。SRv6 L3VPN 構文はバージョン依存が大きいため、更新時は `frr.conf` の見直しを併せて行ってください。
- FRR の `usid-f3216` 転置: wire 上の SID は bare な block+node `fd00:200:2::` で、function uSID は VPN label に載ります。Vinbero のデコーダがこれを `fd00:200:2:1::` に畳み戻します。したがって uSID の判定材料は SID Structure の形状（32/16/16/0）であり、転置の有無ではありません。
- uSID locator の node CSID: 非零の値が必要です。`fd00:100::/48` ではなく `fd00:100:1::/48` を使うのはこのためです。`0x0000` は container の終端記号となるため、FRR も Vinbero も uSID モードでは拒否します。
- XDP モード: containerlab の veth は native XDP に非対応のため、XDP は generic モードで attach します。
- source locator とその他の設定: `LOC1`（`behavior: usid`）は `vinbero/vinbero.yml` の `bgp.locators` で宣言します。起動時に登録されるため、FRR からの最初の経路も届いた時点で設置されます。`start.sh` から RPC で作っても経路は失われず、locator がない間に受けた経路はその RPC の中で設置されます。残りのセットアップ（VRF 作成順、loopback ソースの iBGP、FRR が SRv6 service SID の検証に使う `frr.conf` の静的経路 `fd00:100:1::/48`、`net.vrf.strict_mode`）は `core/`、`frr/`、`vinbero/` の `start.sh` と `frr/frr.conf` が担います。詳細は各ファイルのインラインコメントを参照してください。
