# Vinbero Examples

*(English: [README.md](./README.md))*

Vinbero の SRv6 機能を実際に試せる Playground 環境です。

ここには 2 系統のサンプルがあります。

- netns example は、このディレクトリ直下の `end-*` / `headend-*` / `gtp*-*` に置かれた自己完結型のスクリプトです。各 SRv6 機能を単独の Linux network namespace 上で検証します。`test.yaml` の matrix に登録した example を CI で並列実行し、matrix 未登録の example はローカルのみで実行します。
- interop ラボは、[`interop-clab/`](interop-clab/README.ja.md) に置かれた containerlab シナリオ群です。Vinbero を FRR などの第三者実装と相互運用させて検証します。

このページでは netns example を説明します。interop ラボについては [`interop-clab/README.ja.md`](interop-clab/README.ja.md) を参照してください。

## 前提のビルド

netns example は `out/bin/vinberod` と `out/bin/vinbero` を使います。
リポジトリを clone し、[前提条件](../docs/design/ja/getting_started.md#前提条件) を満たしてから、リポジトリのルートで次のコマンドを実行します。

```bash
make build
```

ビルドしていないと `setup.sh` は通っても `test.sh` が Vinbero failed to start で落ちます。

## クイックスタート

Ubuntu で次の `end` を試すには、`iproute2`、`iputils-ping`、`curl`、`tcpdump` も必要です。

```bash
cd examples/end
sudo ./setup.sh    # 環境構築
sudo ./test.sh     # テスト実行
sudo ./teardown.sh # クリーンアップ
```

`end` と `end-dx4` のように、namespace 名の prefix と state file（`settings.state_path`）が異なる example は並列に実行できます。
`evpn-bum-scale` と `evpn-bum-scale-33` はどちらも `ebs-` で始まる namespace と同じ state file を使うため、1 つずつ実行してください。

## 新しい example を追加する

1. `examples/<name>/` ディレクトリを作成します。
2. 次のファイルを配置します。
   - `README.md`: シナリオの説明
   - `setup.sh`: `common/` の関数を使った環境構築スクリプト
   - `test.sh`: テスト実行スクリプト
   - `teardown.sh`: クリーンアップスクリプト
   - `vinbero_*.yaml`: Vinbero の設定ファイル。
     `settings.state_path` には vinberod ごとに異なるファイルを指定します。
     同じ state file を使う 2 つ目の vinberod は起動しません。
     XDP plugin を登録する場合は、state file を置くディレクトリも分けます。
     vinberod は起動時に、state file の隣の `xdp-plugins/` から plugin の記録を読み込むためです。
     制御プレーンの plugin の保存先（`settings.cplane_plugins.path`）も vinberod ごとに分け、永続化が不要なら `settings.cplane_plugins.enabled` を `false` にします。
     既定では、BGP が無効でも vinberod はこの保存先を開きます。
3. 他の example と衝突しない固有のプレフィックスを `TOPO_NS_PREFIX` に設定します。ディレクトリ名から導くか、短い固有文字列を直接指定します。
   ```bash
   EXAMPLE_NAME="$(basename "$SCRIPT_DIR")"
   export TOPO_NS_PREFIX="${TOPO_NS_PREFIX:-${EXAMPLE_NAME}-}"
   # または短い固有プレフィックス: export TOPO_NS_PREFIX="${TOPO_NS_PREFIX:-dx4-}"
   ```
4. `.github/workflows/test.yaml` の `Integration Test` ジョブにある `matrix.example` に追加します。

## 共通機能

各 example で使える共通ユーティリティは次のとおりです。

- `common/netns.sh`: namespace の作成や削除、SRv6 の有効化、sysctl の設定
- `common/veth.sh`: veth ペアの作成と IP 設定（IPv4 / IPv6 自動判定）
- `common/test_utils.sh`: ping 疎通確認、`vinberod` デーモン起動と ready チェック、root 権限チェック、カラー出力などのテストヘルパー
- `common/topologies/three_router.sh`: 設定変数でカスタマイズ可能な 3 ルータートポロジーの構築と削除

## Example一覧

### Endpoint Functions
| ディレクトリ | 機能 | 説明 |
|---|---|---|
| `end/` | End | 基本SRHエンドポイント処理 |
| `end-x/` | End.X | ネクストホップ指定のクロスコネクト |
| `end-t/` | End.T | VRF指定のFIBルックアップ |
| `end-dx4/` | End.DX4 | IPv4デカプセレーション |
| `end-dx6/` | End.DX6 | IPv6デカプセレーション |
| `end-dt4/` | End.DT4 | VRF対応IPv4テーブルルックアップ |
| `end-dt6/` | End.DT6 | VRF対応IPv6テーブルルックアップ |
| `end-dt2/` | End.DT2 | L2VPN（FDB学習 + ブリッジ転送） |
| `end-dt2-p2mp/` | End.DT2 P2MP | マルチサイトL2VPN（BUMフラッディング） |
| `end-dt2m-multihomed/` | End.DT2M | multi-homed L2VPN（DF election + split-horizon） |
| `bum-ecmp-underlay/` | H.Encaps.L2 | ECMP の underlay での BUM 複製（tc、xdp） |
| `evpn-bum-scale/` | End.DT2 / End.DT2M + EVPN | 1 つの EVPN の bridge domain に PE 9 台（tc、xdp） |
| `evpn-bum-scale-33/` | End.DT2 / End.DT2M + EVPN | 1 つの EVPN の bridge domain に PE 33 台で flood slot 32 個すべてを使用（tc、xdp） |
| `end-dx2v/` | End.DX2V | VLAN単位のL2クロスコネクト |
| `end-un/` | uN | NEXT-C-SID の shift 転送 (RFC 9800、F3216) |
| `end-ua/` | uA | NEXT-C-SID の shift + adjacency 転送 (RFC 9800、F3216) |
| `end-ut/` | uT | NEXT-C-SID の shift + VRF table 転送 (RFC 9800、F3216) |
| `end-udt4/` | uDT4 | container 最終 uSID の End.DT4 (zero-padded /128 の LPM 優先) |
| `end-un-usd/` | uN + USD | SRH なし container 終端での outer decap |
| `end-replace/` | End(REP) | REPLACE-CSID の container walk (RFC 9800、32bit C-SID) |
| `end-t-replace/` | End.T(REP) | REPLACE-CSID の walk を VRF table で解決 (main table blackhole で構造証明) |
| `end-lbs/` | End.LBS | locator block swap で C-SID 列を別 block へ載せ替え (RFC 9800 Sec.7) |

### Service Programming
| ディレクトリ | 機能 | 説明 |
|---|---|---|
| `end-as/` | End.AS | SR-unaware サービス向けの static proxy |
| `end-ad/` | End.AD | 往路パケットから外側 SRv6 ヘッダを学習する dynamic proxy |
| `end-am/` | End.AM | SRH を保ったまま宛先を最終 segment に書き換える masquerading proxy |
| `end-an/` | End.AN | NF catalog の metadata を持つ SR-aware ネイティブサービスの endpoint |

### Headend Functions
| ディレクトリ | 機能 | 説明 |
|---|---|---|
| `headend-v4/` | H.Encaps (IPv4) | IPv4パケットのSRv6カプセル化 |
| `headend-v6/` | H.Encaps (IPv6) | IPv6パケットのSRv6カプセル化 |
| `headend-l2/` | H.Encaps.L2 | L2フレームのSRv6カプセル化 |
| `headend-ecmp/` | H.Encaps + ECMP | headend ECMP path group と liveness fast reroute |

### Mobile (GTP-U)
| ディレクトリ | 機能 | 説明 |
|---|---|---|
| `gtp4-encap/` | H.M.GTP4.D + End.M.GTP4.E | GTP-U/IPv4とSRv6の相互変換 |
| `gtp6-encap/` | H.M.GTP6.D + End.M.GTP6.E | GTP-U/IPv6とSRv6の相互変換 |
| `gtp6-drop-in/` | End.M.GTP6.D.Di | GTP-U Drop-Inモード |

### Daemon の操作

| ディレクトリ | 機能 | 説明 |
|---|---|---|
| `device-attach/` | DeviceService | device の実行時 attach と detach、再起動後の再 attach、bridge member の実行時追加 |
| `cni-l3/` | CNI plugin | `vinbero` CNI plugin による 2 PE の pod の VRF 接続（ADD / CHECK / DEL、VPNv4 /32 の広告と withdraw） |
| `cni-l2/` | CNI plugin | `vinbero` CNI plugin による 2 PE の pod の EVPN bridge domain 接続（ADD / CHECK / DEL、node をまたぐ ARP / ping、bridge domain の分離、bridge の host stack hardening） |
| `graceful-restart/` | settings.graceful_restart | 2 PE の pod 間に ping を流しながらの `vinberod` の SIGTERM / SIGKILL 再起動（ping 損失 0、device の引き継ぎ、End-of-RIB 後の掃除） |

### Plugin Extension

| ディレクトリ | 機能 | 説明 |
|---|---|---|
| [`custom-cdplane-behavior/`](custom-cdplane-behavior/README.ja.md) | Cplane + Dplane | JSON 設定による送信元 prefix の許可、BGP による SID 広告と VRF へのデカプセル化、Native／WASM の動的交換 |
| [`custom-bgp-opaque/`](custom-bgp-opaque/README.ja.md) | Cplane + Dplane | 独自の MP-BGP opaque family `(AFI=1, SAFI=220)` による双方向の交渉と、argument 付き SID の XDP 検証 |

plugin による拡張は SDK で行います。ビルド確認と E2E デモを含むサンプルは [`../sdk/examples/`](../sdk/examples/) を、plugin の書き方は [Plugin SDK ドキュメント](../docs/design/ja/plugin-sdk.md) を参照してください。
