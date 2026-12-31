# Vinbero ドキュメント構成

<!--
このファイルはドキュメントサイトの日本語版の目次です（docs/website/build.py が読みます）。
docs/OUTLINE.en.md と同じ Part、章、項目を同じ順番で持ちます。n 番目の項目と、
英語版の n 番目の項目が同じページです。まだないファイルを指す項目には、
もう一方の言語のページへ案内するページが入ります。
-->

[はじめに](docs/ja/README.md)

## Part 1: 入門と使い方

- [Vinbero の全体像](docs/design/ja/overview.md) | 経路を決める vinberod とパケットを転送する eBPF の役割
- [対応機能と RFC 一覧](docs/design/ja/feature_matrix.md) | SRv6、C-SID、MUP、BGP、plugin、CNI の対応状況と参照 RFC
- [パケットの流れを追う](docs/design/ja/packet_walk.md) | 入口と中継点と出口で IPv6 ヘッダーと SRH を比較する
- [BGP で拠点をつなぐ](docs/design/ja/route_walk.md) | 東京と大阪の L3VPN で、経路の受信から転送までを追う
- [クイックスタート](docs/design/ja/getting_started.md) | ビルドと起動、SID と headend の登録、統計の確認
- [設定ファイル（vinbero.yml）](docs/design/ja/configuration.md) | vinberod の YAML の各セクションとフィールド
- [CLI リファレンス（vinbero / vinberod）](docs/design/ja/cli.md) | 全 20 コマンド群のサブコマンド、フラグ、JSON 出力と終了コード
- [ping の経路診断](docs/design/ja/diagnose_walk.md) | 東京と大阪の経路を往路と復路に分けて調べる
- [トラブルシューティングと統計カウンタ](docs/design/ja/troubleshooting.md) | ドロップとカーネルへのフォールバックの原因をカウンタから切り分ける
- [Prometheus メトリクスと可観測性](docs/design/ja/observability.md) | /metrics の全 39 メトリクス、PromQL アラート、構造化ログと bpf-ninja 追跡
- [用語集](docs/design/ja/glossary.md) | 略語や処理名から解説と設計資料を探す

### ブラウザで転送実験

- [VRF と最長一致](docs/design/ja/lab_vrf.md) | 宛先を固定し、入口の VRF だけを変えて SID を比較する
- [L2VPN の MAC 学習](docs/design/ja/lab_mac.md) | 3 拠点の FDB と複製先をフレームごとに確認する
- [ECMP の経路選択](docs/design/ja/lab_ecmp.md) | 経路の重み、稼働状態、送信元ポートから選択結果を求める
- [SRH と経路 MTU](docs/design/ja/lab_mtu.md) | SID の数とパケット長を変えて、通常形式と短縮形式を比べる
- [uSID の書き換え](docs/design/ja/lab_usid.md) | 16 ビットずつ進む IPv6 宛先と出口の /128 を追う
- [GTP-U と Args.Mob.Session](docs/design/ja/lab_gtp.md) | IPv4 / IPv6 GTP-U の TEID と QFI を SRv6 SID へ埋め込む位置とビット配置を確かめる

## Part 2: 設計

### 転送テーブルと VRF

- [転送テーブルのメンタルモデル](docs/design/ja/forwarding_model.md) | どのテーブルをどの順に引き、テーブルが何で分かれているか
- [VRF オブジェクト](docs/design/ja/vrf.md) | VRF と、それに付く ingress 分類、kernel device、BGP policy などの facet

### L2VPN と L3VPN

- [L2VPN / L3VPN のデータプレーン](docs/design/ja/fdb_vrf.md) | XDP の hot path とカーネル bridge による FDB と VRF の処理
- [Bridge Domain](docs/design/ja/bridge_domain.md) | BD ごとに分かれる MAC アドレステーブル
- [BUM 複製モード](docs/design/ja/bum_mode.md) | BUM フレームを複製する hook の選び方

### 経路制御と SRv6

- [ECMP path group と fast reroute](docs/design/ja/ecmp.md) | headend の転送先の分散と、prober による path の切り替え
- [uSID と REPLACE-C-SID](docs/design/ja/usid.md) | uN、uA、uT と REPLACE-C-SID のデータプレーンとコントロールプレーン
- [SRv6 over BGP](docs/design/ja/srv6_bgp.md) | L3VPN、EVPN、SR Policy、MUP を BGP で扱う仕組み
- [BGP ピア運用・認証・BFD・ルートポリシー](docs/design/ja/bgp_operations.md) | peer-group、unnumbered / dynamic neighbor、TCP-MD5 / TCP-AO、BFD、宣言的ルートポリシー
- [SRv6 Service Programming](docs/design/ja/service_programming.md) | サービスを SRv6 chain に組み込む End.AS、End.AD、End.AM、End.AN
- [モバイルユーザープレーン（GTP-U と BGP MUP）](docs/design/ja/mobile_user_plane.md) | RFC 9433 の GTP-U 変換、Args.Mob.Session、BGP MUP（SAFI 85）と VRF ごとの F-TEID 分離

### 運用と API

- [永続化と再起動時の挙動](docs/design/ja/persistence.md) | 再起動の後に残る状態、消える状態、自動で戻る状態
- [Device の実行時 attach](docs/design/ja/device_attach.md) | daemon を止めずに interface を attach、detach する
- [API 利用シーケンス](docs/design/ja/api_sequence.md) | L2VPN、L3VPN、SR Policy などを組むときの API の呼び出し順
- [Connect RPC / Protobuf リファレンス](docs/design/ja/rpc_reference.md) | 全 21 サービス、RPC メソッド、プロトコル規約と enum 一覧

## Part 3: 拡張

- [plugin の選び方](docs/design/ja/plugin_walk.md) | 経路広告とパケットごとの判定をどこに実装するか
- [登録と差し替えを試す](docs/design/ja/plugin_start.md) | ブラウザで SID と slot を結び、2 種類のカウンタを比べる
- [C で XDP plugin を作る](docs/design/ja/plugin_xdp_lab.md) | パケットごとの加算量を変更し、専用 VM で測定する
- [Go と WASM で経路を記録する](docs/design/ja/plugin_wasm_lab.md) | ルーターを止めずに plugin を差し替え、EVPN のログと転送表を比べる
- [XDP と制御プレーンを組み合わせる](docs/design/ja/plugin_pair.md) | 経路を広告したまま外側 IPv6 の受信条件を変える
- [plugin の登録を診断する](docs/design/ja/plugin_debug.md) | ELF、SID、WASM と再起動後の状態を確認する
- [plugin の稼働状態を読む](docs/design/ja/plugin_status.md) | 停止と復元失敗を見分け、手元の stats の JSON を確認する
- [目的別のサンプル集](docs/design/ja/plugin_examples.md) | C と Go の 22 例からビルドと検査のコマンドを探す
- [XDP plugin](docs/design/ja/plugin-sdk.md) | tail call の slot にカスタム XDP プログラムを登録する
- [control plane plugin](docs/design/ja/cplane-plugin.md) | WASM module で稼働中の control plane を拡張する
- [Plugin SDK](sdk/README.ja.md) | slot の範囲、戻り値の規約、plugin aux、インストールとビルド
- [Context route API](sdk/cplane-route-api.ja.md) | WASM plugin が経路を保持し、転送と広告を宣言する API
- [Go の control plane plugin SDK](sdk/go/cplane/README.ja.md) | 型付きの event と desired set、guest 用のパッケージ
- [control plane plugin のテストハーネス](sdk/go/cplaneharness/README.ja.md) | daemon や root 権限なしで WASM / native plugin を検証する cplaneharness
- [Go の plugin aux クライアント](sdk/go/plugin/README.ja.md) | BTF 構造体レイアウトに対応する型付き PluginAux クライアント

### XDP plugin のサンプル

- [パケットカウンタ](sdk/examples/plugin-counter/README.ja.md) | plugin をビルドし、CLI から tail call の slot に登録する
- [L2 headend のカウンタ](sdk/examples/plugin-counter-l2/README.ja.md) | headend_l2 の slot に登録する最小の plugin
- [送信元 prefix の ACL](sdk/examples/plugin-acl-prefix/README.ja.md) | plugin aux で渡した prefix で外側 IPv6 の送信元を判定する
- [IPv6 送信元の ACL](sdk/examples/simple-acl/README.ja.md) | userspace から入れた拒否リストで外側 IPv6 の送信元を落とす
- [End を plugin で書く](sdk/examples/plugin-end/README.ja.md) | 組み込みの End と同じ手順の endpoint plugin
- [H.Encaps を plugin で書く](sdk/examples/plugin-h-encaps/README.ja.md) | 組み込みの H.Encaps と同じ手順の headend_v4 plugin
- [L4 負荷分散の XDP 処理](sdk/examples/plugin-l4lb/README.ja.md) | 転送先の MAC アドレスを選んでフレームを送り出す
- [Split-Horizon フィルタ](sdk/examples/plugin-custom-sh/README.ja.md) | EVPN multi-homing の送信側で ESI を比べる headend L2 plugin
- [独自の endpoint behavior](sdk/examples/plugin-custom-behavior/README.ja.md) | custom-behavior の data plane 側
- [送信元 prefix で受け付ける endpoint](sdk/examples/plugin-custom-cdplane-behavior/README.ja.md) | 許可した外側 IPv6 送信元だけを End.DT4 に渡す
- [SID 引数のセッション検証](sdk/examples/plugin-opaque-session/README.ja.md) | 32 ビット SID 引数を negotiated session の aux で検証し End.DT4 へ渡す
- [負の例: 読み取り専用 map への書き込み](sdk/examples/plugin-counter-evil/README.ja.md) | SDK が契約違反として拒否する plugin
- [負の例: 共有 map の中身の宣言](sdk/examples/plugin-slot-evil/README.ja.md) | validator が拒否する ELF

### control plane plugin のサンプル

- [BGP observer](sdk/examples/cplane-bgp-observer/README.ja.md) | 受信した経路を GoBGP の型で読み、ログに出す読み取り専用の plugin
- [BGP-LS から求める最短経路](sdk/examples/cplane-srpce/README.ja.md) | topology と起点からの最短経路を log に出す
- [独自の endpoint behavior（control plane）](sdk/examples/cplane-custom-behavior/README.ja.md) | operator 独自の SRv6 endpoint behavior を control plane から動かす
- [Color steering](sdk/examples/cplane-color-steer/README.ja.md) | locator 経路から SR Policy の candidate を宣言する
- [JSON で設定する Cplane と Dplane の behavior](sdk/examples/cplane-custom-cdplane-behavior/README.ja.md) | service SID の広告と、外側 IPv6 送信元のフィルタ
- [IMET で条件付ける EVPN static MAC](sdk/examples/cplane-evpn-imet/README.ja.md) | RT3 IMET がある間だけ RT2 の static MAC を許可する
- [MUP の経路合成](sdk/examples/cplane-route-composition/README.ja.md) | native と WASM で共有する mupcontroller
- [service chain の切り替え](sdk/examples/cplane-service-chain/README.ja.md) | 1 つの IPv4 prefix の 2 本の path を監視する
- [Anycast](sdk/examples/cplane-anycast/README.ja.md) | link が up の間、または kernel に経路がある間だけサービスのアドレスを広告する
- [L4 負荷分散の制御](sdk/examples/cplane-l4lb/README.ja.md) | BGP で受信した経路から転送先を選ぶ表を作る
- [独自の BGP opaque セッション制御](sdk/examples/cplane-opaque-session/README.ja.md) | 独自 MP-BGP opaque family でバージョン交渉し parameterized SID を宣言する

## Part 4: Kubernetes

- [Pod の接続とモード選択](docs/design/ja/cni_walk.md) | Pod の追加ネットワークで L3 と L2 を使い分ける
- [CNI plugin](docs/design/ja/cni.md) | Multus の secondary network として pod を Vinbero のテナントに接続する
- [CNI plugin の L2 mode](examples/cni-l2/README.ja.md) | 2 台の PE で pod を EVPN の bridge domain に接続する
- [CNI plugin の L3 mode](examples/cni-l3/README.ja.md) | 2 台の PE で pod を VRF に接続し、/32 を VPNv4 で広告する

## Part 5: 実例

- [実例の使い方](examples/README.ja.md) | network namespace の実例の前提、実行方法、追加の手順

### SRv6 endpoint

- [End](examples/end/README.ja.md) | SRH の基本的な endpoint 処理
- [End.X](examples/end-x/README.ja.md) | 指定した next hop への cross-connect
- [End.T](examples/end-t/README.ja.md) | 指定した VRF のテーブルで FIB を引く
- [End.DX4](examples/end-dx4/README.ja.md) | IPv4 の decapsulation
- [End.DX6](examples/end-dx6/README.ja.md) | IPv6 の decapsulation
- [End.DT4](examples/end-dt4/README.ja.md) | VRF の IPv4 テーブルを引く
- [End.DT6](examples/end-dt6/README.ja.md) | VRF の IPv6 テーブルを引く

### L2VPN と BUM

- [End.DT2](examples/end-dt2/README.ja.md) | FDB の学習と bridge 転送による L2VPN
- [End.DT2 P2MP](examples/end-dt2-p2mp/README.ja.md) | BUM を flood する複数拠点の L2VPN
- [End.DT2M のマルチホーム](examples/end-dt2m-multihomed/README.ja.md) | DF election と split horizon
- [End.DX2V](examples/end-dx2v/README.ja.md) | VLAN ごとの L2 cross-connect
- [ECMP の underlay での BUM](examples/bum-ecmp-underlay/README.ja.md) | ECMP の underlay を通る BUM の複製
- [PE 9 台の EVPN BUM](examples/evpn-bum-scale/README.ja.md) | 1 つの EVPN bridge domain に PE 9 台
- [PE 33 台の EVPN BUM](examples/evpn-bum-scale-33/README.ja.md) | 1 つの EVPN bridge domain に PE 33 台

### uSID と C-SID

- [uN](examples/end-un/README.ja.md) | NEXT-C-SID の shift による転送
- [uA](examples/end-ua/README.ja.md) | NEXT-C-SID の shift と adjacency への転送
- [uT](examples/end-ut/README.ja.md) | NEXT-C-SID の shift と VRF テーブルによる転送
- [uDT4](examples/end-udt4/README.ja.md) | container の最後の uSID としての End.DT4
- [uN と USD](examples/end-un-usd/README.ja.md) | SRH のない container の最後での decapsulation
- [REPLACE-C-SID の End](examples/end-replace/README.ja.md) | REPLACE-C-SID の container を順にたどる
- [REPLACE-C-SID の End.T](examples/end-t-replace/README.ja.md) | VRF テーブルを使う REPLACE-C-SID の End.T
- [End.LBS](examples/end-lbs/README.ja.md) | C-SID の並びを別の locator block に移す

### Service programming

- [End.AS](examples/end-as/README.ja.md) | static proxy
- [End.AD](examples/end-ad/README.ja.md) | dynamic proxy
- [End.AM](examples/end-am/README.ja.md) | masquerading proxy
- [End.AN](examples/end-an/README.ja.md) | SR-aware のネイティブなサービス

### Headend

- [H.Encaps（IPv4）](examples/headend-v4/README.ja.md) | IPv4 パケットの SRv6 encapsulation
- [H.Encaps（IPv6）](examples/headend-v6/README.ja.md) | IPv6 パケットの SRv6 encapsulation
- [H.Encaps.L2](examples/headend-l2/README.ja.md) | L2 フレームの SRv6 encapsulation
- [Headend の ECMP](examples/headend-ecmp/README.ja.md) | ECMP path group と liveness による fast reroute

### モバイル（GTP-U）

- [GTP-U/IPv4 と SRv6](examples/gtp4-encap/README.ja.md) | H.M.GTP4.D と End.M.GTP4.E
- [GTP-U/IPv6 と SRv6](examples/gtp6-encap/README.ja.md) | H.M.GTP6.D と End.M.GTP6.E
- [GTP-U の Drop-In mode](examples/gtp6-drop-in/README.ja.md) | End.M.GTP6.D.Di

### デーモンの運用

- [Device の実行時 attach](examples/device-attach/README.ja.md) | attach と detach、再起動後の再 attach、bridge member の追加
- [Graceful restart](examples/graceful-restart/README.ja.md) | 通信中に vinberod を再起動し、失われるものを数える

### plugin による拡張

- [独自の Cplane と Dplane の behavior](examples/custom-cdplane-behavior/README.ja.md) | BGP で広告したサービスの endpoint で外側 IPv6 送信元を判定する
- [独自の BGP opaque family と parameterized SID](examples/custom-bgp-opaque/README.ja.md) | 2 台の PE が独自の MP-BGP family を交換する

### 相互接続ラボ（containerlab）

- [相互接続ラボの使い方](examples/interop-clab/README.ja.md) | ほかの実装と Vinbero をつなぐラボの構成と実行方法
- [l3vpn-2site](examples/interop-clab/scenarios/l3vpn-2site/README.ja.md) | 2 拠点の SRv6 L3VPN（Vinbero ⇄ FRR）
- [l3vpn-2site-auto](examples/interop-clab/scenarios/l3vpn-2site-auto/README.ja.md) | auto-advertise による SRv6 L3VPN（Vinbero ⇄ FRR）
- [l3vpn-2site-gr](examples/interop-clab/scenarios/l3vpn-2site-gr/README.ja.md) | graceful restart（Vinbero ⇄ FRR）
- [usid-l3vpn-2site](examples/interop-clab/scenarios/usid-l3vpn-2site/README.ja.md) | uSID による 2 拠点の SRv6 L3VPN（Vinbero ⇄ FRR）
- [usid-te-3node](examples/interop-clab/scenarios/usid-te-3node/README.ja.md) | Linux の uN を経由する SR Policy（Vinbero → FRR → FRR）
- [ecmp-2site](examples/interop-clab/scenarios/ecmp-2site/README.ja.md) | ECMP path group と prober による fast reroute（Vinbero ⇄ FRR ×2）
- [sr-policy-2site](examples/interop-clab/scenarios/sr-policy-2site/README.ja.md) | color による SR Policy の steering（Vinbero ⇄ FRR）
- [sr-policy-bgp-2site](examples/interop-clab/scenarios/sr-policy-bgp-2site/README.ja.md) | edge 同士の SR Policy の交換と TE（Vinbero ⇄ Vinbero）
- [evpn-2site](examples/interop-clab/scenarios/evpn-2site/README.ja.md) | BGP EVPN による SRv6 L2VPN（Vinbero ⇄ Vinbero）
- [evpn-rt5-irb-2site](examples/interop-clab/scenarios/evpn-rt5-irb-2site/README.ja.md) | EVPN RT5 と IRB による subnet 間のルーティング（Vinbero ⇄ Vinbero）
- [evpn-irb-usid-ha](examples/interop-clab/scenarios/evpn-irb-usid-ha/README.ja.md) | FRR RR を介した EVPN IRB・uSID・無停止再起動（Vinbero ⇄ FRR）
- [evpn-multihoming](examples/interop-clab/scenarios/evpn-multihoming/README.ja.md) | SRv6 EVPN の multi-homing
- [mup-2site](examples/interop-clab/scenarios/mup-2site/README.ja.md) | MUP controller、GW/PE、gNB/DN のデータ経路
- [mup-2site-multivrf](examples/interop-clab/scenarios/mup-2site-multivrf/README.ja.md) | 1 台の GW に 2 つの VRF と重複する F-TEID
- [cplane-plugin-2site](examples/interop-clab/scenarios/cplane-plugin-2site/README.ja.md) | BGP で運ぶ独自の endpoint behavior を control plane plugin で転送に変える
