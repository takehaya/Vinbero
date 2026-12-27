# Vinbero ドキュメント構成

<!--
このファイルはドキュメントサイトの日本語版の目次です（docs/website/build.py が読みます）。
docs/OUTLINE.en.md と同じ Part、章、項目を同じ順番で持ちます。n 番目の項目と、
英語版の n 番目の項目が同じページです。まだないファイルを指す項目には、
もう一方の言語のページへ案内するページが入ります。
-->

[はじめに](docs/ja/README.md)

## Part 1: 使い方

- [Getting Started](docs/design/ja/getting_started.md) | ビルドと起動、SID と headend の登録、統計の確認
- [設定ファイル（vinbero.yml）](docs/design/ja/configuration.md) | vinberod の YAML の各セクションとフィールド
- [トラブルシューティングと統計カウンタ](docs/design/ja/troubleshooting.md) | ドロップとカーネルへのフォールバックの原因をカウンタから切り分ける

## Part 2: 設計

- [転送テーブルのメンタルモデル](docs/design/ja/forwarding_model.md) | どのテーブルをどの順に引き、テーブルが何で分かれているか
- [VRF オブジェクト](docs/design/ja/vrf.md) | VRF と、それに付く ingress 分類、kernel device、BGP policy などの facet
- [L2VPN / L3VPN のデータプレーン](docs/design/ja/fdb_vrf.md) | XDP の hot path とカーネル bridge による FDB と VRF の処理
- [Bridge Domain](docs/design/ja/bridge_domain.md) | BD ごとに分かれる MAC アドレステーブル
- [BUM 複製モード](docs/design/ja/bum_mode.md) | BUM フレームを複製する hook の選び方
- [ECMP path group と fast reroute](docs/design/ja/ecmp.md) | headend の転送先の分散と、prober による path の切り替え
- [uSID と REPLACE-C-SID](docs/design/ja/usid.md) | uN、uA、uT と REPLACE-C-SID のデータプレーンとコントロールプレーン
- [SRv6 over BGP](docs/design/ja/srv6_bgp.md) | L3VPN、EVPN、SR Policy、MUP を BGP で扱う仕組み
- [SRv6 Service Programming](docs/design/ja/service_programming.md) | サービスを SRv6 chain に組み込む End.AS、End.AD、End.AM、End.AN
- [永続化と再起動時の挙動](docs/design/ja/persistence.md) | 再起動の後に残る状態、消える状態、自動で戻る状態
- [Device の実行時 attach](docs/design/ja/device_attach.md) | daemon を止めずに interface を attach、detach する
- [API 利用シーケンス](docs/design/ja/api_sequence.md) | L2VPN、L3VPN、SR Policy などを組むときの API の呼び出し順

## Part 3: 拡張

- [XDP plugin](docs/design/ja/plugin-sdk.md) | tail call の slot にカスタム XDP プログラムを登録する
- [control plane plugin](docs/design/ja/cplane-plugin.md) | WASM module で稼働中の control plane を拡張する
- [Plugin SDK](sdk/README.ja.md) | slot の範囲、戻り値の規約、plugin aux、インストールとビルド
- [Context route API](sdk/cplane-route-api.ja.md) | WASM plugin が経路を保持し、転送と広告を宣言する API
- [Go の control plane plugin SDK](sdk/go/cplane/README.ja.md) | 型付きの event と desired set、guest 用のパッケージ

### XDP plugin のサンプル

- [パケットカウンタ](sdk/examples/plugin-counter/README.ja.md) | plugin をビルドし、CLI から tail call の slot に登録する
- [L2 headend のカウンタ](sdk/examples/plugin-counter-l2/README.ja.md) | headend_l2 の slot に登録する最小の plugin
- [送信元 prefix の ACL](sdk/examples/plugin-acl-prefix/README.ja.md) | plugin aux で渡した prefix で外側 IPv6 の送信元を判定する
- [IPv6 送信元の ACL](sdk/examples/simple-acl/README.ja.md) | userspace から入れた拒否リストで外側 IPv6 の送信元を落とす
- [End を plugin で書く](sdk/examples/plugin-end/README.ja.md) | 組み込みの End と同じ手順の endpoint plugin
- [H.Encaps を plugin で書く](sdk/examples/plugin-h-encaps/README.ja.md) | 組み込みの H.Encaps と同じ手順の headend_v4 plugin
- [Split-Horizon フィルタ](sdk/examples/plugin-custom-sh/README.ja.md) | EVPN multi-homing の送信側で ESI を比べる headend L2 plugin
- [独自の endpoint behavior](sdk/examples/plugin-custom-behavior/README.ja.md) | custom-behavior の data plane 側
- [送信元 prefix で受け付ける endpoint](sdk/examples/plugin-custom-cdplane-behavior/README.ja.md) | 許可した外側 IPv6 送信元だけを End.DT4 に渡す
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

## Part 4: Kubernetes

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
- [evpn-multihoming](examples/interop-clab/scenarios/evpn-multihoming/README.ja.md) | SRv6 EVPN の multi-homing
- [mup-2site](examples/interop-clab/scenarios/mup-2site/README.ja.md) | MUP controller、GW/PE、gNB/DN のデータ経路
- [mup-2site-multivrf](examples/interop-clab/scenarios/mup-2site-multivrf/README.ja.md) | 1 台の GW に 2 つの VRF と重複する F-TEID
- [cplane-plugin-2site](examples/interop-clab/scenarios/cplane-plugin-2site/README.ja.md) | BGP で運ぶ独自の endpoint behavior を control plane plugin で転送に変える
