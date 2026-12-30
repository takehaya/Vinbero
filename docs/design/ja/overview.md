# Vinbero の全体像

Vinbero は、Linux 上で動く高速な SRv6（Segment Routing over IPv6）ルーター兼 VPN スタックです。
eBPF の XDP と TC で構成するデータプレーンと、プロセス内に GoBGP v4 を組み込んだ制御プレーンデーモン `vinberod` を1つの仕組みに統合しています。

Linux 標準の `seg6` や `seg6local` と外部 BGP デーモンを組み合わせる構成と比べ、Vinbero には次の特徴があります。

- XDP と TC の高速パスで L3VPN に加え EVPN ベースの SRv6 L2VPN（BUM 複製やマルチホームを含む）まで処理します。
- サイドカーを使わず `vinberod` のプロセス内で GoBGP v4 を動かし、VPNv4、VPNv6、EVPN、SR Policy、MUP の経路制御と自動広告を統合します。
- すべての制御操作を Connect RPC と gRPC の API、および `vinbero` CLI から実行でき、Prometheus 形式のメトリクスを `/metrics` で公開します。
- 稼働中の `vinberod` を再起動せずに、C で書く XDP プラグインと Go などで書く WebAssembly（WASM）の制御プレーンプラグインを追加できます。
- Kubernetes 向けには Multus の追加ネットワークとして使える CNI プラグイン `vinbero-cni` を備えています。

SRv6 では、経路上のルーターで実行する処理を IPv6 アドレスで指定し、このアドレスを SID（Segment ID）と呼びます。
たとえば大阪のルーターに、元の IPv4 パケットを取り出して顧客 A の経路表を引く処理を SID として登録しておきます。
すると東京のルーターは、その SID を外側の IPv6 宛先に指定して転送できます。

## 制御プレーンとデータプレーンの役割を分ける

Vinbero は、経路を決める制御プレーンと、パケットが届くたびに転送するデータプレーンの2層で構成します。

<div class="planes">
<div><b>制御プレーン</b><span>CLI / BGP</span><span>vinberod</span></div>
<div><b>転送情報</b><span>eBPF map</span><span>Linux 経路表</span></div>
<div><b>データプレーン</b><span>XDP / TC</span><span>Linux カーネル</span></div>
</div>

設定の入力経路には、`vinbero` CLI や Connect RPC による直接操作と、組み込み GoBGP による対向ルーターとの経路交換があります。
どちらの経路でも、`vinberod` は宛先プレフィックスと SID の対応を eBPF map に書き込みます。
BGP で受信した IPv6 ユニキャスト経路は Linux のカーネル経路表（FIB）にも反映します。

パケットが届くと、NIC 受信処理の早い段階で XDP の eBPF プログラムが動き、eBPF map を参照してカプセル化、SRH の更新、デカプセル化を行います。
次ホップの解決には XDP から `bpf_fib_lookup` で Linux の経路表を引き、そのまま `XDP_REDIRECT` で出力インターフェースへ送ります。
パケットごとに `vinberod` へ問い合わせる必要はありません。

XDP 単体で完結しない処理は TC と Linux カーネルスタックへ引き継ぎます。
TC の eBPF プログラム（TCX ingress）は、L2VPN の BUM フレーム複製や、VRF デカプセル化後および adjacency 転送時の隣接解決待ち（`bpf_redirect_neigh`）を担います。
bridge や VLAN デバイスなど、native XDP の redirect を受けられない仮想デバイスへの送信も TC が担当します。
自ノード宛ての制御通信や、どの転送エントリにも一致しないパケットは `XDP_PASS` で通常の Linux ネットワークスタックへ渡します。

## 入口と出口で検索する

パケットが入口（headend）から中継点、出口（endpoint）を通過するとき、各ルーターは役割に応じて別の表を検索します。

| 場所 | 検索に使う情報 | 決まること |
|---|---|---|
| 入口（headend） | 入力ポートと VLAN に対応する VRF と宛先アドレス | 付与する外側送信元、SID 列、SR Policy |
| 中継の IPv6 ルーター | 外側の IPv6 宛先アドレス（および End などの local SID） | 次の SID への更新と次ホップ |
| 出口（endpoint） | 自ノードに登録した local SID（`sid_function_map`） | デカプセル化と引き渡し先の VRF または Bridge Domain |

Vinbero では顧客やテナントの分離単位を VRF オブジェクトとして一元管理します。
1つの VRF オブジェクトには、入力ポートと VLAN を分類するアクセス回線（AC）、Linux の VRF デバイス、L2VPN 用の Bridge Domain、BGP の Route Target 紐付けを関連付けられます。
顧客 A と顧客 B が同じ IPv4 ネットワークを使っていても、入口の VRF で検索テーブルを分け、出口で別々の `End.DT4` SID を割り当てれば通信を分離できます。

## 対応機能と拡張

Vinbero は L3VPN と L2VPN に加え、圧縮 SID（uSID / REPLACE-C-SID）、Service Programming、モバイルユーザープレーン（GTP-U / MUP）まで1つのデータプレーンで扱います。
主な対応機能は次のとおりです。詳しい実装状況と RFC 対応範囲は [対応機能と RFC 一覧](feature_matrix.md) にまとめています。

| 分野 | 主な対応機能 | 関連ドキュメント |
|---|---|---|
| Headend | `H.Encaps`、`H.Encaps.Red`、`H.Insert`、`H.Insert.Red`、`H.Encaps.L2`、`H.Encaps.L2.Red`、`H.M.GTP4.D`、`H.M.GTP6.D` | [forwarding_model.md](forwarding_model.md)、[api_sequence.md](api_sequence.md) |
| Endpoint | `End`、`End.X`、`End.T`、`End.DX4`、`End.DX6`、`End.DT4`、`End.DT6`、`End.DT46`、`End.DX2`、`End.DX2V`、`End.DT2U`、`End.DT2M`、`End.B6.*` | [forwarding_model.md](forwarding_model.md)、[fdb_vrf.md](fdb_vrf.md) |
| 圧縮 SID と Flavor | NEXT-C-SID（`uN`、`uA`、`uT`、`uB6`、終端 `uDT*`）、REPLACE-C-SID（`End`、`End.X`、`End.T`、`uB6`）、`End.LBS`、`End.XLBS`、Flavor（`PSP`、`USP`、`USD`） | [usid.md](usid.md) |
| Service Programming | `End.AS`、`End.AD`、`End.AM`、`End.AN` | [service_programming.md](service_programming.md) |
| モバイル（GTP-U / MUP） | `Args.Mob.Session`、`End.M.GTP6.D`、`End.M.GTP6.E`、`End.M.GTP4.E`、`End.M.GTP6.D.Di`、BGP MUP（SAFI 85） | [mobile_user_plane.md](mobile_user_plane.md)、[srv6_bgp.md](srv6_bgp.md)、[api_sequence.md](api_sequence.md) |
| BGP とトラフィック制御 | VPNv4、VPNv6、EVPN（RT1〜5、対称および非対称 IRB、マルチホーム DF 選出）、SR Policy（SAFI 73）、ECMP path group と高速切り替え（prober）、Graceful Restart | [srv6_bgp.md](srv6_bgp.md)、[bgp_operations.md](bgp_operations.md)、[ecmp.md](ecmp.md)、[persistence.md](persistence.md) |
| 運用と API | YAML 設定、`vinbero` CLI、Connect RPC / gRPC API、Prometheus `/metrics`、統計カウンタ、map の pin、Graceful Restart | [configuration.md](configuration.md)、[cli.md](cli.md)、[rpc_reference.md](rpc_reference.md)、[observability.md](observability.md) |
| 拡張と Kubernetes | C 言語による XDP プラグイン、WASM および native の制御プレーンプラグイン、Multus 向け CNI プラグイン（L3 モード、L2 モード） | [plugin-sdk.md](plugin-sdk.md)、[cplane-plugin.md](cplane-plugin.md)、[cni.md](cni.md) |

拠点を同じ LAN としてつなぐ L2VPN では、Ethernet フレーム全体を SRv6 でカプセル化します。
複数の拠点で LAN を共有するときは Bridge Domain ごとに MAC アドレスを学習し、ブロードキャストや未学習ユニキャスト（BUM）を TC の複製または XDP の devmap ブロードキャストで各対向 PE へ配送します。

次の [パケットの流れを追う](packet_walk.md) では、中継点を1台経由する構成で IPv6 ヘッダーと SRH の変化を確認します。
BGP を使った拠点間接続は [BGP で拠点をつなぐ](route_walk.md)、データプレーン内部の検索順は [転送テーブルのメンタルモデル](forwarding_model.md)、BUM 複製方式の選び方は [BUM 複製モード](bum_mode.md) を参照してください。
