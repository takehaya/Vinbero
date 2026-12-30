# 用語集

略語や処理名を入力すると、説明文も含めて絞り込めます。
各用語から関連する実験や設計資料を開けます。

<div class="glossary">

## パケット処理

- **[eBPF](overview.md)**　Linux カーネルが検証して実行するプログラムの仕組みです。Vinbero では受信したパケットの分類やヘッダーの書き換えに使います。
- **[XDP](forwarding_model.md)**　Linux の受信処理の早い段階で eBPF を実行する場所です。転送、破棄、Linux での処理続行を選べます。
- **[TC](bum_mode.md)**　Traffic Control。Vinbero では、複数の対向 PE に同じフレームを送る処理などを担います。
- **[TCX](device_attach.md)**　Linux の TC 層に link ベースで eBPF プログラムを接続する hook です。Vinbero は XDP と組で `vinbero_tc_ingress` を TCX ingress に載せ、BUM 複製や neighbour 解決を担います。
- **[map](forwarding_model.md)**　eBPF プログラムやユーザー空間のプロセスが共有するデータ構造です。宛先に対応する SID などを保持します。
- **[tail call](plugin-sdk.md)**　実行中の eBPF プログラムから別の eBPF プログラムへ処理を移します。成功すると呼び出し元には戻りません。
- **[XDP_PASS](lab_vrf.md)**　受信したパケットの処理を Linux に引き継ぐ判定です。その後の配送先は Linux 側でも変わります。
- **[bpf_redirect_neigh](forwarding_model.md)**　出力 interface へパケットを送りつつ、ARP や NDP による neighbour 解決を Linux カーネルに任せる TC の eBPF ヘルパーです。Vinbero は未解決の neighbour や XDP 転送に非対応の出力先へ XDP から引き継ぐときに使います。
- **[GRO](bum_mode.md)**　Generic Receive Offload。上位層で処理する前に連続した受信パケットをカーネル内で結合する機能です。native XDP は BUM フレームの metadata を変え、TC でのカプセル化前に GRO で結合されないようにします。
- **[Connect RPC](rpc_reference.md)**　`vinberod` が公開する HTTP ベースの RPC プロトコルです。1 つのサーバーで Connect、gRPC、gRPC-Web に対応し、`vinbero` CLI や `vinbero-cni` からの設定操作に使います。

## SRv6 のヘッダーと処理

- **[SID](packet_walk.md)**　Segment ID。SRv6 の各地点で実行する処理を表す IPv6 アドレスです。
- **[SRH](packet_walk.md)**　Segment Routing Header。SID の並びと、次の宛先を選ぶための Segments Left などを格納する IPv6 拡張ヘッダーです。
- **[Segments Left](packet_walk.md)**　次の SID に進む回数を示す SRH の値です。End が 1 減らし、その値を添字にして次の宛先を読みます。
- **[headend](lab_vrf.md)**　パケットを SRv6 の経路へ送り出す入口です。宛先のプレフィックスなどに応じて使う SID を決めます。
- **[H.Encaps](lab_mtu.md)**　元のパケットを IPv6 ヘッダーと SRH で包む処理です。
- **[H.Encaps.Red](lab_mtu.md)**　先頭の SID を外側の IPv6 宛先にだけ書く短縮形式です。SID が 1 個なら SRH を省きます。
- **[End](packet_walk.md)**　中継点で次の SID に宛先を進め、書き換えた宛先で転送先を調べます。
- **[End.DX4](packet_walk.md)**　この例では、外側の IPv6 ヘッダーと SRH を取り除き、元の IPv4 パケットを指定した転送先へ送ります。
- **[End.DT4](route_walk.md)**　IPv4 パケットを取り出し、SID に対応付けた VRF の経路表で宛先を検索します。
- **[End.DT2](lab_mac.md)**　元の Ethernet フレームを取り出し、指定したブリッジドメインへ渡します。
- **[PSP / USP / USD](usid.md)**　RFC 8986 の endpoint flavor です。PSP は 1 つ手前のセグメントで SRH を取り除き、USP は終端で SRH を取り除いてカーネルへ渡し、USD は外側の IPv6 ヘッダーと SRH を外して内側のパケットを転送します。
- **[uSID](lab_usid.md)**　複数の短い識別子を 1 個の IPv6 アドレスに詰めた形式です。uN は次の識別子を先頭に移します。
- **[C-SID](usid.md)**　Compressed SID（RFC 9800）。16 ビットまたは 32 ビットの短い SID を 128 ビットの IPv6 コンテナに詰め、SRH を短縮または省略する方式です。
- **[NEXT-C-SID](usid.md)**　locator block の直後へ次の C-SID を左シフトして進める RFC 9800 の flavor です。Vinbero は F3216、F4816、F3232 形式で uN、uA、uT、uB6 に対応します。
- **[REPLACE-C-SID](usid.md)**　IPv6 宛先アドレスの下位ビットにある index を使い、SRH 内のコンテナから次の C-SID を宛先アドレスへ上書きして進める RFC 9800 の flavor です。
- **[End.LBS](usid.md)**　Locator-Block Swap（RFC 9800）。routing domain の境界で、残りの C-SID 列を設定した移行先の locator block へ載せ替える処理です。
- **[End.AS / End.AD / End.AM](service_programming.md)**　SRv6 非対応のサービスを SRv6 の経路に組み込むプロキシ処理です。End.AS は静的な設定で復路を再カプセル化し、End.AD は外側ヘッダーを動的にキャッシュし、End.AM は SRH を保ったまま宛先アドレスを書き換えます。
- **[End.AN](service_programming.md)**　SRv6 や SRH を直接理解する SR-aware なサービス向けの endpoint 処理です。End と同様にセグメントを進め、復路用のプロキシを必要としません。
- **[GTP-U](mobile_user_plane.md)**　GPRS Tunneling Protocol User Plane（UDP ポート 2152）。4G や 5G で gNB と UPF の間にユーザーデータを運ぶトンネルプロトコルで、Vinbero は RFC 9433 に沿って SRv6 と相互変換します。
- **[TEID](mobile_user_plane.md)**　Tunnel Endpoint Identifier。GTP-U ヘッダー内でモバイルのセッションを識別する 32 ビットの値です。Vinbero は MUP の上りテーブルのキーや SRv6 の SID 引数に使います。
- **[QFI](mobile_user_plane.md)**　QoS Flow Identifier。5G の GTP-U PDU Session Container 拡張ヘッダーに入る 6 ビットの QoS フロー識別子で、SRv6 区間では `Args.Mob.Session` に格納して運びます。
- **[Args.Mob.Session](lab_gtp.md)**　RFC 9433 で定義された SID 引数の形式です。QFI、RQI、TEID（GTP4 では IPv4 宛先も）を SRv6 の SID の `args_offset` 以降に埋め込み、出口で GTP-U ヘッダーを復元します。
- **[MTU](lab_mtu.md)**　Maximum Transmission Unit。ここではリンクが運べる IP パケットの最大長です。外側のヘッダーもこの長さに含めます。

## 経路と VPN

- **[PE](route_walk.md)**　Provider Edge。顧客の拠点と事業者のネットワークをつなぐルーターです。
- **[Locator](srv6_bgp.md)**　ノードに割り当てて underlay で経路広告する IPv6 プレフィックスで、SID の先頭部分になります。Vinbero は名前付き locator（`classic`、`usid`、`replace_csid`）からサービス SID を払い出し、`source_locator` をカプセル化の送信元にも使います。
- **[VRF](lab_vrf.md)**　顧客や用途ごとに経路を分離する仕組みです。同じ IP 宛先にも異なる経路を持たせられます。
- **[AC](vrf.md)**　Attachment Circuit。顧客側の受信口となる `{interface, VLAN}` の組み合わせで、XDP の入口でパケットを属する VRF やブリッジドメインへ振り分けます。
- **[FIB](forwarding_model.md)**　Forwarding Information Base。パケットの宛先から次の転送先を求める表です。Linux は VRF ごとに経路表を持てます。
- **[LPM](lab_vrf.md)**　Longest Prefix Match。最長一致のことで、候補の中で宛先の先頭から一致するビット数が最大のプレフィックスを使います。
- **[ECMP](lab_ecmp.md)**　複数の等コスト経路を使う方式です。Vinbero はフローのハッシュ値と経路の重みから 1 本を選びます。
- **[BGP](route_walk.md)**　ルーター間で経路情報を交換するプロトコルです。Vinbero は GoBGP を組み込み、VPN 経路とともに SID の情報を交換できます。
- **[RD](srv6_bgp.md)**　Route Distinguisher。重複する顧客のプレフィックスを共有の BGP テーブル上で一意に区別するために VPN、EVPN、MUP の経路へ付ける 8 バイトの値です。取り込む VRF の選択は RT が担います。
- **[RT](srv6_bgp.md)**　Route Target。受信した VPN 経路をどの VRF に取り込むか判断するための属性です。
- **[SR Policy](srv6_bgp.md)**　`{color, endpoint}` で識別するトラフィックエンジニアリング経路（RFC 9256）で、候補経路の中から 1 本の有効な SRv6 セグメント列を選びます。Vinbero はローカル設定、BGP（SAFI 73）、制御プレーン plugin からの候補を受け付けます。
- **[Color](srv6_bgp.md)**　経路に付ける 32 ビットの BGP Extended Community で、どの経路群へ誘導したいかを示します。Vinbero は経路の最大の color と next hop を SR Policy の `{color, endpoint}` に照合し、経由する SID 列を先頭に付けます。
- **[EVPN](srv6_bgp.md)**　BGP を使って MAC アドレスの所在や Ethernet セグメントなどの情報を配る仕組みです。
- **[BD](bridge_domain.md)**　Bridge Domain。1 つの LAN としてフレームを届ける範囲です。別の BD に同じ MAC アドレスがあっても区別できます。
- **[FDB](lab_mac.md)**　Forwarding Database。BD と宛先 MAC アドレスから、転送先ポートや対向 PE を調べる表です。
- **[BUM](lab_mac.md)**　ブロードキャスト、宛先が未学習のユニキャスト、マルチキャストの総称です。複製して複数の宛先に届けることがあります。
- **[ESI](srv6_bgp.md)**　Ethernet Segment Identifier。EVPN のマルチホーム構成で複数 PE にまたがる顧客回線を識別する 10 バイトの値で、aliasing、DF 選出、split horizon のために RT1 と RT4 で運びます。
- **[DF](srv6_bgp.md)**　Designated Forwarder。マルチホーム接続の Ethernet セグメント上で EVPN RT4 により選出され、顧客側へ BUM フレームを転送する代表 PE です。重複配送を防ぎます。
- **[Split horizon](srv6_bgp.md)**　EVPN マルチホームのループ防止機構です。同じ Ethernet セグメント（同じ ESI）を共有する別の PE から届いた BUM フレームを、その顧客回線へ送り返さず抑止します。
- **[IRB](vrf.md)**　Integrated Routing and Bridging。L2 のブリッジドメインをゲートウェイとして L3 VRF につなぎ、同一サブネット内は L2 で転送しつつ、別サブネット間は L3VPN や EVPN RT5 でルーティングする仕組みです。
- **[RT5](srv6_bgp.md)**　EVPN Route Type 5（IP Prefix 経路、RFC 9136）。サブネット間のルーティングのために、IPv4 や IPv6 のプレフィックスを L3 サービス SID やゲートウェイ IP とともに EVPN で広告する経路です。
- **[MUP](mobile_user_plane.md)**　Mobile User Plane（BGP SAFI 85）。モバイルの GTP-U セッション経路（T1ST、T2ST）とセグメント発見経路（ISD、DSD）を BGP で配布し、SRv6 のデータプレーン転送を構成する仕組みです。
- **[BFD](bgp_operations.md)**　Bidirectional Forwarding Detection（RFC 5880）。BGP の hold timer より速く対向ルーターやリンクの障害を検出するため、BGP peer や peer group ごとに有効にできる死活監視プロトコルです。
- **[TCP-AO](bgp_operations.md)**　TCP Authentication Option（RFC 5925）。TCP-MD5 の後継となる BGP セッション向けの暗号認証で、Vinbero では名前付きの keychain と送信鍵 ID で設定します。
- **[Graceful restart](persistence.md)**　eBPF の map や link を pin し、BGP Graceful Restart（RFC 4724）をネゴシエートすることで、`vinberod` の再起動中もデータプレーンの転送と BGP 経路を維持する仕組みです。
- **[LLGR](bgp_operations.md)**　Long-Lived Graceful Restart（RFC 9494）。通常の Restart Time を過ぎた後も停止中の BGP neighbor の経路に `LLGR_STALE` を付けて保持し、通常の経路を優先しつつ `NO_LLGR` 付き経路は削除します。
- **[CNI](cni.md)**　Container Network Interface。Kubernetes で pod のネットワークを構成する規格です。`vinbero-cni` は Multus の追加ネットワークとして pod を Vinbero の VRF（L3 mode）や EVPN ブリッジドメイン（L2 mode）へ接続します。

## plugin の開発

- **[slot](plugin_start.md)**　XDP プログラムを置く番号付きの場所です。種類と番号の組で指定します。endpoint の plugin が使えるのは 32～63 です。
- **[aux](plugin_pair.md)**　SID などに付ける補助データです。同じ XDP plugin にも SID ごとに異なる設定を渡せます。
- **[PluginAux](../../../sdk/go/plugin/README.ja.md)**　index 単位で確保、更新、解放できる独立した aux エントリと、それを型安全に扱う Go クライアント（`sdk/go/plugin.PluginAux[T]`）です。実行中の XDP plugin の設定を動的に共有、更新できます。
- **[ELF](plugin_xdp_lab.md)**　コンパイルした XDP プログラムや map の定義を収めるファイル形式です。例では `plugin.o` を CLI に渡します。
- **[BTF](plugin-sdk.md)**　BPF Type Format。C の型や構造体の配置を記述します。Vinbero は aux の JSON をバイト列に変換するときに使います。
- **[WASM](plugin_wasm_lab.md)**　WebAssembly。制御プレーンの plugin をビルドしたモジュールを、起動中の `vinberod` に読み込ませられます。
- **[native](cplane-plugin.md)**　daemon に組み込んだ制御プレーンの実装を、登録時に名前で選ぶ方式です。
- **[grant](plugin_pair.md)**　登録時に plugin に許可した操作の範囲です。たとえば headend エントリを置く VRF や prefix を指定します。
- **[desired set](cplane-plugin.md)**　制御プレーン plugin が資源の種類ごと（headend、SID、BGP 経路、SR Policy など）に宣言するあるべき状態の全体です。ホスト側が差分を計算して反映するため、再起動後も変更履歴を持たずに収束できます。
- **[cplaneharness](../../../sdk/go/cplaneharness/README.ja.md)**　`vinberod` を起動せずに WASM や native の制御プレーン plugin をテストできる Go パッケージ（`sdk/go/cplaneharness`）です。経路再生、再起動、query、commit 拒否を再現できます。

</div>
