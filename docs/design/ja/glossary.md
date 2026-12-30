# 用語集

略語や処理名を入力すると、説明文も含めて絞り込めます。
各用語から関連する実験や設計資料を開けます。

<div class="glossary">

## パケット処理

- **[eBPF](overview.md)**　Linux カーネルが検証して実行するプログラムの仕組みです。Vinbero では受信したパケットの分類やヘッダーの書き換えに使います。
- **[XDP](forwarding_model.md)**　Linux の受信処理の早い段階で eBPF を実行する場所です。転送、破棄、Linux での処理続行を選べます。
- **[TC](bum_mode.md)**　Traffic Control。Vinbero では、複数の対向 PE に同じフレームを送る処理などを担います。
- **[map](forwarding_model.md)**　eBPF プログラムやユーザー空間のプロセスが共有するデータ構造です。宛先に対応する SID などを保持します。
- **[tail call](plugin-sdk.md)**　実行中の eBPF プログラムから別の eBPF プログラムへ処理を移します。成功すると呼び出し元には戻りません。
- **[XDP_PASS](lab_vrf.md)**　受信したパケットの処理を Linux に引き継ぐ判定です。その後の配送先は Linux 側でも変わります。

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
- **[uSID](lab_usid.md)**　複数の短い識別子を 1 個の IPv6 アドレスに詰めた形式です。uN は次の識別子を先頭に移します。
- **[MTU](lab_mtu.md)**　Maximum Transmission Unit。ここではリンクが運べる IP パケットの最大長です。外側のヘッダーもこの長さに含めます。

## 経路と VPN

- **[PE](route_walk.md)**　Provider Edge。顧客の拠点と事業者のネットワークをつなぐルーターです。
- **[VRF](lab_vrf.md)**　顧客や用途ごとに経路を分離する仕組みです。同じ IP 宛先にも異なる経路を持たせられます。
- **[FIB](forwarding_model.md)**　Forwarding Information Base。パケットの宛先から次の転送先を求める表です。Linux は VRF ごとに経路表を持てます。
- **[LPM](lab_vrf.md)**　Longest Prefix Match。最長一致のことで、候補の中で宛先の先頭から一致するビット数が最大のプレフィックスを使います。
- **[ECMP](lab_ecmp.md)**　複数の等コスト経路を使う方式です。Vinbero はフローのハッシュ値と経路の重みから 1 本を選びます。
- **[BGP](route_walk.md)**　ルーター間で経路情報を交換するプロトコルです。Vinbero は GoBGP を組み込み、VPN 経路とともに SID の情報を交換できます。
- **[RT](srv6_bgp.md)**　Route Target。受信した VPN 経路をどの VRF に取り込むか判断するための属性です。
- **[EVPN](srv6_bgp.md)**　BGP を使って MAC アドレスの所在や Ethernet セグメントなどの情報を配る仕組みです。
- **[BD](bridge_domain.md)**　Bridge Domain。1 つの LAN としてフレームを届ける範囲です。別の BD に同じ MAC アドレスがあっても区別できます。
- **[FDB](lab_mac.md)**　Forwarding Database。BD と宛先 MAC アドレスから、転送先ポートや対向 PE を調べる表です。
- **[BUM](lab_mac.md)**　ブロードキャスト、宛先が未学習のユニキャスト、マルチキャストの総称です。複製して複数の宛先に届けることがあります。

## plugin の開発

- **[slot](plugin_start.md)**　XDP プログラムを置く番号付きの場所です。種類と番号の組で指定します。endpoint の plugin が使えるのは 32～63 です。
- **[aux](plugin_pair.md)**　SID などに付ける補助データです。同じ XDP plugin にも SID ごとに異なる設定を渡せます。
- **[ELF](plugin_xdp_lab.md)**　コンパイルした XDP プログラムや map の定義を収めるファイル形式です。例では `plugin.o` を CLI に渡します。
- **[BTF](plugin-sdk.md)**　BPF Type Format。C の型や構造体の配置を記述します。Vinbero は aux の JSON をバイト列に変換するときに使います。
- **[WASM](plugin_wasm_lab.md)**　WebAssembly。制御プレーンの plugin をビルドしたモジュールを、起動中の `vinberod` に読み込ませられます。
- **[native](cplane-plugin.md)**　daemon に組み込んだ制御プレーンの実装を、登録時に名前で選ぶ方式です。
- **[grant](plugin_pair.md)**　登録時に plugin に許可した操作の範囲です。たとえば headend エントリを置く VRF や prefix を指定します。

</div>
