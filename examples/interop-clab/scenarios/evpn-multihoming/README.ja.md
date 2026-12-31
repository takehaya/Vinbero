# evpn-multihoming (SRv6 EVPN multi-homing、RT4 DF election + split-horizon + RT1 aliasing)

*(English: [README.md](./README.md))*

3 台の Vinbero PE で SRv6 EVPN L2VPN (ELAN) を構成する [containerlab](https://containerlab.dev/) シナリオです。そのうち 1 つの customer を multi-home します。`ce-mh` は共有 Ethernet Segment（ES-1）を通じて `pe1` と `pe2` の両方に接続し、`pe3` は single-home の `ce-remote` を収容する remote PE となります。`pe1` と `pe2` はこの segment を BGP EVPN RT4（Ethernet Segment route、AFI 25 / SAFI 70）として広告します。この RT4 には ES-Import route target を付けます。各 PE は独立に DF election を実行して、segment で最小の PE アドレスを持つ 1 台を Designated Forwarder として選出します。詳細は [srv6_bgp.md](../../../../docs/design/ja/srv6_bgp.md#multi-homing-rt4--df-election--split-horizon) を参照してください。split-horizon と組み合わせることで、multi-home された CE への BUM トラフィックの重複配送と転送ループを防ぎます。コントローラも FRR も使わず、BGP EVPN だけで multi-homing を実現します。

## トポロジ

```mermaid
graph LR
    CEMH["ce-mh<br/>10.0.0.10<br/>aa:bb:cc:00:00:10<br/>(dual-homed, ES-1)"]
    PE1["pe1<br/>Vinbero PE — DF<br/>fd00:100::"]
    PE2["pe2<br/>Vinbero PE — non-DF<br/>fd00:200::"]
    CORE["core<br/>IPv6 backbone"]
    PE3["pe3<br/>Vinbero PE<br/>fd00:300::"]
    CER["ce-remote<br/>10.0.0.30<br/>aa:bb:cc:00:00:30"]

    CEMH --- PE1
    CEMH --- PE2
    PE1 --- CORE
    PE2 --- CORE
    CORE --- PE3
    PE3 --- CER
```

1 つの bridge domain（bd 100）を SRv6 上に伸ばします。3 台の PE はいずれも provider AS 65100 に属し、loopback（`2001:db8:ff::1` / `::2` / `::3`）で iBGP full mesh を張って EVPN family を運びます。`ce-mh` は 2 本のリンクを固定 MAC の bond（LAG）にまとめて `pe1` と `pe2` に接続します。これにより、同じ customer MAC が 1 つの Ethernet Segment ES-1（`00:00:00:00:00:00:00:00:00:01`）上で学習されます。RFC 7432 8.5 節のとおり、All-Active の segment には LAG が必要です。CE が 2 本のリンクを bridge でつなぐと、一方の PE が届けた BUM をもう一方のリンクへ送り返してしまいます。これは DF からのフレームでも、election 前の両 PE のフレームでも起こります。すると反対側の PE は、remote host の MAC が segment 側へ移動したと誤認します。LAG を使わない bridge ネットワークは Single-Active の segment で収容します。bond のモードは `balance-rr` であり、RFC の CE のように flow 単位の hash で 1 本のリンクに寄せず、両方のリンクにフレームを振り分けます。この違いに依存するテストステップはありません。`core` は外側ヘッダだけで転送する素の IPv6 ルータです。

## 何を確認するか

1. BGP EVPN による ES membership と DF election を確認します。`pe1` と `pe2` はそれぞれ ES-1 を、ES-Import RT `00:00:00:00:00:01` と自分の encap source を next hop に持つ RT4 として広告します。各 PE は受信した RT4 と自分の local source から候補集合 {`fd00:100::`, `fd00:200::`} を集め、最小の source を DF に選びます。両 PE が独立に `fd00:100::`（pe1）を DF に選出し、election が決定的で PE 間で一致することを確かめます。
2. RT2 による MAC 交換を確認します。`pe3` は `ce-mh` の MAC を、`pe1` と `pe2` は `ce-remote` の MAC を RT2 で学習し、相手の End.DT2U SID へ向かう `fdb_map` の remote エントリを作成します。
3. データプレーンの双方向通信を確認します。`ce-mh` と `ce-remote` が SRv6 コアをまたいで stretched L2 domain 越しに `ping` できることを確かめます。
4. BUM の単一配送を確認します。`pe3` から `pe1` と `pe2` の両 End.DT2M へ flood された BUM フレームが、multi-home された `ce-mh` にちょうど 1 回だけ届くことを確かめます。DF（`pe1`）が転送し、non-DF（`pe2`）は `es_rx_verdict` で drop します。さらに split-horizon が、一方の PE が他方の BUM を共有 CE へ再 flood するのを防ぎます。`test.sh` は broadcast の ARP probe（`arping -b`）を 3 回送り、毎回期待どおりの応答が 1 件だけ返ることを `check_bum_arp.py` で確かめます。続いて `ping` を実行し、`ce-remote` が重複応答（`DUP!`）を受け取らないことを確認します。また `ce-remote` のフレームが CE から segment へ戻ることはないため、`pe1` と `pe2` はどちらも `ce-remote` の MAC の RT2 エントリを保持します。DF election は `pe1`–`pe2` のセッションだけで決まりますが、`pe3` は `pe1` の RT3 を受け取るまで BUM を non-DF にしか flood しません。そのため probe の前に、各 PE の flood 先に残り 2 台の End.DT2M SID が揃うまで待ちます。
5. RT1 aliasing を確認します。`pe1` と `pe2` は ES-1 の Ethernet A-D route を 2 形式とも広告します。per-ES 形式（MAX-ET、Single-Active bit を落とした ESI Label extended community）と per-EVI 形式（自分の End.DT2U SID）を受けて、`pe3` はこの segment を PE ごとに 1 member を持つ 1 つの EVPN ECMP group（group id は 0x80000000 以上の EVPN partition）に畳み込み、`ce-mh` の MAC を group に向けます。RFC 7432 8.4 節のとおり、multi-home された CE への known-unicast は RT2 の広告元だけでなく両 PE に分散します。
6. RT1 mass withdraw を確認します。`pe2` の per-ES route を withdraw するだけで、MAC ごとの withdraw を行わずに、`pe3` の group が 1 回の BGP update で `pe1` のみに縮みます。その間もユニキャストは流れ続け、再広告すると RFC 7432 8.2 節のとおり group が 2 member に戻ります。
7. RT3 / RT4 を残したままの RT2 withdraw を確認します。`pe1` と `pe2` の両方から `ce-mh` の RT2 を withdraw し、`pe3` の `fdb_map` から `ce-mh` の MAC が消えた状態でも、flood 先（RT3）・DF election（RT4）・2 member の ES group（RT1）が残り、broadcast ARP がループせず単一配送のままであることを確かめます。その後、両 RT2 の再広告で MAC と ICMP 疎通が戻ることを確認します。

## スコープ

[evpn-2site](../evpn-2site/) の RT2（ユニキャスト）と RT3（Inclusive Multicast / BUM flood）を基盤にします。その上に RT1（Ethernet A-D の aliasing と mass withdraw）と RT4（Ethernet Segment）を重ねます。さらに DF election と Local-Bias / static-DF の split-horizon を組み合わせます。redundancy は aliasing に必要な `ALL_ACTIVE` とし、BUM は引き続き DF で gate します。customer host は flood 越しに ARP を動的解決します。起動時には、各 PE が自分の customer MAC と flood 宛先を明示的に広告します。multi-home する PE はさらに、Ethernet Segment と両形式の A-D route も広告します。

## 実行

```bash
cd examples/interop-clab
make all SCENARIO=evpn-multihoming      # build + deploy + test + destroy
# または個別に:
make build   SCENARIO=evpn-multihoming
make deploy  SCENARIO=evpn-multihoming
make test    SCENARIO=evpn-multihoming
make destroy SCENARIO=evpn-multihoming
```

Docker、`containerlab`、`sudo` に加え、`ce-mh` 用の `bonding` カーネルモジュールが必要です。`make deploy` は `max_bonds=0` でモジュールを読み込みます。コンテナから自動で読み込まれるとホストに `bond0` が作られてしまうためです。また、テストは bond が `balance-rr` であることを確かめるため、`mode` オプションは付けずに読み込みます。L2VPN なので customer VRF を作らず、`vrf` カーネルモジュールは不要です。

## 構成の仕組み

この構成では `es create` で `--rd` を指定せず、RT4 を手動で広告します。
`--df-link-tracking` を指定しても、回線の停止時にこの手動経路は取り下げられません。

multi-home する PE（`pe1` と `pe2`）は、`pe*/start.sh` と `pe*/vinbero.yml` で次のように構成します。

- ES 側の customer ポート（`eth2`）を bd 100 に bridge し、`vbctl es create --esi <ESI> --local-attached --local-pe <encap source> --mode ALL_ACTIVE` で Ethernet Segment を登録します。あわせて `hl2` headend に同じ ESI を付けて TX/RX split-horizon に使います。
- core からのフレームを `br100` に届ける `END_DT2` SID（ユニキャスト decap）と `END_DT2M` SID（BUM flood decap）を登録します。
- customer MAC を `advertise-evpn-mac`（End.DT2U SID）で、flood 宛先を `advertise-evpn-imet`（End.DT2M SID）で、Ethernet Segment を `advertise-evpn-es`（ES-Import RT、next hop は local encap source）で広告します。local に attach した ESI に対する RT4 を受信すると DF election を再実行し、勝者を `esi_map` に書き込みます。non-DF の PE は End.DT2M で decap した BUM を CE へ転送せず drop します。
- RT1 を `advertise-evpn-ad` で 2 形式とも広告します。`--per-es` は segment が all-active であることを ESI Label extended community で伝える MAX-ET route（mass withdraw の handle）を、`--ethernet-tag 0 --sid <End.DT2U>` は alias されたトラフィックの着地先 SID を運ぶ per-EVI route を出します。

`pe3` は single-home で、`ce-remote` を ESI も RT4 もなく通常どおり収容し、`ce-mh` を RT2 で学習して `pe1` と `pe2` の両 End.DT2M へ flood します。受信した A-D のペアからは、ES 全体を表す合成 `bd_peer` と EVPN ECMP group（group id 0x80000000 以上）を作ります。そして `ce-mh` の FDB エントリをその group へ付け替えます。合成 `bd_peer` の peer index は 32〜63 で、flood slot 0〜31 と unicast peer 64 以上の間に配置されます。この group が `vbctl headend-group list` に現れ、aliasing と mass withdraw のアサーション対象になります。

`diagnostics.sh` 用に、各 PE は `enable_stats: true` で動作し、`start.sh` が起動後 60 秒間 `eth1` の BGP と ICMPv6 を `/var/log/bgp-start.pcap` にキャプチャします。セッションの確立が遅れたときに経緯を追えます。

ESI には type 0（arbitrary）を使います。先頭バイトが ESI type を表すため、先頭が `01` だと最終オクテットが `0x00` でなければならない LACP ESI として解釈され、reject されるためです。type 0 にはそのような構造上の制約がありません。

### iBGP full mesh と passive neighbor

3 ノードの iBGP full mesh では、各ペアの両端が同時に互いへ接続を張ります。この connection collision により GoBGP は ESTABLISHED 直後のソケットを落とし、セッションが flap します。各ペアを 1 つの TCP 方向に固定するため、loopback の大きい側の neighbor（pe2 から pe1 へ、pe3 から pe1 と pe2 へ）を `vinbero.yml` で `passive: true` にします。これにより loopback の小さい側だけが接続を張り、collision が起きなくなります。
