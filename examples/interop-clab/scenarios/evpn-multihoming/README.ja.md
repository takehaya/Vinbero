# evpn-multihoming — SRv6 EVPN multi-homing (RT4 DF election + split-horizon + RT1 aliasing)

*(English: [README.md](./README.md))*

3 台の Vinbero PE が SRv6 EVPN L2VPN (ELAN) を構成し、そのうち 1 つの customer を multi-home する [containerlab](https://containerlab.dev/) シナリオ。`ce-mh` は共有 Ethernet Segment (ES-1) を通じて `pe1` と `pe2` の両方に接続し、`pe3` は single-home の `ce-remote` を収容する remote PE となる。`pe1` と `pe2` はこの segment を ES-Import route target 付きの BGP EVPN RT4 (Ethernet Segment route, AFI 25 / SAFI 70) として広告し、各 PE が独立に DF election (segment で最小の PE のアドレスを選ぶ。[srv6_bgp.md](../../../../docs/design/ja/srv6_bgp.md#multi-homing-rt4--df-election--split-horizon) を参照) を実行して 1 つの Designated Forwarder で合意する。split-horizon と組み合わせて、BUM トラフィックが multi-home された CE へ 2 回以上届くことと転送ループを防ぐ。コントローラも FRR もなく、BGP EVPN だけで multi-homing を実現する。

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

1 つの bridge domain (bd 100) を SRv6 上に伸ばす。3 台の PE はいずれも provider AS 65100 に属し、loopback (`2001:db8:ff::1` / `::2` / `::3`) で iBGP full mesh を張って EVPN family を運ぶ。`ce-mh` は 2 本の link を MAC を固定した bond (LAG) にまとめて `pe1` と `pe2` の両方に届き、同じ customer MAC が 1 つの Ethernet Segment ES-1 (`00:00:00:00:00:00:00:00:00:01`) 上で学習される。All-Active の segment には LAG が要る (RFC 7432 8.5 節)。CE が 2 本の link を bridge でつなぐと、一方の PE が届けた BUM (DF のもの、election の前はどちらの PE のものも) をもう一方の link へ送り返し、もう一方の PE は remote host の MAC を segment へ移ったものとして扱ってしまう。LAG を使わない bridge のネットワークは Single-Active の segment で収容する。bond は balance-rr で、RFC の CE のように flow を hash で 1 本の link に寄せず、flow のフレームを両方の link に振り分ける。この違いに依存する step はない。`core` は外側ヘッダだけで転送する素の IPv6 ルータ。

## 何を確認するか

1. BGP EVPN による ES membership と DF election。`pe1` と `pe2` はそれぞれ ES-1 を ES-Import RT `00:00:00:00:00:01` と自分の encap source を next hop に持つ RT4 として広告する。各 PE は受信した RT4 と自分の local source から候補集合 {`fd00:100::`, `fd00:200::`} を集め、最小の source を DF に選ぶ。両 PE が独立に `fd00:100::` (pe1) を DF に選出し、election は決定的で PE 間で一致する。
2. RT2 による MAC 交換。`pe3` は `ce-mh` の MAC を、`pe1` と `pe2` は `ce-remote` の MAC を RT2 で学習する (相手の End.DT2U SID へ向かう `fdb_map` の remote エントリ)。
3. データプレーンの双方向通信。`ce-mh` と `ce-remote` が SRv6 コアをまたいで stretched L2 domain 越しに ping できる。
4. BUM の単一配送。`pe3` から `pe1` と `pe2` の両 End.DT2M へ flood された BUM フレームが multi-home された `ce-mh` にちょうど 1 回だけ届く。DF (`pe1`) が転送し、non-DF (`pe2`) は `es_rx_verdict` で drop する。さらに split-horizon が、一方の PE が他方の BUM を共有 CE へ再 flood するのを防ぐ。`test.sh` は broadcast の ARP probe（`arping -b`）を 3 回送り、毎回期待どおりの応答が 1 件だけ返ることを `check_bum_arp.py` で確かめてから ping を実行し、`ce-remote` が重複した (`DUP!`) 応答を受け取らないことを確かめる。また `ce-remote` のフレームが CE から segment へ戻ることはないので、`pe1` と `pe2` はどちらも `ce-remote` の MAC について RT2 のエントリを保つ。DF election は `pe1`–`pe2` の session だけで決まるが、`pe3` は `pe1` の RT3 を受け取るまで BUM を non-DF にしか flood しない。そのため probe の前に、各 PE の flood 先に残り 2 台の End.DT2M SID が揃うまで待つ。
5. RT1 aliasing。`pe1` と `pe2` は ES-1 の Ethernet A-D route を 2 形式とも広告する。per-ES 形式 (MAX-ET、Single-Active bit を落とした ESI Label extended community) と per-EVI 形式 (自分の End.DT2U SID) を受けて、`pe3` はこの segment を PE ごとに 1 member を持つ 1 つの EVPN ECMP group (group id は 0x80000000 以上の EVPN partition) に畳み込み、`ce-mh` の MAC を group に向ける。multi-home された CE への known-unicast は RT2 の広告元だけでなく両 PE に分散する (RFC 7432 8.4 節)。
6. RT1 mass withdraw。`pe2` の per-ES route を withdraw するだけで、`pe3` の group は 1 回の BGP update で `pe1` のみに縮む (MAC ごとの withdraw は不要)。その間もユニキャストは流れ続け、再広告すると group は 2 member に戻る (RFC 7432 8.2 節)。
7. RT3 / RT4 を残したままの RT2 withdraw。`pe1` と `pe2` の両方から `ce-mh` の RT2 を withdraw し、`pe3` の `fdb_map` から `ce-mh` の MAC が消えた状態でも、flood 先（RT3）・DF election（RT4）・2 member の ES group（RT1）が残り、broadcast ARP がループせず単一配送のままであることを確かめる。その後、両 RT2 の再広告で MAC と ICMP 疎通が戻ることを確認する。

## スコープ

RT1 (Ethernet A-D: aliasing + mass withdraw) と RT4 (Ethernet Segment)、DF election、Local-Bias / static-DF の split-horizon を、[evpn-2site](../evpn-2site/) の RT2 (ユニキャスト) + RT3 (Inclusive Multicast / BUM flood) コアの上に重ねる。redundancy は aliasing に必要な `ALL_ACTIVE` とし、BUM は引き続き DF で gate する。customer host は flood 越しに ARP を動的解決する。各 PE は自分の customer MAC と flood 宛先を、multi-home する PE はさらに Ethernet Segment と両 A-D 形式を、起動時に明示的に広告する。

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

Docker、containerlab、sudo と、`ce-mh` のための `bonding` カーネルモジュールが必要。`make deploy` が `max_bonds=0` で読み込む (container から必要に応じて自動で読み込まれると、host に `bond0` が作られる)。`mode` option を付けずに読み込むこと。test は bond が balance-rr であることを確かめる。`vrf` カーネルモジュールは不要 (L2VPN なので customer VRF を作らない)。

## 構成の仕組み

multi-home する PE (`pe1` / `pe2`、`pe*/start.sh` と `pe*/vinbero.yml` を参照):

- ES 側の customer ポート (`eth2`) を bd 100 に bridge し、`vbctl es create --esi <ESI> --local-attached --local-pe <encap source> --mode ALL_ACTIVE` で Ethernet Segment を登録する。あわせて `hl2` headend に同じ ESI を付けて TX/RX split-horizon に使う。
- core からのフレームを `br100` に届ける `END_DT2` SID (ユニキャスト decap) と `END_DT2M` SID (BUM flood decap) を登録する。
- customer MAC を `advertise-evpn-mac` (End.DT2U SID) で、flood 宛先を `advertise-evpn-imet` (End.DT2M SID) で、Ethernet Segment を `advertise-evpn-es` (ES-Import RT、next hop は local encap source) で広告する。local に attach した ESI に対する RT4 を受信すると DF election を再実行し、勝者を `esi_map` に書く。non-DF の PE は End.DT2M で decap した BUM を CE へ drop する。
- RT1 を `advertise-evpn-ad` で 2 形式とも広告する。`--per-es` は segment が all-active であることを ESI Label extended community で伝える MAX-ET route (mass withdraw の handle) を、`--ethernet-tag 0 --sid <End.DT2U>` は alias された traffic の着地先 SID を運ぶ per-EVI route を出す。

`pe3` は single-home で、`ce-remote` を ESI も RT4 もなく通常どおり収容し、`ce-mh` を RT2 で学習して `pe1` / `pe2` の両 End.DT2M へ flood する。受信した A-D のペアからは ES 全体を表す合成 bd_peer と EVPN ECMP group (group id 0x80000000 以上) を作り、`ce-mh` の FDB entry をそこへ付け替える。合成 bd_peer の peer index は 32〜63 で、flood slot 0〜31 と unicast peer 64 以上の間にある。この group が `vbctl headend-group list` に現れ、aliasing と mass withdraw の assertion が読む対象になる。

`diagnostics.sh` 用に、各 PE は `enable_stats: true` で動き、`start.sh` が起動後 60 秒間 `eth1` の BGP と ICMPv6 を capture する (`/var/log/bgp-start.pcap`)。session が遅れて上がったときに経緯を追える。

ESI は type 0 (arbitrary) を使う。先頭バイトが ESI type なので、先頭が `01` だと最終オクテットが `0x00` でなければならない LACP ESI として parse されて reject される。type 0 にはそうした構造上の制約がない。

### iBGP full mesh と passive neighbor

3 ノードの iBGP full mesh では、各ペアの両端が同時に互いへ接続を張る。この connection collision により gobgp は ESTABLISHED 直後の socket を落とし、セッションが flap する。各ペアを 1 つの TCP 方向に固定するため、loopback の大きい側の neighbor を `vinbero.yml` で `passive: true` にする (pe2 から pe1 へ、pe3 から pe1 と pe2 へ)。これで loopback の小さい側だけが接続を張り、collision が起きない。
