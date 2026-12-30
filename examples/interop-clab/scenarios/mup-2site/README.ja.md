# mup-2site (MUP controller + GW/PE + gNB/DN データ経路)

*(English: [README.md](./README.md))*

SRv6 MUP（Mobile User Plane; SAFI 85、`draft-mpmz-bess-mup-safi`、RFC 9433）の
containerlab シナリオです。MUP Controller が iBGP で UE セッション状態を配り、
Vinbero の MUP edge ノード 2 台（access 側の MUP-GW と data 側の MUP-PE）が SRv6
GTP データプレーンを設定します。模した gNB と DN の間で、双方向の GTP-U ⇄ SRv6
トラフィックを流します。

## トポロジ

```mermaid
graph LR
    GNB["gNB<br/>172.16.0.1"]
    PA["mup-gw<br/>End.M.GTP4.E + F-TEID"]
    CORE["core<br/>IPv6 backbone"]
    PD["mup-pe<br/>End.DT4 + H.Encaps"]
    DN["DN<br/>10.0.0.1"]
    MC["mup-c<br/>MUP Controller"]

    GNB ---|N3 GTP-U| PA
    PA --- CORE
    CORE --- PD
    PD ---|N6| DN
    MC -.iBGP SAFI 85.- CORE
    PA -.iBGP ISD/DSD.- PD
```

各ノードの役割（RFC 9433）は次のとおりです。

| ノード | 役割 |
|---|---|
| `mup-c` | MUP Controller です。実 controller が mobile control plane から学ぶ per-UE セッション状態（T1ST/T2ST のみ）を advertise し、SRv6 SID は載せません。データ転送は行いません。 |
| `mup-gw` | gNB 側の MUP-GW（MUP Gateway）です。interwork segment `End.M.GTP4.E`（downlink SRv6→GTP）をホストして自分の ISD を advertise し、受信した T2ST を mup-pe の DSD で解決して得た direct SID から uplink の `H.M.GTP4.D_TEID` gate と F-TEID（GTP→SRv6）を install します。 |
| `mup-pe` | DN 側の MUP-PE（MUP Provider Edge）です。direct segment `End.DT4`→DN VRF（uplink 配送）をホストして自分の DSD を advertise し、受信した T1ST を mup-gw の ISD で解決して得た interwork SID へ UE prefix `10.1.0.1/32` の downlink `H.Encaps` を install します。 |
| `gnb` / `dn` | トラフィック端点です。gNB は N3（`172.16.0.0/24`）で GTP-U/IPv4 を送受信し、DN はデータ網（`10.0.0.0/24`）を収容します。 |
| `core` | 素の IPv6 backbone（SRv6 underlay と iBGP transport）です。 |

iBGP（AS 65100）は full mesh で構成します。`mup-c` と各 edge ノードの間でセッション経路を運び、
`mup-gw` と `mup-pe` の間で segment discovery 経路を運びます。コンテナ名は
`clab-mup-2site-<node>` です。

## SID 解決 (RFC 9433 §3)

controller はセッション状態だけを advertise し、SID は載せません。各 edge ノードは
相手の discovery 経路から SID を解決するため、controller は SRv6 locator を
知る必要はありません。

- T1ST → ISD (downlink): mup-pe は T1ST の gNB endpoint（`172.16.0.1`）を含む
  ISD prefix（`172.16.0.0/24`）から interwork SID `fd00:a:0:100::` を解決します。
- T2ST → DSD (uplink): mup-gw は同じ MUP segment id（`1:2`）を持つ DSD から
  direct SID `fd00:d:0:1::` を解決します。

VPN の所属と SID 解決は RFC 4364 §4.3 のとおり RD をまたいで RT で決まりますが、`mup_gtp4_source_prefix` は受信したセッション経路の RD で引きます。

| 広告元 | 経路 | RD | RT |
|---|---|---|---|
| `mup-c` | T1ST（downlink セッション） | `65100:1` | `100:2000` |
| `mup-c` | T2ST（uplink セッション） | `65100:1` | `100:6000` |
| `mup-gw` | ISD（downlink discovery） | `65100:11` | `100:2000` |
| `mup-pe` | DSD（uplink discovery） | `65100:12` | `100:6000` |

- `mup-pe` は `vbctl vrf-bgp bind` で `vrf-cust` に両 RT を `mup_ipv4` の import として設定し、セッション経路の import filter を有効にします。discovery 経路は import filter の対象外です。あわせて `vbctl vrf ac-add` で DN 側のポート（`eth2`）を `vrf-cust` の access circuit にします。`100:6000` の import で T2ST を RFC 9433 §6.6 の UPF anchor として受け取り、T1ST の downlink は `vrf-cust` の headend エントリに入れます。`mup_gtp4_source_prefix` は import した VRF ではなく、セッション経路の RD と同じ `rd` を持つ一意な binding から選ばれます。同じ RD を複数 binding が持つと無効になるため、`mup-pe` の binding には controller のセッション RD `65100:1` を設定します。
- `mup-gw` には MUP の binding を置かないため、セッションは default-allow で受け入れられ、gate と F-TEID は global VRF に入ります。

解決は到着順に依存しません。discovery 経路より先に届いたセッションは deferred と
なり、経路が届いた時点で install されます。discovery 経路を withdraw すると依存する
セッションは撤去されます。セッションが自分の Prefix-SID を載せる構成も可能で、その
場合は discovery 経路で解決できないときの fallback として使われます。各 edge ノードは
受信した全経路を apply しますが、自分が面していない方向の install は deferred
または dormant のままとなります。

## データ経路

- uplink `gNB → DN`: gNB が N3 endpoint `172.16.0.254` へ GTP-U/IPv4（TEID
  0x100）を送ります。mup-gw の gate と F-TEID（`{172.16.0.254, TEID}` → direct SID
  `fd00:d:0:1::`）が GTP を剥がして SRv6 で mup-pe へ送ります。mup-pe の `End.DT4` が DN
  VRF へ decap し、DN が inner `10.1.0.1 → 10.0.0.1` を受信します。
- downlink `DN → gNB`: DN が UE `10.1.0.1` へ送ります。mup-pe の H.Encaps（UE prefix → interwork SID `fd00:a:0:100::`、offset 7 に `Args.Mob.Session(gNB, QFI, TEID)`）が SRv6 で mup-gw へ送り、mup-gw の `End.M.GTP4.E`（`fd00:a:0:100::/56`、args offset 7）が引数を読んで UPF N3 anchor（`172.16.0.254`）を送信元とする GTP-U/IPv4（UDP/2152、セッションの TEID と QFI 付き）を gNB へ送出します。
  - interwork SID は 48 bit の locator `fd00:a::/48`、function 1 byte（`01`）、ゼロの argument 72 bit からなります。mup-gw の ISD は locator の `32/16/16/64` ではなく `End.M.GTP4.E` から導いた SID Structure `32/16/8/72` を広告し、mup-pe はその構造から引数の offset（`32+16+8` bit = byte 7）を導きます。
  - outer IPv6 source（RFC 9433 §6.6）では、mup-pe がセッション RD `65100:1` の binding の `mup_gtp4_source_prefix`（`fd00:d::/64`）の直後に UPF の IPv4 anchor を埋め込んで `fd00:d::ac10:fe:0:0` を作ります。mup-gw の `End.M.GTP4.E` は `--gtp-v4-src-position 64` でこれを取り出します。anchor には T1ST が global unicast の IPv4 Source Address を持つときはそれを使います。持たない場合は、このシナリオのように同じ RD でセッションの TEID を覆う TEID prefix を持つ T2ST の IPv4 endpoint（`172.16.0.254`）を使います。

`test.sh` は最初に、検査に使う道具が alpine のノードにあることを確かめます。
dn の `tcpdump` と、gnb の `python3` と `tcpdump` です。ノードは起動時に `apk add`
でこれらを取得し、失敗すると最大 5 回まで繰り返し、出力を `/tmp/apk.log` に
残します。取得は `eth1` にアドレスを付ける前に行います。Docker の内蔵 DNS は
container の中から問い合わせを転送するので、resolver が DN の subnet の中に
ある runner（AWS の VPC resolver `10.0.0.2`）では、DN の `eth1` が問い合わせを
mup-pe へ送ってしまうためです。それでも道具がないノードは start script を
エラーで終えますが、containerlab はそのまま deploy を続けるため、test が
この確認で失敗し、そのノードの `/tmp/apk.log` を表示します。

次に、mup-gw が ISD を `End.M.GTP4.E` の SID Structure（32/16/8/72）で広告した
こと（mup-gw のログ）と、mup-pe がその構造から引数の offset 7 を導いたこと
（mup-pe の `MUP ISD downlink args offset` のログ）を検証します。
続いて、各 edge ノードが相手の discovery 経路を受信し、セッションを解決して
install したこと（apply ログ + `headend_v4` map）を検証します。controller の経路
が SID を持たないため、これは SID 解決が動いた証明になります。downlink headend
の source が UPF anchor を埋め込んでいること（RFC 9433 §6.6）も検証します。
あわせて双方向のデータ経路（DN で decap された uplink inner、gNB で UPF anchor
を送信元とする downlink GTP-U の `tcpdump` 確認）も検証します。downlink の検査では
gNB がキャプチャした GTP-U G-PDU をすべてデコードし、GTP-U ヘッダの TEID が
セッションの 256、PDU Session Container の QFI がセッションの 9 であることも
確かめます。どちらも controller の T1ST（`mup-c/start.sh`）が運ぶ値です。
`End.M.GTP4.E` は gNB アドレス、TEID、QFI を mup-pe が SID に書いた
`Args.Mob.Session` から読みます。引数の offset や配置が mup-pe と mup-gw で
食い違うと、G-PDU が gNB に届かないか、届いても TEID か QFI が違うため、この
検査が失敗します。uplink の GTP-U は stdlib のみの `send_gtpu.py` で生成し、downlink の
pcap は stdlib のみの `check_gtpu.py` でデコードするため、どちらも scapy は不要です。

各キャプチャは burst の前に開いており（`tcpdump` が `listening on` を出力）、burst
の後も継続して動作している必要があります。そうでなければ、そのキャプチャを読む検査は
パケット不達と誤認せず、キャプチャが動いていなかったことを示して
FAIL になります。

CI の step が失敗すると、`diagnostics.sh` が mup-gw、mup-pe、mup-c の `vinberod`
のログ全体と `vbctl` / `ip` の状態、gnb と dn のツールの有無と `/tmp/apk.log`、
`resolv.conf` を出力します。

## 実行

```bash
make all SCENARIO=mup-2site     # image のビルド、deploy、test、destroy
```
