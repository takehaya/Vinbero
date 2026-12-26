# evpn-2site — BGP EVPN による SRv6 L2VPN (Vinbero ⇄ Vinbero)

*(English: [README.md](./README.md))*

2 台の Vinbero PE が SRv6 EVPN L2VPN (ELAN) を構成する [containerlab](https://containerlab.dev/) シナリオ。各 PE は自分の配下の customer MAC を BGP EVPN RT2 (MAC/IP, AFI 25 / SAFI 70) として自分の End.DT2U service SID 付きで広告し、BUM flood の宛先を RT3 (Inclusive Multicast) として自分の End.DT2M SID 付きで広告する。相手の RT2 をインストールしてユニキャスト L2 フレームを、相手の RT3 をインストールして broadcast / unknown-unicast を相手へ転送する。2 つの customer host は同一サブネットに属し、SRv6 コアをまたいで L2 で bridge される。コントローラも FRR もなく、BGP EVPN だけで成立する stretched broadcast domain となる。

## トポロジ

```mermaid
graph LR
    CET["ce-tokyo<br/>10.0.0.10<br/>aa:bb:cc:00:00:10"]
    PET["pe-tokyo<br/>Vinbero PE<br/>End.DT2U fd00:100:0:2::"]
    CORE["core<br/>IPv6 backbone"]
    PEO["pe-osaka<br/>Vinbero PE<br/>End.DT2U fd00:200:0:2::"]
    CEO["ce-osaka<br/>10.0.0.20<br/>aa:bb:cc:00:00:20"]

    CET --- PET
    PET --- CORE
    CORE --- PEO
    PEO --- CEO
```

1 つの bridge domain (bd 100) を SRv6 上に伸ばす。両 PE は provider AS 65100 に属し、loopback (`2001:db8:ff::1` / `::2`) で iBGP を張って EVPN family を運ぶ。`core` は外側ヘッダだけで転送する素の IPv6 ルータ。

## 何を確認するか

1. BGP EVPN による MAC と flood 宛先の交換。各 PE は相手の customer MAC を RT2 で学習し (`fdb_map` の remote エントリが相手の End.DT2U SID を segment に持つ `bd_peer` を指す)、相手の BUM flood 宛先を RT3 で学習する (相手の End.DT2M SID へ向かう 2 つ目の `bd_peer`)。SAFI 70 のセッションと RT2 / RT3 の SRv6 L2 Service TLV + PMSI の decode がすべて動作する。
2. データプレーンの双方向通信。`ce-tokyo` と `ce-osaka` が stretched L2 domain 越しに ping でき、フレームは相手の End.DT2U SID へ H.Encaps.L2 され (core 上で外側 DA を capture して確認)、相手側の bridge に decap される。BGP で学習した RT2 が実際に L2 転送経路を駆動する。
3. BUM flood。customer host に static ARP はなく、ARP broadcast が EVPN 越しに相手の End.DT2M SID へ flood されて動的に解決し、その後ユニキャストが RT2 経路に乗る。flood そのものを見るため、ce-tokyo は 3 回の ping のそれぞれの直前に busybox の `ip neigh flush` で ce-osaka のエントリを消す。各 ping は broadcast の ARP request から始まり、core はそれが pe-osaka の End.DT2M SID へ encap されたものを capture しなければならない。capture は ping の前に開いていて、ping の後もまだ動いている必要がある。
4. 再起動をまたぐ binding と locator。pe-osaka の vinberod を再起動し、`vbctl vrf-bgp bind` も `vbctl locator create` もやり直さない。binding と LOC1 (source locator) は state file から戻り、pe-tokyo の RT2 が ce-tokyo の MAC を再び bd 100 に入れる。`state.json` からは `br100`、`hl2` の回線、`bgp advertise-evpn-*` の経路も戻るが、`vbctl sid create` で作った `END_DT2` と `END_DT2M` の SID は map のみのエントリなので `settings.pin_maps.enabled` が無いと残らない。`test.sh` は再起動後の control plane と RT2 の FDB 反映を確認し、data plane の decap は再テストしない（[persistence.md](../../../../docs/design/ja/persistence.md)）。

`test.sh` は最初に、core の link での capture に使う tcpdump が core にあることを確かめる。core は起動時に `apk add` で tcpdump を取得し、失敗すると最大 5 回まで繰り返し、出力を `/tmp/apk.log` に残す。それでも無ければ core の start script はエラーで終わるが、containerlab はそのまま deploy を続けるので、test がこの確認で失敗し、core の `/tmp/apk.log` を表示する。test 自身は何も install しない。

CI の step が失敗すると、`diagnostics.sh` が両 PE の vinberod の log 全体と vbctl / ip / bridge の状態、core の道具の有無と `/tmp/apk.log`、`resolv.conf`、全ノードのアドレス・経路・neighbour を出力する。

## スコープ

RT2 (ユニキャスト) と RT3 (Inclusive Multicast / BUM flood)。customer host は flood 越しに ARP を動的解決する。このシナリオでは multi-homing（RT4 / ESI / DF election、[evpn-multihoming](../evpn-multihoming/)）とデータプレーンで学習した MAC の自動広告（`bgp.global.evpn_auto_advertise`）は使わない。各 PE は起動時に自分の customer MAC と flood 宛先を明示的に広告する。

## 実行

```bash
cd examples/interop-clab
make all SCENARIO=evpn-2site      # build + deploy + test + destroy
# または個別に:
make build  SCENARIO=evpn-2site
make deploy SCENARIO=evpn-2site
make test   SCENARIO=evpn-2site
make destroy SCENARIO=evpn-2site
```

Docker、containerlab、sudo が必要。`vrf` カーネルモジュールは不要 (L2VPN なので customer VRF を作らない)。

## 構成の仕組み

各 PE (`pe-*/start.sh` と `pe-*/vinbero.yml` を参照):

- customer 側ポート (`eth2`) を `br100` 経由で bd 100 に bridge し、`hl2` (headend-L2) エントリを登録する。あわせて、core からのフレームを `br100` に decap する `END_DT2` SID (ユニキャスト) と `END_DT2M` SID (BUM flood) を登録する。
- bd 100 (VRF `evi-100` の bridge facet) を EVPN import route target `65000:100` に、`start.sh` の `vbctl vrf-bgp bind` で bind する。bind より先に届いた相手の RT2/RT3 は到着時に drop され、bind で import RT が加わった時点で BGP RIB から replay される。`br100` を attach した直後、SID / headend の設定より前に bind しておくことで、その最初の空白を避ける。
- `vbctl bgp advertise-evpn-mac` で自分の customer MAC を自分の End.DT2U SID 付きで、`vbctl bgp advertise-evpn-imet` で flood 宛先を自分の End.DT2M SID 付きで広告する。

受信した RT2 は `fdb_map[bd, peer-MAC] → bd_peer(End.DT2U SID)` をインストールし、XDP headend がユニキャストフレームをその SID へ H.Encaps.L2 する。受信した RT3 は flood 用の `bd_peer(End.DT2M SID)` をインストールし、TC の BUM 経路が peer ごとの clone でそこへ複製する。
