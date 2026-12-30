# evpn-2site (BGP EVPN SRv6 L2VPN、Vinbero ⇄ Vinbero)

*(English: [README.md](./README.md))*

2 台の Vinbero PE が SRv6 EVPN L2VPN (ELAN) を構成する [containerlab](https://containerlab.dev/) シナリオです。各 PE は配下の customer MAC を BGP EVPN RT2（MAC/IP、AFI 25 / SAFI 70）として広告します。このとき自分の End.DT2U service SID を付けます。あわせて、BUM flood の宛先を End.DT2M SID 付きの RT3（Inclusive Multicast）として広告します。相手の RT2 をインストールしてユニキャスト L2 フレームを転送します。同様に相手の RT3 をインストールし、broadcast と unknown-unicast を相手へ転送します。2 つの customer host は同一サブネットに属し、SRv6 コアをまたいで L2 で bridge されます。コントローラも FRR も使わず、BGP EVPN だけで成立する stretched broadcast domain です。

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

1 つの bridge domain (bd 100) を SRv6 上に伸ばします。両 PE は provider AS 65100 に属し、loopback（`2001:db8:ff::1` / `::2`）で iBGP を張って EVPN family を運びます。`core` は外側ヘッダだけで転送する素の IPv6 ルータです。

## 何を確認するか

1. BGP EVPN による MAC と flood 宛先の交換を確認します。各 PE は相手の customer MAC を RT2 で学習し、`fdb_map` の remote エントリが相手の End.DT2U SID を segment に持つ `bd_peer` を指します。また、相手の BUM flood 宛先を RT3 で学習し、相手の End.DT2M SID へ向かう 2 つ目の `bd_peer` を作成します。これにより、SAFI 70 のセッションと RT2 / RT3 の SRv6 L2 Service TLV + PMSI の decode がすべて動作することを確かめます。
2. データプレーンの双方向通信を確認します。`ce-tokyo` と `ce-osaka` が stretched L2 domain 越しに `ping` でき、フレームは相手の End.DT2U SID へ H.Encaps.L2 されて相手側の bridge に decap されます。外側 DA は core 上でキャプチャして検証します。BGP で学習した RT2 が実際に L2 転送経路を駆動します。
3. BUM flood を確認します。customer host に static ARP はなく、ARP broadcast が EVPN 越しに相手の End.DT2M SID へ flood されて動的に解決し、その後ユニキャストが RT2 経路に乗ります。flood そのものを確認するため、ce-tokyo は 3 回の `ping` の直前に毎回 busybox の `ip neigh flush` で ce-osaka のエントリを消します。各 `ping` は broadcast の ARP request から始まり、core は pe-osaka の End.DT2M SID へ encap されたパケットをキャプチャする必要があります。キャプチャは `ping` の前に開いており、`ping` の後も継続して動作している必要があります。
4. 再起動をまたぐ binding と locator を確認します。pe-osaka の `vinberod` を再起動し、`vbctl vrf-bgp bind` も `vbctl locator create` もやり直しません。binding と LOC1（source locator）は state file から戻り、pe-tokyo の RT2 が ce-tokyo の MAC を再び bd 100 に入れます。`state.json` からは `br100`、`hl2` の回線、`bgp advertise-evpn-*` の経路も戻りますが、`vbctl sid create` で作った `END_DT2` と `END_DT2M` の SID は map のみのエントリなので `settings.pin_maps.enabled` がないと残りません。`test.sh` は再起動後の control plane と RT2 の FDB 反映を確認し、data plane の decap は再テストしません。詳細は [persistence.md](../../../../docs/design/ja/persistence.md) を参照してください。

`test.sh` は最初に、core のリンクでのキャプチャに使う `tcpdump` が core にあることを確かめます。core は起動時に `apk add` で `tcpdump` を取得し、失敗すると最大 5 回まで再試行して出力を `/tmp/apk.log` に残します。それでも取得できない場合、core の start script はエラー終了しますが containerlab は deploy を続行します。そのため、テストはこの確認で失敗し、core の `/tmp/apk.log` を表示します。テスト自身は何もインストールしません。

CI の step が失敗すると、`diagnostics.sh` が各種状態を出力します。対象は、両 PE の `vinberod` ログ全体と `vbctl` / `ip` / `bridge` の状態、core のツールの有無と `/tmp/apk.log`、`resolv.conf`、全ノードのアドレス・経路・neighbour です。

## スコープ

対象は RT2（ユニキャスト）と RT3（Inclusive Multicast / BUM flood）です。customer host は flood 越しに ARP を動的解決します。このシナリオでは multi-homing（RT4 / ESI / DF election、詳細は [evpn-multihoming](../evpn-multihoming/)）は使いません。データプレーンで学習した MAC の自動広告（`bgp.global.evpn_auto_advertise`）も無効です。各 PE は起動時に自分の customer MAC と flood 宛先を明示的に広告します。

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

Docker、`containerlab`、`sudo` が必要です。L2VPN なので customer VRF を作らず、`vrf` カーネルモジュールは不要です。

## 構成の仕組み

各 PE は `pe-*/start.sh` と `pe-*/vinbero.yml` で次のように構成します。

- customer 側ポート（`eth2`）を `br100` 経由で bd 100 に bridge し、`hl2`（headend-L2）エントリを登録します。あわせて、core からのフレームを `br100` に decap する `END_DT2` SID（ユニキャスト）と `END_DT2M` SID（BUM flood）を登録します。
- bd 100（VRF `evi-100` の bridge facet）を `start.sh` の `vbctl vrf-bgp bind` で EVPN import route target `65000:100` に bind します。bind より先に届いた相手の RT2/RT3 は到着時に drop され、bind で import RT が加わった時点で BGP RIB から replay されます。`br100` を attach した直後、SID と headend の設定より前に bind しておくことで、その最初の空白を避けています。
- `vbctl bgp advertise-evpn-mac` で自分の customer MAC を End.DT2U SID 付きで広告し、`vbctl bgp advertise-evpn-imet` で flood 宛先を End.DT2M SID 付きで広告します。

受信した RT2 は `fdb_map[bd, peer-MAC] → bd_peer(End.DT2U SID)` をインストールし、XDP headend がユニキャストフレームをその SID へ H.Encaps.L2 します。受信した RT3 は flood 用の `bd_peer(End.DT2M SID)` をインストールし、TC の BUM 経路が peer ごとの clone でそこへ複製します。
