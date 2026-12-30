# sr-policy-bgp-2site (edge 同士の SR Policy 交換と TE、Vinbero ⇄ Vinbero)

*(English: [README.md](./README.md))*

両 edge に Vinbero PE を配置する [containerlab](https://containerlab.dev/) シナリオです。BGP (SAFI 73) で SR Policy を交換し、共有 TE waypoint 経由で L3VPN 通信を行います。operator がローカルで SR Policy を定義する [sr-policy-2site](../sr-policy-2site/) とは異なり、ここでは各 PE が自分宛の SR Policy を広報します。相手 PE はそれを受信（origin BGP）して steering します。これにより、実 BGP セッション上で受信・デコード経路と edge 同士の双方向 TE を検証します。

separate な controller (srctl) や FRR は使いません。2 つの edge が VPN 経路も SR Policy も自分たちで交換します。

## トポロジ

```mermaid
graph LR
    CET["ce-tokyo<br/>10.1.0.10"]
    PET["pe-tokyo<br/>Vinbero PE"]
    CORE["core<br/>IPv6 backbone"]
    WP["waypoint<br/>SRv6 End<br/>fd00:300:0:ee::1"]
    PEO["pe-osaka<br/>Vinbero PE"]
    CEO["ce-osaka<br/>10.2.0.10"]

    CET --- PET
    PET --- CORE
    CORE --- PEO
    PEO --- CEO
    CORE --- WP
```

両 PE は AS 65100 で loopback 越しに iBGP を張ります。1 つのセッションで VPNv4/VPNv6（L3VPN）と SR Policy（SAFI 73）の両方を運びます。core は plain な IPv6 router、waypoint は SRv6 End ノード（iproute2 `seg6local`）です。コンテナ名は `clab-sr-policy-bgp-2site-<node>` です。

## 仕組み

1. 各 PE が自分の顧客 prefix を color 100 付きの VPN 経路として広報します。next hop は自分の loopback です。
2. 各 PE が自分宛の SR Policy を広報します。`{color 100, endpoint = 自分の loopback, segments = [waypoint End SID]}` です。
3. 相手 PE が両方を受信します。color 付き経路 (next hop = 相手 loopback) と、同じ {color, endpoint} を持つ SR Policy (origin BGP) が揃い、経路が policy に解決して `policy_id` が headend エントリに stamp されます。
4. 転送時、headend が waypoint End SID を service SID の前に合成します。outer DA は waypoint End SID になり、パケットは core から waypoint へ寄り道してから相手 PE の service SID へ向かいます。
5. waypoint の End が Segments Left を減らして次の SID (service SID) へ DA を書き換え、core 経由で相手 PE へ送ります。相手 PE の End.DT4 が `vrf-cust` へ decap します。

両方向とも最短路（pe-tokyo ↔ core ↔ pe-osaka）ではなく waypoint を経由します。したがって、BGP で配った SR Policy による SR-TE 経路を通ることが分かります。

## global VRF

このシナリオには import route target を持つ VRF binding がありません。そのため受信した VPN 経路はすべて default-allow で受け入れられ、global VRF に入ります。CE 側のポート（`eth2`）にも access circuit がないため、そのパケットも global VRF で引かれます。`test.sh` は両 PE で `headend-v4 list --vrf global` を実行してその経路を確認します。

テナントの VRF として動かすには、まず CE 側のポートを `vbctl vrf ac-add` でその VRF の access circuit にします。次に、経路の route target を import する binding を VRF に置きます。こうすると経路はその VRF にだけ入り、global VRF のパケットからは届かなくなります。

## 実行

Docker、`containerlab`、`sudo` が必要です。`examples/interop-clab/` から実行します。

```bash
make all SCENARIO=sr-policy-bgp-2site
```

`make build|deploy|test|destroy SCENARIO=sr-policy-bgp-2site` で個別実行できます。`bash scenarios/sr-policy-bgp-2site/diagnostics.sh` は全ノードの状態を出力し、CI は step が失敗するとこれを実行します。両 PE の vinberod の log 全体と SR Policy の状態、waypoint の道具の有無と `/tmp/apk.log`、`resolv.conf`、全ノードの経路です。

## `test.sh` の検証項目

本検証の前に、`test.sh` は waypoint に iproute2 の `ip` と `tcpdump` があることを確認します。busybox の `ip` は `seg6local` の End SID を設定できず、`tcpdump` は経由パケットのキャプチャに必要です。waypoint は起動時に `apk add` で両方を取得し、失敗すると最大 5 回まで再試行して出力を `/tmp/apk.log` に残します。それでも取得できない場合、start script はエラー終了しますが containerlab は deploy を続行します。そのため、テストはこの事前確認で失敗し、waypoint の `/tmp/apk.log` を表示します。

1. SR Policy が edge 同士で交換されます。pe-tokyo は pe-osaka の SR Policy を、pe-osaka は pe-tokyo の SR Policy を、それぞれ origin bgp・transport = waypoint End SID で学習します。
2. color 経路が学習済み policy に解決します。各 PE の `headend_v4` map に相手の prefix が入り、policy に active candidate が付きます。
3. データ面が双方向で TE されます。`ce-tokyo ↔ ce-osaka` の ping が両方向通り、waypoint との link で捕捉したパケットの outer DA が waypoint End SID になります。これが SR-TE で waypoint を経由している証明です。

pass すると `RESULT: 10 passed, 0 failed` が出ます。

## 注記

- 両 PE が Vinbero なので、color 付き VPN 経路の広報には `vbctl bgp advertise-vpn --color` を使います。受信側はその color を見て steering します。
- waypoint の End SID は両方向で共有する 1 つの TE 経由点です。segment list は両 PE とも `[fd00:300:0:ee::1]` で、service SID は転送時に合成されます。
- controller を第三者実装に替える場合は、SR Policy を話せる実装 (Cisco IOS XR / Nokia SR OS / GoBGP) を peer に置けます。FRR は SR Policy SAFI 73 非対応なので使えません。
- `l3vpn-2site` 同様、XDP は generic モードで attach します。各 `start.sh` に設定の詳細を inline コメントで記しています。
