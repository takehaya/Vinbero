# sr-policy-2site (color ベース SR Policy steering interop、Vinbero ⇄ FRR)

*(English: [README.md](./README.md))*

[l3vpn-2site](../l3vpn-2site/) を拡張した [containerlab](https://containerlab.dev/) シナリオです。RFC 9256 と RFC 9252 §8 に基づく color ベースの SR Policy steering を、マルチホップのサービスチェインで検証します。2 拠点 SRv6 L3VPN の上で、FRR が顧客経路に Color Extended Community を付与します。テスト対象の Vinbero は、その colored トラフィックを operator 定義の SR Policy へ steer します。SR Policy は core の End と FRR の End の 2 つの transport segment を持ちます。転送時に FRR の service SID の前に両方を合成します。これにより、core の End から FRR の End を経て End.DT4 へ至るサービスチェインを構成します。制御面（RFC 9256 best-path と `policy_id` indirection）、`vbctl bgp advertise-sr-policy` による広報、および XDP データ面の合成を end-to-end で検証します。

## トポロジ

```mermaid
graph LR
    CE_T["ce-tokyo<br/>10.1.0.10"]
    PE_T["pe-tokyo<br/>Vinbero PE<br/>(被テスト)"]
    CORE["core<br/>SRv6 waypoint<br/>End fd00:300:0:ee::1"]
    PE_O["pe-osaka<br/>FRR 10.2.1 PE<br/>End fd00:200:0:ee::1"]
    CE_O["ce-osaka<br/>10.2.0.10"]

    CE_T ---|"10.1.0.0/24"| PE_T
    PE_T ===|"seg1: outer DA<br/>fd00:300:0:ee::1"| CORE
    CORE ===|"End → seg2: outer DA<br/>fd00:200:0:ee::1"| PE_O
    PE_O ---|"10.2.0.0/24 (color 100)"| CE_O
```

ノード構成は単一 provider AS 65100・loopback iBGP で `l3vpn-2site` と同じです。core は本シナリオでは SRv6 の End 中継点も兼ねます。コンテナ名は `clab-sr-policy-2site-<node>` です。

## steering の仕組み

1. FRR が経路に color を付与します。`frr.conf` の `route-map vpn export SET-COLOR` が `set extcommunity color 100` を `10.2.0.0/24` の VPNv4 export に適用します。BGP next hop は FRR の loopback `2001:db8:ff::2` です。
2. Vinbero が 2 セグメントの local SR Policy を定義します。`vbctl sr-policy create --color 100 --endpoint 2001:db8:ff::2 --segments fd00:300:0:ee::1,fd00:200:0:ee::1` です。endpoint は経路の IPv6 next hop と一致する必要があります。
3. applier が `policy_id` を stamp します。color 100・next hop `2001:db8:ff::2` の `10.2.0.0/24` を受信すると SR Policy に解決し、その `policy_id` を headend エントリに stamp します。
4. XDP が転送時に合成します。headend が FRR の End.DT4 service SID の前に 2 つの transport SID を前置するため、encap 後のパケットは outer DA が `fd00:300:0:ee::1`（core の End）、SRH が `[service, FRR End, core End]` の逆順になります。
5. core が End で次のセグメントへ進めます。`core/start.sh` が `fd00:300:0:ee::1` に `seg6local action End` を設置し、Segments Left を 1 つ減らして outer DA を FRR の End `fd00:200:0:ee::1` に書き換え、pe-osaka へ転送します。
6. FRR が End と End.DT4 で decap します。`frr/start.sh` が `fd00:200:0:ee::1` に End localsid を設置し、service SID `fd00:200:0:1::` へ進めて End.DT4 が `vrf-cust` へ decap し ce-osaka へ届けます。

core の End SID は `fd00:300::/48`、FRR の End と service SID は `fd00:200::/48` に属します。pe-tokyo と core の static route が、それぞれ次ホップへ運びます。

## global VRF

このシナリオには import route target を持つ VRF binding がありません。そのため受信した VPN 経路はすべて default-allow で受け入れられ、global VRF に入ります。CE 側のポート（`eth2`）にも access circuit がないため、そのパケットも global VRF で引かれます。`test.sh` は `headend-v4 list --vrf global` でその経路を global VRF で確認します。

テナントの VRF として動かすには、まず CE 側のポートを `vbctl vrf ac-add` でその VRF の access circuit にします。次に、経路の route target を import する binding を VRF に置きます。こうすると経路はその VRF にだけ入り、global VRF のパケットからは届かなくなります。

## 実行

Docker、`containerlab`、`sudo` が必要です。`examples/interop-clab/` から次のコマンドを実行します。

```bash
make all SCENARIO=sr-policy-2site     # build + deploy + test + destroy
```

`make build|deploy|test|destroy SCENARIO=sr-policy-2site` で個別に実行でき、`make status|logs SCENARIO=sr-policy-2site` で BGP と daemon の状態をダンプできます。共有イメージは `../../images/` にあります。

## `test.sh` の検証項目

本検証の前に、`test.sh` は core に iproute2 の `ip` と `tcpdump` があることを確認します。busybox の `ip` は `seg6local` の End SID を設定できず、`tcpdump` はチェインのキャプチャに必要です。core は起動時に `apk add` で両方を取得し、失敗すると最大 5 回まで再試行して出力を `/tmp/apk.log` に残します。それでも取得できない場合、core の start script はエラー終了しますが containerlab は deploy を続行します。そのため、テストはこの事前確認で失敗し、core の `/tmp/apk.log` を表示します。

1. iBGP セッションが ESTABLISHED になります。
2. 2 セグメントの local SR Policy がインストールされます。`vbctl sr-policy list` に `fd00:300:0:ee::1` と `fd00:200:0:ee::1` の両方が出ます。
3. `vbctl bgp advertise-sr-policy` が実機で広報に成功します。これは encode 経路のスモークです。FRR 10.2 は SAFI 73 の受信に非対応なので、受信と decode の interop は gobgp の e2e テストでカバーします。
4. color 経路が policy に解決します。FRR の `10.2.0.0/24`（color 100）が Vinbero の `headend_v4` map に入り、SR Policy に active candidate が付きます。
5. steered チェインのデータ面を確認します。`ce-tokyo → ce-osaka` の ping が通り、tokyo→core では outer DA が core の End `fd00:300:0:ee::1`、core→osaka では FRR の End `fd00:200:0:ee::1` に書き換わります。outer DA がホップごとに変わることが、セグメントを 1 つずつ辿るサービスチェインの証明になります。
6. negative を確認します。color を持たず policy にマッチしない逆方向（`ce-osaka → ce-tokyo`）も通常の L3VPN として転送されます。color steering が無 color トラフィックを壊しません。
7. prober の probe が steered チェインを辿ることを確認します。SRv6 self-probe は policy の非終端 transport（core End）を埋め込んでから FRR の loopback に到達するので、core の waypoint End SID を消すと、PE 自体への疎通は完全に生きているのに数 probe 間隔で path が down になります。SID を戻すと path と steered データ面が復旧します。PE へ直行する probe ではこの故障は観測できません。transport の終端 segment（FRR 自身の End）は probe に含めません。endpoint ノードに着地する segment であり、Linux の End は自ノードが所有する address への転送を拒否するため、そこを通り抜けて loopback へ届く probe は成立しないからです。

pass すると `RESULT: 16 passed, 0 failed` が出ます。

## 注記

- SR Policy の transport list は Type B (SRv6 SID) が 2 本です。合成リストは RFC 9252 §8 に従い `<core End> ++ <FRR End> ++ <service SID>` となります。同一 locator 時の末尾 SID 省略最適化は使いません。
- steering は full H.Encaps です。合成した SRH に全 segment を載せます。
- core と FRR の End SID は `seg6local` で直接設置します。End behavior が Segments Left を減らして次の SID へ outer DA を書き換え、パケットをチェインに沿って進めます。
- `advertise-sr-policy` の受信側 interop は本シナリオでは検証できません。FRR 10.2 の BGP は address-family が ipv4 / ipv6 / l2vpn のみで SR Policy (SAFI 73) を受信しないためです。advertise → wire → decode の往復は `pkg/bgp/gobgp` の e2e テストで確認します。
- `l3vpn-2site` 同様、XDP は generic モードで attach します。containerlab の veth は native XDP に非対応のためです。`core/`、`frr/`、`vinbero/` の `start.sh` に残りの設定があり、各インラインコメントに説明があります。
