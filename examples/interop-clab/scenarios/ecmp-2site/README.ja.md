# ecmp-2site (ECMP path group と prober fast reroute、Vinbero <-> FRR ×2)

*(English: [README.md](./README.md))*

遠端のカスタマーサイトが独立した 2 台の FRR PE に dual-home され、両方が同じ prefix を広告する [containerlab](https://containerlab.dev/) シナリオです。Vinbero PE は 2 本の VPNv4 path を 1 つの ECMP path group に集約します。各 flow は inner 5-tuple hash で両 PE に分散し、あわせて各 path で SRv6 liveness prober を動作させます。片方の FRR PE の underlay を経路途中で切断すると、prober が数百ミリ秒でその path をマスクします。iBGP の hold time は 30 秒に設定しており、トラフィックを救うには意図的に遅すぎる値です。

## トポロジ

```mermaid
graph LR
    CET["ce-tokyo<br/>10.1.0.10-21"]
    PET["pe-tokyo<br/>Vinbero PE<br/>fd00:100::/48"]
    CORE["core<br/>IPv6 backbone"]
    PEA["pe-osaka-a<br/>FRR PE<br/>fd00:200::/48"]
    PEB["pe-osaka-b<br/>FRR PE<br/>fd00:300::/48"]
    LAN["lan-osaka<br/>L2 bridge"]
    CEO["ce-osaka<br/>10.2.0.10"]

    CET --- PET
    PET --- CORE
    CORE --- PEA
    CORE --- PEB
    PEA --- LAN
    PEB --- LAN
    LAN --- CEO
```

3 台の PE はすべてプロバイダ AS 65100 に属します。Vinbero は両 FRR PE と loopback 間で iBGP を張ります。各 FRR PE は共有サイト LAN の connected な `10.2.0.0/24` を export します。その際、固有の RD（`65200:200` / `65300:200`）と固有の locator（`fd00:200::/48` / `fd00:300::/48`）、共通の route target `65000:200` を使います。

## 検証内容

1. 受信側の ECMP 集約を確認します。RD も SID も異なる同一 prefix の 2 広告が、last-write-wins ではなく member 2 本の 1 group に載ります。
2. per-flow の分散を確認します。inner source が異なる 12 本の ping flow が両 member に hash され、両 FRR PE が実際に encap 済みトラフィックを受け取ることを assert します。
3. prober の生存監視を確認します。`vbctl prober status` に path ごとの probe（宛先は各 FRR PE の loopback）が up で並びます。
4. fast reroute を確認します。`core` が pe-osaka-b 向けの経路を削除すると、prober が 100 ms probe を 3 回喪失して path をマスクし、BGP がまだ両 path を信じている間に全 flow が pe-osaka-a 経由で流れ続けます。admin link down は veth 両端の IPv6 アドレスを flush してラボを path 障害以上に壊すため使いません。
5. 復旧を確認します。経路を戻すと 3 回連続応答で path が復帰し、分散が再開します。

## global VRF

このシナリオには import route target を持つ VRF binding がありません。そのため受信した VPN 経路は default-allow で受け入れられ、global VRF に入ります。CE 側のポート（`eth2`）にも access circuit がないため、そのパケットも global VRF で引かれます。`test.sh` はその経路を global VRF で確認します。group の trigger が素の prefix であれば global VRF の trigger であり、テナントの VRF の trigger は `<prefix> vrf <名前>` と表示されます。

テナントの VRF として動かすには次の 2 つを設定します。

1. `vbctl vrf ac-add` で CE 側のポート（`eth2`）をその VRF の access circuit にします。
2. `vbctl vrf-bgp bind` で、経路の route target を import する binding を VRF に置きます。こうすると経路はその VRF にだけ入り、global VRF のパケットからは届かなくなります。

## 実行方法

```bash
cd examples/interop-clab
make all SCENARIO=ecmp-2site
```

Docker、`containerlab`、`sudo` が必要です。ホスト kernel に `vrf` モジュールも必要になるため、`modprobe vrf` で読み込んでください。デプロイ済みのラボに対しては `make test SCENARIO=ecmp-2site` で assert だけを再実行できます。

CI の step が失敗すると、`diagnostics.sh` が各種状態を出力します。pe-tokyo の `vinberod` ログ全体と ECMP group・prober の状態に加え、pe-osaka-a と pe-osaka-b の BGP・SRv6 の状態と `frr.log` を出します。さらに全ノードのアドレス・経路・neighbour も出力します。
