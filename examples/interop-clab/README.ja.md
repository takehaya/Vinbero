# Vinbero の interop ラボ (containerlab)

interop テストを集めたライブラリです。各ラボでは Vinbero を独立した第三者のルーティング実装と peer させ、両者が wire 上で相互運用できることを確かめます。対象は control plane と data plane の両方です。BGP と RFC 9252 の SRv6 Service TLV、および SRv6 上を流れる実トラフィックを検証します。

テスト対象の実装は常に Vinbero です。peer には、各シナリオが対象とする機能をいちばんよく試せる独立した実装を使います。現在は FRRouting で、FRR にない機能を持つ peer が今後のシナリオで必要になれば、SR Linux などを使います。このため peer はシナリオごとに決まり、ラボ全体で決まることはありません。

```mermaid
graph LR
    CE_A[顧客拠点 A] --- VIN["Vinbero PE<br/>(テスト対象)"]
    VIN === CORE[プロバイダの core]
    CORE === PEER["第三者の PE<br/>(FRR / SR Linux / …)"]
    PEER --- CE_B[顧客拠点 B]
```

各シナリオは `scenarios/<name>/` にあり、共有の `Makefile` から `SCENARIO` 変数で選んで動かします。ただし `usid-te-3node` は、PE の設定に `usid-l3vpn-2site` のファイルを使います。

## シナリオ

各行から、そのシナリオの README へリンクしています。

| シナリオ | peer | 証明すること |
|----------|------|----------------|
| [`l3vpn-2site`](scenarios/l3vpn-2site/README.ja.md) | FRR 10.2.1 | 2 拠点の SRv6 L3VPN です。VPNv4/VPNv6 の Service TLV の encode と decode (RFC 9252 §4 の transposition) と、SRv6 の data plane を双方向に通す ping を確かめます。 |
| [`l3vpn-2site-auto`](scenarios/l3vpn-2site-auto/README.ja.md) | FRR 10.2.1 | 同じ L3VPN ですが、Vinbero は `pkg/bgp/export` の exporter を通じて、設定 (`auto_advertise` と `vbctl vrf-bgp bind` の binding) から VRF の経路を自動で originate します。`vbctl` の advertise は呼びません。 |
| [`l3vpn-2site-gr`](scenarios/l3vpn-2site-gr/README.ja.md) | FRR 10.2.1 | auto-advertise の L3VPN に `settings.graceful_restart` を加えたものです。CE が 2 ms ごとに ping している間に vinberod を SIGTERM と SIGKILL で再起動し、FRR が graceful restart の helper になります。ping は 1 つも失われてはいけません。 |
| [`usid-l3vpn-2site`](scenarios/usid-l3vpn-2site/README.ja.md) | FRR 10.2.1 | uSID (NEXT-C-SID F3216、RFC 9800) を使う 2 拠点の L3VPN です。両 PE が uSID の locator を使い、経路は RFC 9252 の SID Structure を載せ、Vinbero は H.Encaps.Red を設置します。wire 上に SRH はありません。 |
| [`usid-te-3node`](scenarios/usid-te-3node/README.ja.md) | FRR 10.2.1 ×2 | Color で VPNv4 経路を中継 uN 経由の SR Policy に割り当て、service SID を畳み込める場合と SRH を使う場合の宛先とパケット長を uN の両側で比べます。 |
| [`ecmp-2site`](scenarios/ecmp-2site/README.ja.md) | FRR 10.2.1 ×2 | dual-homed の遠端拠点です。2 台の FRR PE が 1 つの prefix を広告し、Vinbero がそれらを ECMP group にまとめて flow を両方に分散します。切れた path は SRv6 の prober が数百ミリ秒でマスクします。 |
| [`sr-policy-2site`](scenarios/sr-policy-2site/README.ja.md) | FRR 10.2.1 | Color による SR Policy の steering (RFC 9256 / RFC 9252 §8) です。FRR が経路に Color Extended Community を付け、Vinbero はその経路を、operator が定義した SR Policy に steer します。その SR Policy は 2 segment の service chain を持ちます。 |
| [`sr-policy-bgp-2site`](scenarios/sr-policy-bgp-2site/README.ja.md) | Vinbero | BGP (SAFI 73) による edge 同士の SR Policy の交換です。両 PE が SR Policy を広告して受信し、L3VPN のトラフィックを共有の TE waypoint 経由で steer します。SR Policy の受信と decode の処理を試します。 |
| [`evpn-2site`](scenarios/evpn-2site/README.ja.md) | Vinbero | SRv6 EVPN L2VPN (ELAN) です。RT2 (MAC/IP) の unicast と RT3 (Inclusive Multicast) の BUM flood を扱い、stretched broadcast domain を BGP EVPN だけで signal します。 |
| [`evpn-rt5-irb-2site`](scenarios/evpn-rt5-irb-2site/README.ja.md) | Vinbero | guide の RT5 と IRB の例を書かれたとおりに実行します。各 PE の対称 IRB gateway で、2 つの subnet を RT5 (subnet) と RT2 (host) により SRv6 越しにルーティングし、host の学習前後、vinberod の再起動、片方の PE の非対称 IRB を確かめます。 |
| [`evpn-irb-usid-ha`](scenarios/evpn-irb-usid-ha/README.ja.md) | FRR | FRR が Vinbero の PE 間で EVPN 経路を、第 3 の PE との間で VPNv4 経路を反射します。vinberod を SIGKILL で停止して再起動する間も、両方の経路で ping が 1 つも失われないことを確かめます。 |
| [`evpn-multihoming`](scenarios/evpn-multihoming/README.ja.md) | Vinbero | SRv6 EVPN の multi-homing です。dual-homed の CE に対する RT4 (Ethernet Segment) と、DF election、split-horizon を確かめます。 |
| [`cplane-plugin-2site`](scenarios/cplane-plugin-2site/README.ja.md) | Vinbero | operator 独自の SRv6 endpoint behavior を end to end で動かします。一方の node の control plane plugin が IANA の Private Use の codepoint を載せた経路を広告し、もう一方の node の plugin がその codepoint を claim して転送状態を宣言します。トラフィックは、plugin が置いたからこそ存在する転送状態を通ります。 |
| [`mup-2site`](scenarios/mup-2site/README.ja.md) | Vinbero | SRv6 MUP (SAFI 85、`draft-mpmz-bess-mup-safi` / RFC 9433) です。MUP の controller が UE の session の状態を iBGP で signal し、GW/PE の node が SRv6 GTP の data plane を設定し、模擬した gNB/DN の endpoint が実際の GTP-U ⇄ SRv6 のトラフィックを流します。 |
| [`mup-2site-multivrf`](scenarios/mup-2site-multivrf/README.ja.md) | Vinbero | MUP uplink の per-VRF スコープです。2 つの VPN が 1 台の Vinbero MUP-GW と 1 台の MUP-PE を共有し、N3 endpoint、TEID、UE と DN のアドレスまで同じにします。uplink のトラフィックを分けるのは、パケットが届いた GW の access interface だけです。 |

## ディレクトリ構成

```
examples/interop-clab/
├── README.md                 # このファイル。概要とシナリオの一覧
├── Makefile                  # 共有イメージのビルドと、シナリオの deploy、test、destroy
├── images/                   # 共有のコンテナイメージ。実装ごとに 1 つの subdir
│   ├── vinbero/Dockerfile     # vinberod と vbctl の実行用イメージ
│   └── frr/                   # FRR の peer 用イメージ
│       ├── Dockerfile
│       └── daemons
└── scenarios/                 # シナリオごとに 1 つの subdir (上の表を参照)
    ├── l3vpn-2site/
    │   ├── README.md          # このシナリオの詳しい文書 (と README.ja.md)
    │   ├── clab.yml           # containerlab のトポロジ
    │   ├── test.sh            # シナリオの検査
    │   ├── core/start.sh
    │   ├── frr/{frr.conf,start.sh}
    │   └── vinbero/{vinbero.yml,start.sh}
    ├── l3vpn-2site-auto/
    ├── l3vpn-2site-gr/
    ├── usid-l3vpn-2site/
    ├── usid-te-3node/
    ├── ecmp-2site/
    ├── sr-policy-2site/
    ├── sr-policy-bgp-2site/
    ├── evpn-2site/
    ├── evpn-rt5-irb-2site/
    ├── evpn-irb-usid-ha/
    ├── evpn-multihoming/
    ├── cplane-plugin-2site/
    ├── mup-2site/
    └── mup-2site-multivrf/
```

`images/` は実装ごとに分けてあるので、将来の `images/srlinux/` もそのまま追加できます。
共有イメージは一度ビルドすれば、すべてのシナリオで使い回されます。

## 前提条件

* Docker
* [containerlab](https://containerlab.dev/install/)
* `sudo` (containerlab が必要とします)
* `python3` (シナリオが router の JSON 出力を解析することがあります)

Vinbero の実行用イメージは、リポジトリから直接ビルドします。
BPF の object は `pkg/bpf/` の下に commit してあり、`go:embed` で埋め込まれるので、`make bpf-gen` は要りません。

## 実行

```bash
make build                       # 共有のコンテナイメージをビルドする
make deploy                      # 既定のシナリオを立ち上げる
make test                        # シナリオの検査を実行する
make destroy                     # シナリオを撤去する

make all                         # build + deploy + test + destroy
make all SCENARIO=l3vpn-2site     # シナリオを明示して選ぶ
```

`SCENARIO` の既定値は `l3vpn-2site` です。ほかの target は次のとおりです。

| Target           | 動作                                                       |
|------------------|--------------------------------------------------------------|
| `make scenarios` | `scenarios/` の下にある使えるシナリオを一覧表示します。             |
| `make status`    | 選んだシナリオの BGP と headend の状態を出力します。          |
| `make logs`      | 選んだシナリオの daemon のログを出力します。              |
| `make reload`    | 選んだシナリオを `destroy` してから `deploy` します。               |

コンテナの名前は `clab-<scenario>-<node>` の形で、たとえば `clab-l3vpn-2site-pe-tokyo` になります。

## FRR の peer と VPNv4

Vinbero は VPNv4 の経路を IPv6 の next hop で送ります。RFC 8950 の仕様上、この経路を送れる相手は Extended Next Hop Encoding capability に VPNv4 を含めた peer に限られます。FRR が global な IPv6 アドレス指定の neighbor に対してこの capability を載せるには、`neighbor <peer> capability extended-nexthop` の設定が必要です。本リポジトリの FRR 設定には、すべてこの指定を入れています。設定を省くと BGP セッションは確立して VPNv6 は通りますが、VPNv4 の経路は FRR に届きません。その場合、vinberod は対象の peer と `vpnv4` を示した warning を出力します。詳細は [srv6_bgp.md](../../docs/design/ja/srv6_bgp.md#vpnv4-の経路と-extended-next-hop-encoding) を参照してください。

## シナリオの追加方法

1. 少なくとも `clab.yml` と `test.sh` を含む `scenarios/<name>/` を作ります。
2. トポロジの `name:` をシナリオ名にして (`name: <name>`)、コンテナの名前を `clab-<name>-<node>` にし、ほかのシナリオと衝突しないようにします。
   `test.sh` でもその形でコンテナ名を参照します。
3. できるだけ `images/` の共有イメージを再利用します。
   まだイメージのない peer 実装がシナリオに必要な場合は、`images/<impl>/` を追加し、対応する `build-<impl>` target を `Makefile` に加えます。
4. `clab.yml` の `binds:` は `clab.yml` からの相対パスにします。
   `vinbero/start.sh` のような bind 元は `scenarios/<name>/` を基準に解決されます。
5. `test.sh` は単体で完結させます。
   sleep で待たずに readiness を確かめてから進み、最初に失敗した検査で 0 以外の終了コードを返して終わるようにします。
6. 上のシナリオ一覧の表に行を追加し、シナリオを説明する `scenarios/<name>/README.md` を加えます。

`make all SCENARIO=<name>` で実行します。
