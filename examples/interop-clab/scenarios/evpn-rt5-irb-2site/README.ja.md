# evpn-rt5-irb-2site (EVPN RT5・IRB subnet 間ルーティング、Vinbero ⇄ Vinbero)

*(English: [README.md](./README.md))*

[RT5 と IRB で subnet 間をルーティングする](../../../../docs/design/ja/srv6_bgp.md#rt5-と-irb-で-subnet-間をルーティングする) の手順を 2 台の Vinbero PE でそのまま実行する [containerlab](https://containerlab.dev/) シナリオです。
各 PE は subnet を 1 つずつ収容し、bridge に L3 VRF `blue` の IRB gateway を持ちます。
自分の subnet と gateway のアドレスを EVPN RT5 で、学習した host を L3 service SID 付きの RT2 で広報します。
相手の PE は、その subnet の host を 1 つも知らないうちから RT5 で subnet へルーティングします。

## トポロジ

```mermaid
graph LR
    H1["host1<br/>10.1.0.10/24<br/>gw 10.1.0.1"]
    PE1["pe1<br/>Vinbero PE<br/>br100, BD 100<br/>LOC1 fd00:1::/48"]
    CORE["core<br/>IPv6 backbone"]
    PE2["pe2<br/>Vinbero PE<br/>br200, BD 200<br/>LOC1 fd00:2::/48"]
    H2["host2<br/>10.2.0.20/24<br/>gw 10.2.0.1"]

    H1 --- PE1
    PE1 --- CORE
    CORE --- PE2
    PE2 --- H2
```

両 PE は AS 65000 に属し、loopback (`2001:db8::1` / `::2`) で VPNv4 と EVPN の family の iBGP を張ります。
`core` は外側ヘッダだけで転送する素の IPv6 ルータです。
各 host の default route は自分の gateway を指します。

## 何を確認するか

`pe*/start.sh` はガイドと同じ順序で各 PE を設定します。最初に [BGP による L3VPN / EVPN のセットアップ例](../../../../docs/design/ja/getting_started.md#bgp-による-l3vpn--evpn-のセットアップ例) に沿って設定ファイルと underlay 経路を用意します。そのうえで bridge と L2 headend 回線を構成し、続いて各 PE で `vrf create`、`vrf-bgp bind`、`vrf irb-attach` を実行します。
各コマンドは `/var/log/setup.log` に記録され、どれかが失敗していれば `test.sh` は最初の確認で失敗します。
そのうえで `test.sh` は次の 6 項目を確認します。

1. RT5 だけの状態の確認: どちらの host もまだパケットを送っていない時点で、`vinbero vrf irb-list` に `L3_VRF` が `blue`、`MODE` が `symmetric` の gateway があることを確認します。同時に、`vinbero sid list` に `blue` の End.DT4 SID があり、`vinbero headend-v4 list --vrf blue` に相手の `/24` と gateway の `/32` が相手の End.DT4 SID を `SEGMENTS` に持って入っていて、host の `/32` はまだないことも確認します。
2. host route の学習: ガイドどおり各 host から gateway へ `ping` を送ります。これが各 host の最初のパケットです。すると pe1 に `10.2.0.20/32`、pe2 に `10.1.0.10/32`（RT2）が相手の End.DT4 SID へ向けて入ります。
3. host 同士の疎通: host1 と host2 が両方向に `ping` を送り合い、core で各 echo request が相手の End.DT4 SID へ encap されているのを確かめます。
4. RT5 だけを使う `ping`: 各 host に、まだ何も使っていない 2 つ目のアドレス `10.1.0.11` と `10.2.0.21` を付けます。入口の PE がそれに対して相手の `/24` しか持たないうちに、host1 から `10.2.0.21` へ、host2 から `10.1.0.11` へ `ping` を送ります。どちらの `ping` にも応答があり、echo request が相手の End.DT4 SID へ encap されていることを確かめます。
5. 再起動後の復旧: pe2 の `vinberod` を SIGTERM で止めます。pe1 が pe2 の経路を消したのを確かめてから、設定をやり直さずに新しい `vinberod` を起動します。pe2 は IRB の記録から gateway を戻し、End.DT4 SID も同じものを使います。再起動後に host2 が何も送らないうちに pe1 には pe2 の RT5 と host2 の RT2 が再び入り、`ping` も両方向に通ります。
6. 非対称 IRB: [IRB の転送](../../../../docs/design/ja/fdb_vrf.md#非対称-irb) のとおり pe1 を設定します。egress の BD 200（`br200`、port なし）が RT `65000:200` の RT2 を import し、`10.2.0.0/24` の gateway を持ち、両方の gateway を `--mode asymmetric` にします。すると pe1 の br200 に、pe2 の RT2 から host2 のアドレスと MAC の neighbour が入ります。pe1 は host1 のパケットを BD 200 へルーティングして pe2 の End.DT2U SID へ L2 で encap し、core でそれを確かめます。pe1 の br100 の neighbour には host1 が残り、pe1 の host1 の RT2 からは L3 SID が消えるため、pe2 は `10.1.0.10/32` を消して pe1 の RT5 の `/24` で応答を返します。
   なお、pe1 には br200 の connected な `10.2.0.0/24` と `10.2.0.1/32` も入って RT5 で広報されますが、pe2 は自 subnet の通信をそのままローカルで配送します。詳細は [connected prefix](../../../../docs/design/ja/vrf.md#connected-prefix-と自分のアドレス) を参照してください。このステップではそれ以上は検証しません。

CI の step が失敗すると、`diagnostics.sh` が各種状態を出力します。両 PE の setup log と `vinberod` のログ全体に加え、`vinbero`・`ip`・`bridge` の状態を出します。さらに core のツールの有無と、全ノードのアドレス・経路・neighbour も出力します。

## スコープ

IPv4 のみで、L3 VRF は 1 つ、host は PE ごとに 1 台です。
RT5 には router MAC を載せず、`--evpn-rt5-dt46` は使わずに End.DT4 を使います。
このシナリオはログの内容を確認しません。ログには、この構成で想定される warning が出力されます。
各 PE は相手の bridge domain の RT に bridge domain を bind していません。そのため、相手の RT2 と RT3 を受け取るたびに `EVPN route is not usable` の warning が出ます。それでも該当する RT2 の host route は `blue` に入ります。
また、相手の経路が届いた後に binding を作成した PE では、warning が 1 回出力されます。EVPN route target を持つ binding が揃うまで、RT5 と host route を global VRF に入れるためです。

## 実行

```bash
cd examples/interop-clab
make all SCENARIO=evpn-rt5-irb-2site      # build + deploy + test + destroy
# 1 段ずつ実行する場合:
make build   SCENARIO=evpn-rt5-irb-2site
make deploy  SCENARIO=evpn-rt5-irb-2site
make test    SCENARIO=evpn-rt5-irb-2site
make destroy SCENARIO=evpn-rt5-irb-2site
```

Docker、`containerlab`、`sudo` に加え、`blue` 用の `vrf` カーネルモジュールが必要です。モジュールは `make deploy` が読み込みます。
