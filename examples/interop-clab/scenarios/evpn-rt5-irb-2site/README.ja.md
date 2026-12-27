# evpn-rt5-irb-2site — EVPN RT5 と IRB による subnet 間のルーティング (Vinbero ⇄ Vinbero)

*(English: [README.md](./README.md))*

[RT5 と IRB で subnet 間をルーティングする](../../../../docs/design/ja/srv6_bgp.md#rt5-と-irb-で-subnet-間をルーティングする) の例を、書かれたとおりに 2 台の Vinbero PE で実行する [containerlab](https://containerlab.dev/) シナリオです。
各 PE は subnet を 1 つずつ収容し、bridge に L3 VRF `blue` の IRB gateway を持ちます。
自分の subnet と gateway の address を EVPN RT5 で、学習した host を L3 service SID 付きの RT2 で広報します。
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

`pe*/start.sh` は guide の手順を同じ順で実行して各 PE を設定します。まず [BGP による L3VPN / EVPN のセットアップ例](../../../../docs/design/ja/getting_started.md#bgp-による-l3vpn--evpn-のセットアップ例) の設定ファイル、underlay の経路、bridge、L2 headend 回線を用意し、続いて節の PE ごとの `vrf create`、`vrf-bgp bind`、`vrf irb-attach` を実行します。
各コマンドは `/var/log/setup.log` に記録され、どれかが失敗していれば `test.sh` は最初の確認で失敗します。
そのうえで `test.sh` は次を確認します。

1. **RT5 だけの状態での guide の確認。** どちらの host もまだ packet を送っていない時点で、`vinbero vrf irb-list` に `L3_VRF` が `blue`、`MODE` が `symmetric` の gateway があり、`vinbero sid list` に `blue` の End.DT4 SID があり、`vinbero headend-v4 list --vrf blue` に相手の `/24` と gateway の `/32` が相手の End.DT4 SID を `SEGMENTS` に持って入っていて、host の `/32` はありません。
2. **host route。** guide のとおり各 host から gateway へ ping を送ります。これが各 host の最初の packet です。すると pe1 に `10.2.0.20/32`、pe2 に `10.1.0.10/32` (RT2) が相手の End.DT4 SID へ向けて入ります。
3. **host 同士。** host1 と host2 が両方向に ping を送り合い、core で各 echo request が相手の End.DT4 SID へ encap されているのを確かめます。
4. **RT5 だけを使う ping。** 各 host に、まだ何も使っていない 2 つ目の address `10.1.0.11` と `10.2.0.21` を付けます。入口の PE がそれに対して相手の `/24` しか持たないうちに、host1 から `10.2.0.21` へ、host2 から `10.1.0.11` へ ping を送ります。どちらの ping にも応答があり、echo request が相手の End.DT4 SID へ encap されていることを確かめます。
5. **再起動。** pe2 の vinberod を SIGTERM で止めます。pe1 が pe2 の経路を消したのを確かめてから、何もやり直さずに新しい vinberod を起動します。pe2 は IRB の記録から gateway を戻し、End.DT4 SID も同じものを使います。再起動後に host2 が何も送らないうちに pe1 には pe2 の RT5 と host2 の RT2 が再び入り、ping も両方向に再び通ります。
6. **非対称 IRB。** [IRB の転送](../../../../docs/design/ja/fdb_vrf.md#非対称-irb) のとおり pe1 で設定します。egress の BD 200 (`br200`、port なし) が RT `65000:200` の RT2 を import し、`10.2.0.0/24` の gateway を持ち、両方の gateway を `--mode asymmetric` にします。すると pe1 の br200 に、pe2 の RT2 から host2 の address と MAC の neighbour が入ります。pe1 は host1 の packet を BD 200 へルーティングして pe2 の End.DT2U SID へ L2 で encap し、core でそれを確かめます。pe1 の br100 の neighbour には host1 が残り、pe1 の host1 の RT2 からは L3 SID が消えるので、pe2 は `10.1.0.10/32` を消し、pe1 の RT5 の `/24` で応答を返します。
   pe1 には br200 の connected の `10.2.0.0/24` と `10.2.0.1/32` も入り、pe1 はそれを RT5 で広報しますが、pe2 は自分の subnet をそのまま自分で届けます ([connected prefix](../../../../docs/design/ja/vrf.md#connected-prefix-と自分のアドレス))。この節はそれ以上は確かめません。

CI の step が失敗すると、`diagnostics.sh` が両 PE の setup log、vinberod の log 全体と vinbero / ip / bridge の状態、core の道具の有無、全ノードのアドレス・経路・neighbour を出力します。

## スコープ

IPv4 だけで、L3 VRF は 1 つ、host は PE ごとに 1 台です。
RT5 は router MAC を載せず、End.DT4 を使います (`--evpn-rt5-dt46` は使いません)。
このシナリオは log を確認しません。log には、この構成では想定どおりの warning が出ます。
各 PE は相手の bridge domain の RT に bridge domain を bind していないので、相手の bridge domain の RT2 と RT3 ごとに `EVPN route is not usable` を warning で出します。そうした RT2 の host route はそれでも `blue` に入ります。
相手の経路が届いた後に binding ができた PE は、EVPN route target を持つ binding ができるまで RT5 と host route を global VRF に入れるという warning も 1 回出します。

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

Docker、containerlab、sudo と、`blue` のための `vrf` カーネルモジュールが必要です (`make deploy` が読み込みます)。
