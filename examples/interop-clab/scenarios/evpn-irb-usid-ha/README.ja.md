# evpn-irb-usid-ha

AS 65100 の各 PE は FRR の route reflector (rr) とだけ BGP session を張ります。
Vinbero の PE 2 台は F4816 uSID locator と対称 IRB を使います。
pe1 は rr 経由で pe3 と VPNv4 経路も交換します。pe2 は EVPN だけ、pe3 は
VPNv4 だけを使うので、一方の経路が消えても、もう一方で代替できません。

| Host | Gateway | PE | rr 経由で交換する経路 |
| --- | --- | --- | --- |
| ce1 (10.10.0.10) | 10.10.0.1 | pe1 (Vinbero) | EVPN と VPNv4 |
| ce2 (10.20.0.10) | 10.20.0.1 | pe2 (Vinbero) | EVPN |
| ce3 (10.30.0.10) | 10.30.0.1 | pe3 (FRR 10.2.1) | VPNv4 |

FRR 10.7.1 までのリリースでは、EVPN 経路を反射するときに Prefix-SID 属性が
落ちるため、[clab.yml](clab.yml) では rr に `quay.io/frrouting/frr:master` を使います。
tag が移ると Quay が古い digest を削除するため、Prefix-SID 属性を保持する
バージョンがリリースされ次第、その版に固定します。それまでは CI でこのシナリオを
実行するのは `main` への push と手動実行 (`workflow_dispatch`) のときだけです。

テストの冒頭で rr の FRR のバージョンを表示し、pe2 が pe1 の RT5
(`10.10.0.0/24`) を pe1 の End.DT4 SID で取り込んだことを確認します。

[examples/interop-clab](../../README.ja.md) の手順で準備し、その directory で実行します。

```sh
make all SCENARIO=evpn-irb-usid-ha
```

各 PE に対向の subnet への経路が入ったら、ce1 から ce2 と ce3 に 20 ms 間隔で
ping を送りながら、pe1 の vinberod を SIGKILL で停止します。停止中も FRR が
pe1 の 10.10.0.0/24 の EVPN RT5 を stale として保持し、両方の ping に応答が
あることを確かめます。pe1 は pin した map に転送状態を保持します。

再起動後は、pe1 が End-of-RIB を受けて前回の状態を掃除し、rr の RT5 から
stale が外れることを確かめます。掃除後も両方の ping に応答があり、全期間を通して
損失が 0 なら成功です。失敗時は [test.sh](test.sh) が出力する BGP table、
headend 経路、daemon の log、ping の結果を確認してください。
