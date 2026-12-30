# usid-te-3node で Linux の uN を経由する VPN 通信を試す

大阪の PE（FRR 10.2.1）は `10.2.0.0/24` に Color 100 と uDT4 の service SID `fd00:200:2:1::` を付け、iBGP で広告します。
東京の PE（Vinbero）は Color と BGP next hop `2001:db8:ff::2` を照合し、`fd00:200:3::` を経由するローカルの SR Policy を選びます。
中継ノードの core では、FRR 10.2.1 の isisd が `fd00:200:3::/48` の uN（`next-csid` 付きの `End`）を Linux に設定します。
underlay には静的経路を使います。

```text
ce-tokyo --- pe-tokyo --- eth1 [core] eth2 --- pe-osaka --- ce-osaka
10.1.0.10    Vinbero           FRR/Linux       FRR          10.2.0.10
```

## 実行方法

Docker、containerlab、Python 3 と、VRF と `seg6local End flavors next-csid` に対応した kernel が必要です。
リポジトリのルートで次のコマンドを実行します。

```sh
make -C examples/interop-clab all SCENARIO=usid-te-3node
```

テストが失敗したときは `make -C examples/interop-clab status SCENARIO=usid-te-3node` で状態を確認し、`make -C examples/interop-clab destroy SCENARIO=usid-te-3node` でラボを撤去します。
両 PE の起動スクリプトと Vinbero の設定は [usid-l3vpn-2site](../usid-l3vpn-2site/README.ja.md) と共通です。

## キャプチャの検証項目

[test.sh](test.sh) が両拠点から ping を送り、[check_wire.py](check_wire.py) が東京からの同じ Echo Request を core の両側で比較します。
内側の IPv4 パケットは IPv4 ヘッダー 20 バイト、ICMP ヘッダー 8 バイト、データ 56 バイトの計 84 バイトです。
表の長さには外側の IPv6 ヘッダーを含め、Ethernet ヘッダーは除きます。

| SR Policy の segment metadata | eth1 での宛先 | eth2 での宛先 | 各リンクでの IPv6 パケット長（バイト） |
|---|---|---|---|
| `0x002b:32/16/0/80` | `fd00:200:3:2:1::` | `fd00:200:2:1::` | 124 |
| 省略 | `fd00:200:3::` | `fd00:200:2:1::` | 148 |

NEXT-C-SID の behavior と SID Structure を指定した場合を考えます。このとき Vinbero は、大阪の node と function を uN と同じ container に畳み込みます。
core が `3` をシフトで取り除くと、宛先は大阪で decap するための service SID になります。
両リンクとも IPv6 の Next Header は 4（IPv4）です。

次に、同じ SR Policy を `--segment-meta` を省いて更新します。
Vinbero は中継ノードが C-SID をシフトできるか判断できないため、H.Encaps.Red で 24 バイトの SRH に service SID を載せます。
core は argument が 0 なので End として SRH を処理し、Segments Left を 1 から 0 に減らします。
