# EVPN BUM（PE 9 台）

*(English: [README.md](./README.md))*

Vinbero の PE 9 台が iBGP の full mesh で 1 つの EVPN bridge domain（bd 100）を構成します。各 PE は自分のホストの MAC を RT2（End.DT2U の SID）で、flood の SID を RT3（End.DT2M の SID）で広告します。そのため各 PE は、リモート PE ごとに RT3 の flood peer と RT2 の unicast peer を 1 つずつ登録します。RT2 の peer は flood slot を使わず、RT3 の peer 8 個が bridge domain の flood slot 32 個のうち 8 個を使います。1 つの bridge domain が flood できる上限はリモート PE 32 台（計 33 node）です。その上限規模で同じ試験を行うのが [evpn-bum-scale-33](../evpn-bum-scale-33/) です。peer の index 範囲については [bum_mode.md](../../docs/design/ja/bum_mode.md) を参照してください。

```mermaid
graph LR
    subgraph core[ebs-core: bridge 1 つ、XDP なし]
      cbr((ebs-cbr))
    end
    ce1[ebs-ce1<br/>10.100.0.1] --- pe1[ebs-pe1<br/>locator fd00:0:1::/48]
    ce2[ebs-ce2<br/>10.100.0.2] --- pe2[ebs-pe2<br/>locator fd00:0:2::/48]
    ce9[ebs-ce9<br/>10.100.0.9] --- pe9[ebs-pe9<br/>locator fd00:0:9::/48]
    pe1 ---|2001:db8:e0::1| cbr
    pe2 ---|2001:db8:e0::2| cbr
    pe9 ---|2001:db8:e0::9| cbr
```

PE 3〜8 も同じ構成です。各 PE は core のアドレス `2001:db8:e0::N` を使い、AS 65100・family `evpn` で peer を張ります。他の PE の locator への経路は、core segment 上の相手 PE に向けます。core の bridge には Vinbero の program が入っていないため、そのポートの capture から各 PE の送受信を確認できます。

## 試験の内容

`BUM_MODE=tc`（既定）、`xdp`、`xdp-native` で実行します。

1. 各 PE が bd 100 に peer 16 個（RT3 が 8 個、RT2 が 8 個）とリモートの MAC 8 個を登録し、peer の index 不足がログに出ないことを確認します。
2. 既知 unicast の検証では、まず各ホストが他のホストへ 1 台ずつ順に ping を 1 回送って ARP を解決してから全員へ同時に ping し、すべての組で疎通することを確認します。また、あるホスト宛ての unicast フレームがそのホストの PE とホストにだけ届くことを確認します。2 発のうち 1 発を落とした組と、その間に増えた drop カウンタも表示します。
3. 最初と最後のホストからの未知 unicast と broadcast、およびホスト 1 の ARP 要求では、各リモート PE が core からちょうど 1 コピー受け取り、各リモートホストもちょうど 1 コピー受け取ることを確認します。どの PE も core へコピーを送り返さず、送信元ホストにもコピーが戻らないことを確認します。
4. Ethernet Segment の split horizon の検証では、PE 8 と PE 9 が同じ ESI を持ってホストへの回線をその segment に置き、PE 8 がその ESI 付きの MAC を RT2 で広告します。ホスト 8 の broadcast は各 PE に 1 回ずつ届き、PE 9 はそれを `SPLIT_HORIZON_RX` で破棄するため、ホスト 9 にはコピーが届かず他のホストには 1 コピーずつ届くことを確認します。

## 実行

```bash
make build            # リポジトリの root で
cd examples/evpn-bum-scale
sudo ./setup.sh
sudo BUM_MODE=tc ./test.sh
sudo ./teardown.sh
```

`NUM_PES=<n>`（`setup.sh` と `test.sh` で同じ値、33 まで）で PE の台数を変えられます。確認の内容は台数に合わせて変わります。34 台以上では、各 PE がすべてのリモート PE の RT3 の peer を入れられず、最初の確認が失敗します。これが bridge domain あたり 32 個の flood slot の上限です。daemon のログは `/tmp/vinbero_ebs_pe<N>.log` です。
