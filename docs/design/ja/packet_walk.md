# パケットの流れを追う

[IPv4 の転送実験](../../../examples/headend-v4/README.ja.md)では、host1 から host2 に送った `ping` が 3 台のルーターを通ります。
入口の router1 では Vinbero が、router2 と router3 では Linux の SRv6 機能がパケットを処理します。

図の地点を選ぶと、その地点で処理を終えたパケットの構成が分かります。
IPv6 と IPv4 の欄にはそれぞれの宛先を示しています。

<div class="walk" role="group" aria-label="各地点のパケット">
<img src="../../../design/packet-path.svg" alt="host1 から host2 までの経路。router1 から router3 までの区間で IPv6 と SRH を使います。" width="900" height="190">
<label id="host1"><input type="radio" name="hop"><b>host1</b>送信</label>
<div class="snapshot">
<strong>host1 · IPv4 で送信</strong>
<div class="packet">
<span class="inner">IPv4<small>172.0.2.1</small></span>
<span>ICMP<small>Echo Request</small></span>
</div>
<p>host1 が host2 に ping を送ります。この時点の宛先は host2 の IPv4 アドレスだけです。</p>
</div>
<label id="router1"><input type="radio" name="hop" checked><b>router1</b>入口</label>
<div class="snapshot">
<strong>router1 · H.Encaps</strong>
<div class="packet">
<span class="outer">IPv6<small>fc00:2::1</small></span>
<span class="srh">SRH<small>Segments Left = 1</small></span>
<span class="inner">IPv4<small>172.0.2.1</small></span>
<span>ICMP<small>Echo Request</small></span>
</div>
<p>Vinbero が宛先を照合し、IPv6 ヘッダーと SRH を付けます。最初の宛先は router2 の SID です。</p>
</div>
<label id="router2"><input type="radio" name="hop"><b>router2</b>中継</label>
<div class="snapshot">
<strong>router2 · End</strong>
<div class="packet">
<span class="outer">IPv6<small>fc00:3::3</small></span>
<span class="srh">SRH<small>Segments Left = 0</small></span>
<span class="inner">IPv4<small>172.0.2.1</small></span>
<span>ICMP<small>Echo Request</small></span>
</div>
<p>router2 が Segments Left を 1 減らし、外側の宛先を router3 の SID に書き換えます。内側の宛先は変わりません。</p>
</div>
<label id="router3"><input type="radio" name="hop"><b>router3</b>出口</label>
<div class="snapshot">
<strong>router3 · End.DX4</strong>
<div class="packet">
<span class="inner">IPv4<small>172.0.2.1</small></span>
<span>ICMP<small>Echo Request</small></span>
</div>
<p>router3 が外側の IPv6 ヘッダーと SRH を外し、指定された IPv4 の次の転送先である host2 に送ります。</p>
</div>
<label id="host2"><input type="radio" name="hop"><b>host2</b>受信</label>
<div class="snapshot">
<strong>host2 · IPv4 で受信</strong>
<div class="packet">
<span class="inner">IPv4<small>172.0.2.1</small></span>
<span>ICMP<small>Echo Request</small></span>
</div>
<p>host2 が自分宛ての ICMP Echo Request を受け取ります。中継点の SID は端末には見えません。</p>
</div>
</div>

## 入口で指定する 2 つの SID

router1 は宛先が `172.0.2.0/24` に含まれるときに `H.Encaps` を実行します。
実験の [test.sh](../../../examples/headend-v4/test.sh) が router1 で登録する設定を、CLI で書くと次のようになります。
手動で試す場合は、実験用の network namespace に `vinberod` を起動し、`examples/headend-v4` ディレクトリで実行してください。
`test.sh` を使う場合は、スクリプトがこの経路を登録するので、手動で追加する必要はありません。

```bash
sudo ip netns exec hv4-router1 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  hv4 create --trigger-prefix 172.0.2.0/24 --src-addr fc00:1::1 \
  --segments fc00:2::1,fc00:3::3
```

`--segments` には通過順に SID を書きます。
最初の `fc00:2::1` は中継点で次の SID に進む `End`、最後の `fc00:3::3` は出口で IPv4 パケットを取り出す `End.DX4` に対応します。

## 中継点で宛先が変わる仕組み

**SRH**（Segment Routing Header）は、SID のリストと、次にどの SID を使うかを決めるための **Segments Left** を持つ IPv6 拡張ヘッダーです。
この例の SRH では SID を通過順の逆に格納しています。

| SRH の位置 | SID | 役割 |
|---|---|---|
| Segment List[1] | `fc00:2::1` | 最初の宛先（router2） |
| Segment List[0] | `fc00:3::3` | 最後の宛先（router3） |

router1 が送る時点で Segments Left は 1 です。
router2 はこの値を 0 にしてから、添字 0 の SID を外側の IPv6 宛先に書き込みます。
router3 が受け取ったときには、もう次の SID はありません。

## 出口から先の転送

`End.DX4` の転送先は [setup.sh](../../../examples/headend-v4/setup.sh) で指定した `172.0.2.1` です。
この実験では、出口に直結した host2 がその転送先です。
応答のパケットには別途、router3 から router1 へ戻る経路を設定しています。

出口の先に複数の端末がある場合は、`End.DT4` で VRF の経路表を引き、内側の宛先ごとに転送先を選べます。
[BGP で拠点をつなぐ](route_walk.md)では、この方式で運ぶ宛先ネットワークと SID を対向ルーターから学習します。

この経路に必要なヘッダーの長さは [SRH と経路 MTU](lab_mtu.md) で計算できます。
