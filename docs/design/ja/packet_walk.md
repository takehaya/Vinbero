# パケットの流れを追う

[IPv4 の転送実験](../../../examples/headend-v4/README.ja.md)では、host1 から host2 へ送った `ping` が3台のルーターを通過します。
この実験スクリプトは他実装との相互接続確認を兼ねています。
そのため入口の router1 で Vinbero を動かし、中継の router2 と出口の router3 では Linux カーネルの `seg6local` を使っています。
なお Vinbero 自身も `H.Encaps`、`End`、`End.DX4`、`End.DT4` をすべて XDP で実装しており、3台すべてを Vinbero で組むこともできます。

図の地点を選ぶと、その地点で処理を終えたパケットの構成が表示されます。
IPv6 と IPv4 の欄には、それぞれの宛先アドレスを示しています。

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

## 入口で 2 つの SID を指定する

router1 の Vinbero は、入口の XDP プログラムでパケットの VRF と IPv4 宛先を確認し、`headend_v4_map` を最長一致で検索します。
宛先が `172.0.2.0/24` に一致すると、XDP は内側の IPv4 TTL を1減らしたうえで外側の IPv6 ヘッダーと SRH を付与し、`bpf_fib_lookup` で次ホップを引いて `XDP_REDIRECT` で送り出します。

実験の [test.sh](../../../examples/headend-v4/test.sh) が router1 に登録する設定を CLI で書くと、次のようになります。
手動で試す場合は、実験用の network namespace に `vinberod` を起動したあと、`examples/headend-v4` ディレクトリで実行してください。
`test.sh` をそのまま使う場合はスクリプトが登録するため、手動で追加する必要はありません。

```bash
sudo ip netns exec hv4-router1 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  hv4 create --trigger-prefix 172.0.2.0/24 --src-addr fc00:1::1 \
  --segments fc00:2::1,fc00:3::3
```

`--segments` には通過する順に SID を並べます。
先頭の `fc00:2::1` は中継点で次の SID へ進む `End`、末尾の `fc00:3::3` は出口で元の IPv4 パケットを取り出す `End.DX4` に対応します。

## 中継点で宛先を書き換える

SRH（Segment Routing Header）は、経由する SID のリストと、残りの段数を示す Segments Left を格納する IPv6 拡張ヘッダーです。
SRH の内部では、SID を通過順とは逆向きに格納します。

| SRH の位置 | SID | 役割 |
|---|---|---|
| Segment List[1] | `fc00:2::1` | 最初の宛先である router2 |
| Segment List[0] | `fc00:3::3` | 最後の宛先である router3 |

router1 が送り出す時点で、外側の IPv6 宛先は `fc00:2::1`、Segments Left は 1 です。
router2 がこのパケットを受け取ると、Segments Left を 1 減らして 0 にします。
続けて Segment List[0] にある `fc00:3::3` を外側の IPv6 宛先へ上書きし、次ホップへ転送します。
router2 に Vinbero を配置した場合も、XDP が `sid_function_map` で `End` を見つけ、同じ手順で宛先を書き換えて `XDP_REDIRECT` で送り出します。
router3 に届いた時点で Segments Left は 0 になっており、次に進む SID は残っていません。

## 出口から先へ転送する

router3 は `fc00:3::3` を `End.DX4` として処理し、外側の IPv6 ヘッダーと SRH を取り除きます。
この実験の `End.DX4` には [setup.sh](../../../examples/headend-v4/setup.sh) で転送先として `172.0.2.1` を指定しているため、取り出した IPv4 パケットは直結する host2 へ送られます。
応答の ICMP Echo Reply には、router3 から router1 へ戻る経路を別に設定しています。

出口の先に複数のネットワークや顧客が存在する場合は、`End.DX4` の代わりに `End.DT4` を使います。
Vinbero で `End.DT4` を設定すると、XDP がデカプセル化後に SID へ紐付けた Linux VRF デバイスで `bpf_fib_lookup` を実行し、顧客ごとの経路表に従って転送します。
次の [BGP で拠点をつなぐ](route_walk.md) では、この `End.DT4` を使う宛先ネットワークと SID を BGP で対向ルーターから学習する流れを追います。

この経路で必要になる外側ヘッダーの長さは、[SRH と経路 MTU](lab_mtu.md) で計算できます。
