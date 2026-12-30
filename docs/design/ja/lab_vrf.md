# VRF と最長一致

<nav class="lab-nav" aria-label="転送実験">

**VRF** [MAC 学習](lab_mac.md) [ECMP](lab_ecmp.md) [MTU](lab_mtu.md) [uSID](lab_usid.md) [GTP-U](lab_gtp.md)

</nav>

宛先が同じ `10.2.0.10` でも、入口の VRF によって使う SID が変わります。
宛先をそのままにして、VRF を blue から green に切り替えてください。
色の付いた行が採用された経路です。

<div data-lab="vrf">操作には JavaScript が必要です。下に計算例と解説があります。</div>

## 先に VRF を決めて検索する

ここでは、2 社がともに `10.2.0.0/16` を使っています。
受信ポートと VLAN から顧客を区別し、片方を blue、もう片方を green に割り当てたとします。
XDP はその VRF の中だけで、宛先の先頭から一致するビット数が最大の経路を選びます。
これを最長一致（LPM）と呼びます。

| 操作 | 一致する範囲 | 選ばれる SID |
|---|---|---|
| blue で `10.2.0.10` 宛て | /16 と /24 | `fd00:100::2` |
| blue の /24 を無効化 | /16 | `fd00:100::1` |
| green に切り替え | green の /16 | `fd00:200::1` |

## 経路が一致しないときの動きを確認する

blue で `10.9.0.10` を選ぶと `XDP_PASS` になります。
global にはこの宛先を含む /8 がありますが、別の VRF なので検索対象に入りません。
今度は入口を global に変えると、同じパケットに /8 が一致します。

`XDP_PASS` の後は Linux が処理を続けます。
そこで使う経路表や到達可能性は Linux の設定によって決まります。
この例はリモート宛ての IPv4 ユニキャストだけを扱い、直結ネットワークとの優先順位や SR Policy は省いています。

実機では `vinbero hv4 list --all-vrfs` で VRF ごとの経路を比較できます。
[VRF の設定](vrf.md)と [IPv4 の検索処理](../../../src/dispatch/srv6_dispatch.c)も参照してください。
