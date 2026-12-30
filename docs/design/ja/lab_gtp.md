# GTP-U と Args.Mob.Session

<nav class="lab-nav" aria-label="転送実験">

[VRF](lab_vrf.md) [MAC 学習](lab_mac.md) [ECMP](lab_ecmp.md) [MTU](lab_mtu.md) [uSID](lab_usid.md) **GTP-U**

</nav>

IPv6 の SRv6 SID を 16 ビットずつ 8 個のマスに分け、GTP-U の引数がどこへ埋め込まれるかを示します。
`H.M.GTP4.D` は宛先 IPv4 アドレス、QFI と RQI、TEID の計 9 バイトを、`H.M.GTP6.D` は QFI と RQI、TEID の計 5 バイトを `args_offset` の位置から書き込みます。
モード、QFI、RQI、`args_offset` を変えて、SID の配置とビット位置の違いを確かめてください。

<div data-lab="gtp">操作には JavaScript が必要です。下に計算例と解説があります。</div>

## 3GPP の PSC と RFC 9433 のビット配置を比べる

この例では、基本の SID に `fc00:200:1::/48`（先頭 6 バイト）を使います。
GTP-U パケットの PDU Session Container（3GPP TS 38.415）は下位 6 ビット（bit 5..0）に QFI、bit 6 に RQI を置きます。
一方、SRv6 SID 内の `Args.Mob.Session`（RFC 9433 Section 6.1）は QFI を上位 6 ビット（bit 7..2）、RQI を bit 1、U を bit 0 に配置し、その直後に 4 バイトの TEID を続けます。
`H.M.GTP4.D` では、この 5 バイトの前に 4 バイトの宛先 IPv4 アドレスが入るため、引数は計 9 バイトになります。

次の表は、基本の SID を `fc00:200:1::/48`、TEID を `0x12345678`、GTP4 の宛先を `192.0.2.10` とした計算例です。

| モード | QFI / RQI | `args_offset` | PSC / Args | 生成される SID | 下り GTP-U |
|---|---|---|---|---|---|
| `H.M.GTP4.D` | 9 / 0 | 6 | `0x09` / `0x24` | `fc00:200:1:c000:20a:2412:3456:7800` | 16 B (PSC) |
| `H.M.GTP4.D` | 9 / 1 | 7 | `0x49` / `0x26` | `fc00:200:1:c0:2:a26:1234:5678` | 16 B (PSC) |
| `H.M.GTP6.D` | 9 / 0 | 6 | `0x09` / `0x24` | `fc00:200:1:2412:3456:7800::` | 16 B (PSC) |
| `H.M.GTP6.D` | 0 / 0 | 8 | `0x00` / `0x00` | `fc00:200:1:0:12:3456:7800:0` | 8 B (no PSC) |
| `H.M.GTP4.D` | 9 / 0 | 8 | - | `GTP_DROP` (`STATS_GTP_DROP`) | 破棄 |

## args_offset の上限と下り GTP-U の再構築

引数は 16 バイトの IPv6 アドレスに収まる必要があるため、`args_offset` の上限は `H.M.GTP4.D` で 7（7 + 9 = 16）、`H.M.GTP6.D` で 11（11 + 5 = 16）です。
上限を超える設定のパケットは、locator 側へ折り返さずに破棄され、`STATS_GTP_DROP` に計上されます。
出口の `End.M.GTP4.E` や `End.M.GTP6.E` は SID から QFI と RQI を取り出し、3GPP の PSC 形式へ戻して GTP-U ヘッダーを再構築します。
QFI と RQI がともに 0 のときは、拡張ヘッダーと PDU Session Container を付けず、8 バイトの最小 GTP-U ヘッダーだけを送出します。

設計の全体像は [モバイルユーザープレーン](mobile_user_plane.md)、実機構成は [GTP-U/IPv4 の実験](../../../examples/gtp4-encap/README.ja.md)と [GTP-U/IPv6 の実験](../../../examples/gtp6-encap/README.ja.md)を参照してください。
ビット変換とヘッダー構築は [GTP-U 共通処理](../../../src/core/srv6_gtp.h)、headend 側の検証と書き込みは [GTP4 headend](../../../src/headend/srv6_gtp_headend.h) と [GTP6 headend](../../../src/headend/srv6_gtp6_headend.h) にあります。
