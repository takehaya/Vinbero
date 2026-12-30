# plugin-custom-behavior

custom-behavior の example の data plane 側です。
control plane 側は [`../cplane-custom-behavior`](../cplane-custom-behavior/README.ja.md) にあり、どちらも片方だけでは機能しません。

2 つを合わせると、operator が定義した 1 つの SRv6 endpoint behavior が端から端まで動きます。

1. control plane plugin が IANA の Private Use から endpoint behavior の codepoint (0x8001) を claim し、その codepoint を持つ経路を vinbero 自身の applier に渡さないようにします。
2. control plane plugin は daemon に locator から local SID を要求し、その SID がこの program の入っている eBPF slot を指すようにします。
3. control plane plugin はその SID を、SID TLV に codepoint を載せて BGP で広告します。
4. 対向の control plane plugin がその codepoint を読んで意味を理解し、SID へトラフィックを誘導する転送状態を install します。
5. SID 宛てのパケットは、この program に届きます。

## 何をするか

plugin は自分の SID 宛てのパケットを数えます。
`next_csid_format` を指定すると、control plane 側が NEXT を宣言し、`plugin_raw[0]` に形式の番号を書き込みます。対応は F3216 が 1、F4816 が 2、F3232 が 3 です。
argument が 0 以外なら、plugin は node と function を取り除き、`XDP_PASS` を返して shift 後のパケットの転送を Linux に任せます。
次の宛先が自ノードでも kernel に経路が必要です。

argument が 0 の場合と形式を省いた場合は、組み込みの End.DT4 に渡して decap します。
control plane 側は local SID を確保するときに、許可された scope の VRF を使って `decap_vrf` を要求しなければなりません。
host はその VRF を SID の aux が参照する grant に記録し、End.DT4 は共有の tail call context からその grant を読みます。
grant が無ければ、End.DT4 は受信 interface の table に fallback せずにパケットを drop します。

## ビルドして登録する

```sh
make
vinbero plugin register --type endpoint --index 32 \
    --prog plugin.o --program plugin_custom_behavior
```

index は endpoint の plugin slot (32-63) のどれかで、control plane 側が設定で指定するものと同じでなければなりません。
control plane 側が確保する SID の dispatch 先がその slot だからです。

## どこで検証しているか

`examples/interop-clab/scenarios/cplane-plugin-2site` では、2 台目の vinbero を対向にして data plane と control plane の両方を動かします。control plane plugin が確保した SID を経由し、customer の address への ping で疎通を検証します。
