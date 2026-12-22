# plugin-custom-behavior

custom-behavior の example の data plane half です。
cplane half は [`../cplane-custom-behavior`](../cplane-custom-behavior/README.ja.md) で、どちらも片方だけではほとんど役に立ちません。

2 つを合わせると、operator が定義した 1 つの SRv6 endpoint behavior が端から端まで動きます。

1. control plane plugin が IANA の Private Use から endpoint behavior の codepoint (0x8001) を claim し、その codepoint を持つ経路を vinbero 自身の applier に渡さないようにします。
2. control plane plugin は daemon に locator から local SID を要求し、その SID がこの program の入っている eBPF slot を指すようにします。
3. control plane plugin はその SID を、SID TLV に codepoint を載せて BGP で広告します。
4. 対向の control plane plugin がその codepoint を読んで意味を理解し、SID へトラフィックを誘導する転送状態を install します。
5. SID 宛てのパケットは、この program に届きます。

## 何をするか

自分の SID が受けたパケットを数え、decap と転送のために vinbero の End.DT4 に渡します。
slot を持つ behavior は、ふつうはここで独自の処理をします。
slot を持つ理由はそこにあります。
ただ、この example が扱うのは各部のつなぎ方で、そこが正しく作るのが難しい部分です。

直接転送せずに引き渡すのは、手抜きではありません。
plugin は `bpf_redirect` を呼べません。
パケット単位の redirect はすべて epilogue か vinbero の PROG_ARRAY を通ります。
そのため、plugin がパケットの処理を終える方法は、検証済みの slot への tail call です。
cplane half は local SID を確保するときに、許可された scope の VRF を使って `decap_vrf` を要求しなければなりません。
host はその VRF を SID の aux が参照する grant に記録し、End.DT4 は共有の tail call context からその grant を読みます。
grant が無ければ、End.DT4 は受信 interface の table に fallback せずにパケットを drop します。

## ビルドして登録する

```sh
make
vinbero plugin register --type endpoint --index 32 \
    --prog plugin.o --program plugin_custom_behavior
```

index は endpoint の plugin slot (32-63) のどれかで、cplane half が設定で指定するものと同じでなければなりません。
cplane half が確保する SID の dispatch 先がその slot だからです。

## どこで検証しているか

`examples/interop-clab/scenarios/cplane-plugin-2site` は、2 台目の vinbero を相手に両方の half を動かし、control plane plugin が確保した SID を通して customer の address に ping します。
