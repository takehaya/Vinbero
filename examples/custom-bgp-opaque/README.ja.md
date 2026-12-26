# 双方向の独自 BGP opaque family と argument 付き SID の例

2 台の Vinbero PE (`PE1` と `PE2`) が、同じ WASM の control plane plugin ([cplane-opaque-session](../../sdk/examples/cplane-opaque-session)) を使って、独自の MP-BGP `(AFI=1, SAFI=220)` opaque family (`slice_session`) を交換します。そして、交渉で決めた 32 bit の SRv6 SID の argument (`LOC:FUNC:ARG::`) を XDP ([plugin-opaque-session](../../sdk/examples/plugin-opaque-session)) で検証してから、`vrf-cust` へ decap します。

```text
host1 (10.1.0.10) --- PE1 ===(MP-BGP AFI=1, SAFI=220)=== PE2 --- host2 (10.2.0.10)
                     WASM + XDP slot 32                 WASM + XDP slot 32
                     LOC1:FUNC:ARG::                    LOC2:FUNC:ARG::
```

## このデモの内容

1. 独自の BGP family による双方向の協調的な交渉 (L4 + L1) を示します。各 PE は、自分の local prefix、対応する policy の version の範囲 `[min_ver, max_ver]`、32 bit の `session_arg` を、5 byte の prefix を主キーとする固定長 12 byte の opaque NLRI に入れて広告します。両方の peer が、1 回の BGP の交換で `agreed_ver = min(local.max_ver, peer.max_ver)` をそれぞれ独立に計算し、振動は起きません。
2. data plane での強制を示します。各 PE は、peer の `session_arg` を peer の argument 付き `/64` SID に埋め込み (`cplane.WithSIDArgument`)、自分の local SID の `AuxRaw` に `agreed_ver` と自分の各 local session の `session_arg` を書き込みます。XDP の endpoint plugin は、`End.DT4` へ tail call する前に、外側 IPv6 の destination の argument を検査します。
3. 稼働中の再交渉と、不一致のときの fail-closed を示します。稼働中に `session_arg` を更新すると、相手側の headend と自分の XDP の `AuxRaw` が更新されます。互換性のない version の範囲を広告すると、両側の headend が withdraw され、元に戻すまでトラフィックは遮断されます。

## 設定について

- headend だけを使う登録には local SID は不要です。
  local session を広告するには、登録で `local_sid` と `advertise` を許可し、`locator` と `slot` を指定してください。
  IPv4 prefix が不正でも、ほかに使える session や受信 prefix があれば、controller は警告を出して不正な prefix だけを除きます。
- PE は、`receive_prefixes` (`pe1.json`、`pe2.json`) の中にある peer の session にだけ headend の entry を入れます。既定は `--headend-prefix` で許可した IPv4 の prefix で、設定した prefix は、log に警告を出したうえで許可の範囲に切り詰めます。host は、entry が 1 つでも許可の外にあると headend の集合全体を拒否するので、許可の外にある peer の session が 1 つあるだけで、headend の更新がすべて止まってしまうためです。
- argument 付きの SID 1 つがすべての local session を受け持つので、session ごとに違う `session_arg` を使えます。endpoint はそのどれも受け付け、peer がまだ使っている間は `prev_session_arg` も受け付けます。`AuxRaw` に入る argument は異なる値で 63 個までです。入らなかった argument は、controller が警告の log に最初の 8 個を出し、残りは数だけを出します。その traffic は drop されます。
- host が拒否した宣言 (`AuxRaw` を含む local SID、広告、`input_context` がない場合の headend の集合) は、host が適用するまで tick ごとに宣言し直します。`test.sh` と同じように、plugin は `--tick-ms` を付けて登録してください。`input_context` がある場合、拒否された headend の group は、host が入力を replay して直します。続けて行うのは 5 回までです。headend の集合と広告は、host が宣言を開くこと自体を拒否した場合、tick では宣言し直しません。host がそうするのは、登録がその capability を許可していないとき、また広告では daemon が経路を広告できないときです。`input_context` がある場合、入力が欠けている間、host はどの宣言も開きません。拒否された local SID はそれでも recovery の replay まで tick ごとに宣言し直し、その replay の終わりに local SID と広告を宣言し直します。
- endpoint は、`session_arg` を destination address の 3 番目の 32 bit word (bit 64 から 95) から読みます。そのため locator の block、node、function の長さの和は 64 でなければなりません。`LOC1` の 32/16/16 はこれを満たします。それ以外の locator を使う local SID では、controller は SID Structure を名指しする error を log に出し、local session を広告しません。peer は endpoint が読まない位置に argument を書くので、endpoint はその traffic を drop するためです。
- controller は、host がその設定を使う宣言をすべて拒否する次の設定を、登録のときに拒否します。受信する場合 (登録が `headend` を許可し、受信する IPv4 の prefix がある場合) は、global unicast の IPv6 address でない `headend_src`、登録が VRF を許可していない場合の `headend_vrf`、登録の VRF にない `headend_vrf`、input policy なしの `input_context`、そして input policy の下で `input_context` がない場合、policy にない context を指す場合、`headend_src` がない場合です (host が encap source を貸すのは policy の外だけです)。local session を広告する場合は、`next_hop` がないか解釈できない場合、登録が claim していない (`--behavior` にない) `behavior` の場合、prefix が同じで同じ経路になる local session が 2 つある場合です (family は prefix で経路を区別します)。`headend_vrf` の綴り誤りのような知らない key は、これまでどおり無視し、その key を名指しする警告を log に出します。

## ビルドと実行

```sh
make build cplane-opaque-session
make -C sdk/examples/plugin-opaque-session BPF_CLANG=clang-18
cd examples/custom-bgp-opaque
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```
