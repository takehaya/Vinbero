# cplane-plugin-2site

operator 独自の SRv6 endpoint behavior を 2 つの node 間で BGP により運びます。受信側では control plane plugin がそれを転送状態へ反映します。

```mermaid
graph LR
    CET["ce-tokyo<br/>10.1.0.10"]
    PET["pe-tokyo<br/>Vinbero + plugin<br/>capability: headend"]
    CORE["core<br/>IPv6 ルータ"]
    PEO["pe-osaka<br/>Vinbero + plugin<br/>capability: advertise, local_sid<br/>+ slot 32 の eBPF half"]
    CEO["ce-osaka<br/>10.2.0.10"]

    CET --- PET
    PET --- CORE
    CORE --- PEO
    PEO --- CEO

    PEO -. "VPNv4 10.2.0.0/24<br/>locator LOC2 から割り当てた SID<br/>behavior 0x8001" .-> PET
```

## 何を証明するか

plugin の仕組みは、operator 独自の behavior を end to end で動かすためにあります。codepoint の標準化や vinbero 側の実装を待つ必要がありません。
このシナリオは、その主張を 2 つの実際の node で実行したものです。

pe-osaka の plugin は、自分の eBPF slot を指す SID を locator `LOC2` から割り当てるよう daemon に求め、address を受け取ります。
そしてその address を SID とする `10.2.0.0/24` の経路を、自分の behavior codepoint `0x8001` を SID TLV に載せて originate します。
vinbero にも BGP にも `0x8001` の意味を知るものはなく、設定のどこにもその address は書かれていません。
address を選んだのは daemon です。

pe-tokyo の plugin はその codepoint を claim します。
claim すると、その経路は vinbero 自身の applier に渡らなくなります。
applier は service SID を読むときに behavior を見ません。
知らない behavior の SID が applier に渡れば、誤った意味で設置され、そのあと plugin 自身の書き込みと衝突します。
代わりに plugin がその経路を読み、headend の entry を宣言します。

このため、pe-tokyo の `10.2.0.0/24` の転送状態は、plugin が置いたからこそ存在します。テストはこの転送状態を通して ping します。

どちらの plugin にも、必要以上の権限は与えていません。
pe-tokyo の plugin が持つのは `headend` だけで、経路を originate できません。
pe-osaka の plugin は `advertise` と `local_sid` を持ち、転送状態は書けません。
宣言の種類は、共有の host が transaction の開始時に検査します。
書き込みの capability を 1 つも持たない WASM の登録は、apply の関数を import できません。

それぞれの plugin には scope も与えています。
scope は、その capability をどこで使ってよいかを決めます。
pe-tokyo の plugin が headend の entry を設置できるのは 10.2.0.0/16 の内側だけです。
これで、この node がすでに転送しているトラフィックに、より長い prefix を重ねて書けなくなります。
pe-tokyo の顧客側のポートには access circuit がないので、そのパケットも plugin の entry も global VRF にあります。
global VRF では、より長い prefix は、覆い隠す entry に一度も触れずに longest match で勝ってしまいます。
pe-osaka の plugin は、`vrf-cust` にだけ originate でき、`LOC2` からだけ割り当てができ、SID を slot 32 にだけ向けられます。
route distinguisher と route target は VRF の binding から取得します。
peer が経路をどの VRF に import するかを決めるのが route target だからです。
slot を制限するのは、別 plugin の slot に向けた SID が混ざるのを防ぐためです。もし混ざると、その plugin が異なる layout の aux bytes を誤読してしまいます。

plugin は起動時に自分の登録内容を読むので、operator はこれらの事実をそれぞれ一度だけ書きます。
pe-tokyo の plugin は、steer する behavior を claim から、受け付ける prefix を headend の scope から取ります。
この plugin は設定なしで登録します。
pe-osaka の JSON の設定が指定するのは、広告する prefix、その next hop、decap 先の VRF だけです。
behavior、locator、VRF、slot は登録から決まります。
登録と矛盾する設定は、plugin の起動時に拒否されます。
テストはこれを確かめ、それとは別に、headend の scope なしで登録した plugin からの scope 外の宣言を host が拒否することも確かめます。

## なぜ両端が Vinbero なのか

ここにあるほかのシナリオは、どれも vinbero を独立した実装と peer させます。
このシナリオではそれができません。
テストする behavior は、どの標準も割り当てておらず、ほかのどの実装も知らないものだからです。
plugin は、自分が行うやり取りの両端にいなければなりません。
この構成自体が、この仕組みの狙いを表しています。

戻り方向 (`ce-osaka -> ce-tokyo`) は、plugin の関わらない通常の L3VPN 経路です。
このため、片方向の失敗は plugin の問題を、両方向の失敗はラボの問題を示します。

## 広告の SID

pe-osaka の plugin は両方の half を持っています。
eBPF half (`sdk/examples/plugin-custom-behavior`) は endpoint の slot 32 に登録され、control plane half はその slot を指す local SID を求めます。
operator は SID を 1 つも用意しません。
wire 上の address は、plugin の宣言に応じて daemon が `LOC2` から割り当てたものです。

この SID によって、検証が両側でそろいます。
steering 側は、operator が決めた意味を codepoint が BGP 越しに伝えることを証明します。
endpoint 側は、解決先の address が plugin のものであり、plugin 自身の program に届くことを証明します。
SID の割り当て、それを制限する scope、plugin の slot への dispatch のどこかが壊れると、このシナリオでは顧客の ping が完了しなくなります。
どちらの half も、vinbero が実装する behavior ではないからです。

eBPF half は、decap を終えるためにパケットを vinbero の `End.DT4` に渡します。
plugin は `bpf_redirect` を呼べず、パケット単位の redirect は epilogue か vinbero の PROG_ARRAY を通ります。
このため、検証済みの slot へ tail call することが、plugin がパケットの処理を最後まで進める方法です。
自分で書く手間を省く近道ではありません。
テストは slot ごとの呼び出しカウンタを読み、パケットが実際に slot 32 を通ったことを示します。

decap は VRF を指定して行います。
SID が plugin の slot なので、aux discriminator は built-in の `End.DT4` が読むはずの aux を NULL にします。
これが B4 の境界で、`End.DT4` は plugin 自身の aux から VRF の ifindex を取れなくなります。
代わりに、plugin の local SID の宣言が `decap_vrf` を指定します。
host はその VRF の ifindex を grant に記録し、`End.DT4` はそこから VRF を読みます。
この grant は host が所有し、plugin からは書けません。
ここではその VRF は `vrf-cust` で、pe-osaka の顧客側の interface はそこに enslave されています。
その結果、ce-osaka の subnet は、VRF の table では connected の経路になり、main table にはありません。
main table に fall back する decap は、何も見つけられずに drop します。
grant ができる前の plugin の handoff は、そう動いていました。
テストはこの分離を直接 assert するので、顧客の ping が完了すれば、トラフィックを VRF へ届けたのが grant であることの証明になります。

顧客側の interface は、`vbctl vrf ac-add` で追加した `vrf-cust` の access circuit でもあります。
Vinbero は VRF の table 末尾に unreachable の default を置きます。そのため ce-osaka からの応答はテナントのパケットとして encap されます。
その外側のヘッダは、enslave された interface 側を外れて main table で引かれます。
pe-osaka が pe-tokyo から受け取る戻りの経路は、binding がその経路の route target を import するので、`vrf-cust` に import されます。
`vrf-cust` は ce-osaka のパケットを引く VRF なので、`test.sh` は `headend-v4 list --vrf vrf-cust` でその経路を読みます。
pe-tokyo には import の binding も AC もありません。
受信した経路も plugin の entry も global VRF (`--vrf global`) にあります。

## 実行

```sh
make all SCENARIO=cplane-plugin-2site
```

control plane の controller は、既定では native で動きます。
コンテナに bind mount した `sdk/examples/cplane-custom-behavior/plugin.wasm` を選ぶには、変数を sudo 越しに渡して deploy します。

```sh
make deploy SCENARIO=cplane-plugin-2site CPLANE_BACKEND=wasm
make test SCENARIO=cplane-plugin-2site CPLANE_BACKEND=wasm
```

scope の検査は、受信側の plugin が動いている backend をそのまま保ちます。
`CPLANE_BACKEND` を明示すると、両 PE が指定した backend を使っていることも確かめます。
CI は現在の共有ソースから WASM の example をビルドし直し、このシナリオを `native` と `wasm` で別々に実行します。実行後には両 PE のログ、stats、manifest を保存します。
CI の step が失敗したときは、`diagnostics.sh` が各種状態を出力します。出力対象は `vinberod` のログ全体、両 PE の plugin・SID・headend の状態、およびすべての node の経路です。
その artifact は、`make cplane-example` で標準の Go を使ってビルドします。
TinyGo は必須ではありません。
native と WASM の entrypoint は、同じ共有の controller のソースを使います。

eBPF half は、`make build` が実行するシナリオの `build.sh` でコンパイルします。
object を commit せずにビルドするのは、object がコンパイル時の SDK ヘッダに依存するからです。
古い object は、登録時の `MapReplacements` の互換性検査で、理由を何も示さずに失敗します。

## テストは何を確かめるか

1. 両方の plugin が、grant された capability 付きで登録されています。
2. pe-osaka が、plugin の宣言した広告を適用しています。
3. pe-tokyo の headend map に、広告された SID へ steer する `10.2.0.0/24` があり、daemon のログがそれを plugin の宣言した集合によるものとしています。
4. pe-osaka が、その SID について endpoint の slot 32 を指す dispatch の entry を設置し、plugin の eBPF half がその slot を占めています。
5. ce-tokyo からの実際の `ping` がそこを通って ce-osaka に届き、`vrf-cust` に decap されます。
   `vrf-cust` の table には ce-osaka の subnet があり、main table にはありません。
   slot 32 の呼び出しカウンタは、パケットが plugin の program を通ったことを示します。
6. plugin を登録解除すると、その entry も消えます。
