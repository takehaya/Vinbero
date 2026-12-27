# BGP-LS から求める最短経路

`srpce` を使うと、BGP-LS の peer が広告した link と、指定した起点から各 router までの cost を確認できます。
この plugin は有向 link と最短経路木を log に出します。
書き込みの権限は不要で、SR Policy は設定しません。

## 起動する

`192.0.2.1` の BGP-LS speaker が OSPF の 1 つの area を広告し、起点の router ID が `10.0.0.1` の例です。
BGP が動いている node にこの peer を新しく追加し、リポジトリの root から WASM module を読み込みます。

```sh
vinbero bgp peer add --neighbor 192.0.2.1 --peer-asn 65001 --families ls
make cplane-srpce
vinbero plugin cplane register --name srpce --family ls --tick-ms 1000 \
  --input-policy sdk/examples/cplane-srpce/policy.json \
  --config sdk/examples/cplane-srpce/root.txt --wasm out/cplane-srpce.wasm
```

既存の peer では、ほかの family を残して一覧に `ls` を加えます。
一覧を変えると session が張り直されることがあります。
native plugin を許可した daemon では、`--wasm out/cplane-srpce.wasm` を省くと同じ controller が native で動きます。
どちらも `FeatureLS` を持つ host が必要です。

[policy.json](policy.json) は、この peer から受けた LS 経路だけを `area` という context に渡します。
1,000 node で約 8,000 path の場合は、増加を見込んで `max_paths` を 16,384 以上にします。
同じ NLRI でも、peer や ADD-PATH の path ID が違えば別々に数えます。
[root.txt](root.txt) には、起点の IGP Router-ID の各 octet を 16 進数で書きます。
pseudonode ID があれば、それも含めます。
例えば `10.0.0.1` は `0a000001` です。

## 最短経路木の読み方

起点から router 2 と 3 への link の metric がそれぞれ 2 と 9、router 2 から router 3 への link の metric が 3 だとします。
daemon の log には最短経路木と各 link の metric が次のように出ます。

```text
srpce nodes=3 links=3 root=0a000001 0a000001=0 via=0a000001 0a000002=2 via=0a000001 0a000003=5 via=0a000002 0a000001->0a000002=2 0a000001->0a000003=9 0a000002->0a000003=3
```

router 3 から `via` を逆にたどると、router 2 を通る経路が分かります。
peer が 2 から 3 への link を取り下げると、次の tick で起点から直接届く cost 9 の経路に変わります。
plugin は BGP の replay が終わるたびに 1 回、その後は変更があったときだけ次の tick で 1 回、最短経路木を求めます。
`--tick-ms` を省くと、運用中の変更が log に出るのは次の replay のときです。

[共通の controller](../../go/cplane/srpce/controller.go) はデフォルトの topology に Dijkstra 法を適用します。
IGP metric を持つ有向の Link のうち、両端の Node が広告されたものを使います。
node は protocol、routing domain、node descriptor 全体で区別します。
log で各 node を識別できるよう、router ID が重複しない 1 つの area を指定してください。
起点が見つからない場合や複数ある場合は、その回の計算を見送ります。
Prefix と SID の広告も入力の上限に数えますが、辺は増えません。
log の出力が daemon のレート制限を超えると、一部の行が省かれます。
