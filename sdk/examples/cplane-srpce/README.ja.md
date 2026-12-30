# BGP-LS から最短経路を計算する

`srpce` を使うと、BGP-LS の peer が広告したリンクと、指定した起点から各ルータまでのコストを確認できます。
この plugin は有向リンクと最短経路木をログに出力します。
起点を 16 進数で渡す場合は書き込み権限が不要です。
同じ controller に JSON 形式の intent を渡し、SR Policy の書き込みを許可することもできます。この場合、color 付きの VPN 経路に使う transport segment を計算します。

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
一覧を変更するとセッションが再確立されることがあります。
native plugin を許可した daemon では、`--wasm out/cplane-srpce.wasm` を省くと同じ controller が native で動きます。
どちらも `FeatureLS` を持つ host が必要です。

[policy.json](policy.json) は、この peer から受けた LS 経路だけを `area` という context に渡します。
1,000 node で約 8,000 path の場合は、増加を見込んで `max_paths` を 16,384 以上にします。
同じ NLRI でも、peer や ADD-PATH の path ID が違えば別々に数えます。
[root.txt](root.txt) には、起点の IGP Router-ID の各 octet を 16 進数で書きます。
pseudonode ID があれば、それも含めます。
例えば `10.0.0.1` は `0a000001` です。

## 最短経路木の読み方

起点からルータ 2 とルータ 3 へのリンクの metric が、それぞれ 2 と 9 であるとします。
さらに、ルータ 2 からルータ 3 へのリンクの metric を 3 とします。
daemon のログには最短経路木と各リンクの metric が次のように出力されます。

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

## color 100 の経路で group 3 を避ける

この node のすべての VRF で color 100 をこの plugin 用に確保します。
[intent の設定例](intents.json) では、administrative group の bit 3 が立ったリンクを除外します。
そのうえで、`2001:db8::7` までの TE metric の合計が最小になる経路を求めます。
peer と input policy は先ほどと同じです。
読み取り専用の例が動いていれば、先に `vinbero plugin cplane unregister --name srpce` で登録を解除します。

```json
{
  "root": "0a000001",
  "intents": [
    {"color": 100, "endpoint": "2001:db8::7", "metric": "te", "exclude": ["3"], "preference": 90}
  ]
}
```

```sh
make cplane-srpce
vinbero plugin cplane register --name srpce --family ls --tick-ms 1000 \
  --input-policy sdk/examples/cplane-srpce/policy.json \
  --config sdk/examples/cplane-srpce/intents.json --wasm out/cplane-srpce-policies.wasm \
  --capability sr_policy --sr-policy-color 100 --sr-policy-endpoint 2001:db8::7/128
vinbero sr-policy list
```

host は設定を読む前に WASM の import を検査するため、ビルド時に読み取り専用と書き込み用の module を分けています。
native で動かす場合は `--wasm` とその引数を省きます。
color と endpoint は許可した範囲から選び、同じ組を複数の intent に指定しないでください。
color と preference には正の整数を指定します。
endpoint には global scope の IPv6 unicast アドレスを、metric には `igp` または `te` を指定します。
指定した metric のない link は使いません。
省略可能な `exclude` には、最下位の `"0"` から `"31"` までの bit 番号を文字列の配列で指定します。

endpoint に最長一致する IPv6 Prefix NLRI を広告した node が宛先です。
起点とその prefix の広告元をそれぞれ一意に決められ、peer 間で広告内容が一致するように、デフォルトの topology 全体を受け取ってください。
controller は SRv6 SID NLRI から algorithm 0 の End SID を取得します。
各経由点から IGP の最短経路が 1 本に定まり、選んだ link をその順に通る範囲で、最も遠い node の SID を使います。
並列 link などのために node SID では次の 1 hop も指定できないときは、選んだ link の algorithm 0 の End.X SID を使います。
複数の node や link が共有する SID と、隣接関係の集合を示す S flag が立った End.X SID は使いません。
もう 1 本の経路も求めるには、intent に `"weights": [3, 1]` を追加します。
最初の重みは指定した metric、次の重みはもう一方の metric (IGP または TE) に対応し、除外する link は共通です。
同じ list が得られた場合や片方だけが使える場合は、1 本だけ送ります。

最短経路の計算は指定した metric ごとに最大 1 回、経由点ごとに最大 1 回で、VPN 経路の数には依存しません。
到達できる範囲で各 link の cost が IGP の値と同じなら、最初の最短経路木を再利用します。

`vinbero sr-policy list` で preference 90 の候補を確認します。
この候補が選ばれると、該当する VPN 経路では service SID の前に候補の transport segment を通ります。
node や必要な SID が欠けた経路と、transport segment が 9 個を超えた経路は宣言から外します。
候補を作れるかどうかが変わると log に記録します。
有効な候補がなければ、パケットは service SID に直接向かいます。
replay の終了時には、候補が 0 件でも全体を宣言します。
その後の変更は次の tick でまとめて処理し、拒否された宣言や待ち状態の宣言も tick で再試行します。

Intel Core i9-12900K 上で `-race` と `GOMAXPROCS=2` を指定し、`BenchmarkSRPCETick` を 5 回実行しました。
変更後の tick にかかった平均時間は、native が 22 ms、WASM が 285 ms でした。
この条件では、どちらも 1 回の呼び出しの上限である既定の 2 秒以内に収まりました。
node は 1,000、片方向の link は 4,000、intent は 50 件で、各候補の segment は 1 個です。
除外条件に該当する link がなく、すべての intent で 1 つの IGP 最短経路木を再利用できました。
metric を変更しても候補が変わらない場合を測りました。
コンパイル、replay、event の配送にかかる時間は含みません。
経由点が増えると、最短経路を求める回数も増えます。

## 後片付け

```sh
vinbero plugin cplane unregister --name srpce
```
