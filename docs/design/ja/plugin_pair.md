# 経路を広告したまま受信条件を変える

<nav class="lab-nav" aria-label="plugin 実習">

[選び方](plugin_walk.md) [登録体験](plugin_start.md) [C / XDP](plugin_xdp_lab.md) [Go / WASM](plugin_wasm_lab.md) **併用例** [診断](plugin_debug.md) [稼働状態](plugin_status.md)

</nav>

2 拠点を東京と大阪に見立てます。
東京の host1 から大阪の host2（`10.2.0.10`）に ping を 1 回送ります。
大阪の PE2 は `10.2.0.0/24` を広告し続けています。
次の 3 つの設定で、応答の有無と XDP のカウンタを比べてください。

<div data-lab="policy">操作には JavaScript が必要です。下の表で 3 つの設定を比較できます。</div>

[2 拠点の例](../../../examples/custom-cdplane-behavior/README.ja.md) の設定を使い、送信元と prefix を照合した結果を表示しています。
ヘッダーは正常で、サービス用の SID、VRF の使用許可、host2 までの経路は設定済みとします。
カウンタの `+1` は今回の要求 1 個による変化です。

## どのアドレスを照合するか

PE1 は host1 の IPv4 パケットを IPv6 で包み、外側の送信元を `fd00:100::` にします。
PE2 の [XDP plugin](../../../sdk/examples/plugin-custom-cdplane-behavior/plugin.c) は、このアドレスを [pe2.json](../../../examples/custom-cdplane-behavior/pe2.json) の `endpoint.allowed_underlay_prefix` と照合します。
host1 の `10.1.0.10` と BGP の next hop は、この判定には使いません。

| PE2 で許可する範囲 | 判定 | 理由 |
|---|---|---|
| `fd00:100::/128` | 許可 | 外側の送信元と 128 ビットすべてが一致します。 |
| `fd00:100::bad/128` | 拒否 | 末尾の `0bad` が `0000` と異なります。 |
| `fd00:100::bad/64` | 許可 | 先頭の 64 ビットだけが比較対象になります。 |

3 番目は `fd00:100::/64` を許可します。
同じ prefix のほかのアドレスも条件に合うため、PE1 の 1 アドレスだけを指定する場合は最初の `/128` を使います。

## Go から C に何を渡すか

[Go の controller](../../../sdk/go/cplane/cdplanecontroller/controller.go) は、prefix より後のビットを 0 にしてから、32 バイトの aux を作ります。
先頭のバイトは形式のバージョン 1、位置 8 は prefix 長、位置 16～31 はアドレスです。
`/128` を `/64` に変えると、位置 8 の値が 16 進数で `80` から `40` に変わります。

PE2 の [C コード](../../../sdk/examples/plugin-custom-cdplane-behavior/plugin.c) は、照合に成功すると `cdplane_policy` のキー 0 を加算し、組み込みの `End.DT4` を呼びます。
失敗すればキー 1 を加算してパケットを破棄します。
`End.DT4` は、daemon が別に許可した `vrf-cust` を使って転送します。
VRF の指定はこの 32 バイトには含まれません。

## 実際に設定を変えて確認する

ほかの Vinbero が動いていない専用 VM で、[同梱ラボ](../../../examples/custom-cdplane-behavior/README.ja.md) を `sudo ./test.sh --interactive` まで進めます。
別の端末で `examples/custom-cdplane-behavior` に移動し、以下の各段階で経路の反映を待ってから ping を実行します。

まず PE1 の `vrf-cust` で `10.2.0.0/24` の送信元を確認します。
PE2 では同梱の許可設定を WASM で読み込みます。

```sh
sudo ip netns exec cpdp-pe1 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  headend-v4 list --vrf vrf-cust
sudo ./apply.sh pe2 pe2.json wasm
sudo ip netns exec cpdp-host1 ping -c 1 -W 2 10.2.0.10
```

次は PE2 が許可する送信元を変えます。
ファイル名は `mktemp` で決め、元の `pe2.json` は残します。
ここでの ping は応答がないのが期待する結果です。

```sh
policy=$(mktemp ./pe2-lab.XXXXXXXX)
jq '.endpoint.allowed_underlay_prefix = "fd00:100::bad/128"' pe2.json > "$policy"
sudo ./apply.sh pe2 "$policy" wasm
sudo ip netns exec cpdp-host1 ping -c 1 -W 2 10.2.0.10
```

同じ端末で `/64` の条件を試し、応答を確認したら元の `/128` に戻します。
設定ファイル `"$policy"` は、実験を終えたら削除できます。

```sh
jq '.endpoint.allowed_underlay_prefix = "fd00:100::bad/64"' pe2.json > "$policy"
sudo ./apply.sh pe2 "$policy" wasm
sudo ip netns exec cpdp-host1 ping -c 1 -W 2 10.2.0.10
sudo ./apply.sh pe2 pe2.json wasm
sudo ip netns exec cpdp-host1 ping -c 1 -W 2 10.2.0.10
```

[apply.sh](../../../examples/custom-cdplane-behavior/apply.sh) は第 3 引数を省くと native に切り替わります。
この例では毎回 `wasm` を付けて、設定だけを変えています。
制御プレーンが管理する aux を変更するときは、登録時の権限と一緒に設定を渡します。
独立した aux 用の `plugin aux update` はこの設定を変更できません。

## 許可されたのに応答が来ない場合を調べる

シミュレーションで最初の条件を選び、復路のチェックを外してください。
許可カウンタは 1 増えますが、応答は戻りません。
実際の環境でも、許可カウンタは `End.DT4` を呼ぶ直前まで処理が進んだことだけを示します。
[往路と復路を分けて調べる手順](diagnose_walk.md)で、その先の転送を確認します。

実験を終えたら、最初の端末で Ctrl+C を押します。
ラボが起動した 2 つの daemon の終了を待ち、同じディレクトリで `sudo ./teardown.sh` を実行します。
[このラボの終了処理](../../../examples/custom-cdplane-behavior/teardown.sh) は、プロセスが残っている namespace の削除を拒否します。
