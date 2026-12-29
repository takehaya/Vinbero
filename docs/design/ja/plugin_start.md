# ブラウザで試す XDP plugin の登録と差し替え

<nav class="lab-nav" aria-label="plugin 実習">

[選び方](plugin_walk.md) **登録体験** [C / XDP](plugin_xdp_lab.md) [Go / WASM](plugin_wasm_lab.md) [併用例](plugin_pair.md) [診断](plugin_debug.md) [稼働状態](plugin_status.md)

</nav>

中継ルーターで 3 個のパケットを数えます。
まず「次へ」で 4 番目まで進めてください。
同じ 3 個のパケットを数えても、片方のカウンタには 3、もう片方には 30 と表示されます。

<div data-lab="counter">操作には JavaScript が必要です。下の表で同じ手順を確認できます。</div>

このシミュレーションでは、カウンタの初期値を 0 とし、すべての要求が対象の SID を 1 回ずつ通るものとします。
設定を変えると、最初から同じ条件で実行した場合の値に変わります。
実際のパケットの送信や daemon の操作は行いません。

## 登録と呼び出しを分けて考える

**slot** は、パケットを処理するプログラムを置く番号付きの場所です。
`plugin register` で `endpoint` の slot 32 にプログラムを置き、`sid create` の `--action 32` でそのプログラムを呼ぶ SID を設定します。
この例の SID は `fc00:2::32` です。
アドレス末尾の数字を変えても、action が 32 なら同じ slot を呼びます。

**aux** は、SID ごとにプログラムに渡す設定データです。
[パケットカウンタの C コード](../../../sdk/examples/plugin-counter/plugin.c) は、`increment` が 10 ならパケット 1 個につき 10 を加算します。
`increment` が 0 の場合や aux を指定しない場合は 1 を加算します。
その後で組み込みの `End` を呼び、宛先を次の SID に進めます。

| 操作 | slot 32 を通った個数 | 現在の plugin 固有の map |
|---|---:|---:|
| `plugin.o` を登録して SID を設定 | 0 | 0 |
| 3 個送信 | 3 | 30 |
| 加算量の上限を 4 にした `capped.o` に差し替え | 3 | 0 |
| さらに 3 個送信 | 6 | 12 |

## 何が残り、何が変わるか

同じ slot に登録し直すと、SID が参照する番号と aux は変わりません。
`enable_stats` が有効なこの例では、Vinbero が持つ slot の統計も残ります。
一方、カウンタの値を書き込む **map** はこの plugin 専用です。
新しいプログラムは新しい map を 0 から使い始めます。

6 番目の画面で `increment` を 0 に変えてください。
1 回目も 2 回目も加算量が 1 になり、slot の累計は 6、差し替え後の map は 3 になります。
どちらも同じパケットを数えますが、数え始めた時点が違います。

## 手元で確かめる

- [C で加算量を変える実習](plugin_xdp_lab.md)では、`capped.o` を作り、専用 VM で 2 種類のカウンタを読みます。
- [Go で経路を観測する実習](plugin_wasm_lab.md)では、パケット処理に手を加えずに BGP の経路をログに出します。
- [登録の切り分け](plugin_debug.md)では、検査が通ったのにカウンタが増えないとき、どこを見るかを説明します。
