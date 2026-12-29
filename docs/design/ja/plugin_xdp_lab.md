# XDP plugin で SID 宛てのパケットを数える

<nav class="lab-nav" aria-label="plugin 実習">

[選び方](plugin_walk.md) [登録体験](plugin_start.md) **C / XDP** [Go / WASM](plugin_wasm_lab.md) [併用例](plugin_pair.md) [診断](plugin_debug.md) [稼働状態](plugin_status.md)

</nav>

router2 が実習用の SID 宛てのパケットを 1 個受け取るごとに、カウンタに 10 を足します。
[同梱のカウンタ](../../../sdk/examples/plugin-counter/README.ja.md) で 3 個のパケットを数えたら、C のコードに 2 行足して、1 回の加算を最大 4 に制限してみましょう。
転送先や SID の設定を変えずに、カウンタの合計が 30 から 12 に変わるかを確かめます。

## 2 つのプログラムを手元でビルドする

[ビルド環境](getting_started.md) に加えて、Clang 18 と BPF の開発用ヘッダーを用意します。
Ubuntu でのパッケージ名は `clang-18`、`libbpf-dev`、`libelf-dev` です。
専用の Linux VM に、このページと同じ版のソース一式を用意します。
一般ユーザーで新しい作業ツリーのルートから実行し、CLI と daemon も同じ版からビルドします。

```bash
make build
cd sdk/examples/plugin-counter
make BPF_CLANG=clang-18 plugin.o
../../../out/bin/vinbero plugin validate --type endpoint \
  --prog plugin.o --program plugin_counter
cp -i plugin.c capped.c
```

`--prog` はコンパイルしたファイル、`--program` は [plugin.c](../../../sdk/examples/plugin-counter/plugin.c) の `VINBERO_PLUGIN(plugin_counter)` で定義した関数名です。
`passes plugin contract` と出れば、指定した種類の slot で許される tail call などの静的検査を通っています。
この検査は daemon に接続しません。
カーネルの verifier がプログラムを検査するのは登録時です。

`capped.c` を開き、`__u32 key = 0;` の直前に次の 2 行を挿入します。

```c
    if (step > 4)
        step = 4;
```

ここまでに、プログラムは SID ごとの設定データ（**aux**）から `increment` を読み、加算する量を `step` に入れています。
aux がない場合と `increment` が 0 の場合は、初期値の 1 が残ります。
新しい 2 行は、この値が決まった後に上限を適用します。

```bash
make BPF_CLANG=clang-18 capped.o
../../../out/bin/vinbero plugin validate --type endpoint \
  --prog capped.o --program plugin_counter
```

ファイル名を変えても関数名は同じです。
両方の検査が通ったら、次は実際にパケットを送ります。

## 実験用のルーターを起動する

ここからは SRv6 に対応したカーネルと `iproute2`、`ping`、`bpftool`、`flock` を使います。
端末 A と B に同じユーザーで root の Bash を開き、両方ともリポジトリのルートから始めます。
[自動テスト](../../../sdk/examples/plugin-counter/README.ja.md) を実行した場合は、先にその後片付けを済ませます。

端末 A で、実習用の状態を分離する版か確認します。

```bash
cd sdk/examples/plugin-counter
test -r counter_lab.sh &&
  grep -Fq 'state_path: /run/vinbero-plugin-counter-plgcnt-/state.json' vinbero_config.yaml &&
  grep -Fl counter_lab.sh setup.sh test.sh teardown.sh
```

**3 本すべてのファイル名が表示された場合だけ**先に進みます。
旧版のスクリプトは同名の namespace を削除したり、ほかの daemon を停止したりすることがあります。

端末 A で [setup.sh](../../../sdk/examples/plugin-counter/setup.sh) が生成した設定を使い、daemon を前面で動かしたままにします。
名前が競合した場合は、既存の環境を残してここで止めます。
作成途中で失敗し、`Setup failed` と後片付けの案内が出た場合は、端末 A で `./teardown.sh` を実行します。

```bash
export TOPO_NS_PREFIX=plgcnt-
./setup.sh &&
  ip netns exec plgcnt-router2 ../../../out/bin/vinberod \
    -c /run/vinbero-plugin-counter-plgcnt-/vinbero_config.yaml
```

`settings.state_path` は実習専用の `/run/vinbero-plugin-counter-plgcnt-/state.json` です。
[登録記録](persistence.md) はその親ディレクトリの `xdp-plugins/` に残るため、namespace を分けるだけではほかの daemon と記録を共有する可能性があります。

[設定ファイル](../../../sdk/examples/plugin-counter/vinbero_config.yaml) は router2 の 2 本のインターフェースに generic モードで XDP を取り付け、`settings.enable_stats: true` で統計を有効にします。
CLI の接続先は router2 の中の `127.0.0.1:8082` です。
端末 B では、以降の操作を同じシェルで続けます。

```bash
cd sdk/examples/plugin-counter
export TOPO_NS_PREFIX=plgcnt-
source ../../../examples/common/test_utils.sh
resolve_bpftool
router2_cli() {
    ip netns exec plgcnt-router2 ../../../out/bin/vinbero \
      -s http://127.0.0.1:8082 "$@"
}
router2_cli plugin list --type endpoint
router2_cli sid list
```

`resolve_bpftool` は同梱テストと同じ方法で使える `bpftool` を探します。
CLI が接続できなければ端末 A の起動ログを確認します。
2 つの一覧が空であることを確かめてください。
使用中の slot に登録すると、動いているプログラムを差し替えてしまいます。

## SID から slot 32 を呼び出す

まず、セットアップ時の経路で使う `fc00:2::1` に組み込みの `End` を設定します。
この経路は最後に戻すので、ここで疎通を確かめておきます。

```bash
router2_cli sid create --trigger-prefix fc00:2::1/128 --action END
ip netns exec plgcnt-host1 ping -6 -c 3 -W 2 fc00:3::3
```

起動直後は、最初の ping だけがタイムアウトする場合があります。
その場合は同じ ping をもう一度実行し、3 個とも応答が戻ることを確認してから測定に進んでください。

応答があれば、元のプログラムを endpoint の **slot** 32 に登録します。
slot は、Vinbero が呼び出すプログラムを格納する表の番号です。

```bash
router2_cli plugin register --type endpoint --index 32 \
  --prog plugin.o --program plugin_counter
router2_cli plugin list --type endpoint -v
```

`AUX_TYPE` に `plugin_counter_aux`、`owned` の一覧に `plugin_counter_map` があることを確認します。
`VINBERO_PLUGIN_AUX_TYPE` が構造体の型情報を ELF の BTF に残すので、daemon は次の JSON を C の構造体に合わせて変換できます。

```bash
router2_cli sid create --trigger-prefix fc00:2::32/128 --action 32 \
  --plugin-aux-json '{"increment": 10}'
router2_cli sid list
ip netns exec plgcnt-router1 ip -6 route replace fc00:3::/64 \
  encap seg6 mode encap segs fc00:2::32,fc00:3::3 dev plgcnt-rt1rt2
```

`--action 32` が SID と slot を結び付けます。
アドレスの末尾の `::32` は、この例で選んだ名前にすぎません。
router1 が先頭のセグメントを `fc00:2::32` に変えたので、次の要求から router2 が plugin を呼びます。

## 3 個のパケットを 2 種類のカウンタで追う

`plugin_counter_map` は CPU ごとに値を持つ配列です。
[同梱テスト](../../../sdk/examples/plugin-counter/test.sh) と同じく、キー 0 の値を全 CPU にわたって合計します。
次の関数は、該当する map が 1 つのときだけその ID で値を読みます。

```bash
show_counter_map() {
    local id
    id=$("$BPFTOOL_BIN" map show | awk '
        /name plugin_counter/ { sub(":", "", $1); id = $1; n++ }
        END { if (n != 1) exit 1; print id }
    ') || { echo "Expected one plugin_counter map" >&2; return 1; }
    "$BPFTOOL_BIN" map dump id "$id" |
      grep -Eo '"value": *[0-9]+' |
      awk -F: '{ sum += $2 } END { if (!NR) exit 1; print sum }'
}
probe_counter() {
    ip netns exec plgcnt-host1 ping -6 -c 3 -W 2 fc00:3::3
    router2_cli stats slot show --type endpoint --plugin-only
    show_counter_map
}
probe_counter
```

3 個とも届くと、slot 32 の `PACKETS` は 3、関数の最後に出る合計は 30 です。
この違いは、[カウンタの処理](../../../sdk/examples/plugin-counter/plugin.c)でどこに何を加算するかを見ると分かります。

```c
    __u32 key = 0;
    __u64 *counter = bpf_map_lookup_elem(&plugin_counter_map, &key);
    if (counter)
        __sync_fetch_and_add(counter, (__u64)step);

    bpf_tail_call(ctx, &sid_endpoint_progs, SRV6_LOCAL_ACTION_END);
    return XDP_DROP;
```

plugin は固有の map に `step` を加算し、**tail call** で組み込みの `End` に処理を渡します。
成功すると plugin には戻らず、`End` が宛先を `fc00:3::3` に進めます。
最後の `return XDP_DROP;` は tail call に失敗したときだけ実行されます。

転送時に `End` が呼ぶ [`tailcall_epilogue`](../../../src/core/xdp_tailcall_helpers.h) は、最初に選んだ slot 32 を `tctx` から読み、パケットを 1 個数えます。
応答は通常の IPv6 で戻るため、この SID を通りません。

## 加算の上限を変えてもう一度測る

`capped.o` を同じ slot に登録します。
SID も `increment` もそのままです。
両方とも関数名は `plugin_counter` なので、登録結果の `prog=capped.o` でファイル名を確かめます。

```bash
router2_cli plugin register --type endpoint --index 32 \
  --prog capped.o --program plugin_counter &&
  router2_cli plugin list --type endpoint -v &&
  probe_counter
```

| 測定時点 | slot 32 の累計 `PACKETS` | 固有の map の合計 | 応答数 |
|---|---:|---:|---:|
| 元のプログラムで 3 個送信後 | 3 | 30 | 3 |
| 差し替えてさらに 3 個送信後 | 6 | 12 | 3 |

[差し替え処理](../../../pkg/server/plugin.go) は Vinbero の slot 統計を引き継ぎます。
一方、この例の固有の map は新しく作られるので、0 から 4 ずつ加算されます。
`show_counter_map` が毎回 ID を探すのもこのためです。

- `Expected one plugin_counter map` と出たら、`"$BPFTOOL_BIN" map show` で同名の map がいくつあるか確認します。
  差し替え直後に 2 つ見えたら、少し待って `show_counter_map` だけを再実行します。
- slot 32 の行が出なければ、`router2_cli sid list` の action と、`ip netns exec plgcnt-router1 ip -6 route show fc00:3::/64` の先頭のセグメントを確認します。
  既定では 0 件の行は表示されません。
- 固有の map が増えても応答がなければ、加算後の処理を調べます。
  `XDP_PASS` で終えると、この構成では宛先が router2 の SID のまま Linux に渡ります。
  `End` への tail call と、router3 から `fc00:101::/64` への復路を確認します。

送信を繰り返した場合は、同じプログラムの送信前後でカウンタの差を取ります。
`router2_cli stats slot show --type endpoint --plugin-only --all` と `show_counter_map` をそれぞれ実行し、slot の増分に加算量を掛けた値が固有の map の増分に等しいか確かめます。

## 元の経路に戻して登録を解除する

端末 B で router1 の経路を最初の `End` に戻し、応答を確認します。

```bash
ip netns exec plgcnt-router1 ip -6 route replace fc00:3::/64 \
  encap seg6 mode encap segs fc00:2::1,fc00:3::3 dev plgcnt-rt1rt2
ip netns exec plgcnt-host1 ping -6 -c 3 -W 2 fc00:3::3
router2_cli stats slot show --type endpoint --plugin-only
```

slot 32 の値が増えなくなったら、SID の参照を外してから登録を解除します。
今回の aux は SID と一緒に解放されます。
`plugin unregister` は次回起動時の登録記録も削除します。

```bash
router2_cli sid delete --trigger-prefix fc00:2::32/128 &&
  router2_cli plugin unregister --type endpoint --index 32
router2_cli sid delete --trigger-prefix fc00:2::1/128
router2_cli plugin list --type endpoint
router2_cli sid list
```

途中で中断した場合は、一覧を確認し、この実習で作成した項目だけを同じ順で削除します。
両方の一覧が空に戻ったら、端末 A で Ctrl+C を押して daemon の終了を待ちます。
端末 B で [teardown.sh](../../../sdk/examples/plugin-counter/teardown.sh) を実行し、5 つの namespace と `/run` 以下の実習用ディレクトリを片付けます。

```bash
./teardown.sh && ip netns list
```

`plgcnt-` で始まる 5 つの名前が消えたことを確認します。
プロセスが残っているとスクリプトは削除を中断します。
表示された PID が自分のものか確かめ、起動した端末で終了を待ってから再実行します。
ビルドに使った一般ユーザーで `sdk/examples/plugin-counter` に戻り、`make clean` を実行すると、`capped.c` を残して生成した `.o` と `.d` を片付けられます。

次に独自の処理を書くときは、[SDK のビルド手順](../../../sdk/README.ja.md) と [slot ごとの戻り値や共有 map の規約](plugin-sdk.md) を参照してください。
