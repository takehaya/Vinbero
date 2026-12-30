# パケットカウンタの plugin の例

[plugin.c](plugin.c) は、router2 で SID `fc00:2::32` 宛てのパケットを数え、組み込みの `End` に転送を任せます。
自動テストでは 3 個の要求が届くと、endpoint の slot 32 に 3 回の呼び出しが記録され、plugin のカウンタには合計 30 が入ります。
自分で登録して加算量を変える場合は、[C で XDP plugin を差し替える実習](../../../docs/design/ja/plugin_xdp_lab.md) に進んでください。

## 自動テストの準備

SRv6 が使える専用の Linux VM で、[ビルド環境](../../../docs/design/ja/getting_started.md) に加えて次のツールと開発用パッケージを用意します。

- Bash / Clang 18 / BPF 開発用ヘッダー
- `iproute2` / `ping -6` / `curl` / `flock` / `bpftool`
Ubuntu では `clang-18`、`libbpf-dev`、`libelf-dev`、`iputils-ping`、`linux-tools-generic` などを使います。
リポジトリのルートで一般ユーザーとして `make build` を実行し、次にスクリプトの版を確認します。

```bash
cd sdk/examples/plugin-counter
test -r counter_lab.sh &&
  grep -Fq 'state_path: /run/vinbero-plugin-counter-plgcnt-/state.json' vinbero_config.yaml &&
  grep -Fl counter_lab.sh setup.sh test.sh teardown.sh
```

3 本すべてのファイル名が表示された場合だけ先に進みます。
旧版では同名の namespace を削除したり、ほかの daemon を停止したりすることがあります。
ファイルが足りない場合は、このページと同じ版のソース一式を用意し、CLI と daemon もその版からビルドします。

## 自動テストと後片付け

[setup.sh](setup.sh) は `plgcnt-` で始まる 5 つの network namespace を作ります。
名前が競合してセットアップに失敗した場合は、テストも後片付けも実行せず、先に利用者を確認してください。
作成途中で `Setup failed` と後片付けの案内が出た場合は、`sudo ./teardown.sh` を実行します。

```bash
sudo ./setup.sh && sudo env BPF_CLANG=clang-18 ./test.sh
```

[test.sh](test.sh) は専用のディレクトリで plugin をビルドし、daemon を起動して slot 32 に登録します。
組み込みの `End` で先に疎通を確認してから、plugin を使う経路に切り替えます。
3 個すべてに応答があり、slot 32 の `PACKETS` が 3 になることを確認します。
`bpftool` で読んだ全 CPU の合計が、`stats slot show` の `PACKETS` の 10 倍になることを確かめます。
また、独立 aux の割り当て、SID への関連付け、更新、解放も試します。
`Failed: 0` と終了コード 0 を確認します。
`bpftool` が見つからない場合は、`BPF_CLANG=clang-18` の後に `BPFTOOL_BIN=` と実行ファイルの絶対パスを続けて指定できます。

テストは終了時に経路を戻し、自分で作った SID や登録を解除してから daemon を停止します。
失敗した場合は、起動時に表示された `vinberod.log` を後片付けの前に確認します。
セットアップが成功していれば、テストの成否にかかわらず同じユーザー、同じ作業ツリーで次を実行します。
[teardown.sh](teardown.sh) は実習用の namespace と `/run` 以下の実習用ディレクトリを片付けます。
namespace にプロセスが残っていれば処理を中断するので、自分が起動したものか確認し、その端末で終了してから再実行します。

```bash
sudo ./teardown.sh && ip netns list
```

## パケットの経路

```mermaid
graph LR
    host1[host1<br/>fc00:101::1] -->|IPv6| router1[router1<br/>H.Encaps]
    router1 -->|SRv6| router2[router2 / Vinbero XDP<br/>SID: fc00:2::32<br/>Plugin Counter + End]
    router2 -->|SRv6| router3[router3<br/>fc00:3::3, decap]
```

host1 が `fc00:3::3` に ping を送ると、router1 は Linux の H.Encaps で `fc00:2::32`、`fc00:3::3` の順にセグメントを指定します。
router2 は先頭の SID に設定された action 32 を見て `plugin_counter` を呼び出します。
plugin は加算を終えると `sid_endpoint_progs` の `End` に tail call し、`End` が宛先を `fc00:3::3` に進めます。
router3 がカプセル化を解いて応答し、応答は通常の IPv6 で戻ります。

## 1 パケットあたりの加算量

テストは SID の設定に `--plugin-aux-json '{"increment": 10}'` を指定します。
次は [plugin.c](plugin.c) が設定データ（aux）を読んで、CPU ごとの map に値を加える部分です。
aux を省くか `increment` を 0 にすると、加算量は 1 です。

```c
    __u32 step = 1;
    TAILCALL_AUX_LOOKUP(tctx, aux);
    if (aux) {
        struct plugin_counter_aux *cfg =
            VINBERO_PLUGIN_AUX_CAST(struct plugin_counter_aux, aux);
        if (cfg->increment)
            step = cfg->increment;
    }

    __u32 key = 0;
    __u64 *counter = bpf_map_lookup_elem(&plugin_counter_map, &key);
    if (counter)
        __sync_fetch_and_add(counter, (__u64)step);
```

独自の plugin の開発方法は、[Plugin SDK ドキュメント](../../../docs/design/ja/plugin-sdk.md) を参照してください。

## plugin の slot の範囲

| PROG_ARRAY | 組み込みと予約 | plugin |
|---|---|---|
| `sid_endpoint_progs` | 0-31 | 32-63 |
| `headend_v4_progs` | 0-15 | 16-31 |
| `headend_v6_progs` | 0-15 | 16-31 |
| `headend_l2_progs` | 0-15 | 16-31 |
