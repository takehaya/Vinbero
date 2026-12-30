# read-only map の書き込み違反 (負の例)

このディレクトリは、Vinbero Plugin SDK におけるアセンブリレベルの read-only map 書き込み検査に対する負の例です。
意図的に契約に違反する plugin をコンパイルし、`vinbero plugin validate` が確実に拒否することを確かめるためだけにあります。

## 何が違反か

1 つの `.c` ファイルが 1 つの違反に対応しています。
`expect-reject:` の行に、`validate` のエラーに含まれるはずの文字列を書きます。
`make sdk-test-negative` は、拒否されることと、その理由がこの文字列であることの両方を確かめます。

| ファイル | 違反 |
|---|---|
| `plugin.c` | 共有の read-only map `sid_function_map` の値を `bpf_map_lookup_elem()` で取得し、`action` フィールドを書き換えます |
| `metadata.c` | `__noinline` の関数で `bpf_xdp_adjust_meta()` を呼び、TC の ingress プログラムが読む転送先を XDP の metadata に書き込みます |
| `helper_write.c` | `tailcall_ctx_map` の値を `bpf_xdp_load_bytes()` の出力先に渡し、store 命令なしで SID の `action` と `aux_index` を書き換えます |
| `branch.c` | 条件によって、自分の map か `tailcall_ctx_map` を指すポインタへ書き込みます |
| `relocated.c` | スタックに置いた 2 つのポインタの一方を、loader が CO-RE の再配置でオフセットを書き換える命令で読み、`tailcall_ctx_map` へ書き込みます |
| `tailcall.c` | 条件によって、`sid_endpoint_progs` か、許可されていない `service_return_progs` に `bpf_tail_call` を実行します |
| `cross_kind.c` | `endpoint` スロット用でありながら `headend_v6_progs` に `bpf_tail_call` を実行します。`slot-type:` 行で `--type` を渡します |
| `detached.c` | アドレスだけを取った関数が、引数で受け取った map に `bpf_tail_call` を実行します。どの map か判別できないため拒否されます。`pkg/bpf` は同じオブジェクトを複数回読み込み、毎回同じ理由で拒否されることを確かめます |
| `tc_section.c` | `SEC("tc")` のプログラムを、型を XDP に書き換えずに検査して拒否します。`pkg/bpf` はこのオブジェクトと `plugin-counter` のオブジェクトを ELF から読み込み、型の検査を確かめます |

plugin から見て、共有の read-only map は読み取り専用です。
control plane の状態を plugin が上書きすると、Vinbero 全体の動作が壊れる可能性があります。
検査は `pkg/bpf/plugin_validate.go` に実装されており、ロード前に違反を拒否します。

## ビルドと検証

通常の SDK の例と同じ手順でビルドできます。
clang は kernel の verifier を呼ばないので、`.o` 自体は生成されます。

```bash
make -C sdk/examples/plugin-counter-evil
```

そのうえで、`vinbero plugin validate` で拒否されることを確認します。

```bash
./out/bin/vinbero plugin validate \
    --prog sdk/examples/plugin-counter-evil/plugin.o \
    --program plugin_counter_evil
# expected: exit code 1, stderr に
#   "plugin program ... has N disallowed map write(s); ..."
```

CI では、ルートの `make sdk-test-negative` ターゲットがこの拒否を自動で検証します。
正の例向けの `make sdk-test` には含まれません。
含めると、CI が validate の成功を期待して失敗するためです。

## 実運用では使わないでください

これはあくまで validator のリグレッションテスト用の例です。
実際の plugin のひな型には `sdk/examples/plugin-counter/` を参照してください。
