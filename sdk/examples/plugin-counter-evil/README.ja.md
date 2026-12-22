# read-only map の書き込み違反 (負の例)

このディレクトリは、Vinbero Plugin SDK の asm-level の RO-write enforcer に対する負の例 (negative example) です。
意図的に契約に違反する plugin をコンパイルし、`vinbero plugin validate` が確実に拒否することを確かめるためだけにあります。

## 何が違反か

1 つの `.c` ファイルが 1 つの違反です。
`expect-reject:` の行に、`validate` のエラーに含まれるはずの文字列を書きます。
`make sdk-test-negative` は、拒否されることと、その理由がこの文字列であることの両方を確かめます。

| ファイル | 違反 |
|---|---|
| `plugin.c` | 共有の read-only map `sid_function_map` の値を `bpf_map_lookup_elem()` で取得し、`action` の field を書き換える |
| `metadata.c` | `__noinline` の関数で `bpf_xdp_adjust_meta()` を呼び、tc の ingress program が読む転送先を XDP の metadata に書く |
| `helper_write.c` | `tailcall_ctx_map` の値を `bpf_xdp_load_bytes()` の出力先に渡し、store 命令なしで SID の action と aux_index を書き換える |
| `branch.c` | 条件によって、自分の map か `tailcall_ctx_map` を指す pointer に書く |
| `relocated.c` | stack に置いた 2 つの pointer の一方を、loader が CO-RE の再配置で offset を書き換える命令で読み、`tailcall_ctx_map` に書く |
| `tailcall.c` | 条件によって、`sid_endpoint_progs` か、許可されていない `service_return_progs` に `bpf_tail_call` する |
| `cross_kind.c` | `endpoint` の slot 用なのに `headend_v6_progs` に `bpf_tail_call` する (`slot-type:` の行で `--type` を渡す) |
| `detached.c` | アドレスだけを取った関数が、引数で受けた map に `bpf_tail_call` する。どの map かは分からないので拒否する。`pkg/bpf` は同じ object を何度も読み、毎回同じ理由で拒否されることを確かめる |
| `tc_section.c` | `SEC("tc")` の program で、型を XDP に書き換えずに検査し、拒否する。`pkg/bpf` はこの object と `plugin-counter` の object を ELF から読み、型の検査を確かめる |

plugin から見て、共有の read-only map は **読み取り専用** です。
control plane の状態を plugin が上書きすると、vinbero 全体の動作が壊れる可能性があります。
検査は `pkg/bpf/plugin_validate.go` にあり、load の前に拒否します。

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

CI では、ルートの `make sdk-test-negative` target がこの拒否を自動で検証します。
正の例向けの `make sdk-test` には含まれません。
含めると、CI が validate の pass を期待して失敗するためです。

## 使ってはいけない

これはあくまで validator のリグレッションテスト用の example です。
実際の plugin のひな型には `sdk/examples/plugin-counter/` を参照してください。
