# Plugin Example (Negative): Read-Only Map Write Violation

このディレクトリは Vinbero Plugin SDK の asm-level RO-write enforcer に対する
**負の例 (negative example)** です。意図的に契約違反となるプラグインを
コンパイルし、`vbctl plugin validate` が確実に reject することを確認するため
だけに存在します。

## 何が違反か

1 つの `.c` ファイルが 1 つの違反です。`expect-reject:` の行に、`validate` のエラーに
含まれるはずの文字列を書きます。`make sdk-test-negative` は、reject されることと、その理由が
この文字列であることの両方を確かめます。

| ファイル | 違反 |
|---|---|
| `plugin.c` | 共有 read-only マップ `sid_function_map` の値を `bpf_map_lookup_elem()` で取得し、`action` フィールドを書き換える |
| `metadata.c` | `__noinline` の関数で `bpf_xdp_adjust_meta()` を呼び、tc の ingress program が読む転送先を XDP metadata に書く |
| `helper_write.c` | `tailcall_ctx_map` の値を `bpf_xdp_load_bytes()` の出力先に渡し、store 命令なしで SID の action と aux_index を書き換える |
| `branch.c` | 条件によって自分のマップか `tailcall_ctx_map` を指すポインタに書く |
| `relocated.c` | stack に置いた 2 つのポインタの一方を、loader が CO-RE の再配置で offset を書き換える命令で読み、`tailcall_ctx_map` に書く |
| `tailcall.c` | 条件によって `sid_endpoint_progs` か、許可されていない `service_return_progs` に `bpf_tail_call` する |
| `cross_kind.c` | `endpoint` のスロット用なのに `headend_v6_progs` に `bpf_tail_call` する (`slot-type:` の行で `--type` を渡す) |
| `detached.c` | アドレスだけを取った関数が、引数で受けた map に `bpf_tail_call` する。どの map かは分からないので拒否する。`pkg/bpf` は同じ object を何度も読み、毎回同じ理由で拒否されることを確かめる |
| `tc_section.c` | `SEC("tc")` の program。型は XDP に書き換えずに検査し、拒否する。`pkg/bpf` はこの object と `plugin-counter` の object を ELF から読み、型の検査を確かめる |

プラグインからは共有 read-only マップは **読み取り専用** です。コントロールプレーンの状態を
プラグインが上書きすると、vinbero 全体の動作が壊れる可能性があります。検査は
`pkg/bpf/plugin_validate.go` にあり、load 前に reject します。

## ビルドと検証

通常の SDK 例と同じ手順でビルドできます (clang は kernel verifier を呼ばない
ので `.o` 自体は生成されます):

```bash
make -C sdk/examples/plugin-counter-evil
```

その上で `vbctl plugin validate` で reject されることを確認します:

```bash
./out/bin/vinbero plugin validate \
    --prog sdk/examples/plugin-counter-evil/plugin.o \
    --program plugin_counter_evil
# expected: exit code 1, stderr に
#   "plugin program ... has N disallowed map write(s); ..."
```

CI ではルートの `make sdk-test-negative` ターゲットがこの reject を自動検証
します。`make sdk-test` (正の例向け) には含まれません — 含めると CI が
"validate が pass する" を期待して失敗するためです。

## 使ってはいけない

これはあくまで validator のリグレッションテスト用サンプルです。実プラグインの
ひな型としては `sdk/examples/plugin-counter/` を参照してください。
