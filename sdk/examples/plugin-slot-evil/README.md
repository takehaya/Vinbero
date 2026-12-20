# Plugin Example (Negative): Contents for a Shared Map

共有マップに中身を宣言した ELF を、validator が拒否することを確認するための
**負の例 (negative example)** です。実プラグインのひな型には
`sdk/examples/plugin-counter/` を使ってください。

## 何が違反か

`plugin.c` は共有の PROG_ARRAY `sid_endpoint_progs` を `.values` 付きで宣言し、
slot 1 (組み込みの End) に別の program `unchecked` を置こうとします。登録する
program `plugin_slot_evil` 自体は命令の検査を通ります。`.values` を書き込むのは
program ではなく loader なので、命令の検査では見つかりません。

`pkg/bpf/plugin_validate_contents.go` がこの宣言を `ro_enforce` の設定に関係なく
拒否します。

## ビルドと検証

```bash
make -C sdk/examples/plugin-slot-evil
./out/bin/vinbero plugin validate \
    --prog sdk/examples/plugin-slot-evil/plugin.o \
    --program plugin_slot_evil
# expected: exit code 1, stderr に
#   plugin ELF declares contents for the shared map "sid_endpoint_progs"; ...
```

CI では `make sdk-test-negative` がこの拒否を確認します。
