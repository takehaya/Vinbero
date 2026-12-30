# plugin の負の例 (共有 map の中身)

共有 map に中身を宣言した ELF を validator が拒否することを確かめるための負の例です。
実際の plugin のひな型には `sdk/examples/plugin-counter/` を使ってください。

## 何が違反か

`plugin.c` は共有の `PROG_ARRAY` である `sid_endpoint_progs` を `.values` 付きで宣言し、スロット 1 (組み込みの End) に別のプログラム `unchecked` を配置しようとします。
登録するプログラム `plugin_slot_evil` 自体は命令レベルの検査を通過します。
`.values` を書き込むのはプログラムではなく loader であるため、命令検査だけでは検出できません。

`pkg/bpf/plugin_validate_contents.go` が、この宣言を `ro_enforce` の設定に関係なく拒否します。

## ビルドと検証

```bash
make -C sdk/examples/plugin-slot-evil
./out/bin/vinbero plugin validate \
    --prog sdk/examples/plugin-slot-evil/plugin.o \
    --program plugin_slot_evil
# expected: exit code 1, stderr に
#   plugin ELF declares contents for the shared map "sid_endpoint_progs"; ...
```

CI では、`make sdk-test-negative` がこの拒否を確認します。
