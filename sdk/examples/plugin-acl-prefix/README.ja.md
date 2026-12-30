# plugin-acl-prefix、plugin aux で source prefix の ACL を設定する

外側の IPv6 の source address が設定した prefix に入るパケットを drop する、または pass する Vinbero の plugin です。
rule は plugin aux (`vinbero_ipv6_prefix_t`) にあり、`--plugin-aux-json` で SID ごとに渡すので、operator は plugin をコンパイルし直さずに ACL を変えられます。

## 仕組み

- plugin は router2 の endpoint slot 33 を使います。
- `plugin_acl_prefix_aux` は `{deny_src: vinbero_ipv6_prefix_t, action: u32}` を持ちます。
  server の BTF に基づく JSON encoder が、`"fc00:12::/64"` を plugin が読む packed な `{prefix_len=64, _pad, addr}` に変換します。
- plugin はパケットごとに外側の IPv6 の src を調べます。
  それが `prefix_len` bit で `deny_src` に一致し、かつ `action == 1` (DROP) なら、パケットを drop します。
  それ以外のパケットは `bpf_tail_call` で vinbero の built-in の End に渡します。End が segment list を進めて転送するので、SID は ACL の付いた End として働きます。
  `XDP_PASS` を返すと、パケットは SID を宛先にしたままカーネルへ渡ります。カーネル側にその SID は存在しないため、パケットはそのまま破棄されます。
- 同じ plugin の slot を指し、異なる aux の rule を持つ SID を 2 つ作ります。
  rule を plugin 自身の map ではなく aux に置くのは、このためです。

## クイックスタート

```bash
cd sdk/examples/plugin-acl-prefix

# この例で使う 3 台のルータのトポロジを立ち上げる。
sudo ./setup.sh

# E2E 全体を実行する (コンパイル、登録、SID の作成、probe の送信)。
sudo ./test.sh

# 終わったら片付ける。
sudo ./teardown.sh
```

## encoder を手で試す

`setup.sh` の後なら、自分で plugin を登録し、いろいろな rule を試せます。

```bash
sudo ip netns exec plgacl-router2 \
  out/bin/vinbero -s http://127.0.0.1:8083 \
  plugin register --type endpoint --index 33 \
  --prog sdk/examples/plugin-acl-prefix/plugin.o --program plugin_acl_prefix

sudo ip netns exec plgacl-router2 \
  out/bin/vinbero -s http://127.0.0.1:8083 \
  sid create --trigger-prefix fc00:2::33/128 --action 33 \
  --plugin-aux-json '{"deny_src": "fc00:12::/64", "action": 1}'
```

## ファイル

- `plugin.c` は BPF の plugin のソースです。
  server が BTF から読み取れるように `plugin_acl_prefix_aux` を宣言しています。
- `Makefile` は `sdk/c/Makefile.plugin` の薄いラッパーです。
- `setup.sh` と `teardown.sh` は、3 台のルータの netns トポロジを作り、片付けます。
- `test.sh` は E2E のテストです。drop の SID を通る probe には応答がなく、pass の SID を通る probe には応答があることを確かめます。
- `vinbero_config.yaml` は、router2 の daemon の実行時の設定です。
