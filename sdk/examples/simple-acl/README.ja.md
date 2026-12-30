# simple-acl (IPv6 の送信元アドレスで判定する ACL の plugin)

外側の IPv6 の送信元アドレスが、userspace から書き込む deny-list にあるパケットを drop します。
この deny-list は BPF の hash map である `acl_deny_map` です。
それ以外のパケットは `bpf_tail_call` で vinbero の built-in の End に渡すので、SID は ACL の付いた End として働きます。
`XDP_PASS` を返すと、パケットは SID を宛先にしたままカーネルへ渡ります。カーネル側にその SID は存在しないため、パケットはそのまま破棄されます。

この example は次のことを示します。

- VLAN の段数が変わっても verifier の検査を通るように、`CALL_WITH_CONST_L3` で外側の IPv6 ヘッダを読みます。
- plugin が所有する `BPF_MAP_TYPE_HASH` を定義します。この map は、登録時に vinbero が作り、登録解除のときに削除します。
- vinbero の SRv6 pipeline と組み合わせます。`sid_endpoint_progs[32]` に登録して SID をそこに向け、通すパケットは `sid_endpoint_progs` の built-in の End に tail call します。

## ビルド

```
make
```

## 検証

```
../../../out/bin/vinbero plugin validate --prog plugin.o --program simple_acl
```

## 登録

```
../../../out/bin/vinbero -s http://127.0.0.1:8080 \
    plugin register --type endpoint --index 32 \
    --prog plugin.o --program simple_acl

../../../out/bin/vinbero -s http://127.0.0.1:8080 \
    sid create --trigger-prefix fc00:2::32/128 --action 32
```

現在、`acl_deny_map` に entry を書き込むには、外部の loader か、特権での `bpftool map update` が必要です。
この example の目的は plugin そのもので、管理用のツールではありません。
