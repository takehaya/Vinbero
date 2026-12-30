# 独自の送信元 prefix endpoint

`plugin_custom_cdplane_behavior` は外側の IPv6 の送信元 prefix を許可し、許可したパケットを built-in の End.DT4 に渡します。
decap 先の VRF は、host が持つ VRF の grant で決まります。
policy が無い・不正である場合や送信元が一致しない場合のほか、grant が無い場合や tail call 先が使えない場合も DROP になります。
prefix の検査は underlay の policy で、暗号による認証ではありません。

リポジトリの root でビルドします。

```sh
make -C sdk/examples/plugin-custom-cdplane-behavior BPF_CLANG=clang-18
out/bin/vinbero plugin validate \
  --prog sdk/examples/plugin-custom-cdplane-behavior/plugin.o \
  --program plugin_custom_cdplane_behavior
```

転送の手順の全体は [組み合わせたトポロジ](../../../examples/custom-cdplane-behavior/README.ja.md) にあります。
その [Cplane adapter](../cplane-custom-cdplane-behavior/README.ja.md) は、policy を設定し、SID を確保し、host の VRF grant を要求します。
native と WASM のどちらで実行するときも同じです。
Cplane の backend を変えても、endpoint の ELF は変わりません。

## policy のレイアウト

BTF で宣言した `plugin_custom_cdplane_behavior_aux` は、次の 32 byte のレイアウトを持ちます。

| オフセット | サイズ | 値 |
| --- | --- | --- |
| 0 | 1 | レイアウトの版 `1` |
| 1 | 7 | 予約、0 |
| 8 | 1 | IPv6 prefix 長、0–128 |
| 9 | 7 | SDK の prefix の padding、0 |
| 16 | 16 | network order の IPv6 network address |

prefix には SDK の `vinbero_ipv6_prefix_t` 型を使います。
scalar はどれも 1 byte なので、レイアウトは host の endian に依りません。
Dplane は照合の前に、版、予約 byte、padding、prefix 長、外側の IPv6 ヘッダの境界を検査します。

BTF の encode を手で行うときは、次の内容を `endpoint.json` として保存します。

```json
{
  "version": 1,
  "allowed_underlay_prefix": "fd00:100::/128"
}
```

Dplane の program を登録済みなら、独立 aux の API がこのファイルを受け付けます。

```sh
vinbero plugin aux alloc --map-type endpoint --slot 32 --json-file endpoint.json
# alloc が表示した index に置き換えます。
vinbero plugin aux get --map-type endpoint --slot 32 --index 7
vinbero plugin aux update --map-type endpoint --slot 32 --index 7 --json-file endpoint.json
vinbero plugin aux free --map-type endpoint --slot 32 --index 7
```

`--json-file`、inline の `--json`、`--raw` は同時に指定できません。
確保しただけでは、aux は SID に結びつきません。
手で作る SID は `sid create --plugin-aux-index` で独立 aux を参照できますが、この endpoint に必要な host の VRF grant は作られません。
実際に VRF へ decap するには、Cplane の手順を使います。
独立 aux と Cplane が作った aux は、所有者も寿命も別です。
これらのコマンドは Cplane が作った policy を上書きできません。

## カウンタと検査

private な per-CPU array の `cdplane_policy` は 2 つの entry を持ちます。

- index 0 は、送信元 prefix の policy を通ったパケットを数えます。
- index 1 は、policy が無い場合や不正な場合を含め、policy による拒否を数えます。

policy が許可しても、届いたことの確認にはなりません。
その後も host の grant と End.DT4 がパケットを拒否することがあります。
組み合わせた example は、policy のカウンタと実際のトラフィックの両方を確かめます。
BPF のテストでは、SRH の有無や各 prefix 長（`/0`・`/64`・`/65`・`/128`）の一致と不一致を検証します。さらに、不正なヘッダや policy、grant や tail call 先が無い異常系も扱います。
server のテストは、この ELF の BTF encoder の出力を、共有の Go adapter の byte 列と比べます。
