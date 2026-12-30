# Opaque session の SID argument endpoint

`plugin_opaque_session` は、外側の IPv6 宛先アドレスに含まれる 32 bit の SRv6 SID argument（`LOC:FUNC:ARG::`）を、`aux->plugin_raw` に格納された協調交渉済みの session parameter と照合し、許可したパケットを組み込みの `End.DT4`（`SRV6_LOCAL_ACTION_END_DT4`）へ渡します。
decapsulation 先の VRF を決めるのは、host が所有する VRF grant のみです。
argument 付きの Local SID 1 つがすべての local session を受け持つため、aux entry にはこの endpoint が受け付けるすべての session argument を並べます。
aux データが欠落または不正な場合、version の合意に失敗した場合、想定外の L3 offset やヘッダの場合、一致する SID argument が無い場合、VRF grant が無い場合、または tail call 先が使えない場合は `XDP_DROP` になります。

リポジトリのルートでビルドと検査を行います。

```sh
make -C sdk/examples/plugin-opaque-session BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-opaque-session/plugin.o --program plugin_opaque_session
```

control plane plugin の設定にある `slot` と同じ endpoint plugin slot（`32` から `63`）へ登録します。

```sh
vinbero plugin register --type endpoint --index 32 \
  --prog sdk/examples/plugin-opaque-session/plugin.o --program plugin_opaque_session
```

対になる control plane plugin の [cplane-opaque-session](../cplane-opaque-session/README.ja.md) が `agreed_ver` を交渉し、バイナリの aux payload を `LocalSID.AuxRaw` に書き込み、`decap_vrf` で host 所有の VRF grant を要求します。
初期起動、稼働中の argument 更新、および version 不一致時の fail-closed を確認できる 2 PE トポロジは、[独自の BGP opaque family の実例](../../../examples/custom-bgp-opaque/README.ja.md)を参照してください。

## パケットの検証と tail call

この endpoint slot に振り分けられたパケットごとに、`plugin_opaque_session` は次の順で検証を行います。

1. `TAILCALL_AUX_LOOKUP` で SID の aux entry を引き、`VINBERO_PLUGIN_AUX_CAST` で `aux->plugin_raw` を `struct plugin_opaque_session_aux` にキャストします。aux entry が付いていなければ拒否します。
2. `cfg->schema_version == 2`（`OPAQUE_SESSION_AUX_SCHEMA`）および `cfg->arg_count <= 63`（`OPAQUE_SESSION_MAX_ARGS`）を確認します。
3. `cfg->agreed_ver != 0` および `cfg->agreed_ver >= cfg->min_ver` を確認します。対向と互換な version 範囲が無い場合、`cplane-opaque-session` は `agreed_ver` を `0` に設定し、endpoint は fail-closed として拒否します。
4. `tctx->l3_offset` を検査し、`14`（タグなし Ethernet）、`18`（単一 802.1Q タグ）、`22`（二重 VLAN タグ）のみを受け付けます。
5. `struct ipv6hdr` が `ctx->data_end` 内に収まることと `ip6h->version == 6` を確認し、`ip6h->daddr.in6_u.u6_addr32[2]`（byte `8..11`、bit `64..95`、classic な `32/16/16/32` の locator/node/function/argument 配置に対応）から 32 bit big-endian の SID argument を取り出します。
6. 取り出した argument を `cfg->args[0 .. cfg->arg_count - 1]`（最大 `63` 件）と比較します。一致するものが無ければ拒否します。
7. `opaque_session_stats` の index `0` を加算し、`bpf_tail_call(ctx, &sid_endpoint_progs, SRV6_LOCAL_ACTION_END_DT4)` で組み込みの `SRV6_LOCAL_ACTION_END_DT4` へ tail call します。組み込みの `End.DT4` は host 所有の VRF grant に記録された VRF へ decapsulation します。tail call に失敗した場合は `XDP_DROP` を返します。

いずれかの検証に失敗すると `denied` に進み、`opaque_session_stats` の index `1` を加算して `XDP_DROP` を返します。

## aux のレイアウトと byte order

BTF で宣言された `struct plugin_opaque_session_aux`（`VINBERO_PLUGIN_AUX_TYPE` で登録）は最大 256 byte（`4 + 4 * 63`）を占め、`sid_aux_entry.plugin_raw` をちょうど満たします。

| オフセット | サイズ | 型 | フィールド | 意味 |
| --- | --- | --- | --- | --- |
| `0` | `1` | `__u8` | `schema_version` | aux schema version。`2`（`OPAQUE_SESSION_AUX_SCHEMA`）でなければならない |
| `1` | `1` | `__u8` | `min_ver` | ローカル側が対応する最小 policy version |
| `2` | `1` | `__u8` | `agreed_ver` | 交渉で合意した policy version（`0` は fail-closed。`>= min_ver` であること） |
| `3` | `1` | `__u8` | `arg_count` | `args` 内の有効な件数（`0` から `63`） |
| `4` | `252` | `__be32[63]` | `args` | 受け付ける 32 bit SID argument の配列（network byte order、big-endian） |

control plane plugin と BTF JSON encoding の間にある byte order の違いに注意してください。

- `cplane-opaque-session` は `plugin_opaque_session_aux` を生のバイナリ列として `LocalSID.AuxRaw` に直接書き込みます。`args` の各要素は `ip6h->daddr.in6_u.u6_addr32[2]` に現れる並びのまま network byte order（big-endian）で格納されます。
- 一方、`plugin_aux_json`（`vinbero plugin aux alloc --json` / `--json-file` や `vinbero sid create --plugin-aux-json` が利用）は BTF の整数フィールドを host byte order（x86_64 や arm64 では little-endian）で encode します。したがって `plugin_aux_json` 経由で整数値の `args` を渡すと、byte swap しない限り host byte order で格納され、XDP が読む network order の宛先ワードと一致しません。

また、独立 aux の確保や手動の `vinbero sid create --plugin-aux-index` では、組み込みの `End.DT4` が必要とする host 所有の VRF grant は作られません。
Local SID、生の `AuxRaw`、`decap_vrf` の grant をまとめて host に管理させるため、`cplane-opaque-session` を使用してください。
`plugin-opaque-session` と `cplane-opaque-session` はどちらも `schema_version == 2` を前提としています。aux のレイアウトを変更した場合は両方を同じバージョンでビルドし直してください。

## カウンタ

private な per-CPU array map の `opaque_session_stats`（`BPF_MAP_TYPE_PERCPU_ARRAY`、key は `__u32`、value は `__u64`）は 2 つの entry を持ちます。

- index `0` は、aux 検証、version 検査、SID argument 照合をすべて通過し、`End.DT4` へ tail call する直前に許可として数えたパケット数です。
- index `1` は、aux データの欠落や不正、version 合意失敗、未対応の L3 offset、非 IPv6 または短いヘッダ、SID argument の不一致などにより拒否したパケット数です。

index `0` の加算は tail call の前に行われるため、最終的なパケット到達の保証ではありません。
host 所有の VRF grant が無い場合や VRF での転送に失敗した場合、組み込みの `End.DT4` がパケットを破棄することがあります。
