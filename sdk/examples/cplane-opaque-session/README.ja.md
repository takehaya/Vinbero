# 双方向の opaque BGP session controller

`cplane-opaque-session` は、対向と独自の MP-BGP opaque 経路を交換し、`min_ver` に対して共通の policy version（`agreed_ver`）を交渉する WASM control plane plugin です。
[plugin-opaque-session](../plugin-opaque-session/README.ja.md) の endpoint slot に結び付く argument 付き Local SID を生のバイナリ aux データと `decap_vrf` 付きで宣言し、各 peer の argument 付き SID へ向かう IPv4 headend 経路を登録します。

初期起動での双方向合意、稼働中の argument 更新、および version 不一致時の fail-closed を動かせる 2 PE トポロジは、[独自の BGP opaque family の実例](../../../examples/custom-bgp-opaque/README.ja.md)を参照してください。

## プロトコルと制御の流れ

### 独自の opaque NLRI

`local_sessions` の各要素は固定長 12 byte の wire payload（`controller.go` の `OpaqueSessionNLRI`）に encode され、確保された Local SID、任意の endpoint behavior codepoint、`next_hop` とともに指定の opaque BGP family で広告されます。

| バイト位置 | サイズ | フィールド | 意味 |
| --- | --- | --- | --- |
| `0..3` | `4` | `prefix` | mask 済みの IPv4 network address |
| `4` | `1` | `prefix_len` | IPv4 prefix 長（`0` から `32`）。`key_bytes: 5` のとき byte `0..4` が経路の key になる |
| `5` | `1` | `min_ver` | 送信側が対応する最小 policy version |
| `6` | `1` | `max_ver` | 送信側が対応する最大 policy version |
| `7..10` | `4` | `session_arg` | 32 bit 符号なし big-endian の SRv6 SID argument |
| `11` | `1` | `flags` | 予約済みの flags バイト |

### version の交渉と Local SID の aux

`family`、任意の 0 以外の `behavior`、および `receive_prefixes` に一致するすべての受信経路に対して、`NegotiateVersion` は 1 回の BGP 交換で振動なく `agreed = min(local.max_ver, peer.max_ver)` を計算します。
合意が成立するのは `agreed != 0`、`agreed >= local.min_ver`、`agreed >= peer.min_ver` をすべて満たす場合のみであり、重ならない version 範囲は `(0, false)` として fail-closed になります。
controller は `OpaqueRouteView` 内で一致したすべての対向経路から最大の `agreed_ver` を選び、互換な対向経路が無い場合は `0` とします。

登録で `local_sid` が許可され、`locator` と `slot` の両方が設定されている場合、controller は argument 付き Local SID（`ArgumentLen: 32`）を 1 つ宣言します。この宣言には host 所有の `End.DT4` VRF grant のための `decap_vrf` と、`EncodeAux` が生成した生のバイナリ `AuxRaw` が含まれます。
`AuxRaw` は 4 byte のヘッダ `[schema_version=2, min_ver, agreed_ver, arg_count]` で始まり、その後に最大 `63` 個の異なる 32 bit argument が network byte order（big-endian）で並びます。argument は `local_sessions` の設定順、次に 0 以外の `prev_session_arg` の順で集められます。
`63` 個を超えた異なる argument は省略され、最初の 8 個と残りの件数を示す警告がログに出力されます。
`initial_agreed_ver` を設定すると、対向経路が届くまでその初期 version を維持します（graceful startup）。一度でも対向経路を受信したあと（または `initial_agreed_ver` が `0` の場合）は、version 不一致や経路の withdraw で `agreed_ver` が `0` になり、endpoint 側も fail-closed になります。

`EventLocalSID` で確保された SID とその `SIDStructure` を受け取ると、controller は各 local session の宛先アドレスを `cplane.WithSIDArgument` で計算し、bit `64`（byte `8..11`、[plugin-opaque-session](../plugin-opaque-session/README.ja.md) が読む位置）の 32 bit ワードが `AuxRaw` に含まれるかを検証します。
endpoint が拒否するワードになる session は警告を出して省き、残りの session を `ApplyAdvertise` で広告します。

### headend の登録と再試行

互換な対向経路ごとに、controller は対向の 32 bit `session_arg` を `cplane.WithSIDArgument` で対向の `SRv6SID` に埋め込み、`cplane.IsSRv6NodeAddr` で検査します。
ノードのアドレスにならない SID を持つ経路でも `agreed_ver` の計算には含めますが、host が headend 集合全体を拒否しないよう headend entry は生成しません。

input policy が無い場合、受信した session は `ApplyHeadendV4` で IPv4 headend 集合全体として commit します。
`--input-policy` 付きで登録された場合は、`NewFromConfigure` が input policy envelope（先頭 tag バイト `0x08`）を展開し、`ApplyGroups` と `CompleteGroups`（1 回の commit あたり最大 256 group）で `input_context` 配下の prefix ごとの group として commit します。

受信と広告の方向は設定時に別々に検査されます。
片方だけが検証に失敗した場合、controller は警告を出してもう片方の運用を続け、両方向とも実行できない場合のみ登録を拒否します。
host に拒否された宣言（`AuxRaw` を含む Local SID、広告、input policy なしの headend 集合）は、適用されるまで `Tick` ごとに再試行されます。ただし capability 未許可などで `Begin` 自体が拒否された場合は再試行しません。
再試行が自動で動くよう、controller は `--tick-ms` を付けて登録してください。

## 設定

JSON は `vinbero plugin cplane register --config PATH` で渡します。
次の設定例は `examples/custom-bgp-opaque/pe1.json` と同じ内容です。

```json
{
  "schema_version": 1,
  "family": "slice_session",
  "behavior": 32770,
  "locator": "LOC1",
  "slot": 32,
  "local_sid_name": "opaque-session",
  "decap_vrf": "vrf-cust",
  "headend_vrf": "vrf-cust",
  "headend_src": "fd00:100::",
  "next_hop": "2001:db8:ff::1",
  "min_ver": 1,
  "max_ver": 2,
  "local_sessions": [
    {
      "prefix": "10.1.0.0/24",
      "session_arg": 4097
    }
  ],
  "receive_prefixes": [
    "10.2.0.0/24"
  ]
}
```

`controller.go` の `Config` と `SessionSpec` で定義されている JSON フィールドは次のとおりです。

| フィールド | 型 | 意味 |
| --- | --- | --- |
| `schema_version` | `int` | 必須。`1` でなければならない |
| `family` | `string` | 必須。`vinberod` で設定した独自の opaque BGP family 名（例: `slice_session`） |
| `behavior` | `uint32` | 任意の endpoint behavior codepoint（例: `32770`、`0x8002`）。`0` のときは受信時の behavior 照合を省く。0 以外の値を広告する場合は `--behavior` で claim する必要がある |
| `locator` | `string` | argument 付き Local SID に使う locator 名。Local SID を確保するには `slot` および `local_sid` capability とともに必要 |
| `slot` | `uint32` | `plugin-opaque-session` を登録した endpoint plugin slot（`32` から `63`）。Local SID を確保するには `locator` とともに必要 |
| `local_sid_name` | `string` | 宣言する Local SID の論理名（任意）。既定値は `opaque-session` |
| `decap_vrf` | `string` | host 所有の `End.DT4` VRF grant を要求するために Local SID に渡す VRF 名（`--vrf` で許可されている必要がある） |
| `headend_vrf` | `string` | 登録する IPv4 headend entry の VRF（任意）。空または `global` で global VRF を選び、テナント VRF を使う場合は `--vrf` で許可されている必要がある |
| `headend_src` | `string` | input policy 無しでは任意（空のときは daemon の encap 送信元を使用）。input policy 使用時は必須。受信側で指定する場合は global unicast の IPv6 アドレス（zone なし、IPv4-mapped 不可）でなければならない |
| `next_hop` | `string` | `local_sessions` を広告するときに必須。BGP next hop に使う IP アドレス |
| `min_ver` | `uint8` | 必須。対応する最小 policy version（`>= 1`） |
| `max_ver` | `uint8` | 必須。対応する最大 policy version（`>= min_ver`） |
| `initial_agreed_ver` | `uint8` | 任意。対向経路が届く前に `AuxRaw` へ書く初期 `agreed_ver`（`0` または `[min_ver, max_ver]` の範囲。既定値は `0`） |
| `prev_session_arg` | `uint32` | 任意。無停止の argument 切り替えのため `local_sessions` の後ろに `AuxRaw` へ残す旧 32 bit `session_arg`（`0` は指定なし） |
| `input_context` | `string` | 任意。`--input-policy` で定義された context 名で、`ApplyGroups` による差分 commit に使う。input policy 配下で受信するときは `headend_src` とともに必須で、policy 無しでは省かなければならない |
| `local_sessions` | `[]object` | 広告および endpoint で受け付けるローカルの IPv4 session 一覧。各要素に `prefix`（IPv4 CIDR）と `session_arg`（`uint32`）を指定する |
| `receive_prefixes` | `[]string` | 登録する対向 headend を制限する IPv4 CIDR 一覧（任意）。既定値は `--headend-prefix` で許可した IPv4 prefix で、許可より広い指定は警告を出して許可範囲に切り詰められる |

未知の JSON key や不正な IPv4 prefix は警告としてログに記録されます。少なくとも片方の方向が有効であれば、正当な session や受信 prefix の処理は継続されます。
同じ mask 済み IPv4 prefix を持つ `local_sessions` が複数ある場合、controller は警告を出したうえで全件を host に渡します。`key_bytes: 5` の family では prefix と prefix 長だけが経路 key になるため、同一広告集合内の重複経路として host に拒否されます。

## ビルド、テスト、登録

リポジトリのルートで `out/cplane-opaque-session.wasm` をビルドし、controller の単体テストを実行します（このサンプルは独自の `go.mod` を持つため、`go test` は対象ディレクトリ内で実行します）。

```sh
make cplane-opaque-session
(cd sdk/examples/cplane-opaque-session && go test -race ./...)
```

先に XDP endpoint の [plugin-opaque-session](../plugin-opaque-session/README.ja.md) を対応する slot（`--index 32`）へ登録し、続いて WASM controller を登録します。

```sh
vinbero plugin cplane register \
  --name opaque-session \
  --wasm out/cplane-opaque-session.wasm \
  --config examples/custom-bgp-opaque/pe1.json \
  --behavior 0x8002 \
  --family slice_session \
  --opaque-family slice_session \
  --tick-ms 1000 \
  --capability local_sid \
  --capability advertise \
  --capability headend \
  --locator LOC1 \
  --endpoint-slot 32 \
  --vrf vrf-cust \
  --headend-prefix 10.2.0.0/24
```

XDP endpoint plugin を削除する前に、`vinbero plugin cplane unregister --name opaque-session` で controller の登録を解除し、経路の withdraw を確認してください。
`cplane-opaque-session` と `plugin-opaque-session` はどちらも schema version `2` の `struct plugin_opaque_session_aux` を共有しているため、aux のレイアウトを変更した場合は両方を合わせてビルドし直してください。
