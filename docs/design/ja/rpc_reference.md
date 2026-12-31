# Connect RPC / gRPC / Protobuf リファレンス

`vinberod` は、Protobuf パッケージ `vinbero.v1` に定義された 21 個の service と 143 個の RPC メソッド（142 個の unary RPC と 1 個の server-streaming RPC）を単一の HTTP listener で提供します。すべての定義は `proto/vinbero/v1/*.proto` にあり、ハンドラの登録と HTTP server の構成は `pkg/server/server.go` で行います。

API の呼び出し手順の例は [api_sequence.md](api_sequence.md)、対話的な操作に使う `vinbero` CLI は [cli.md](cli.md)、YAML 設定と Prometheus 指標は [configuration.md](configuration.md) を参照してください。XDP と control-plane の plugin 開発の詳細は [plugin-sdk.md](plugin-sdk.md) と [cplane-plugin.md](cplane-plugin.md) にまとめています。

## ワイヤプロトコルとエンドポイント

`vinberod` の RPC server は `internal.server.bind`（既定値 `0.0.0.0:8080`、空文字のときは `:http`）で待ち受け、TLS なしの HTTP/1.1 と HTTP/2（h2c、prior knowledge）の両方を同じポートで受け付けます。Connect Go のハンドラを使うため、Connect JSON、Connect Protobuf バイナリ、gRPC（h2c）、gRPC-Web のクライアントが同じ URL パスをそのまま呼び出せます。

すべての RPC の URL パスは次の形式です。

| エンドポイント / プロトコル | HTTP メソッドとパス | `Content-Type` | 備考 |
|---|---|---|---|
| Connect JSON（unary） | `POST /vinbero.v1.<Service>/<Method>` | `application/json` | HTTP/1.1 または HTTP/2。入力は `snake_case` と `lowerCamelCase` の両方を受理し、応答は `lowerCamelCase` で返す |
| Connect JSON（stream） | `POST /vinbero.v1.<Service>/<Method>` | `application/connect+json` | `CplanePluginPublications` 専用。`Connect-Protocol-Version: 1` と 5 byte の envelope framing が必要 |
| Connect Protobuf（unary） | `POST /vinbero.v1.<Service>/<Method>` | `application/proto` | HTTP/1.1 または HTTP/2。`Content-Encoding: gzip` と `Accept-Encoding: gzip` に対応 |
| Connect Protobuf（stream） | `POST /vinbero.v1.<Service>/<Method>` | `application/connect+proto` | `CplanePluginPublications` 専用。`Connect-Protocol-Version: 1` が必要 |
| gRPC over HTTP/2 h2c | `POST /vinbero.v1.<Service>/<Method>` | `application/grpc` または `application/grpc+proto` | HTTP/2 prior knowledge（`grpcurl -plaintext` など）。gRPC-Web（`application/grpc-web`）も受理する |
| Health check | `GET /health` | なし | 正常時は HTTP `200 OK` で本文 `OK`、終了処理開始後は HTTP `503 Service Unavailable` |
| Prometheus metrics | `GET /metrics` | なし | Prometheus exposition 形式で指標を返す（詳細は [configuration.md](configuration.md)） |

### Connect JSON（curl）の実行例

Connect JSON は追加のツールなしで `curl` からそのまま呼び出せます。空の request message であっても JSON 本文 `{}` を渡してください。列挙値には `SRV6_LOCAL_ACTION_END` のような正式な名前を使います。

```bash
# 生存確認
curl -sS http://127.0.0.1:8080/health

# 登録済み SID 一覧の取得（空の request は {} を送る）
curl -sS -X POST \
  -H 'Content-Type: application/json' \
  -d '{}' \
  http://127.0.0.1:8080/vinbero.v1.SidFunctionService/SidFunctionList

# SID の登録（1 件でも配列フィールド sid_functions で送る）
curl -sS -X POST \
  -H 'Content-Type: application/json' \
  -d '{
    "sid_functions": [
      {
        "trigger_prefix": "fc00:1::1/128",
        "action": "SRV6_LOCAL_ACTION_END",
        "flavor": "SRV6_LOCAL_FLAVOR_PSP"
      }
    ]
  }' \
  http://127.0.0.1:8080/vinbero.v1.SidFunctionService/SidFunctionCreate
```

### Connect Protobuf バイナリの実行例

`Content-Type: application/proto` を指定すると、Connect の unary RPC を Protobuf バイナリ形式で呼び出せます。`protoc` を使ってテキスト形式からエンコードし、応答をデコードする例です。

```bash
# VrfShowRequest をバイナリ送信し、VrfShowResponse をデコードする
printf 'skip_member_check: true\n' \
  | protoc -I proto --encode=vinbero.v1.VrfShowRequest proto/vinbero/v1/vinbero.proto \
  | curl -sS -X POST \
      -H 'Content-Type: application/proto' \
      --data-binary @- \
      http://127.0.0.1:8080/vinbero.v1.VrfService/VrfShow \
  | protoc -I proto --decode=vinbero.v1.VrfShowResponse proto/vinbero/v1/vinbero.proto
```

### gRPC over HTTP/2 h2c（grpcurl）の実行例

`vinberod` は gRPC server reflection を登録していないため、`grpcurl -plaintext` では `-import-path` と `-proto`（または事前生成した protoset）を指定してスキーマを渡します。

```bash
# SID 一覧の取得
grpcurl -plaintext \
  -import-path proto -proto vinbero/v1/vinbero.proto \
  -d '{}' \
  127.0.0.1:8080 vinbero.v1.SidFunctionService/SidFunctionList

# VRF 一覧の取得
grpcurl -plaintext \
  -import-path proto -proto vinbero/v1/vinbero.proto \
  -d '{"skip_member_check": true}' \
  127.0.0.1:8080 vinbero.v1.VrfService/VrfShow
```

## リクエスト制限、タイムアウト、エラー処理

### リクエストサイズ上限

すべての RPC ハンドラは `connect.WithReadMaxBytes` により、圧縮前・展開後の両方で 1 メッセージあたりのバイト数を制限します。

| 対象 service | 上限 | 補足 |
|---|---|---|
| `PluginService` 以外の 20 service | 16 MiB（`16 << 20`） | 既定の `requestMaxBytes`。数万件の一括操作が収まる大きさ |
| `PluginService` | `max(64 MiB, 2 * (max_module_bytes + max_buffer_bytes))` | `settings.cplane_plugins.limits` の設定値（省略時は既定の `max_module_bytes` 16 MiB、`max_buffer_bytes` 4 MiB）から算出し、オーバーフロー時は `math.MaxInt` に丸める |

`PluginService` の上限が大きい理由は、BPF ELF バイナリや WASM module、設定 blob、input policy、scope を運ぶこと、さらに JSON リクエストでは base64 符号化により約 33% 膨らむためです。

上限を超えたリクエストは `resource_exhausted`（HTTP `429`）で拒否されます。独立した要素を扱う一括 RPC は複数回に分けて送ってください。集合や policy 全体を置き換える `BgpDefinedSetPut` と `BgpPolicyPut`、単一バインディングへの変更を原子的に適用する `BatchModifyRouteTargets` は分割できないため、1 リクエストに収める必要があります。

### HTTP タイムアウト、ストリーム制限、終了処理

`pkg/server/server.go` の `newHTTPServer` は次の HTTP 期限を設定しています。これらの読み取り期限は `/health` と `/metrics` にも適用されます。

| 制限項目 | 値 | 適用範囲と挙動 |
|---|---|---|
| `ReadHeaderTimeout` | 10 秒 | 接続直後の HTTP/1.1 header または HTTP/2 preface の完了まで、および後続 HTTP/1.1 リクエストの先頭 4 byte から header 末尾まで。`ConnState` hook（`closeSilentConns`）により、無通信のまま `StateNew` に留まる接続も 10 秒で切断する |
| `ReadTimeout` | 5 分 | HTTP/1.1 リクエスト全体、または HTTP/2 の header 後から body 読み取り完了まで（受信中も延長しない）。HTTP/2 の body 期限切れはそのリクエストのみ失敗し、接続は維持される |
| `IdleTimeout` | 2 分 | 次のリクエスト待ちのアイドル時間。HTTP/2 で header が未完了のまま他のリクエストが無くなった接続も 2 分後に閉じる |
| `CplanePluginPublications` 書き込み期限 | 60 秒 | 応答スナップショット全体の書き込み期限（`SetWriteDeadline`）。他の RPC には handler 実行時間や応答読み取りの時間制限はない |
| `CplanePluginPublications` 同時 stream 数 | 最大 8 本 | 9 本目以降の同時要求は `resource_exhausted` を返す。1 メッセージあたり最大 128 件の publication に分割し、空でも 1 件は送信する |

終了時（`Shutdown`）、`vinberod` は直ちに新規リクエストの受け付けを停止して HTTP `503 Service Unavailable` を返し、進行中の HTTP 接続の完了を最大 10 秒待ちます。BGP 経路の replay が進行中であれば、HTTP の期限を過ぎても replay 完了まで待ってから残りの接続を閉じます。その後、実行中の handler の終了をさらに最大 5 秒（`handlerGracePeriod`）待ってから BGP を停止し、BPF map を閉じます。詳細は [configuration.md](configuration.md) を参照してください。

### Connect エラーコード

Connect プロトコルではエラー応答に小文字スネークケースの `code` と `message` を含む JSON を返します（gRPC では対応する gRPC ステータスコードになります）。

| Connect `code` | HTTP ステータス | `vinberod` での主な発生条件 |
|---|---|---|
| `invalid_argument` | 400 | 不正な CIDR / IP / MAC / ESI、必須フィールドの欠落、排他フィールドの同時指定、不正な列挙値や slot 範囲、無効な `FieldMask` パス、`file:` / `env:` 以外の生シークレット指定 |
| `not_found` | 404 | 完全一致 `Get` の未登録（`SidFunctionGet`、`Headendv4Get`、`Headendv6Get`、`HeadendL2Get`、`LocatorGet`、`HeadendGroupGet`、`PeerGet`）、未作成の `vrf-bgp` binding や family への更新、未登録 plugin、存在するが未 attach の interface への `DeviceDetach` |
| `already_exists` | 409 | 既存 BGP peer への `PeerAdd`、peer group や dynamic neighbor の重複、既存 family への `AddFamily`、既に IRB facet を持つ VRF への `VrfIrbAttach` |
| `failed_precondition` | 400 | `--bgp-enabled` なしでの BGP 系 service 呼び出し、`config_owned` リソース（設定ファイル定義の BGP peer / group / keychain / policy、`internal.devices` の `DeviceDetach`、設定ファイル定義の bridge member 削除）の変更、参照が残る bridge の detach や使用中 plugin aux の解放、store 初期化失敗による control-plane plugin 停止状態 |
| `resource_exhausted` | 429 | リクエストサイズ上限（16 MiB または `PluginService` 上限）の超過、`PluginAuxAlloc` の index 枯渇、VRF ID / bridge ID 割り当て上限、`CplanePluginPublications` の同時 8 stream 超過 |
| `permission_denied` | 403 | `PluginAux*` の `(map_type, slot)` 所有者不一致、control-plane plugin の権限・scope 違反 |
| `unimplemented` | 501 | `UpdateBindingRequest.expected_version` に空以外の値を指定、`DeviceService` 未接続、daemon で control-plane plugin が無効（`cplaneMgr == nil`） |
| `internal` | 500 | BPF map 操作、netlink、状態ファイル書き込みなど内部処理の失敗 |

Connect JSON のエラー応答の例です。

```json
{
  "code": "failed_precondition",
  "message": "bgp is not enabled on this daemon"
}
```

### 未知の JSON フィールドと列挙値に関する注意点

Connect Go の JSON コーデックは既定で `protojson.UnmarshalOptions{DiscardUnknown: true}` を使うため、未知の JSON フィールド名や未知の列挙値文字列をエラーにせず黙って無視し、proto3 のゼロ値として扱います。これにより、意図と異なる設定がエラーなしで通ることがあります。

- `VrfCreate` で `"members": ["eth0"]` の代わりに `"member": "eth0"` と書いた場合、`member` が無視され、port が enslave されないまま VRF の作成に成功します。
- `SidFunctionCreate` で `"flavor": "SRV6_LOCAL_FLAVOR_PSP"` ではなく `"flavor": "PSP"` と略記した場合、未知の列挙値として `SRV6_LOCAL_FLAVOR_UNSPECIFIED`（`0`）になり、SID は作成されますが PSP は設定されません。
- `HeadendL2Create` や `BdPeerCreate` で `"mode": "H_ENCAPS_L2_RED"` と略記した場合、`SRV6_HEADEND_BEHAVIOR_UNSPECIFIED`（`0`）として解釈され、既定の `H_ENCAPS_L2` が静かに選ばれます。
- `SidFunctionCreate` で `"action": "END_DT4"` と略記した場合は `0`（`UNSPECIFIED`）になり、データプレーンプログラムが無い action として項目エラーで拒否されますが、省略可能な enum フィールドでは検証エラーにならない点に注意してください。

手書きの JSON リクエストを送る際は、proto 定義の正確なフィールド名と後述の完全な列挙値名（`SCREAMING_SNAKE_CASE`）を使用するか、生成済みの Protobuf クライアントまたは `vinbero` CLI（[cli.md](cli.md)）を利用してください。

### 一括操作と OperationError による部分成功

`SidFunctionCreate` の `sid_functions` や `HeadendL2Create` の `headend_l2s` を省略するか空の配列を送ると、RPC は HTTP `200 OK` を返しますが、何も登録しません。
vinberod はそのリクエストごとに `create request without entries; nothing done` という警告を 1 回記録します。項目を送ったつもりなら、配列のフィールド名を確認してください。

`repeated` な入力を受け取る一括操作 RPC（`SidFunctionCreate`、`Headendv4Create`、`VrfCreate`、`LocatorCreate`、`VrfBgpBind`、`BgpAdvertise*`、`SrPolicyCreate`、`MupCreate` など）は、一部またはすべての項目が失敗しても RPC 自体は HTTP `200 OK` で応答し、失敗した項目を `OperationError` の配列（`errors`）に格納します。

`proto/vinbero/v1/enums.proto` における `OperationError` の定義は `trigger_prefix`（string、tag 1）と `reason`（string、tag 2）の 2 フィールドです。`trigger_prefix` には、prefix 以外をキーとするリソースでは VRF 名、locator 名、ESI、BD ID、`(table_id, vlan_id)`、`(interface_name, vlan_id)`、BGP NLRI キーなどの識別子が入ります。

クライアントは必ず `errors` の長さを確認し、成功リスト（`created`、`deleted_trigger_prefixes`、`bound`、`advertised`、`withdrawn` など。`SrPolicy*` と `Mup*` の書き込み系は `errors` のみを返す）と併せて結果を判定してください。対照的に、`VrfBgpService.BatchModifyRouteTargets` は単一バインディングへの原子的バッチであり、1 件でも失敗すると全体をロールバックして Connect エラーを返します。

以下は `Headendv4Create` で 1 件が成功し 1 件が失敗した場合の部分成功レスポンスの例です（Connect JSON の出力キーは `lowerCamelCase` になります）。

```json
{
  "created": [
    {
      "mode": "SRV6_HEADEND_BEHAVIOR_H_ENCAPS",
      "triggerPrefix": "10.0.0.0/24",
      "srcAddr": "fc00:1::1",
      "segments": ["fc00:2::1"]
    }
  ],
  "errors": [
    {
      "triggerPrefix": "INVALID",
      "reason": "invalid trigger_prefix: netip.ParsePrefix(\"INVALID\"): no '/'"
    }
  ]
}
```

## サービスと RPC メソッド一覧

以下では `vinbero.v1` の全 21 service・143 RPC メソッドを 4 つの領域に分けて整理します。`PluginService.CplanePluginPublications` のみが server-streaming RPC で、他の 142 RPC はすべて unary RPC です。構成ごとの呼び出し順は [api_sequence.md](api_sequence.md) を参照してください。

### データプレーン SRv6 と L2VPN

#### SidFunctionService

定義ファイル: `proto/vinbero/v1/vinbero.proto`（7 RPC）。SRv6 endpoint 機能（`sid_function_map`）と削除後 SID の保持（hold）を管理します。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `SidFunctionCreate` | `SidFunctionCreateRequest` / `SidFunctionCreateResponse` | `sid_functions` を一括登録し、`created` と `errors` を返す。`trigger_prefix` と `locator_ref` は排他必須 |
| `SidFunctionDelete` | `SidFunctionDeleteRequest` / `SidFunctionDeleteResponse` | `trigger_prefixes` を一括削除し、`deleted_trigger_prefixes` と `errors` を返す。`sid_hold_time_sec > 0` なら `/48` 以上を hold に移す |
| `SidFunctionList` | `SidFunctionListRequest` / `SidFunctionListResponse` | 登録済み SID 一覧を `sid_functions` に返す。`aux_index` や解決済み `trigger_prefix` を含む |
| `SidFunctionFlush` | `SidFunctionFlushRequest` / `SidFunctionFlushResponse` | RPC 所有および所有者なしの SID を削除し `deleted_count` を返す。`release_holds: true` で運用者 hold も解除し `released_hold_count` を返す |
| `SidFunctionGet` | `SidFunctionGetRequest` / `SidFunctionGetResponse` | `trigger_prefix` の完全一致検索。包含する広い prefix や hold 中アドレスは `not_found` |
| `SidHoldList` | `SidHoldListRequest` / `SidHoldListResponse` | hold 中の SID（`trigger_prefix`、`owner`、`identity`、`held_until`）を `holds` に返す |
| `SidHoldRelease` | `SidHoldReleaseRequest` / `SidHoldReleaseResponse` | 指定した `trigger_prefixes` の hold を即座に解除し、`released_trigger_prefixes` と `errors` を返す |

`SidFunction` の主なフィールド規則は次のとおりです。

- `action`: 組み込みデータプレーンプログラムを持つ `Srv6LocalAction`、API エイリアス（`100..106`）、または endpoint plugin slot（`32..63`）。`UNSPECIFIED`・`END_BM`・`END_S`・`END_BPF` は拒否されます。
- `trigger_prefix` と `locator_ref`: いずれか一方のみ指定します。`locator_ref` 指定時は登録済み locator から自動採番または `locator_ref.function` 固定割り当てを行い、実体化した `trigger_prefix` を応答で返します（uN / uT / End.LBS では `locator_ref.function` は不可）。
- 挙動別フィールド: `vrf_name`（End.T / DT4 / DT6 / DT46 は任意、uT / END_T_REPLACE は Linux VRF device 必須）、`bd_id` と `bridge_name`（End.DT2 / DT2M）、`oif`（End.DX2 必須、link-local `nexthop` の出力 interface にも使用）、`table_id`（End.DX2V）、`nexthop`（End.X / uA / End.X(REP) 必須、End.DX4 / DX6 任意、link-local IPv6 は `fe80::1%eth0` 形式または `oif`）、`segments` と `headend_mode` と `src_addr`（End.B6 / End.B6.Encaps / End.M.GTP6.D）、`dst_addr`（End.M.GTP6.E）、`args_offset` と `gtp_v4_src_addr` または `gtp_v4_src_position`（GTP 系）、`usid_block_len`・`csid_len`・`target_block`（uSID / REPLACE-C-SID / LBS 系、詳細は [usid.md](usid.md)）、`iface_in`・`vlan_in`・`inner_type`・`service_mac`・`hop_limit_margin`・`service_name`（End.AS / AD / AM / AN、詳細は [service_programming.md](service_programming.md)）。
- plugin aux: `plugin_aux_raw`（256 byte 以下）、`plugin_aux_json`（BTF で変換）、`plugin_aux_index`（`PluginAuxAlloc` 取得済み）は排他指定かつ plugin slot（`32..63`）専用です。`aux_index` は出力専用です（詳細は [plugin-sdk.md](plugin-sdk.md)）。

#### Headendv4Service

定義ファイル: `proto/vinbero/v1/vinbero.proto`（5 RPC）。IPv4 トリガ prefix から SRv6 への encapsulation ルール（`headend_v4_map`）を管理します。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `Headendv4Create` | `Headendv4CreateRequest` / `Headendv4CreateResponse` | `headendv4s` を一括登録し、`created` と `errors` を返す |
| `Headendv4Delete` | `Headendv4DeleteRequest` / `Headendv4DeleteResponse` | `vrf_name`（空または `"global"` は global VRF）内の `trigger_prefixes` を完全一致削除。未登録は `not found` で始まる理由を `errors` に返す |
| `Headendv4List` | `Headendv4ListRequest` / `Headendv4ListResponse` | `vrf_name` の entry を返す。`all_vrfs: true` で全 VRF を取得（`vrf_name` は空必須） |
| `Headendv4Flush` | `Headendv4FlushRequest` / `Headendv4FlushResponse` | 対象 VRF（または `all_vrfs: true`）の RPC 所有および所有者なし entry を削除し `deleted_count` を返す（BGP・plugin 所有は残す） |
| `Headendv4Get` | `Headendv4GetRequest` / `Headendv4GetResponse` | `{vrf_name, trigger_prefix}` の完全一致取得。包含する広い prefix だけでは `not_found` |

`Headendv4.mode` は `H_ENCAPS`、`H_ENCAPS_RED`、`H_M_GTP4_D`、`H_M_GTP4_D_TEID`、または `headend_v4` plugin slot（`16..31`）のみ受理します。`segments` は最大 10 個で、組み込み mode（`H_M_GTP4_D_TEID` を除く）は 1 個以上必要です。`args_offset` は `H_M_GTP4_D` で `1..7`、その他で `0..15` です。`vrf_name` に未登録の VRF を指定すると拒否されます（VRF は自動作成しません）。`vrf_id` は server 割り当ての出力フィールドです。

#### Headendv6Service

定義ファイル: `proto/vinbero/v1/vinbero.proto`（5 RPC）。IPv6 トリガ prefix から SRv6 への encapsulation / insertion ルール（`headend_v6_map`）を管理します。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `Headendv6Create` | `Headendv6CreateRequest` / `Headendv6CreateResponse` | `headendv6s` を一括登録し、`created` と `errors` を返す |
| `Headendv6Delete` | `Headendv6DeleteRequest` / `Headendv6DeleteResponse` | `vrf_name` 内の `trigger_prefixes` を完全一致削除し、`deleted_trigger_prefixes` と `errors` を返す |
| `Headendv6List` | `Headendv6ListRequest` / `Headendv6ListResponse` | `vrf_name` または `all_vrfs: true` で entry 一覧を返す |
| `Headendv6Get` | `Headendv6GetRequest` / `Headendv6GetResponse` | `{vrf_name, trigger_prefix}` の完全一致取得。未登録は `not_found` |
| `Headendv6Flush` | `Headendv6FlushRequest` / `Headendv6FlushResponse` | 対象 VRF（または `all_vrfs: true`）の RPC 所有および所有者なし entry を削除し `deleted_count` を返す |

`Headendv6.mode` は `H_INSERT`、`H_ENCAPS`、`H_ENCAPS_RED`、`H_INSERT_RED`、`H_M_GTP6_D`、`H_M_GTP6_D_TEID`、または `headend_v6` plugin slot（`16..31`）のみ受理します。`segments` は最大 10 個（`H_INSERT` は元の宛先を SRH に含めるため最大 9 個）、`args_offset` は `H_M_GTP6_D` で `1..11`、その他で `0..11` です。

#### HeadendL2Service

定義ファイル: `proto/vinbero/v1/vinbero.proto`（5 RPC）。`{interface_name, vlan_id}` をキーとする L2 フレームの SRv6 encapsulation 回線（`headend_l2_map`）を管理し、`state.json` へ永続化します。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `HeadendL2Create` | `HeadendL2CreateRequest` / `HeadendL2CreateResponse` | `headend_l2s` を一括登録し、`created` と `errors` を返す。`interface_name` は実在 interface 必須 |
| `HeadendL2Delete` | `HeadendL2DeleteRequest` / `HeadendL2DeleteResponse` | `targets`（`{interface_name, vlan_id}` の配列）を一括削除し、`deleted` と `errors` を返す |
| `HeadendL2List` | `HeadendL2ListRequest` / `HeadendL2ListResponse` | 登録済みの全 L2 回線を `headend_l2s` に返す |
| `HeadendL2Get` | `HeadendL2GetRequest` / `HeadendL2GetResponse` | `{interface_name, vlan_id}` の完全一致取得 |
| `HeadendL2Flush` | `HeadendL2FlushRequest` / `HeadendL2FlushResponse` | L2 回線を全削除し `deleted_count` を返す |

`HeadendL2` では `vlan_id`（`0..4095`、`0` はタグなし）、`bd_id`（`0` は P2P 直接 encap、`1..65535` は P2MP MAC 学習）、`mode`（`H_ENCAPS_L2` または `H_ENCAPS_L2_RED` のみ。`UNSPECIFIED` は `H_ENCAPS_L2`。plugin slot は不可で `BdPeer.mode` で指定）、`segments`（`H_ENCAPS_L2` は最大 9 個、`H_ENCAPS_L2_RED` と BD 所属回線は最大 10 個、`bd_id == 0` 時は必須）、`esi`、`optional df_id`（省略時は既存の回線指定を保持、`0` で自動選択へ戻す）を指定できます。

#### HeadendGroupService

定義ファイル: `proto/vinbero/v1/vinbero.proto`（2 RPC）。BGP 受信経路や plugin が構築した ECMP path group を参照する読み取り専用 service です（詳細は [ecmp.md](ecmp.md)）。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `HeadendGroupList` | `HeadendGroupListRequest` / `HeadendGroupListResponse` | 全 ECMP path group（`group_id`、参照元 `prefixes`、`members`、`owner`、`live_bitmap`、`live_known`）を返す |
| `HeadendGroupGet` | `HeadendGroupGetRequest` / `HeadendGroupGetResponse` | `group_id` で単一 group を取得。未登録は `not_found` |

`HeadendGroupMember` には `index`、`segments`、`weight`、`policy_id`（SR Policy 合成元、`0` はなし）、`live`（`live_known == false` のときは全 path が up 扱い）が含まれます。

#### FdbService

定義ファイル: `proto/vinbero/v1/vinbero.proto`（4 RPC）。L2VPN の MAC アドレステーブル（FDB）を閲覧・操作します。動的 entry はデータプレーンが学習し、静的 entry はエージングしません。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `FdbList` | `FdbListRequest` / `FdbListResponse` | 全 FDB entry（`bd_id`、`mac`、`oif`、`is_remote`、`is_static`、`last_seen`、`esi`、`age_ns`）を返す |
| `FdbCreate` | `FdbCreateRequest` / `FdbCreateResponse` | 静的 FDB entry（`bd_id`、`mac`、`oif`）を 1 件登録。`oif` は自ホストの実在 interface 必須 |
| `FdbDelete` | `FdbDeleteRequest` / `FdbDeleteResponse` | `{bd_id, mac}` の FDB entry を 1 件削除 |
| `FdbFlush` | `FdbFlushRequest` / `FdbFlushResponse` | `bd_id`（`0` は全 BD）と `keep_static`（`true` で学習済み・リモートのみ削除）で範囲削除し `deleted_count` を返す |

`last_seen` は `bpf_ktime_get_ns()` の値（静的 entry は `0`）であり、他ホストの時計とは比較できません。経過時間の確認には server が算出する `optional uint64 age_ns` を使用してください。

#### VlanTableService

定義ファイル: `proto/vinbero/v1/vinbero.proto`（4 RPC）。`End.DX2V` が参照する `(table_id, vlan_id)` から出力 interface へのクロスコネクト表（`dx2v_map`）を管理します。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `VlanTableCreate` | `VlanTableCreateRequest` / `VlanTableCreateResponse` | `entries`（`table_id`、`vlan_id` 0..4095、`interface_name`）を一括登録し、`created` と `errors` を返す |
| `VlanTableDelete` | `VlanTableDeleteRequest` / `VlanTableDeleteResponse` | `(table_id, vlan_id)` で一括削除し、`deleted` と `errors` を返す |
| `VlanTableList` | `VlanTableListRequest` / `VlanTableListResponse` | `table_id`（`0` は全 table）で絞り込んで `entries` を返す |
| `VlanTableFlush` | `VlanTableFlushRequest` / `VlanTableFlushResponse` | `table_id`（`0` は全 table）を削除し `deleted_count` を返す |

#### BdPeerService

定義ファイル: `proto/vinbero/v1/vinbero.proto`（4 RPC）。Bridge Domain 内のリモート PE（P2MP BUM フラッディング先とリモート MAC 転送先）を管理します。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `BdPeerCreate` | `BdPeerCreateRequest` / `BdPeerCreateResponse` | `peers` を一括登録し、`created` と `errors` を返す。回線や SID より先に登録可能 |
| `BdPeerDelete` | `BdPeerDeleteRequest` / `BdPeerDeleteResponse` | `bd_ids` に属する運用者登録 peer を削除し、`deleted_bd_ids` と `errors` を返す（BGP IMET や plugin の peer は残る） |
| `BdPeerList` | `BdPeerListRequest` / `BdPeerListResponse` | `bd_id`（`0` は全 BD）で絞り込んで `peers` を返す |
| `BdPeerFlush` | `BdPeerFlushRequest` / `BdPeerFlushResponse` | `bd_id`（`0` は全 BD）の運用者登録 peer を削除し `deleted_count` を返す（BGP・plugin 所有は残る） |

`BdPeer` は `bd_id`（`1..65535`）、`src_addr`、`segments`（1..10 個）、`mode`（`H_ENCAPS_L2` / `H_ENCAPS_L2_RED` / `headend_l2` plugin slot `16..31`。`UNSPECIFIED` は `H_ENCAPS_L2`）、`esi`、`remote_src_addr`（対向 PE からの受信フレーム学習に使う `bd_peer_reverse_map` 用送信元。省略時は `src_addr` を流用）を持ちます。`headend_l2` plugin slot は既知ユニキャストにのみ適用され、BUM 複製は Vinbero 本体が `H_ENCAPS_L2` で encap します。

#### EthernetSegmentService

定義ファイル: `proto/vinbero/v1/vinbero.proto`（5 RPC）。EVPN マルチホーミング（RFC 7432）の Ethernet Segment table（`esi_map`）と Designated Forwarder（DF）設定を管理し、`state.json` に永続化します。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `EsCreate` | `EsCreateRequest` / `EsCreateResponse` | `entries` を一括登録・更新し、`created` と `errors` を返す |
| `EsDelete` | `EsDeleteRequest` / `EsDeleteResponse` | `esis`（10 octet コロン区切り hex）を一括削除し、`deleted` と `errors` を返す |
| `EsList` | `EsListRequest` / `EsListResponse` | 全 ES と `supports_df_election` を返す。RFC 7432 mode では `domain_dfs`、`origins`、`df_count`、`df_rank`、`df_ready`、`df_held`、`df_not_ready_reason` も報告する |
| `EsSetDf` | `EsSetDfRequest` / `EsSetDfResponse` | legacy mode で `esi` の `df_pe_src_addr` を設定し `updated` を返す（BGP 有効時は空と `::` を拒否） |
| `EsClearDf` | `EsClearDfRequest` / `EsClearDfResponse` | `esi` の静的 DF 指定を解除し `updated` を返す |

`EthernetSegment` には `esi`、`local_attached`、`local_pe_src_addr`（`local_attached: true` 時に必須）、`df_pe_src_addr`、`redundancy_mode`（`SINGLE_ACTIVE` は記録のみで転送は `ALL_ACTIVE` 相当）、`rd`（EVPN 自動広告有効かつ `local_attached: true` 時に RT4 を自動広告）、`df_election`（`DF_ELECTION_LEGACY` または `DF_ELECTION_RFC7432`）を設定できます。
任意の文字列項目 `df_link_tracking` には `auto`、`on`、`off` を指定できます。
更新時に省略すると以前の設定を維持します。
指定前に `EsListResponse.supports_df_link_tracking` を確認してください。
`EsList` は [DF の交代](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon) に関する `df_link_tracked`、`df_link_reason`、`running_bridge_circuits`、`bridge_circuits`、`rt4_advertised`、`rt4_pending` を返します。

### VRF、Device、Locator

#### VrfService

定義ファイル: `proto/vinbero/v1/vinbero.proto`（13 RPC）。VRF オブジェクトの全 facet（Linux VRF device、bridge domain、ingress AC と default-deny policy、EVPN IRB）を単一の表面で管理します（詳細は [vrf.md](vrf.md)）。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `VrfCreate` | `VrfCreateRequest` / `VrfCreateResponse` | `vrfs` の kernel device facet（`name`、`table_id`、`members`、`enable_l3mdev_rule`、`no_unreachable_default`）を作成・取り込みし、`created`（`vrf_id`・`ifindex`・[`dropped_members`](persistence.md#作成や-attach-のやり直し) 付き）と `errors` を返す。`acs`/`vrf_id`/`ifindex`/`bridge` は未設定必須 |
| `VrfDelete` | `VrfDeleteRequest` / `VrfDeleteResponse` | `names` の VRF を削除し、`deleted_names` と `errors` を返す。SID、AC、binding、bridge、IRB、headend entry、plugin decap-VRF grant が残っていれば拒否 |
| `VrfBridgeAttach` | `VrfBridgeAttachRequest` / `VrfBridgeAttachResponse` | `vrf_name` に L2 bridge facet（`Bridge{name, bd_id, members}`、`ifindex` 未設定必須）を接続し、FDBWatcher に登録して更新後の `vrf` を [`dropped_members`](persistence.md#作成や-attach-のやり直し) 付きで返す |
| `VrfBridgeDetach` | `VrfBridgeDetachRequest` / `VrfBridgeDetachResponse` | `vrf_name` の bridge を削除。IRB facet、exporter 以外の SID 参照、実行時追加 port が残っていれば `failed_precondition` |
| `VrfBridgeMemberAdd` | `VrfBridgeMemberAddRequest` / `VrfBridgeMemberAddResponse` | `interface_name` を attached bridge に enslave して `state.json` へ記録し、更新後の `vrf` を返す |
| `VrfBridgeMemberRemove` | `VrfBridgeMemberRemoveRequest` / `VrfBridgeMemberRemoveResponse` | port を bridge から外し、その bridge の `dropped_members` からも削除。設定ファイル由来の member は `failed_precondition` |
| `VrfAcAdd` | `VrfAcAddRequest` / `VrfAcAddResponse` | `name` に ingress AC（`VrfAc{interface_name, vlan, remove_with_interface}`）を追加し、未作成 VRF なら作成して `vrf` を返す |
| `VrfAcRemove` | `VrfAcRemoveRequest` / `VrfAcRemoveResponse` | `name` から指定の ingress AC を削除 |
| `VrfSetPolicy` | `VrfSetPolicyRequest` / `VrfSetPolicyResponse` | グローバル ingress policy（`VrfPolicy{default_deny, deny_action}`、`default_deny` 必須、`deny_action` は `"drop"` 既定または `"pass"`）を全体置換 |
| `VrfShow` | `VrfShowRequest` / `VrfShowResponse` | 全 VRF の全 facet とグローバル `policy` を返す。`skip_member_check: true` でホスト全 interface 走査と `members_without_ac` 計算を省略。`dropped_members` は[直近の起動以降に外した member](persistence.md#外した-member-を戻す) |
| `VrfIrbAttach` | `VrfIrbAttachRequest` / `VrfIrbAttachResponse` | `vrf_name` の bridge facet に `VrfIrb`（`l3_vrf`、`anycast_mac`、`anycast_ipv4`、`anycast_ipv6`、`mode`: `"symmetric"` / `"asymmetric"`、`arp_nd_suppression`）を接続し `vrf` を返す |
| `VrfIrbDetach` | `VrfIrbDetachRequest` / `VrfIrbDetachResponse` | `vrf_name` から IRB facet を切り離す |
| `VrfIrbList` | `VrfIrbListRequest` / `VrfIrbListResponse` | 全 IRB 設定を `VrfIrbEntry`（`vrf_name`、`bridge_name`、`bd_id`、`svi_ifindex`、`l3_vrf_id`、`irb`）一覧で返す |

#### VrfBgpService

定義ファイル: `proto/vinbero/v1/vrf_bgp.proto`（10 RPC）。VRF ごとの BGP route target、RD、default locator、auto-advertise 設定を管理します（詳細は [srv6_bgp.md](srv6_bgp.md)）。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `VrfBgpBind` | `VrfBgpBindRequest` / `VrfBgpBindResponse` | `bindings` を一括登録し、`bound` と `errors` を返す。VRF オブジェクトが無ければ自動作成 |
| `VrfBgpUnbind` | `VrfBgpUnbindRequest` / `VrfBgpUnbindResponse` | `vrf_names` の binding を一括解除し、`unbound_vrf_names` と `errors` を返す |
| `VrfBgpList` | `VrfBgpListRequest` / `VrfBgpListResponse` | 全 `bindings` を返す |
| `UpdateBinding` | `UpdateBindingRequest` / `UpdateBindingResponse` | 既存 binding を全体置換（未登録は `not_found`）。`expected_version` は空必須（非空は `unimplemented`） |
| `BatchModifyRouteTargets` | `BatchModifyRouteTargetsRequest` / `BatchModifyRouteTargetsResponse` | 単一 `vrf_name` に対する `ops`（`KIND_ADD` / `KIND_REMOVE`）を原子的に適用し、1 件でも失敗したら全ロールバック |
| `AddRouteTarget` | `AddRouteTargetRequest` / `AddRouteTargetResponse` | 指定 `(vrf_name, family)` に `VrfBgpRouteTarget{rt, direction}` を冪等に追加（異なる direction はビット OR） |
| `RemoveRouteTarget` | `RemoveRouteTargetRequest` / `RemoveRouteTargetResponse` | 指定 `direction` のみ除去（空 `direction` は RT 自体を除去） |
| `ListRouteTargets` | `ListRouteTargetsRequest` / `ListRouteTargetsResponse` | `vrf_name` の RT 一覧を任意の `family`・`direction` フィルタ付きで返す |
| `AddFamily` | `AddFamilyRequest` / `AddFamilyResponse` | 既存 binding に新 `family` と `VrfBgpFamily` を追加（既存なら `already_exists`） |
| `RemoveFamily` | `RemoveFamilyRequest` / `RemoveFamilyResponse` | binding から指定 `family` のみ除去（binding 本体は残る） |

`VrfBgpBinding` は主要形式として `families` map（キーは `"vpnv4"`、`"vpnv6"`、`"evpn"`、`"mup_ipv4"`、`"mup_ipv6"`、または登録済み RD 付き opaque family）を持ちます。`VrfBgpRouteTarget.direction` は `"import"`、`"export"`、`"both"`（空は `"both"` 扱い）です。旧フィールド `import_rts` / `export_rts` は `families` が空のときのみ L3VPN（`vpnv4` + `vpnv6`）へ展開される互換形式です。その他に `default_locator`、`rd`、`redistribute`（`"connected"` / `"static"`）、`max_prefixes`、`mup_gtp4_source_prefix`（RFC 9433 §6.6、`/96` 以下、`rd` 必須）、`endpoint_behavior`（`0` は組み込み、`0x8000..0xFFFE` は control-plane plugin 連携）、`evpn_rt5`（`enabled`、`use_dt46`、`router_mac`）を設定できます。

#### DeviceService

定義ファイル: `proto/vinbero/v1/device.proto`（3 RPC）。daemon を止めずに Linux interface へ XDP entry と TC ingress をペアで attach / detach します（詳細は [device_attach.md](device_attach.md)）。DeviceAttacher が未配線の場合は `unimplemented` を返します。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `DeviceAttach` | `DeviceAttachRequest` / `DeviceAttachResponse` | `name` を `mode`（`"driver"` / `"generic"` / `"offload"`、空は `internal.bpf.device_mode`）で attach し `state.json` へ保存。同一 mode なら冪等、別 mode は失敗 |
| `DeviceDetach` | `DeviceDetachRequest` / `DeviceDetachResponse` | 実行時 attach 済み `name` を detach。interface が既に消えていても成功、実在かつ未 attach/未記録なら `not_found`、`internal.devices` 由来（`config: true`）は拒否 |
| `DeviceList` | `DeviceListRequest` / `DeviceListResponse` | attach 中の `devices`（`name`、`ifindex`、`mode`、`config`、`rx_vlan_offload`）を名前順で返す |

#### LocatorService

定義ファイル: `proto/vinbero/v1/locator.proto`（4 RPC）。SRv6 SID 採番元となる IPv6 prefix と bit 構造（`block_len`、`node_len`、`function_len`、`argument_len`、`behavior`）を管理します（詳細は [usid.md](usid.md)）。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `LocatorCreate` | `LocatorCreateRequest` / `LocatorCreateResponse` | `locators` を一括作成し、`created` と `errors` を返す |
| `LocatorDelete` | `LocatorDeleteRequest` / `LocatorDeleteResponse` | `names` を一括削除し、`deleted_names` と `errors` を返す。`force: false`（既定）は SID 参照が残ると拒否、`force: true` は参照を残したまま削除（カスケードしない） |
| `LocatorList` | `LocatorListRequest` / `LocatorListResponse` | 全登録済み `locators` を返す |
| `LocatorGet` | `LocatorGetRequest` / `LocatorGetResponse` | `name` で単一 `locator` を取得。未登録は `not_found` |

`Locator.behavior` ごとの制約は、`CLASSIC` が 4 長の合計 128 bit、`USID` が均一 NEXT-C-SID（F3216 / F4816 / F3232、`argument_len == 0`）、`REPLACE_CSID` が byte 境界の `block_len >= 8`・`node_len + function_len` が 16 または 32（`function_len > 0`）・合計 120 bit 以下・`argument_len` は 0 または 128 までの残りです。`function_auto_start` / `function_auto_end` を両方省略すると既定範囲（USID 16 bit は `0xE000..0xFDFF`、32 bit は `0xE0000000..0xFDFFFFFF`、CLASSIC / REPLACE_CSID は `16..65534`）になり、両方 `0` にすると自動採番を無効化できます。

### BGP、SR Policy、MUP

この領域の 5 つの service はすべて `vinberod` の `--bgp-enabled` を必要とします。BGP が無効のときは `failed_precondition` を返します（詳細は [srv6_bgp.md](srv6_bgp.md)）。

#### BgpPeerService

定義ファイル: `proto/vinbero/v1/bgp_peer.proto`（18 RPC）。in-process BGP speaker の neighbor、TCP-AO keychain、組み込み BFD 状態、peer group、dynamic neighbor を管理します。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `PeerAdd` | `PeerAddRequest` / `PeerAddResponse` | 実行時 peer（`BgpPeerConfig`）を追加して `state.json` へ保存し `BgpPeerStatus` を返す。重複は `already_exists` |
| `PeerUpdate` | `PeerUpdateRequest` / `PeerUpdateResponse` | 実行時 peer を更新（`update_mask` なしは全体置換、ありは指定パスのみ更新）。`do_soft_reset_in` 指定可、`needs_soft_reset_in` を返す |
| `PeerDelete` | `PeerDeleteRequest` / `PeerDeleteResponse` | 実行時 peer を `neighbor`（または unnumbered interface 名）で削除。`config_owned` は拒否 |
| `PeerGet` | `PeerGetRequest` / `PeerGetResponse` | 単一 peer の詳細状態（`BgpPeerStatus`）を取得。未登録は `not_found` |
| `PeerList` | `PeerListRequest` / `PeerListResponse` | 全 peer（設定由来・実行時・dynamic・pending を含む）の `peers` を返す |
| `PeerReset` | `PeerResetRequest` / `PeerResetResponse` | `direction`（`HARD` / `SOFT_IN` / `SOFT_OUT` / `SOFT_BOTH`）と任意の `communication` でセッションをリセット |
| `PeerEnable` | `PeerEnableRequest` / `PeerEnableResponse` | 管理停止（`admin_down`）中の peer を有効化 |
| `PeerDisable` | `PeerDisableRequest` / `PeerDisableResponse` | peer を任意の `communication` メッセージ付きで管理停止 |
| `TcpAoKeychainPut` | `TcpAoKeychainPutRequest` / `TcpAoKeychainPutResponse` | 実行時 TCP-AO keychain を作成・置換。`config_owned` は拒否 |
| `TcpAoKeychainDelete` | `TcpAoKeychainDeleteRequest` / `TcpAoKeychainDeleteResponse` | `name` の実行時 keychain を削除 |
| `TcpAoKeychainList` | `TcpAoKeychainListRequest` / `TcpAoKeychainListResponse` | 全 keychain メタデータを返す（生鍵は返さない） |
| `BfdStatus` | `BfdStatusRequest` / `BfdStatusResponse` | 組み込み BFD セッション状態（`BgpBfdPeerState`）一覧を返す |
| `PeerGroupPut` | `PeerGroupPutRequest` / `PeerGroupPutResponse` | 実行時 peer group（`BgpPeerGroupConfig`）を作成・全体置換。`config_owned` は拒否 |
| `PeerGroupDelete` | `PeerGroupDeleteRequest` / `PeerGroupDeleteResponse` | `name` の実行時 peer group を削除 |
| `PeerGroupList` | `PeerGroupListRequest` / `PeerGroupListResponse` | 全 `peer_groups`（`pending_reason` 含む）を返す |
| `DynamicNeighborAdd` | `DynamicNeighborAddRequest` / `DynamicNeighborAddResponse` | 動的受信 CIDR 範囲（`prefix`、`peer_group`、`max_dynamic_peers` 既定 64 上限 4096、`allow_open_import`）を追加（TCP-AO 非対応） |
| `DynamicNeighborDelete` | `DynamicNeighborDeleteRequest` / `DynamicNeighborDeleteResponse` | `{prefix, peer_group}` の実行時 dynamic neighbor を削除。`config_owned` は拒否 |
| `DynamicNeighborList` | `DynamicNeighborListRequest` / `DynamicNeighborListResponse` | 全 `dynamic_neighbors` を返す |

認証情報（`md5_password_ref`、`master_key_ref`）は必ず `"file:/abs/path"` または `"env:VAR_NAME"` の参照 URI で渡し、生のパスワードや鍵は拒否されます（応答にも出力しません）。`BgpPeerConfig` は `neighbor` と unnumbered 用の `neighbor_interface` が排他必須です。`PeerUpdate` で `update_mask`（`google.protobuf.FieldMask`）を指定すると記載パスのみ更新でき、`passive`・`add_paths_receive`・`ebgp_multihop` は名前を含めて値を省略することで peer group からの継承へ戻せます。

#### BgpPolicyService

定義ファイル: `proto/vinbero/v1/bgp_policy.proto`（9 RPC）。宣言的な BGP 経路 policy、defined set、および global または neighbor 単位の import / export 適用を管理します。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `BgpDefinedSetPut` | `BgpDefinedSetPutRequest` / `BgpDefinedSetPutResponse` | `BgpDefinedSet`（`type`、`name`、`list` または `prefixes`）を作成・全体置換。`config_owned` は拒否 |
| `BgpDefinedSetDelete` | `BgpDefinedSetDeleteRequest` / `BgpDefinedSetDeleteResponse` | `{type, name}` の実行時 defined set を削除 |
| `BgpDefinedSetList` | `BgpDefinedSetListRequest` / `BgpDefinedSetListResponse` | `type` 指定（`UNSPECIFIED` は全種別）で `defined_sets` を返す |
| `BgpPolicyPut` | `BgpPolicyPutRequest` / `BgpPolicyPutResponse` | `BgpRoutePolicy`（`name` と `statements` 列）を作成・全体置換。`config_owned` は拒否 |
| `BgpPolicyDelete` | `BgpPolicyDeleteRequest` / `BgpPolicyDeleteResponse` | `name` の実行時 policy を削除 |
| `BgpPolicyList` | `BgpPolicyListRequest` / `BgpPolicyListResponse` | 全 `policies`（`pending_reason` 含む）を返す |
| `BgpPolicyAssignmentSet` | `BgpPolicyAssignmentSetRequest` / `BgpPolicyAssignmentSetResponse` | `target`（`"global"` または正規化 neighbor IP）と `direction`（`IMPORT` / `EXPORT`）へ `policies` と `default_action` を適用。`soft_reset: true` でソフトリセットを実行 |
| `BgpPolicyAssignmentDelete` | `BgpPolicyAssignmentDeleteRequest` / `BgpPolicyAssignmentDeleteResponse` | `{target, direction}` の実行時割り当てを削除（`soft_reset` 対応） |
| `BgpPolicyAssignmentList` | `BgpPolicyAssignmentListRequest` / `BgpPolicyAssignmentListResponse` | 全 `assignments`（`pending_reason` 含む）を返す |

`BgpPolicyConditions` は 6 種の defined set 参照（`prefix_set`、`neighbor_set`、`as_path_set`、`community_set`、`ext_community_set`、`large_community_set`）、`as_path_length`、`families` を持ち、`BgpPolicyActions` は `disposition`、`local_pref`、`med`、`as_prepend`（`asn: 0` は最左 ASN を前置）、`community`、`ext_community`、`large_community`、`next_hop` を設定できます。

#### BgpRouteService

定義ファイル: `proto/vinbero/v1/bgp_route.proto`（17 RPC）。in-process BGP speaker から明示的に経路を広告・撤回し、再起動をまたいで永続化します。すべての RPC は一括配列を受け取り、成功配列と `errors`（`OperationError`）を返します。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `BgpAdvertiseVpn` | `BgpAdvertiseVpnRequest` / `BgpAdvertiseVpnResponse` | L3VPN 経路（`BgpVpnRoute`: `family` `"vpnv4"`/`"vpnv6"`、`prefix`、`rd`、`route_targets`、`srv6_sid`、`next_hop`、`color`）を広告 |
| `BgpAdvertiseUnicast` | `BgpAdvertiseUnicastRequest` / `BgpAdvertiseUnicastResponse` | IPv6 unicast 経路（`BgpUnicastRoute`: `prefix`、`next_hop`）を広告 |
| `BgpWithdraw` | `BgpWithdrawRequest` / `BgpWithdrawResponse` | `BgpRouteKey`（`family`: `"vpnv4"`/`"vpnv6"`/`"ipv6_unicast"`、`prefix`、`rd`）で VPN / IPv6 unicast 経路を撤回 |
| `BgpAdvertiseSrPolicy` | `BgpAdvertiseSrPolicyRequest` / `BgpAdvertiseSrPolicyResponse` | SR Policy（SAFI 73、`BgpSrPolicy`: `{color, endpoint, distinguisher}` キー、`segments`、`preference`、`next_hop`、`segment_meta`、`route_targets`）を広告。`route_targets` 空は `NO_ADVERTISE` 付与 |
| `BgpWithdrawSrPolicy` | `BgpWithdrawSrPolicyRequest` / `BgpWithdrawSrPolicyResponse` | `BgpSrPolicyKey`（`color`、`endpoint`、`distinguisher`）で SR Policy を撤回 |
| `BgpAdvertiseEvpnMac` | `BgpAdvertiseEvpnMacRequest` / `BgpAdvertiseEvpnMacResponse` | EVPN RT2 MAC/IP（`BgpEvpnMac`: `{rd, ethernet_tag, mac[, ip_addr]}` キー、`sid`、`l3_sid`、`l3_route_targets`、`router_mac`、`esi` 等）を広告 |
| `BgpWithdrawEvpnMac` | `BgpWithdrawEvpnMacRequest` / `BgpWithdrawEvpnMacResponse` | `BgpEvpnMacKey`（`rd`、`ethernet_tag`、`mac`、`ip_addr`）で EVPN RT2 を撤回 |
| `BgpAdvertiseEvpnImet` | `BgpAdvertiseEvpnImetRequest` / `BgpAdvertiseEvpnImetResponse` | EVPN RT3 IMET（`BgpEvpnImet`: `{rd, ethernet_tag}` キー、`route_targets`、`sid`、`next_hop`）を広告 |
| `BgpWithdrawEvpnImet` | `BgpWithdrawEvpnImetRequest` / `BgpWithdrawEvpnImetResponse` | `BgpEvpnImetKey`（`rd`、`ethernet_tag`）で EVPN RT3 を撤回 |
| `BgpAdvertiseEvpnEs` | `BgpAdvertiseEvpnEsRequest` / `BgpAdvertiseEvpnEsResponse` | EVPN RT4 Ethernet Segment（`BgpEvpnEs`: `{rd, esi}` キー、`es_import_rt`、`next_hop`）を広告 |
| `BgpWithdrawEvpnEs` | `BgpWithdrawEvpnEsRequest` / `BgpWithdrawEvpnEsResponse` | `BgpEvpnEsKey`（`rd`、`esi`）で EVPN RT4 を撤回 |
| `BgpAdvertiseEvpnAd` | `BgpAdvertiseEvpnAdRequest` / `BgpAdvertiseEvpnAdResponse` | EVPN RT1 Ethernet A-D（`BgpEvpnAd`: `{rd, esi, ethernet_tag}` キー、`0xFFFFFFFF` は per-ES + `single_active`、その他は per-EVI + `sid`）を広告 |
| `BgpWithdrawEvpnAd` | `BgpWithdrawEvpnAdRequest` / `BgpWithdrawEvpnAdResponse` | `BgpEvpnAdKey`（`rd`、`esi`、`ethernet_tag`）で EVPN RT1 を撤回 |
| `BgpAdvertiseEvpnPrefix` | `BgpAdvertiseEvpnPrefixRequest` / `BgpAdvertiseEvpnPrefixResponse` | EVPN RT5 IP Prefix（`BgpEvpnPrefix`: `{rd, ethernet_tag, prefix}` キー、`gw_ip_addr`、`sid`、`color`、`router_mac`、`endpoint_behavior`、`esi`）を広告 |
| `BgpWithdrawEvpnPrefix` | `BgpWithdrawEvpnPrefixRequest` / `BgpWithdrawEvpnPrefixResponse` | `BgpEvpnPrefixKey`（`rd`、`ethernet_tag`、`prefix`）で EVPN RT5 を撤回 |
| `BgpAdvertiseMup` | `BgpAdvertiseMupRequest` / `BgpAdvertiseMupResponse` | BGP MUP（SAFI 85、`BgpMupRoute`: `route_type` `"isd"`/`"dsd"`/`"t1st"`/`"t2st"`）を広告。`route_targets` 省略または `route_targets_derived: true` は RD に対応する VRF binding の export RT を追従 |
| `BgpWithdrawMup` | `BgpWithdrawMupRequest` / `BgpWithdrawMupResponse` | `BgpMupRoute` の型とキーフィールドで MUP 経路を撤回。T2ST で同一 RD・endpoint かつ別 `teid_len` に一致する場合はエラー |

自動広告（`auto_advertise` / `evpn_auto_advertise`）や control-plane plugin が所有する VPN・unicast・EVPN キーは `BgpWithdraw*` で撤回できず、所有者名付きの項目エラーになります。同様に、`MupService` が所有する MUP 経路や `SrPolicyService` が所有する distinguisher 0 の広告 SR Policy に対する競合操作も `OperationError` で拒否されます。

#### SrPolicyService

定義ファイル: `proto/vinbero/v1/sr_policy.proto`（4 RPC）。Color ベース steering に使うローカル SR Policy（RFC 9256）を管理・一覧します。`bgp.global.sr_policy_max_policies`（`0` は無制限）でローカル保持数を制限できます。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `SrPolicyCreate` | `SrPolicyCreateRequest` / `SrPolicyCreateResponse` | `policies`（`SrPolicyDef`）を `{color, endpoint}` キーで upsert し、`errors` を返す |
| `SrPolicyUpdate` | `SrPolicyUpdateRequest` / `SrPolicyUpdateResponse` | `policies` を `{color, endpoint}` キーで upsert し、`errors` を返す。BGP 学習（`SR_POLICY_ORIGIN_BGP`）ポリシーの変更は拒否 |
| `SrPolicyDelete` | `SrPolicyDeleteRequest` / `SrPolicyDeleteResponse` | `keys`（`SrPolicyKey{color, endpoint}`）のローカルポリシーを削除し、`errors` を返す。BGP 学習ポリシーは削除不可 |
| `SrPolicyList` | `SrPolicyListRequest` / `SrPolicyListResponse` | ローカル・BGP・plugin すべての candidate を含む `entries`（`SrPolicyEntry`）を返す |

`SrPolicyDef` は `color`、`endpoint`（IPv6）、`segments` または複数重み付き transport の `lists`（排他、`lists` はローカル steering 専用）、`preference`（`0` は RFC 既定 100）、`advertise`（`true` で SAFI 73 へも広告）、`segment_meta`（RFC 9830 構造情報）、`route_targets`（`advertise: true` 時のみ有効。空は `NO_ADVERTISE`）を持ちます。`SrPolicyEntry` はデータプレーンハンドル `policy_id`、各 candidate の `active`・`not_for_this_headend`・`invalid_segment_lists`、および `retained_lists` を報告します。

#### MupService

定義ファイル: `proto/vinbero/v1/mup.proto`（4 RPC）。自ノードが生成するローカル BGP MUP 経路（SAFI 85）の CRUD と広告・永続化を管理します。`bgp.global.mup_max_routes`（`0` は無制限）で件数を制限できます。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `MupCreate` | `MupCreateRequest` / `MupCreateResponse` | `routes`（`BgpMupRoute`）を NLRI キーで upsert して BGP 広告・永続化し、`errors` を返す |
| `MupUpdate` | `MupUpdateRequest` / `MupUpdateResponse` | `routes` を NLRI キーで upsert し、`errors` を返す（`BgpRouteService` 所有キーは拒否） |
| `MupDelete` | `MupDeleteRequest` / `MupDeleteResponse` | `routes` の `route_type` と NLRI キーで削除・撤回し、`errors` を返す（T2ST の別 `teid_len` 一致はエラー） |
| `MupList` | `MupListRequest` / `MupListResponse` | この service がローカル生成中の MUP 経路のみを `routes` に返す（BGP 学習経路は含まない） |

NLRI キーは `isd` が `rd + prefix`、`dsd` が `rd + address`、`t1st` が `rd + prefix`（`teid` はキー外のため差し替え）、`t2st` が `rd + endpoint + teid + teid_len` です。`next_hop` を省略すると `bgp.global.next_hop` を使います。`rqi` は `MupList` 応答用に保持されますが、T1ST NLRI に RQI フィールドが無いため BGP には載りません。

### 運用と plugin

#### ProberService

定義ファイル: `proto/vinbero/v1/prober.proto`（1 RPC）。SRv6 ECMP path group の死活監視 prober の状態を参照します（詳細は [ecmp.md](ecmp.md)）。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `ProberStatus` | `ProberStatusRequest` / `ProberStatusResponse` | `enabled`、`interval_ms`、`multiplier`、および各 path の `ProbePathStatus`（`group_id`、`path_index`、`dst`、`probeable`、`up`、`miss_streak`、`transitions`、`rtt_usec`、`last_reply_unix_nano`）を返す。prober 無効時は `enabled: false`・空 `paths` |

#### StatsService

定義ファイル: `proto/vinbero/v1/vinbero.proto`（4 RPC）。per-CPU XDP 統計カウンタ（`stats_map` と `slot_stats_*`）の参照とリセットを行います。計測には `settings.enable_stats: true` が必要で、無効時は全カウンタがゼロになります（詳細は [troubleshooting.md](troubleshooting.md)）。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `StatsShow` | `StatsShowRequest` / `StatsShowResponse` | 全 CPU のパケット数・バイト数を集計し、`counters`（`name`、`packets`、`bytes`）で返す |
| `StatsReset` | `StatsResetRequest` / `StatsResetResponse` | `stats_map` の全カウンタをゼロにリセット（slot 統計は維持） |
| `StatsSlotShow` | `StatsSlotShowRequest` / `StatsSlotShowResponse` | `map_types`（空は全 5 種: `"endpoint"`、`"headend_v4"`、`"headend_v6"`、`"headend_l2"`、`"service_return"`）と `include_empty`（既定 `false` は `packets == 0` を除外）で `entries` を返す |
| `StatsSlotReset` | `StatsSlotResetRequest` / `StatsSlotResetResponse` | 指定 `map_types`（空は全 5 種）の per-slot 統計をリセット |

#### PluginService

定義ファイル: `proto/vinbero/v1/plugin.proto` および `proto/vinbero/v1/cplane_plugin.proto`（15 RPC）。XDP データプレーン plugin（`PROG_ARRAY`）、独立 plugin aux、および control-plane（WASM / native）plugin を管理します。リクエスト上限は 64 MiB 以上に引き上げられています（詳細は [plugin-sdk.md](plugin-sdk.md) と [cplane-plugin.md](cplane-plugin.md)）。

| RPC メソッド | リクエスト / レスポンス | 主な挙動 |
|---|---|---|
| `PluginRegister` | `PluginRegisterRequest` / `PluginRegisterResponse` | `bpf_elf` 内の `program` を検証し、`map_type`（`"endpoint"` / `"headend_v4"` / `"headend_v6"` / `"headend_l2"`）の `index`（`endpoint`: 32..63、`headend_*`: 16..31）へ登録 |
| `PluginUnregister` | `PluginUnregisterRequest` / `PluginUnregisterResponse` | `{map_type, index}` の plugin を解除。参照中 SID や独立 aux は自動削除しない |
| `PluginList` | `PluginListRequest` / `PluginListResponse` | `map_type_filter`（空は全種別）で登録済み `plugins`（BTF aux 型、独自/共有 map 名、`registered_at`）を `(map_type, slot)` 昇順で返す |
| `PluginAuxAlloc` | `PluginAuxAllocRequest` / `PluginAuxAllocResponse` | `{map_type, slot}` 所有の独立 aux index を確保し、`json`（BTF 変換）または `raw`（256 byte 以下）を書き込んで `index` を返す |
| `PluginAuxUpdate` | `PluginAuxUpdateRequest` / `PluginAuxUpdateResponse` | 同一 `{map_type, slot}` が所有する `index` のペイロードを `json` または `raw` で上書き |
| `PluginAuxGet` | `PluginAuxGetRequest` / `PluginAuxGetResponse` | `index` の生バイト列（固定長 `SidAuxPluginRawMax`）、`owner` タグ、`has_aux_type` を返す |
| `PluginAuxFree` | `PluginAuxFreeRequest` / `PluginAuxFreeResponse` | `index` をゼロクリアして返却。SID 参照中は `failed_precondition` |
| `PluginAuxPurge` | `PluginAuxPurgeRequest` / `PluginAuxPurgeResponse` | plugin 未登録の `{map_type, slot}` に残る未参照 aux を一括解放し、`purged_count` と残存 `in_use_indices` を返す（plugin 登録中は `failed_precondition`） |
| `PluginAuxList` | `PluginAuxListRequest` / `PluginAuxListResponse` | 生存中 aux index と `owner` を一覧。`map_type` 空は全件、`match_slot: true` で exact slot 絞り込み |
| `CplanePluginRegister` | `CplanePluginRegisterRequest` / `CplanePluginRegisterResponse` | WASM または native の control-plane plugin を開始・インプレース更新し、`replaced` を返す |
| `CplanePluginUnregister` | `CplanePluginUnregisterRequest` / `CplanePluginUnregisterResponse` | `name` の control-plane plugin を停止し、所有する転送状態・広告を削除 |
| `CplanePluginList` | `CplanePluginListRequest` / `CplanePluginListResponse` | 稼働中の control-plane plugin 名一覧を `plugins` に返す |
| `CplanePluginStats` | `CplanePluginStatsRequest` / `CplanePluginStatsResponse` | `name`（空は全件）の稼働統計（`plugins`）と起動失敗して保持中の `unrestored`（`waiting_drains` 含む）を返す |
| `CplanePluginPublications` | `CplanePluginPublicationsRequest` / `stream CplanePluginPublicationsResponse` | 唯一の server-streaming RPC。`name` の publication の不変スナップショット（`state`: `absent`/`pending`/`current`/`stale` と最大 128 件/チャンクの `publications`）を返す。同時 8 本・書き込み期限 60 秒 |
| `CplanePluginForget` | `CplanePluginForgetRequest` / `CplanePluginForgetResponse` | 復元に失敗した plugin の登録 `name` を store から削除し、behavior の claim と委譲を解放する。管理対象の転送状態が残っていれば `failed_precondition` を返す。`force`（省略時は `false`）を `true` にすると、headend の owner map を読めなくても headend と owner の記録を残して登録を破棄できる。他の検査は省略しない。`force` に対応していない manager に `force: true` を指定すると `unimplemented` を返す |

`CplanePluginRegisterRequest` には `name`（コロン不可）、`wasm`、`config`（opaque byte 列）、`families`（`"ipv4_unicast"` は拒否）、`endpoint_behaviors`、`capabilities`（`"headend"`、`"advertise"`、`"local_sid"`、`"mup"`、`"evpn"`、`"sr_policy"`、`"publish"`）、`tick_interval_ms`、`scope`（`CplanePluginScope`）、`input`（`CplaneInputPolicy`）、`backend`（`"wasm"` または `"native"`）、`native_id`、`native_version` を指定します。なお `proto/vinbero/v1/cplane_plugin.proto` は RPC service ではなく、host と guest 間でやり取りする内部 ABI メッセージ（`PluginEventBatch`、`PluginEventStatus`、`PluginApplyChunk`、`PluginGrants`、`PluginQuery`、`PluginQueryResult`、および `CplanePluginPublications` が再利用する `PluginPublication`）を定義しています。

## ワイヤ列挙値リファレンス

Connect JSON では以下の表の「ワイヤ名」をそのまま指定してください（大文字スネークケース）。`proto/vinbero/v1/enums.proto` の 4 つの列挙型をすべて掲載し、最後に各 service 固有の列挙型を一覧化します。

### Srv6LocalAction

定義ファイル: `proto/vinbero/v1/enums.proto`。`SidFunction.action` で使用します。名前付き列挙値 38 個（`0..30` および `100..106`）に加えて、数値 `32..63` が endpoint plugin slot として同じ値空間を共有します。

| ワイヤ名 | 数値 | SRv6 behavior / 意味 | データプレーン / API 備考 |
|---|---|---|---|
| `SRV6_LOCAL_ACTION_UNSPECIFIED` | 0 | 未指定 | `SidFunctionCreate` で拒否 |
| `SRV6_LOCAL_ACTION_END` | 1 | End | 基本的な SRH endpoint 処理 |
| `SRV6_LOCAL_ACTION_END_X` | 2 | End.X | `nexthop` への L3 cross-connect |
| `SRV6_LOCAL_ACTION_END_T` | 3 | End.T | `vrf_name` の VRF table で FIB 参照 |
| `SRV6_LOCAL_ACTION_END_DX2` | 4 | End.DX2 | `oif` への直接 L2 出力 |
| `SRV6_LOCAL_ACTION_END_DX6` | 5 | End.DX6 | IPv6 decap（任意 `nexthop` あり） |
| `SRV6_LOCAL_ACTION_END_DX4` | 6 | End.DX4 | IPv4 decap（任意 `nexthop` あり） |
| `SRV6_LOCAL_ACTION_END_DT6` | 7 | End.DT6 | VRF IPv6 table 参照（`vrf_name`） |
| `SRV6_LOCAL_ACTION_END_DT4` | 8 | End.DT4 | VRF IPv4 table 参照（`vrf_name`） |
| `SRV6_LOCAL_ACTION_END_DT46` | 9 | End.DT46 | VRF IPv4 / IPv6 table 参照（`vrf_name`） |
| `SRV6_LOCAL_ACTION_END_B6` | 10 | End.B6 | SRH 挿入による policy binding（1..9 segments） |
| `SRV6_LOCAL_ACTION_END_B6_ENCAPS` | 11 | End.B6.Encaps | 外部 IPv6 + SRH 付与による policy binding（1..10 segments、`src_addr` 必須） |
| `SRV6_LOCAL_ACTION_END_BM` | 12 | End.BM | データプレーン未実装。`SidFunctionCreate` で拒否 |
| `SRV6_LOCAL_ACTION_END_S` | 13 | End.S | データプレーン未実装。`SidFunctionCreate` で拒否 |
| `SRV6_LOCAL_ACTION_END_AS` | 14 | End.AS | Static service programming proxy（`oif`、`iface_in`、`inner_type`、`src_addr`、`segments`） |
| `SRV6_LOCAL_ACTION_END_AM` | 15 | End.AM | Masquerading service programming proxy |
| `SRV6_LOCAL_ACTION_END_BPF` | 16 | End.BPF | データプレーン未実装。`SidFunctionCreate` で拒否（XDP plugin は slot `32..63` を使用） |
| `SRV6_LOCAL_ACTION_END_DT2` | 17 | End.DT2 | FDB 学習・bridge 転送を行う L2 table 参照（`bd_id`、`bridge_name`） |
| `SRV6_LOCAL_ACTION_END_M_GTP6_D` | 18 | End.M.GTP6.D | GTP-U/IPv6 から SRv6 への変換（`args_offset` 1..11） |
| `SRV6_LOCAL_ACTION_END_M_GTP6_D_DI` | 19 | End.M.GTP6.D.Di | GTP-U/IPv6 から SRv6 への Drop-In mode 変換 |
| `SRV6_LOCAL_ACTION_END_M_GTP6_E` | 20 | End.M.GTP6.E | SRv6 から GTP-U/IPv6 への変換（`src_addr`、`dst_addr`） |
| `SRV6_LOCAL_ACTION_END_M_GTP4_E` | 21 | End.M.GTP4.E | SRv6 から GTP-U/IPv4 への変換（`gtp_v4_src_addr` または `gtp_v4_src_position`） |
| `SRV6_LOCAL_ACTION_END_DX2V` | 22 | End.DX2V | VLAN L2 cross-connect（`table_id`） |
| `SRV6_LOCAL_ACTION_END_DT2M` | 23 | End.DT2M | L2 table BUM フラッディング（RFC 8986 Sec.4.12、`bd_id`、`bridge_name`） |
| `SRV6_LOCAL_ACTION_END_AD` | 24 | End.AD | Dynamic service programming proxy（`hop_limit_margin` 対応） |
| `SRV6_LOCAL_ACTION_END_AN` | 25 | End.AN | SR-aware ネイティブサービス（`service_name` メタデータ対応） |
| `SRV6_LOCAL_ACTION_END_UN` | 26 | uN（NEXT-C-SID End） | RFC 9800 Sec.4.1.1。`usid_block_len` / `csid_len` 対応 |
| `SRV6_LOCAL_ACTION_END_UA` | 27 | uA（NEXT-C-SID End.X） | RFC 9800 Sec.4.1.2。`nexthop` 必須 |
| `SRV6_LOCAL_ACTION_END_UT` | 28 | uT（NEXT-C-SID End.T） | RFC 9800 Sec.4.1.3。Linux VRF `vrf_name` 必須 |
| `SRV6_LOCAL_ACTION_END_REPLACE` | 29 | End with REPLACE-CSID | RFC 9800 Sec.4.2.1。`usid_block_len` / `csid_len` 対応 |
| `SRV6_LOCAL_ACTION_END_X_REPLACE` | 30 | End.X with REPLACE-CSID | RFC 9800 Sec.4.2.2。`nexthop` 必須 |
| `SRV6_LOCAL_ACTION_END_LBS` | 100 | End.LBS（NEXT-C-SID） | RFC 9800 Sec.7.1.1。API エイリアス（BPF 上は slot 26 `END_UN` + aux の `target_block`） |
| `SRV6_LOCAL_ACTION_END_XLBS` | 101 | End.XLBS（NEXT-C-SID） | RFC 9800 Sec.7.2.1。API エイリアス（BPF 上は slot 27 `END_UA` + aux の `target_block`） |
| `SRV6_LOCAL_ACTION_END_LBS_REPLACE` | 102 | End.LBS（REPLACE-CSID） | RFC 9800 Sec.7.1.2。API エイリアス（BPF 上は slot 29 `END_REPLACE` + aux の `target_block`） |
| `SRV6_LOCAL_ACTION_END_XLBS_REPLACE` | 103 | End.XLBS（REPLACE-CSID） | RFC 9800 Sec.7.2.2。API エイリアス（BPF 上は slot 30 `END_X_REPLACE` + aux の `target_block`） |
| `SRV6_LOCAL_ACTION_END_T_REPLACE` | 104 | End.T（REPLACE-CSID） | RFC 9800 Sec.4.2。API エイリアス（BPF 上は slot 29 `END_REPLACE` + aux の VRF、`vrf_name` 必須） |
| `SRV6_LOCAL_ACTION_END_B6_ENCAPS_NEXT` | 105 | End.B6.Encaps（NEXT-C-SID） | RFC 9800 Sec.4.1.4-5。API エイリアス（BPF 上は slot 11 `END_B6_ENCAPS` + aux の NEXT-C-SID） |
| `SRV6_LOCAL_ACTION_END_B6_ENCAPS_REPLACE` | 106 | End.B6.Encaps（REPLACE-CSID） | RFC 9800 Sec.4.2.4-5。API エイリアス（BPF 上は slot 11 `END_B6_ENCAPS` + aux の REPLACE-C-SID） |

数値 `32..63` を JSON の `"action": 32` のように整数で指定すると、その endpoint plugin slot へ dispatch する SID になります。`31` と `64..99` および `107` 以上は拒否されます。

### Srv6LocalFlavor

定義ファイル: `proto/vinbero/v1/enums.proto`。`SidFunction.flavor` で使用します。

| ワイヤ名 | 数値 | 意味 |
|---|---|---|
| `SRV6_LOCAL_FLAVOR_UNSPECIFIED` | 0 | 未指定（flavor なしと同等） |
| `SRV6_LOCAL_FLAVOR_NONE` | 1 | flavor なしを明示 |
| `SRV6_LOCAL_FLAVOR_PSP` | 2 | Penultimate Segment Pop（最後から 2 番目の segment で SRH を除去） |
| `SRV6_LOCAL_FLAVOR_USP` | 3 | Ultimate Segment Pop（最終 segment で SRH を除去） |
| `SRV6_LOCAL_FLAVOR_USD` | 4 | Ultimate Segment Decapsulation（最終 segment で外側 IPv6 ヘッダごと decap） |

`SRV6_LOCAL_ACTION_END_B6_ENCAPS_NEXT` と `SRV6_LOCAL_ACTION_END_B6_ENCAPS_REPLACE` では `UNSPECIFIED` または `NONE` のみ受理します。

### Srv6ProxyInnerType

定義ファイル: `proto/vinbero/v1/enums.proto`。service programming proxy（`End.AS`、`End.AD`、`End.AM`）の `SidFunction.inner_type` で必須指定します。

| ワイヤ名 | 数値 | 内側ペイロード種別 |
|---|---|---|
| `SRV6_PROXY_INNER_TYPE_UNSPECIFIED` | 0 | 未指定（proxy action では拒否） |
| `SRV6_PROXY_INNER_TYPE_IPV4` | 1 | IPv4 ペイロード |
| `SRV6_PROXY_INNER_TYPE_IPV6` | 2 | IPv6 ペイロード |
| `SRV6_PROXY_INNER_TYPE_ETHERNET` | 3 | Ethernet フレーム（`End.AS` 復路では最大 9 segments） |

### Srv6HeadendBehavior

定義ファイル: `proto/vinbero/v1/enums.proto`。`Headendv4.mode`、`Headendv6.mode`、`HeadendL2.mode`、`BdPeer.mode`、および `SidFunction.headend_mode` で使用します。名前付き列挙値 11 個（`0..10`）に加えて、数値 `16..31` が各 headend map の plugin slot として同じ値空間を共有します。

| ワイヤ名 | 数値 | 意味 | 受理するメッセージ / フィールド |
|---|---|---|---|
| `SRV6_HEADEND_BEHAVIOR_UNSPECIFIED` | 0 | 未指定 | `Headendv4` / `Headendv6` では拒否。`HeadendL2` / `BdPeer` は `H_ENCAPS_L2` 扱い、`End.B6` は `H_INSERT`、`End.B6.Encaps` は `H_ENCAPS` 扱い |
| `SRV6_HEADEND_BEHAVIOR_H_INSERT` | 1 | H.Insert（IPv6 ヘッダ直後に SRH を挿入） | `Headendv6`、`SidFunction.headend_mode`（`End.B6`） |
| `SRV6_HEADEND_BEHAVIOR_H_ENCAPS` | 2 | H.Encaps（外側 IPv6 + SRH で encap） | `Headendv4`、`Headendv6`、`SidFunction.headend_mode`（`End.B6.Encaps`） |
| `SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2` | 3 | H.Encaps.L2（L2 フレームを encap） | `HeadendL2`、`BdPeer` |
| `SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D` | 4 | H.M.GTP4.D（GTP-U/IPv4 を SRv6 へ変換） | `Headendv4` |
| `SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED` | 5 | H.Encaps.Red（短縮 SRH で encap） | `Headendv4`、`Headendv6`、`SidFunction.headend_mode`（`End.B6.Encaps`） |
| `SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED` | 6 | H.Encaps.L2.Red（短縮 SRH で L2 encap） | `HeadendL2`、`BdPeer` |
| `SRV6_HEADEND_BEHAVIOR_H_INSERT_RED` | 7 | H.Insert.Red（短縮 SRH を挿入） | `Headendv6`、`SidFunction.headend_mode`（`End.B6`） |
| `SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID` | 8 | H.M.GTP4.D（BGP MUP F-TEID 参照付き） | `Headendv4` |
| `SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D` | 9 | H.M.GTP6.D（GTP-U/IPv6 を SRv6 へ変換） | `Headendv6` |
| `SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D_TEID` | 10 | H.M.GTP6.D（BGP MUP F-TEID 参照付き） | `Headendv6` |

整数 `16..31` は `Headendv4.mode`（`headend_v4` plugin slot）、`Headendv6.mode`（`headend_v6` plugin slot）、`BdPeer.mode`（`headend_l2` plugin slot）で指定できます。`HeadendL2.mode` と `SidFunction.headend_mode` では plugin slot 番号は拒否されます。

### その他のサービス固有の列挙型

`enums.proto` 以外の `.proto` ファイルで定義されたワイヤ列挙型の非ゼロ値一覧です（すべての型に値 `0` の `*_UNSPECIFIED` があります）。

| 列挙型 | 定義ファイル | 非ゼロ値（ワイヤ名 = 数値） |
|---|---|---|
| `RxVlanOffload` | `device.proto` | `RX_VLAN_OFFLOAD_OFF` = 1、`RX_VLAN_OFFLOAD_TURNED_OFF` = 2、`RX_VLAN_OFFLOAD_ON` = 3、`RX_VLAN_OFFLOAD_SOFTWARE` = 4 |
| `LocatorBehaviorMode` | `locator.proto` | `LOCATOR_BEHAVIOR_MODE_CLASSIC` = 1、`LOCATOR_BEHAVIOR_MODE_USID` = 2、`LOCATOR_BEHAVIOR_MODE_REPLACE_CSID` = 3 |
| `EsiRedundancyMode` | `vinbero.proto` | `ESI_REDUNDANCY_MODE_SINGLE_HOMING` = 1、`ESI_REDUNDANCY_MODE_ALL_ACTIVE` = 2、`ESI_REDUNDANCY_MODE_SINGLE_ACTIVE` = 3 |
| `DfElection` | `vinbero.proto` | `DF_ELECTION_LEGACY` = 1、`DF_ELECTION_RFC7432` = 2 |
| `RouteTargetOp.Kind` | `vrf_bgp.proto` | `KIND_ADD` = 1、`KIND_REMOVE` = 2 |
| `SrPolicyOrigin` | `sr_policy.proto` | `SR_POLICY_ORIGIN_LOCAL` = 1、`SR_POLICY_ORIGIN_BGP` = 2、`SR_POLICY_ORIGIN_PLUGIN` = 3 |
| `BgpPeerAuthMode` | `bgp_peer.proto` | `BGP_PEER_AUTH_MODE_NONE` = 1、`BGP_PEER_AUTH_MODE_MD5` = 2、`BGP_PEER_AUTH_MODE_TCP_AO` = 3 |
| `BgpPeerResetDirection` | `bgp_peer.proto` | `BGP_PEER_RESET_DIRECTION_HARD` = 1、`BGP_PEER_RESET_DIRECTION_SOFT_IN` = 2、`BGP_PEER_RESET_DIRECTION_SOFT_OUT` = 3、`BGP_PEER_RESET_DIRECTION_SOFT_BOTH` = 4 |
| `BgpTcpAoAlgorithm` | `bgp_peer.proto` | `BGP_TCP_AO_ALGORITHM_HMAC_SHA1_96` = 1、`BGP_TCP_AO_ALGORITHM_AES_128_CMAC_96` = 2、`BGP_TCP_AO_ALGORITHM_HMAC_SHA256_96` = 3、`BGP_TCP_AO_ALGORITHM_HMAC_SHA256_128` = 4 |
| `BgpDefinedSetType` | `bgp_policy.proto` | `BGP_DEFINED_SET_TYPE_PREFIX` = 1、`BGP_DEFINED_SET_TYPE_NEIGHBOR` = 2、`BGP_DEFINED_SET_TYPE_AS_PATH` = 3、`BGP_DEFINED_SET_TYPE_COMMUNITY` = 4、`BGP_DEFINED_SET_TYPE_EXT_COMMUNITY` = 5、`BGP_DEFINED_SET_TYPE_LARGE_COMMUNITY` = 6 |
| `BgpMatchSetOption` | `bgp_policy.proto` | `BGP_MATCH_SET_OPTION_ANY` = 1、`BGP_MATCH_SET_OPTION_ALL` = 2、`BGP_MATCH_SET_OPTION_INVERT` = 3 |
| `BgpAsPathLengthOp` | `bgp_policy.proto` | `BGP_AS_PATH_LENGTH_OP_EQ` = 1、`BGP_AS_PATH_LENGTH_OP_GE` = 2、`BGP_AS_PATH_LENGTH_OP_LE` = 3 |
| `BgpRouteDisposition` | `bgp_policy.proto` | `BGP_ROUTE_DISPOSITION_ACCEPT` = 1、`BGP_ROUTE_DISPOSITION_REJECT` = 2 |
| `BgpCommunityModOp` | `bgp_policy.proto` | `BGP_COMMUNITY_MOD_OP_ADD` = 1、`BGP_COMMUNITY_MOD_OP_REMOVE` = 2、`BGP_COMMUNITY_MOD_OP_REPLACE` = 3 |
| `BgpMedModOp` | `bgp_policy.proto` | `BGP_MED_MOD_OP_SET` = 1、`BGP_MED_MOD_OP_ADD` = 2 |
| `BgpPolicyDirection` | `bgp_policy.proto` | `BGP_POLICY_DIRECTION_IMPORT` = 1、`BGP_POLICY_DIRECTION_EXPORT` = 2 |
| `CplaneInputLoss` | `plugin.proto` | `CPLANE_INPUT_LOSS_KEEP` = 1、`CPLANE_INPUT_LOSS_REMOVE` = 2、`CPLANE_INPUT_LOSS_STRICT` = 3 |

## 関連ドキュメント

- [API 利用シーケンス](api_sequence.md): L2VPN、L3VPN、BGP、SR Policy、plugin などの構成別 RPC 呼び出し順
- [CLI リファレンス](cli.md): 各 RPC に対応する `vinbero` コマンドとオプション
- [設定ファイル（vinbero.yml）](configuration.md): `internal.server.bind`、HTTP 制限、`/metrics`、`settings.cplane_plugins.limits`
- [XDP plugin](plugin-sdk.md): `PluginRegister` と `PluginAux*` で使う ELF 契約、slot 範囲、BTF aux
- [control plane plugin](cplane-plugin.md): `CplanePlugin*` RPC、capability、scope、input policy、publication stream の設計
- [永続化と再起動時の挙動](persistence.md): `state.json` と `settings.pin_maps.enabled` で引き継がれる RPC 作成リソースの一覧
