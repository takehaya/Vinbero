# CLI リファレンス（`vinbero` / `vinberod`）

このページでは、データプレーンおよび制御プレーン daemon である `vinberod` の起動 flag と、Connect RPC クライアント CLI である `vinbero` の全 20 コマンドグループを整理します。
すべての command 名、alias、subcommand、flag、既定値、およびエラー処理は `cmd/vinberod/main.go`、`cmd/vinbero/main.go`、および `pkg/cli/` の実装に基づいています。

設定ファイルの書式は [configuration.md](configuration.md)、代表的な構成手順は [api_sequence.md](api_sequence.md)、RPC スキーマの詳細は [rpc_reference.md](rpc_reference.md)、BGP の運用手順は [bgp_operations.md](bgp_operations.md)、統計とメトリクスは [observability.md](observability.md)、障害切り分けは [troubleshooting.md](troubleshooting.md) を参照してください。

## 1. `vinberod` の起動 flag

`vinberod` は 1 本の YAML 設定ファイルを読み込み、eBPF プログラムのロード、Connect RPC サーバの起動、および任意の BGP 制御プレーンを起動します。

| flag | alias | 型 | 既定値 | 説明 |
|---|---|---|---|---|
| `--config` | `-c` | string | `/etc/vinbero/vinbero.yaml` | 設定ファイルのパス |
| `--bgp-enabled` | なし | bool | `false` | BGP EVPN 制御プレーンを有効にする。`bgp`、`vrf-bgp`、`sr-policy`、`mup`、`prober`、および制御プレーン plugin に必要 |
| `--version` | `-v` | bool | `false` | バージョン情報（`<version>, <commit>, <date>, <builtBy>`）を表示して終了する |
| `--help` | `-h` | bool | `false` | ヘルプを表示して終了する（`vinberod help` も同等） |

`vinberod` は短い option の連結（`UseShortOptionHandling`）と bash 補完を有効にしています。
プロセスは `SIGINT` と `SIGTERM` を受けて終了処理を行います。

真偽値 flag に明示的な値を与える場合は、空白ではなく必ず等号（`=`）でつなぎます（例: `--bgp-enabled=false`、`--bgp-enabled=true`）。
Go の標準 flag パーサおよび `urfave/cli/v2` は、flag でもその値でもない最初の単語で flag 解析を打ち切ります。
そのため `vinberod --bgp-enabled false -c /etc/vinbero/custom.yaml` のように空白で区切ると、`false` が位置引数とみなされて `-c` が読まれず、既定の設定ファイルと BGP 有効状態で起動する危険があります。
`vinberod` は `cliargs.RefuseStray` により予期しない位置引数をすべて拒否し、起動前に `unexpected argument "<word>" to "vinberod": any flags after it were not read` を返して停止します。

```bash
# 既定の設定ファイルで起動（BGP 無効）
vinberod

# 設定ファイルを指定し、BGP 制御プレーンを有効にして起動
vinberod -c /etc/vinbero/vinbero.yaml --bgp-enabled

# 真偽値 flag に値を明示する場合は "=" を使う
vinberod -c /etc/vinbero/vinbero.yaml --bgp-enabled=false

# バージョンとヘルプの確認
vinberod --version
vinberod --help
```

## 2. `vinbero` のグローバル flag と呼び出し規約

`vinbero` は Connect RPC を通じて `vinberod` を操作する CLI です。

| グローバル flag | alias | 環境変数 | 型 | 既定値 | 説明 |
|---|---|---|---|---|---|
| `--server` | `-s` | `VINBERO_SERVER` | string | `http://localhost:8080` | 接続先の `vinberod` HTTP / Connect RPC アドレス |
| `--json` | なし | なし | bool | `false` | 一覧・取得・一部更新 command の出力を JSON 形式にする |
| `--version` | `-v` | なし | bool | `false` | バージョン情報を表示して終了する |
| `--help` | `-h` | なし | bool | `false` | ヘルプを表示して終了する（各 subcommand の末尾に `help` も指定可能） |

呼び出し時の重要な規約は次のとおりです。

- グローバル flag（`-s`/`--server` と `--json`）は、必ず subcommand の前に置きます。`vinbero sid list --json` ではなく `vinbero --json sid list` のように指定します。なお `plugin aux alloc` と `plugin aux update` には、出力形式ではなく BTF 符号化用のペイロードを渡す専用の `--json <string>` flag が別途あります。
- `--json` 出力は、`protojson` や `omitempty` 付き Go 構造体とは異なり、presence を持たないスカラーや配列のゼロ値（`false`、`0`、`""`、`[]`）を省略せずに出力します。未設定の optional field と未設定の submessage だけを省略します。field 名は `.proto` の snake_case をそのまま使い、enum と 64 ビット整数は JSON 数値、`bytes` は base64 文字列（空の場合は `""`）で出力します。なお `sid-function get` は `--json` を省略しても常に JSON を返します。
- 真偽値 flag に明示的な値を与えるときは必ず `--yes=true` や `--default-deny=false` のように `=` を使います。空白で区切ると後続の flag が読まれません。
- `cliargs.RefuseStray` により、位置引数を宣言していないすべての command は余分な位置引数を RPC 送信前に拒否します。`vinbero` 全体で位置引数を受け取る command は `headend-group get <group-id>` と `sid-function hold release <PREFIX>...` の 2 つだけです。`sid-function hold release` はプレフィックスの後ろに `-` で始まる引数（`--help` など）が来た場合も誤解放を防ぐため拒否します。
- すべての `flush` subcommand（`sid-function`、`headend-v4`、`headend-v6`、`headend-l2`、`bd-peer`、`fdb`、`vlan-table` の 7 箇所）は `--yes`（または `--yes=true`）を必須とし、`--yes=false` や `--yes=0` を RPC 送信前に拒否します。さらに `bd-peer flush --bd-id`、`fdb flush --bd-id`、`vlan-table flush --table-id` では `0` の明示指定が拒否されます（プロトコル上 `0` は全件を意味するため、全件削除したい場合は flag 自体を省略します）。
- `uint32` に収まらない値（`4294967295` 超過）を渡すと、64 ビットから 32 ビットへの折り返しを防ぐためクライアント側で即座にエラーになります。
- `--action`、`--mode`、`--flavor`、および locator の `--behavior` などの enum flag は、短縮名（`END_DT4`、`H_ENCAPS`、`PSP`）、ドット表記（`End.DT4`、`H.Encaps`）、完全な proto enum 名（`SRV6_LOCAL_ACTION_END_DT4`）、または生数値（endpoint plugin slot の `32` や headend plugin slot の `16` など）を受け付けます。
- バッチ系の RPC で一部または全部の要素が失敗した場合、標準エラー出力に `Error [<key>]: <reason>` を 1 行ずつ出力し（`vrf-bgp unbind` と `locator delete` は `error: <key>: <reason>`）、終了コード `1` で終了します。通常の RPC エラーや引数エラーでも標準エラー出力に `Error: <message>` を出して終了コード `1` になります（例外として `plugin validate` は `0` / `1` / `2` の 3 値を使います）。

```bash
# 環境変数で接続先を指定して一覧を JSON で取得（--json は subcommand の前に置く）
export VINBERO_SERVER=http://127.0.0.1:8080
vinbero --json sid list

# 1 回の呼び出しだけ接続先を上書きする
vinbero -s http://127.0.0.1:8082 vrf show

# 真偽値 flag の明示指定は "=" を使う
vinbero vrf policy --default-deny=false

# flush は --yes が必須（--bd-id 0 の明示は拒否される）
vinbero fdb flush --yes --bd-id 100
```

## 3. トップレベル command グループ一覧

`vinbero` は次の 20 個のトップレベル command グループを提供します。

| command | alias | 概要 | `--bgp-enabled` 必須 |
|---|---|---|---|
| `sid-function` | `sid` | SRv6 SID endpoint 関数と保留アドレスの管理 | 不要 |
| `headend-v4` | `hv4` | IPv4 用 SRv6 headend エントリの管理 | 不要 |
| `headend-v6` | `hv6` | IPv6 用 SRv6 headend エントリの管理 | 不要 |
| `headend-l2` | `hl2` | L2 フレーム用 SRv6 headend エントリの管理 | 不要 |
| `headend-group` | `hgroup` | headend が参照する ECMP path group の参照 | 不要 |
| `vrf` | なし | VRF の kernel device、ingress AC、bridge、IRB facet の管理 | 不要 |
| `vrf-bgp` | `vbgp` | VRF と BGP Route Target ポリシーのバインディング管理 | 必要 |
| `locator` | `loc` | SRv6 locator の登録と参照 | 不要 |
| `bd-peer` | `peer` | Bridge Domain のリモート PE 登録管理 | 不要 |
| `es` | `ethernet-segment` | RFC 7432 Ethernet Segment と DF の管理 | 不要（RT4 連携は BGP 使用） |
| `fdb` | なし | Bridge Domain の MAC アドレス table（FDB）の管理 | 不要 |
| `vlan-table` | `vt` | `End.DX2V` 用 VLAN クロスコネクト table の管理 | 不要 |
| `bgp` | なし | BGP peer、peer group、dynamic neighbor、TCP-AO、BFD、route policy、経路広告・撤回 | 必要 |
| `sr-policy` | `srp` | color ベース steering 用のローカル SR Policy 管理 | 必要 |
| `mup` | なし | ローカル BGP MUP（SAFI 85）経路の定義と自動広告 | 必要 |
| `prober` | なし | SRv6 ECMP path 死活監視 prober の状態参照 | 必要（および `prober.enable`） |
| `device` | なし | 実行時の XDP / TC プログラム attach / detach と一覧 | 不要 |
| `stats` | なし | XDP パケット統計と tail call slot 統計の参照・リセット | 不要（`settings.enable_stats` が必要） |
| `plugin` | なし | XDP plugin、plugin aux、および制御プレーン plugin の管理 | `cplane` のみ必要 |
| `completion` | なし | bash / zsh 向けシェル補完スクリプトの出力 | 不要 |

## 4. SRv6 SID と Headend

データプレーンの転送 table と各エントリの役割は [forwarding_model.md](forwarding_model.md)、uSID / REPLACE-C-SID は [usid.md](usid.md)、Service Programming は [service_programming.md](service_programming.md) を参照してください。

### `sid-function`（alias: `sid`）

SRv6 endpoint SID 関数の作成、削除、参照、一括削除、および削除後保留（hold）アドレスの管理を行います。

| subcommand | 主な flag / 引数 | 説明 |
|---|---|---|
| `create` | `--action`（必須）、`--trigger-prefix` または `--locator-ref`、ほか action 別 flag | SID 関数を作成する |
| `delete` | `--trigger-prefix`（必須） | 指定した trigger prefix の SID 関数を削除する |
| `get` | `--trigger-prefix`（必須） | 1 件の SID 関数を JSON 形式で表示する |
| `list` | なし（グローバル `--json` 対応） | 全 SID 関数を一覧表示する（`TRIGGER PREFIX`, `ACTION`, `FLAVOR`, `VRF`, `BD_ID`, `BRIDGE`, `OIF`, `TABLE_ID`, `IFACE_IN`, `INNER`） |
| `flush` | `--yes`（必須）、`--release-holds` | 全 SID 関数を削除する。`--release-holds` でオペレータ SID 由来の保留も同時に解放する。plugin 所有の aux エントリは解放しない |
| `hold list` | なし（グローバル `--json` 対応） | 保留中の SID アドレス、引き継ぎ対象、所有者、保留期限（`UNTIL`）を一覧表示する |
| `hold release` | 位置引数 `PREFIX...`（1 個以上） | 指定した保留アドレスの保留を即座に終了する。option はプレフィックスの前に置く必要がある |

`sid-function create` の全 flag は次のとおりです。

| flag | 型 | 既定値 | 説明 |
|---|---|---|---|
| `--action` | string | 必須 | endpoint action（例: `END`, `END_X`, `END_T`, `END_DX2`, `END_DX4`, `END_DX6`, `END_DT4`, `END_DT6`, `END_DT46`, `END_DT2`, `END_DT2M`, `END_DX2V`, `END_B6`, `END_B6_ENCAPS`, `END_B6_ENCAPS_NEXT`, `END_B6_ENCAPS_REPLACE`, `END_AS`, `END_AD`, `END_AM`, `END_AN`, `END_M_GTP6_D`, `END_M_GTP6_D_DI`, `END_M_GTP6_E`, `END_M_GTP4_E`, `END_UN`, `END_UA`, `END_UT`, `END_REPLACE`, `END_X_REPLACE`, `END_T_REPLACE`, `END_LBS`, `END_XLBS`, `END_LBS_REPLACE`, `END_XLBS_REPLACE`、ドット表記、または endpoint plugin slot `32`..`63`） |
| `--trigger-prefix` | string | 空 | IPv6 CIDR（例: `fc00:1::1/128`）。`--locator-ref` と排他で、どちらか一方が必須 |
| `--locator-ref` | string | 空 | trigger prefix を指定 locator から払い出す（classic は `/128`、`uN`/`uT`/`END_LBS` は locator prefix、`uA`/`END_XLBS`/`uB6`/REPLACE 系は function CSID 付き prefix） |
| `--locator-function` | uint | 未設定 | `--locator-ref` 使用時に割り当てる function 値を固定する（省略時は自動割当。`uN`/`uT`/`END_LBS` では使用不可） |
| `--vrf-name` | string | 空 | VRF デバイス名（`End.DT4`/`DT6`/`DT46`、`uT`、`END_T_REPLACE` 用。`End.DX4`/`DX6` は無視） |
| `--bd-id` | uint | `0` | Bridge Domain ID（`End.DT2` 用） |
| `--bridge-name` | string | 空 | Bridge デバイス名（`End.DT2` 用） |
| `--src-addr` | string | 空 | 外側送信元 IPv6 アドレス |
| `--dst-addr` | string | 空 | 宛先 IPv6 アドレス |
| `--nexthop` | string | 空 | next hop アドレス（`End.X`/`uA`/`End.X(REP)`/`End.DX6` は IPv6、`End.DX4` は IPv4。link-local は `fe80::1%eth0` または `--oif` で interface を指定） |
| `--oif` | uint | `0` | 出力 interface index（`End.DX2` で必須。link-local next hop の出力先にも使用） |
| `--flavor` | string | 空 | SRv6 flavor（`PSP`, `USP`, `USD`） |
| `--segments` | string | 空 | カンマ区切りの IPv6 セグメントリスト（`End.B6` は 1..9 個、`End.B6.Encaps` と `End.M.GTP6.D` は 1..10 個） |
| `--headend-mode` | string | 空 | `End.B6` では `H_INSERT` / `H_INSERT_RED`、`End.B6.Encaps` では `H_ENCAPS` / `H_ENCAPS_RED` |
| `--args-offset` | uint | `0` | SID 内の `Args.Mob.Session` バイトオフセット（`END_M_GTP4_E` は `0..7`、`END_M_GTP6_D` は `1..11` で必須、`END_M_GTP6_E`/`END_M_GTP6_D_DI` は `0..11`） |
| `--gtp-v4-src-addr` | string | 空 | GTP4 外側 IPv4 送信元アドレス（`End.M.GTP4.E` 用） |
| `--gtp-v4-src-position` | uint | 未設定 | 外側 IPv6 SA の指定ビット位置（`0..96`）から GTP4 IPv4 送信元を抽出する（RFC 9433 6.6、`--gtp-v4-src-addr` と排他） |
| `--table-id` | uint | `0` | VLAN table ID（`End.DX2V` 用） |
| `--iface-in` | uint | 未設定 | 復路回線の ifindex（`END_AS`/`END_AD`/`END_AM` で必須） |
| `--vlan-in` | uint | 未設定 | 復路回線の VLAN ID（`0` は非タグ、`END_AS`/`END_AD`/`END_AM` 用） |
| `--inner-type` | string | 空 | proxy の `INNER-TYPE`（`ipv4`, `ipv6`, `l2`、`END_AS`/`END_AD`/`END_AM` で必須、`END_AM` は `ipv6` 必須） |
| `--service-mac` | string | 空 | `IFACE-OUT` 向けの固定宛先 MAC（`END_AS`/`END_AD` の L3 では省略時 FIB 解決、`END_AM` は必須） |
| `--hop-limit-margin` | uint | 未設定 | 動的キャッシュ再学習までの外側 Hop Limit 許容差（`END_AD` 専用） |
| `--service-name` | string | 空 | SR-aware サービスのカタログ名（`END_AN` 専用） |
| `--usid-block-len` | uint | 未設定 | locator block 長（ビット。NEXT 系は既定 `32` または `48`、REPLACE 系は locator 由来でない場合バイト境界で必須） |
| `--csid-len` | uint | 未設定 | C-SID 長（ビット。NEXT 系は既定 `16` または `32`、REPLACE 系は既定 `32` または `16`） |
| `--target-block` | string | 空 | `End.LBS`/`End.XLBS`（および REPLACE 版）の置換先 locator block（IPv6 prefix） |
| `--plugin-aux-hex` | string | 空 | plugin 独自 aux ペイロードの hex 文字列（デコード後 256 バイト以下、`--plugin-aux-json*`/`--plugin-aux-index` と排他） |
| `--plugin-aux-json` | string | 空 | plugin 独自 aux の JSON 文字列（サーバが plugin BTF で符号化） |
| `--plugin-aux-json-file` | string | 空 | plugin aux JSON を格納したファイルパス |
| `--plugin-aux-index` | uint | `0` | `plugin aux alloc` で確保済みの aux index を参照する |

```bash
# End.DT4 SID を直接プレフィックス指定で作成
vinbero sid create --trigger-prefix fc00:1::dt4/128 --action END_DT4 --vrf-name vrf100

# locator から自動採番して End.X SID を作成
vinbero sid create --locator-ref LOC1 --action END_X --nexthop fe80::1%eth1

# 一覧と詳細 JSON、保留アドレスの確認・解放
vinbero sid list
vinbero sid get --trigger-prefix fc00:1::dt4/128
vinbero sid hold list
vinbero sid hold release fc00:1::dt4/128
```

### `headend-v4`（alias: `hv4`）と `headend-v6`（alias: `hv6`）

IPv4 および IPv6 の L3 headend エントリを管理します。
どちらも `create`、`delete`、`list`、`flush` の 4 つの subcommand を持ちます（`get` subcommand はありません）。
`--vrf` を省略すると global VRF（`vrf_id 0`）を対象にし、`list` と `flush` では `--all-vrfs` で全 VRF を対象にできます（`--vrf` と `--all-vrfs` は併用不可）。
`flush` は API 経由で書き込まれたエントリだけを削除します。

| subcommand | flag | 説明 |
|---|---|---|
| `create` | `--trigger-prefix`（必須）、`--src-addr`（必須）、`--segments`、`--mode`（既定 `H_ENCAPS`）、`--args-offset`、`--vrf` | L3 headend エントリを作成する。`--vrf` に指定する VRF は作成済みである必要がある |
| `delete` | `--trigger-prefix`（必須）、`--vrf` | 指定 prefix のエントリを削除する |
| `list` | `--vrf`、`--all-vrfs`（グローバル `--json` 対応） | エントリ一覧を表示する（`TRIGGER PREFIX`, `VRF`, `MODE`, `SRC ADDR`, `SEGMENTS`） |
| `flush` | `--yes`（必須）、`--vrf`、`--all-vrfs` | 指定 VRF（または全 VRF）の API 登録エントリを削除する |

`headend-v4 create` と `headend-v6 create` の `--mode` および `--args-offset` の違いは次のとおりです。

| command | `--mode` の候補 | `--segments` 要否 | `--args-offset` |
|---|---|---|---|
| `headend-v4 create` | `H_ENCAPS`（既定）、`H_ENCAPS_RED`、`H_M_GTP4_D`、`H_M_GTP4_D_TEID`、または `headend_v4` plugin slot `16`..`31` | `H_M_GTP4_D_TEID` と plugin slot 以外は必須 | `H.M.GTP4.D` で必須（`1..7`） |
| `headend-v6 create` | `H_ENCAPS`（既定）、`H_ENCAPS_RED`、`H_INSERT`、`H_INSERT_RED`、`H_M_GTP6_D`、`H_M_GTP6_D_TEID`、または `headend_v6` plugin slot `16`..`31` | `H_M_GTP6_D_TEID` と plugin slot 以外は必須 | `H.M.GTP6.D` で必須（`1..11`） |

```bash
# IPv4 headend をテナント VRF に作成し、全 VRF を一覧表示する
vinbero hv4 create --trigger-prefix 10.10.0.0/24 --src-addr fc00:1::1 \
  --segments fc00:2::dt4 --mode H_ENCAPS_RED --vrf vrf100
vinbero hv4 list --all-vrfs

# IPv6 headend を global VRF に作成する
vinbero hv6 create --trigger-prefix 2001:db8:20::/48 --src-addr fc00:1::1 \
  --segments fc00:2::dt6 --mode H_ENCAPS
vinbero hv6 flush --yes --vrf vrf100
```

### `headend-l2`（alias: `hl2`）

顧客側 interface と VLAN ごとの L2 headend 回線を管理します（`get` subcommand はありません）。

| subcommand | flag | 説明 |
|---|---|---|
| `create` | `--interface`（必須）、`--vlan-id`（必須、uint、`0` は非タグ）、`--src-addr`（必須）、`--segments`、`--bd-id`（既定 `0`）、`--mode`（既定 `H_ENCAPS_L2`）、`--esi`、`--df-id` | L2 headend 回線を作成する。`--bd-id 0`（直接 encap）時は `--segments` 必須。BD 所属時は BD peer のセグメントが使われる |
| `delete` | `--interface`（必須）、`--vlan-id`（必須） | 指定した `{interface, vlan-id}` 回線を削除する |
| `list` | なし（グローバル `--json` 対応） | 全 L2 headend 回線を表示する（`INTERFACE`, `VLAN`, `SRC ADDR`, `SEGMENTS`, `BD_ID`, `MODE`, `ESI`, `DF_ID`） |
| `flush` | `--yes`（必須） | 全 L2 headend 回線を削除する |

`headend-l2 create` の `--mode` は `H_ENCAPS_L2`（既定）または `H_ENCAPS_L2_RED` です。
`--df-id` は RFC 7432 DF election 用のサービス ID（`1..4294967294`、解除は `auto`、維持は省略）を指定します。CLI は送信前に `vinberod` が DF election に対応しているかを確認します。

```bash
# Bridge Domain 100 に属する L2 回線を作成
vinbero hl2 create --interface eth2 --vlan-id 0 --src-addr fc00:1::1 \
  --bd-id 100 --mode H_ENCAPS_L2_RED --esi 01:aa:bb:cc:00:00:01:00:05:00
vinbero hl2 list
```

### `headend-group`（alias: `hgroup`）

headend が ECMP 転送で参照する path group の状態を参照する読み取り専用 command です。ECMP の仕組みは [ecmp.md](ecmp.md) を参照してください。

| subcommand | 引数 | 説明 |
|---|---|---|
| `list` | なし（グローバル `--json` 対応） | 全 ECMP path group を一覧表示する（`GROUP`, `PREFIXES`, `PATHS`, `LIVE`, `OWNER`）。`LIVE` は未監視時 `unprobed`、監視時は `<up>/<total> up` |
| `get` | 位置引数 `<group-id>`（uint32） | 指定 group のサマリとメンバー一覧（`INDEX`, `SEGMENTS`, `WEIGHT`, `POLICY`, `LIVE`）を表示する（グローバル `--json` 対応） |

```bash
vinbero hgroup list
vinbero hgroup get 1
```

## 5. VRF、Locator、VRF BGP バインディング

VRF オブジェクトと各 facet の設計は [vrf.md](vrf.md)、BGP 連携と自動広告の仕組みは [srv6_bgp.md](srv6_bgp.md) を参照してください。

### `vrf`

1 つの VRF オブジェクトに属する kernel device、ingress AC（Attachment Circuit）、L2 bridge domain、EVPN IRB（Anycast Gateway SVI）、およびグローバル ingress policy を管理します。

| subcommand | flag | 説明 |
|---|---|---|
| `create` | `--name`（必須）、`--table-id`（必須、253/254/255 不可）、`--members`（CSV）、`--enable-l3mdev-rule`（bool、既定は AC 保有中有効、`=false` で無効化）、`--no-unreachable-default`（bool） | kernel VRF device を作成（または既存を adopt）し `vrf_id` を割り当てる |
| `delete` | `--name`（必須） | VRF device と識別子を削除する。SID、AC、`vrf-bgp` バインディング、bridge、headend から参照中は拒否される |
| `show` | なし（グローバル `--json` 対応） | グローバル ingress policy と全 VRF の device / bridge / IRB / AC facet を表示する。開いた table や AC 欠落メンバーの警告も併記する |
| `policy` | `--default-deny`（bool、省略時は現在値を維持）、`--deny-action`（既定 `drop`、`drop \| pass`） | グローバル ingress policy を設定する（RPC 名は `VrfSetPolicy`）。両 flag を省略するとエラーになる |
| `ac-add` | `--vrf`（必須、予約名 `global` で `vrf_id 0`）、`--interface`（必須）、`--vlan`（uint、既定 `0`）、`--remove-with-interface`（bool） | ingress AC `{interface, vlan}` を VRF に追加する（VRF 未作成なら生成する） |
| `ac-remove` | `--vrf`（必須）、`--interface`（必須）、`--vlan`（uint、既定 `0`） | ingress AC を VRF から外す |
| `bridge-attach` | `--vrf`（必須）、`--name`（必須）、`--bd-id`（必須、`1..65535`）、`--members`（CSV） | VRF に L2 bridge facet を取り付け、kernel bridge を作成（または adopt）する |
| `bridge-detach` | `--vrf`（必須） | VRF から bridge facet を外して kernel bridge を削除する（SID 参照中は拒否） |
| `bridge-member-add` | `--vrf`（必須）、`--interface`（必須） | VRF の bridge にメンバー interface を追加する（daemon 再起動後も保持） |
| `bridge-member-remove` | `--vrf`（必須）、`--interface`（必須） | VRF の bridge からメンバーを外す（設定ファイル宣言メンバーは拒否） |
| `irb-attach` | `--vrf`（必須）、`--l3-vrf`（省略時 `--vrf`）、`--anycast-mac`（必須）、`--anycast-ipv4`、`--anycast-ipv6`、`--mode`（`symmetric` 既定または `asymmetric`）、`--arp-nd-suppression`（bool） | VRF の bridge facet に EVPN IRB（Anycast Gateway SVI）を取り付ける（グローバル `--json` 対応）。`--arp-nd-suppression` はリモート RT2 MAC+IP から SVI の `NUD_PERMANENT` neighbour を登録する（`asymmetric` では常時有効） |
| `irb-detach` | `--vrf`（必須） | VRF の bridge facet から EVPN IRB を外す |
| `irb-list` | なし（グローバル `--json` 対応） | 取り付け済みの EVPN IRB gateway を一覧表示する |

```bash
# VRF を作成し、ingress AC と bridge、IRB を取り付ける
vinbero vrf create --name vrf100 --table-id 100
vinbero vrf ac-add --vrf vrf100 --interface eth1 --vlan 100
vinbero vrf bridge-attach --vrf vrf100 --name br100 --bd-id 100 --members eth2
vinbero vrf irb-attach --vrf vrf100 --anycast-mac 02:00:00:00:01:00 \
  --anycast-ipv4 10.10.0.1/24 --mode symmetric --arp-nd-suppression

# グローバル default-deny を有効にして確認する
vinbero vrf policy --default-deny=true --deny-action drop
vinbero vrf show
vinbero vrf irb-list
```

### `vrf-bgp`（alias: `vbgp`）

VRF と BGP Route Target ポリシーのバインディングを管理します（`--bgp-enabled` 必須）。
`vpnv4` または `vpnv6` の import RT を変更・削除すると受信済み経路が再評価され、どの VRF も import しなくなった経路はデータプレーンから撤去されます。また、ある family でどのバインディングも RT を宣言しなくなると、その family は既定の自動取り込み（default-allow）に戻ります。

| subcommand | flag | 説明 |
|---|---|---|
| `bind` | 共通バインディング flag（`--vrf` 必須） | VRF の BGP バインディングを登録または全体置換する |
| `update` | 共通バインディング flag（`--vrf` 必須、グローバル `--json` 対応） | 既存バインディングを部分更新する。CLI が既存値を取得し、未指定の flag や未指定の family / direction の RT を保持する |
| `unbind` | `--vrf`（必須） | VRF の BGP バインディングを削除する |
| `list` | なし（グローバル `--json` 対応） | 全バインディングを一覧表示する。反映待ちの family がある場合は `pending <vrf> family <fam>: <reason>` を追記する |
| `rt add` | `--vrf`（必須）、`--family`（必須）、`--rt`（必須）、`--direction`（既定 `both`: `import \| export \| both`、グローバル `--json` 対応） | 指定 family に RT を追加する（既存 RT の direction ビット拡張を含む） |
| `rt remove` | `--vrf`（必須）、`--family`（必須）、`--rt`（必須）、`--direction`（省略時は RT 全体削除、`import \| export` で片側のみ削除、グローバル `--json` 対応） | 指定 family から RT を削除する |
| `rt list` | `--vrf`（必須）、`--family`、`--direction`（`import \| export`、グローバル `--json` 対応） | バインディングの RT 一覧を表示する |
| `rt batch` | `--vrf`（必須）、`--from-file`（必須、YAML/JSON、グローバル `--json` 対応） | ファイルに書いた複数の RT 追加・削除を原子的に適用する（1 件でも失敗するとロールバック） |
| `family add` | `--vrf`（必須）、`--family`（必須）、`--rt`（反復可、`RT[:DIRECTION]` 形式、グローバル `--json` 対応） | バインディングに新しい address family エントリを追加する（空 RT 集合も可） |
| `family remove` | `--vrf`（必須）、`--family`（必須、グローバル `--json` 対応） | バインディングから address family エントリを削除する |

`vrf-bgp bind` と `vrf-bgp update` が共有する flag は次のとおりです。`--rt` とレガシー短縮形の `--import-rts`/`--export-rts` は併用できません。

| flag | 型 | 既定値 | 説明 |
|---|---|---|---|
| `--vrf` | string | 必須 | 対象 VRF 名 |
| `--rt` | string slice | 空 | 反復指定: `FAMILY:RT[:DIRECTION]`（例: `vpnv4:65000:200:both`, `mup_ipv4:100:6000:import`）。direction 省略時は `both` |
| `--import-rts` | string | 空 | `vpnv4` と `vpnv6` の import RT（CSV、レガシー L3VPN 短縮形、`--rt` と排他） |
| `--export-rts` | string | 空 | `vpnv4` と `vpnv6` の export RT（CSV、レガシー L3VPN 短縮形、`--rt` と排他） |
| `--default-locator` | string | 空 | この VRF のローカル SID 割り当てに使う locator 名 |
| `--rd` | string | 空 | 自動広告で使う Route Distinguisher（例: `65100:200`） |
| `--redistribute` | string | 空 | 自動広告する経路種別（CSV: `connected,static`） |
| `--max-prefixes` | uint | `0` | 自動広告する prefix 数の上限（`0` は無制限） |
| `--mup-gtp4-source-prefix` | string | 空 | RFC 9433 6.6 の GTP4 downlink source-embed prefix（IPv6 `/96` 以下、`--rd` 必須、空で無効） |
| `--endpoint-behavior` | string | 空（`0`） | 自動広告で通知する SRv6 endpoint behavior（10 進または `0x` 始まり。`0` は組み込み `End.DT4`/`End.DT6`、`0x8000`..`0xFFFE` は制御プレーン plugin が claim した codepoint） |
| `--evpn-rt5` | bool | `false` | VRF ローカル prefix を EVPN RT5（IP Prefix）で自動広告する |
| `--evpn-rt5-dt46` | bool | `false` | EVPN RT5 の IPv4/IPv6 に単一の `End.DT46` SID を使う |
| `--evpn-rt5-router-mac` | string | 空 | EVPN RT5 広告に付ける Router's MAC extended community |

```bash
# VRF に VPNv4/EVPN の RT と自動広告を設定する
vinbero vbgp bind --vrf vrf100 --rd 65000:100 --default-locator LOC1 \
  --rt vpnv4:65000:100:both --rt evpn:65000:100:both \
  --redistribute connected,static --max-prefixes 1000

# 一部の設定だけを変更（未指定の rd や RT は保持される）
vinbero vbgp update --vrf vrf100 --evpn-rt5 --evpn-rt5-dt46

# 個別の RT と family を操作する
vinbero vbgp rt add --vrf vrf100 --family vpnv6 --rt 65000:100 --direction both
vinbero vbgp rt list --vrf vrf100
vinbero vbgp family add --vrf vrf100 --family mup_ipv4 --rt 100:6000:import
```

`vrf-bgp rt batch --from-file` に渡す YAML / JSON ファイルの書式は次のとおりです。

```yaml
ops:
  - kind: add
    family: vpnv4
    rt: "65000:200"
    direction: import
  - kind: remove
    family: vpnv4
    rt: "65000:100"
    direction: export
```

### `locator`（alias: `loc`）

SRv6 SID 割り当て元の locator を管理します。

| subcommand | flag | 説明 |
|---|---|---|
| `create` | `--name`（必須）、`--prefix`（必須）、`--block-len`（必須）、`--node-len`（必須）、`--function-len`（必須）、`--argument-len`（既定 `0`）、`--behavior`（既定 `classic`: `classic \| usid \| replace_csid`）、`--function-auto-start`、`--function-auto-end` | locator を登録する |
| `delete` | `--name`（必須）、`--force`（bool、SID 参照中でも強制削除） | locator を削除する |
| `get` | `--name`（必須、グローバル `--json` 対応） | 1 件の locator 情報を表示する |
| `list` | なし（グローバル `--json` 対応） | 登録済み locator 一覧を表示する（`NAME`, `PREFIX`, `BEHAVIOR`, `BLOCK`, `NODE`, `FUNC`, `ARG`, `AUTO_RANGE`） |

`--function-auto-start` と `--function-auto-end` を両方省略すると、daemon は behavior ごとの既定範囲を使います（16 ビット `usid` は `0xE000..0xFDFF`、32 ビット `usid` は `0xE0000000..0xFDFFFFFF`、それ以外は `0x10..0xFFFE`）。片方だけを指定すると CLI がもう片方に `0x10` または `0xFFFE` を補うため、`usid` locator の自動採番範囲を変更するときは必ず両方を同時に指定します。

```bash
vinbero loc create --name LOC1 --prefix fd00:1:1::/48 \
  --block-len 32 --node-len 16 --function-len 16 --argument-len 64 --behavior classic
vinbero loc create --name LOC1-USID --prefix fc00:0:1::/48 \
  --block-len 32 --node-len 16 --function-len 16 --argument-len 0 --behavior usid
vinbero loc list
vinbero loc get --name LOC1
```

## 6. L2VPN とマルチホーミング

Bridge Domain の設計は [bridge_domain.md](bridge_domain.md)、BUM 複製方式は [bum_mode.md](bum_mode.md) を参照してください。

### `bd-peer`（alias: `peer`）

静的 L2VPN（`End.DT2`）における Bridge Domain のリモート PE を管理します。
ここで登録する peer は Bridge Domain ごとの 32 個の flood slot を 1 つ消費します（EVPN RT3 と plugin の flood peer と共有）。
同じ `--src-addr`、`--segments`、`--mode`、`--esi` で再度 `create` すると、同じ slot を維持したまま `--remote-src-addr` だけを更新します。

| subcommand | flag | 説明 |
|---|---|---|
| `create` | `--bd-id`（必須）、`--src-addr`（必須）、`--remote-src-addr`（既定 `--src-addr`）、`--segments`（必須、CSV）、`--mode`（既定 `H_ENCAPS_L2`: `H_ENCAPS_L2`, `H_ENCAPS_L2_RED`, または `headend_l2` plugin slot `16`..`31`）、`--esi` | リモート PE を登録する。`--remote-src-addr` は対向 PE が送ってくるフレームの外側送信元 IPv6 で、動的 MAC 学習の逆引きに使う |
| `delete` | `--bd-id`（必須） | 指定 BD のオペレータ登録 peer を削除する（BGP と plugin の flood peer は残る） |
| `list` | `--bd-id`（uint、既定 `0` = 全 BD、グローバル `--json` 対応） | BD peer 一覧を表示する（`BD_ID`, `SRC ADDR`, `REMOTE SRC`, `SEGMENTS`, `MODE`, `ESI`） |
| `flush` | `--yes`（必須）、`--bd-id`（省略時全 BD、`0` の明示は拒否） | BD peer を一括削除する |

```bash
vinbero peer create --bd-id 100 --src-addr fc00:1::1 \
  --remote-src-addr fc00:2::1 --segments fc00:2::dt2 --mode H_ENCAPS_L2_RED
vinbero peer list --bd-id 100
```

### `es`（alias: `ethernet-segment`）

RFC 7432 Ethernet Segment（ESI マスタ table）と Designated Forwarder（DF）を管理します。
`--esi` は先頭オクテットに型を持つ 10 オクテットのコロン区切り hex 文字列で指定します（例: `01:aa:bb:cc:00:00:01:00:05:00`）。

| subcommand | flag | 説明 |
|---|---|---|
| `create` | `--esi`（必須）、`--local-attached`（bool）、`--local-pe`（`--local-attached` 時に必須）、`--df-election`（`legacy` 既定または `rfc7432`、省略時は既存維持）、`--df-link-tracking`（`auto`、`on`、`off`）、`--auto-esi-routes`（bool）、`--df-pe`（`legacy` の初期 DF）、`--mode`（既定 `ALL_ACTIVE`: `SINGLE_HOMING`, `ALL_ACTIVE`, `SINGLE_ACTIVE`）、`--rd`（RT4 自動広告用 RD） | Ethernet Segment を登録する。なお `SINGLE_ACTIVE` は記録されるが転送動作は `ALL_ACTIVE` と同じ（非 DF は BUM のみ抑止） |
| `delete` | `--esi`（必須） | Ethernet Segment を削除する。先に該当 ESI を参照する L2 回線を削除する必要がある |
| `list` | なし（グローバル `--json` 対応） | 全 Ethernet Segment と DF 状態を表示する（`rfc7432` では `N`, `RANK`, `ORIGINS`, `BD`, `V`, `SOURCE`, `ROLE`, `FALLBACK_ESI`, `DF_STATUS` も表示） |
| `df-set` | `--esi`（必須）、`--pe`（必須、IPv6） | 次の RT4 による選出まで `legacy` の DF を指定する |
| `df-clear` | `--esi`（必須） | DF 指定を解除し、接続している全 PE で BUM 転送を許可する |

新規作成時の `--df-link-tracking` の既定値は `auto` です。
更新時に省略すると現在の設定を維持します。
`auto` では把握している bridge 回線の状態に応じて RT4 を広告します。
最後の回線を削除した後も稼働中の bridge 回線を必須にするには `on`、回線の状態を無視するには `off` を指定します。
`--auto-esi-routes` は Ethernet A-D の自動広告と RT2 への学習元の ESI の付加を有効にする指定で、`off` とは併用できません。
どちらの設定も CLI が daemon の対応を確認してから送ります。

`vinbero es list` と `vinbero --json es list` で、設定、追跡の有無と理由、bridge 回線の稼働数と総数、RT4 の広告状態、再試行中の操作とエラーを確認できます。
手動指定した DF が交代すると、`DF_PE` に選出した PE、`DF_STATUS` に `replaced <手動指定したアドレス>` が表示されます。
JSON では `replaced_df_pe_src_addr` に手動指定したアドレスが入ります。
同じ PE が再び選ばれても、手動指定の効力は戻りません。
DF の再指定や解除、segment の再作成まで交代の表示が残ります。daemon の再起動時には選出結果をもとに表示を更新します。
回線の停止や復旧にかかわらず手動指定を維持するには、全 PE で `--df-link-tracking off` を指定するか、全 PE で `--rd` を省略して RT4 を使わずに運用します。どちらの場合も回線の停止に応じた DF の自動交代は行いません。
制限は [DF の交代](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon) を参照してください。

```bash
vinbero es create --esi 01:aa:bb:cc:00:00:01:00:05:00 \
  --local-attached --local-pe fc00:1::1 --df-election legacy --df-link-tracking on --rd 65000:1
vinbero es list
vinbero es df-set --esi 01:aa:bb:cc:00:00:01:00:05:00 --pe fc00:1::1
vinbero es df-clear --esi 01:aa:bb:cc:00:00:01:00:05:00
```

### `fdb`

Bridge Domain の FDB（MAC アドレス table）を管理します。

| subcommand | flag | 説明 |
|---|---|---|
| `create` | `--bd-id`（必須）、`--mac`（必須）、`--oif`（必須、出力 ifindex） | 静的 FDB エントリを作成する |
| `delete` | `--bd-id`（必須）、`--mac`（必須） | FDB エントリを削除する |
| `list` | なし（グローバル `--json` 対応） | 全 FDB エントリを表示する（`BD_ID`, `MAC`, `OIF`, `TYPE`, `AGE`）。`TYPE` は `remote` / `static` / `dynamic` |
| `flush` | `--yes`（必須）、`--bd-id`（省略時全 BD、`0` の明示は拒否）、`--keep-static`（bool、静的エントリを保護） | FDB エントリを一括削除する |

```bash
vinbero fdb create --bd-id 100 --mac aa:bb:cc:dd:ee:ff --oif 5
vinbero fdb list
vinbero fdb flush --yes --bd-id 100 --keep-static
```

### `vlan-table`（alias: `vt`）

`End.DX2V` で使用する VLAN クロスコネクト table を管理します。

| subcommand | flag | 説明 |
|---|---|---|
| `create` | `--table-id`（必須）、`--vlan-id`（必須、`0..4095`）、`--interface`（必須） | VLAN クロスコネクトエントリを作成する |
| `delete` | `--table-id`（必須）、`--vlan-id`（必須） | VLAN クロスコネクトエントリを削除する |
| `list` | `--table-id`（uint、既定 `0` = 全 table、グローバル `--json` 対応） | エントリ一覧を表示する（`TABLE_ID`, `VLAN_ID`, `INTERFACE`） |
| `flush` | `--yes`（必須）、`--table-id`（省略時全 table、`0` の明示は拒否） | エントリを一括削除する |

```bash
vinbero vt create --table-id 1 --vlan-id 100 --interface eth2
vinbero vt list --table-id 1
```

## 7. BGP 運用と経路広告

`vinbero bgp` 配下のすべての subcommand は `vinberod --bgp-enabled` を必要とします。
運用フローや設計の背景は [bgp_operations.md](bgp_operations.md) と [srv6_bgp.md](srv6_bgp.md) を参照してください。

### `bgp peer`

実行時の BGP peer の追加・変更・削除・リセット・有効化・無効化・参照を行います。

| subcommand | flag | 説明 |
|---|---|---|
| `list` | なし（グローバル `--json` 対応） | 全 peer の状態を表示する（`NEIGHBOR`, `INTERFACE`, `GROUP`, `ASN`, `STATE`, `AUTH`, `BFD`, `FAMILIES`, `OWNER`, `DESCRIPTION`、および `pending` 理由） |
| `get` | `--neighbor`（alias `--interface`、必須、グローバル `--json` 対応） | 1 件の peer 状態を表示する |
| `add` | peer 設定 flag 群（`--neighbor` と `--interface` のどちらか一方のみ必須、グローバル `--json` 対応） | 動的（runtime）BGP peer を追加する |
| `update` | peer 設定 flag 群 + `--do-soft-reset-in`（グローバル `--json` 対応） | runtime peer の指定した設定だけを更新する（`update_mask` による部分更新）。最低 1 つの変更 flag が必須 |
| `delete` | `--neighbor`（alias `--interface`、必須） | runtime BGP peer を削除する |
| `reset` | `--neighbor`（alias `--interface`、必須）、`--direction`（既定 `hard`: `hard \| soft-in \| soft-out \| soft-both`）、`--communication`（任意、RFC 8203） | BGP session をハードまたはソフトリセットする |
| `enable` | `--neighbor`（alias `--interface`、必須） | BGP peer を管理上有効にする |
| `disable` | `--neighbor`（alias `--interface`、必須）、`--communication`（任意、RFC 8203） | BGP peer を管理上無効にする |

`bgp peer add` と `bgp peer update` の共通設定 flag は次のとおりです（`update` では未指定の flag は変更されません）。

| flag | 型 | `add` の既定値 | 説明 |
|---|---|---|---|
| `--neighbor` | string | 空 | neighbor IP アドレス（`--interface` と排他） |
| `--interface` | string | 空 | unnumbered BGP 用 interface 名（`--neighbor` と排他） |
| `--peer-group` | string | 空 | 設定を継承する peer group 名 |
| `--peer-asn` | uint | `0` | peer ASN（`--peer-group` または `--interface` 使用時は省略可） |
| `--description` | string | 空 | 説明文 |
| `--local-address` | string | 空 | ローカル送信元 IP アドレス |
| `--remote-port` | uint | `0` | 対向 TCP ポート（`0` は `179`） |
| `--hold-time` | uint | `90` | Hold timer（秒）。`--keepalive` 省略時は `hold / 3` が自動計算される |
| `--keepalive` | uint | `30` | Keepalive 間隔（秒） |
| `--connect-retry` | uint | `5` | ConnectRetry timer（秒） |
| `--families` | string | 空 | CSV の address family（`vpnv4`, `vpnv6`, `evpn`, `ipv4_unicast`, `ipv6_unicast`, `sr_policy_ipv6`, `mup_ipv4`, `mup_ipv6`, `ls`）。`update` で `""` を渡すと既定または group 値へ戻す |
| `--passive` | bool | `false` | 着信 TCP 接続のみを受け付ける（group 設定を切るには `update` で `--passive=false`） |
| `--add-paths-receive` | bool | `false` | ADD-PATH 受信をネゴシエートする |
| `--ebgp-multihop` | uint | `0` | eBGP multihop TTL（`0` で無効） |
| `--admin-down` | bool | `false` | 管理上ダウン状態で保持する |
| `--auth-mode` | string | `none` | トランスポート認証方式（`none \| md5 \| tcp_ao`）。`update` では `auth` ブロック全体を置換するため関連 flag も併記する |
| `--md5-password-ref` | string | 空 | TCP-MD5 パスワード参照（`file:/abs/path` または `env:VAR_NAME`） |
| `--tcp-ao-keychain` | string | 空 | TCP-AO keychain 名 |
| `--tcp-ao-send-id` | uint | `0` | TCP-AO の優先送信 key ID（`0..255`） |
| `--bfd` | bool | `false` | 組み込み BFD を有効にする（`update` の `--bfd=false` は peer 固有の BFD 設定を削除） |
| `--bfd-min-tx-ms` | uint | `0` | BFD 最小送信間隔（ms） |
| `--bfd-min-rx-ms` | uint | `0` | BFD 最小受信間隔（ms） |
| `--bfd-multiplier` | uint | `0` | BFD 検出倍率 |
| `--bfd-multihop` | bool | `false` | multihop BFD（RFC 5883）を有効にする |

```bash
# peer の追加、部分更新、ソフトリセット、一覧確認
vinbero bgp peer add --neighbor 2001:db8::2 --peer-asn 65002 \
  --local-address 2001:db8::1 --families vpnv4,evpn --bfd --bfd-min-tx-ms 100
vinbero bgp peer update --neighbor 2001:db8::2 --hold-time 30 --do-soft-reset-in
vinbero bgp peer reset --neighbor 2001:db8::2 --direction soft-in
vinbero bgp peer list
```

### `bgp peer-group` と `bgp dynamic-neighbor`

`peer-group` と `dynamic-neighbor` はどちらも `vinbero bgp` の直下の subcommand です。
`bgp peer-group put` は部分更新ではなく全体置換であるため、未指定の項目は既定値にリセットされます。

| command | flag | 説明 |
|---|---|---|
| `bgp peer-group put` | `--name`（必須）、`--peer-asn`（`0` は任意 ASN 許可）、`--description`、`--local-address`、`--hold-time`（既定 `90`）、`--keepalive`（既定 `30`）、`--connect-retry`（既定 `5`）、`--families`、`--ebgp-multihop`、`--add-paths-receive`、`--passive`、`--auth-mode`（既定 `none`）、`--md5-password-ref`、`--tcp-ao-keychain`、`--tcp-ao-send-id`、`--bfd`、`--bfd-min-tx-ms`、`--bfd-min-rx-ms`、`--bfd-multiplier`、`--bfd-multihop`、`--import-policies`（CSV）、`--export-policies`（CSV）、`--default-import-action`（`accept \| reject`）、`--default-export-action`（`accept \| reject`）、グローバル `--json` 対応 | peer group を作成または全体置換する |
| `bgp peer-group delete` | `--name`（必須） | 未使用の runtime peer group を削除する |
| `bgp peer-group list` | なし（グローバル `--json` 対応） | peer group 一覧を表示する（`NAME`, `ASN`, `FAMILIES`, `IMPORT_POLICIES`, `DEFAULT_IMPORT`, `AUTH`, `OWNER`） |
| `bgp dynamic-neighbor add` | `--prefix`（必須、許可クライアント CIDR）、`--peer-group`（必須）、`--max-dynamic-peers`（uint、既定 `64`、上限 `4096`）、`--allow-open-import`（bool）、グローバル `--json` 対応 | peer group に紐づく dynamic neighbor CIDR 範囲を追加する |
| `bgp dynamic-neighbor delete` | `--prefix`（必須）、`--peer-group`（任意） | runtime dynamic neighbor CIDR 範囲を削除する |
| `bgp dynamic-neighbor list` | なし（グローバル `--json` 対応） | dynamic neighbor CIDR 一覧を表示する（`PREFIX`, `PEER_GROUP`, `MAX_PEERS`, `ALLOW_OPEN_IMPORT`, `OWNER`） |

```bash
vinbero bgp peer-group put --name rr-clients --families vpnv4,evpn \
  --default-import-action reject --import-policies allow-customers --passive
vinbero bgp dynamic-neighbor add --prefix 2001:db8:100::/48 \
  --peer-group rr-clients --max-dynamic-peers 128
vinbero bgp peer-group list
vinbero bgp dynamic-neighbor list
```

### `bgp tcp-ao` と `bgp bfd`

`tcp-ao` と `bfd` もどちらも `vinbero bgp` の直下の subcommand です。
`bgp tcp-ao put` は既存 keychain に対する無停止（hitless）鍵ローテーションに対応します。
`bgp bfd` は `status` を省略しても同じ BFD 状態表示を実行します。

| command | flag | 説明 |
|---|---|---|
| `bgp tcp-ao put` | `--name`（必須）、`--key`（必須、反復可、`send_id:recv_id:algorithm:master_key_ref[:true\|false]`、グローバル `--json` 対応） | TCP-AO keychain を作成または更新する。`algorithm` は `hmac-sha-1-96`, `aes-128-cmac-96`, `hmac-sha-256-96`, `hmac-sha-256-128`。末尾の `:true` は TCP options を MAC 計算から除外する |
| `bgp tcp-ao delete` | `--name`（必須） | 未使用の runtime TCP-AO keychain を削除する |
| `bgp tcp-ao list` | なし（グローバル `--json` 対応） | keychain のメタデータと AuthRef URI を一覧表示する（秘密鍵本体は出力しない） |
| `bgp bfd [status]` | なし（グローバル `--json` 対応） | 組み込み BFD の peer session 状態を表示する（`NEIGHBOR`, `STATE`, `REMOTE_STATE`, `LOCAL_DIAG`, `TRANSITIONS`, `LOCAL_DISC`, `REMOTE_DISC`） |

```bash
vinbero bgp tcp-ao put --name core-ao \
  --key 1:1:hmac-sha-256-128:file:/etc/vinbero/keys/ao-k1.key \
  --key 2:2:hmac-sha-256-128:file:/etc/vinbero/keys/ao-k2.key
vinbero bgp tcp-ao list
vinbero bgp bfd status
```

### `bgp policy`

宣言的な BGP route policy の 3 階層（`defined-set`、policy 本体、`assign`）を管理します。

| subcommand | flag | 説明 |
|---|---|---|
| `defined-set put` | `--type`（必須: `prefix \| neighbor \| as_path \| community \| ext_community \| large_community`）、`--name`（必須）、`--entry`（反復可、非 prefix set 用。カンマ分割せずそのまま渡すため `_6500[0-9]{1,2}_` のような正規表現を保てる）、`--prefix`（反復可、prefix set 用: `CIDR` または `CIDR:min..max`）、グローバル `--json` 対応 | defined set を作成または置換する |
| `defined-set delete` | `--type`（必須）、`--name`（必須） | runtime defined set を削除する |
| `defined-set list` | `--type`（任意フィルタ、グローバル `--json` 対応） | defined set 一覧を表示する（`TYPE`, `NAME`, `OWNER`, `ENTRIES`） |
| `put` | `--from-file`（YAML/JSON の複数 statement 定義、`KnownFields` で厳密検証）または単一 statement flag 群（`--name` 必須、グローバル `--json` 対応） | route policy を作成または置換する |
| `delete` | `--name`（必須） | runtime route policy を削除する |
| `list` | なし（グローバル `--json` 対応） | route policy 一覧を表示する（`NAME`, `OWNER`, `STATEMENTS`） |
| `assign set` | `--target`（必須: `"global"` または neighbor IP）、`--direction`（必須: `import \| export`）、`--policy`（反復可、評価順）、`--default-action`（必須: `accept \| reject`）、`--soft-reset`（bool）、グローバル `--json` 対応 | global または neighbor 単位の policy 割り当てを設定する |
| `assign delete` | `--target`（必須）、`--direction`（必須）、`--soft-reset`（bool） | runtime policy 割り当てを削除する |
| `assign list` | なし（グローバル `--json` 対応） | policy 割り当て一覧を表示する（`TARGET`, `DIRECTION`, `DEFAULT`, `OWNER`, `POLICIES`） |

`bgp policy put` を単一 statement モードで使う場合の flag は次のとおりです。

| カテゴリ | flag と値 |
|---|---|
| 識別子 | `--name`（`--from-file` 未使用時は必須、`--from-file` 併用時は名前上書き）、`--statement`（既定 `"10"`） |
| 一致条件 | `--prefix-set` / `--prefix-option`（`any \| invert`、既定 `any`）、`--neighbor-set` / `--neighbor-option`（`any \| invert`）、`--as-path-set` / `--as-path-option`（`any \| all \| invert`）、`--community-set` / `--community-option`（`any \| all \| invert`）、`--ext-community-set` / `--ext-community-option`、`--large-community-set` / `--large-community-option`、`--as-path-length`（`eq:<n> \| ge:<n> \| le:<n>`）、`--families`（CSV） |
| アクション | `--disposition`（`accept \| reject`、省略で次 statement へ継続）、`--local-pref`（uint `>= 1`）、`--med-op`（`set \| add`）+ `--med`（int64）、`--as-prepend-asn`（`0` で最左 ASN）+ `--as-prepend-repeat`（`1..32`）、`--community-op`（`add \| remove \| replace`）+ `--community-values`（CSV）、`--ext-community-op` + `--ext-community-values`、`--large-community-op` + `--large-community-values`、`--next-hop`（`"self"` または IP） |

```bash
vinbero bgp policy defined-set put --type prefix --name cust-pfx \
  --prefix 10.10.0.0/16:16..24
vinbero bgp policy defined-set put --type as_path --name cust-as \
  --entry "_6500[0-9]{1,2}_"
vinbero bgp policy put --name allow-customers --statement 10 \
  --prefix-set cust-pfx --as-path-set cust-as --local-pref 200 --disposition accept
vinbero bgp policy assign set --target 2001:db8::2 --direction import \
  --policy allow-customers --default-action reject --soft-reset
vinbero bgp policy assign list
```

### `bgp` の経路広告と撤回

オペレータが手動で経路を広告・撤回するための subcommand 群です（VPN と EVPN は `ProducerOperator` 名義で広告され、自動広告 exporter と分離されます）。

| subcommand | 必須 flag | 主な任意 flag | 説明 |
|---|---|---|---|
| `advertise-vpn` | `--prefix`, `--rd`, `--sid`, `--next-hop` | `--family`（既定 `vpnv4`: `vpnv4 \| vpnv6`）、`--rts`（CSV）、`--color` | SRv6 service SID 付き VPNv4/VPNv6 経路を広告する |
| `advertise-unicast` | `--prefix`, `--next-hop` | なし | IPv6 unicast 経路を広告する |
| `withdraw` | `--family`（`vpnv4 \| vpnv6 \| ipv6_unicast`）、`--prefix` | `--rd`（VPN family のみ） | `advertise-vpn` / `advertise-unicast` で広告した経路を撤回する |
| `advertise-sr-policy` | `--color`, `--endpoint`, `--segments`, `--next-hop` | `--segment-meta`（`behavior:block/node/func/arg` CSV）、`--preference`、`--distinguisher`、`--route-target`（反復可、headend の IPv4 BGP ID。未指定時は `NO_ADVERTISE` 付き） | ローカル SR Policy（SAFI 73）を広告する |
| `withdraw-sr-policy` | `--color`, `--endpoint` | `--distinguisher` | SR Policy 広告を撤回する |
| `advertise-evpn-mac` | `--rd`, `--route-targets`, `--mac`, `--sid`, `--next-hop` | `--ethernet-tag`, `--esi`, `--ip-addr`, `--l3-sid`（`--ip-addr` 必須）、`--l3-rt`, `--router-mac`, `--l3-endpoint-behavior` | EVPN RT2（MAC/IP、`End.DT2U` と任意の IRB L3 SID）を広告する |
| `withdraw-evpn-mac` | `--rd`, `--mac` | `--ethernet-tag`, `--ip-addr` | EVPN RT2 を撤回する |
| `advertise-evpn-imet` | `--rd`, `--route-targets`, `--sid`, `--next-hop` | `--ethernet-tag` | EVPN RT3（IMET、`End.DT2M`）を広告する |
| `withdraw-evpn-imet` | `--rd` | `--ethernet-tag` | EVPN RT3 を撤回する |
| `advertise-evpn-es` | `--rd`, `--esi`, `--es-import-rt`, `--next-hop` | なし | EVPN RT4（Ethernet Segment、`--es-import-rt` は MAC 形式）を広告する |
| `withdraw-evpn-es` | `--rd`, `--esi` | なし | EVPN RT4 を撤回する |
| `advertise-evpn-ad` | `--rd`, `--route-targets`, `--esi`, `--next-hop` | `--per-es`（Ethernet Tag = `0xFFFFFFFF` MAX-ET）、`--ethernet-tag`、`--sid`（per-EVI 形式で必須）、`--single-active`（per-ES 形式） | EVPN RT1（Ethernet A-D）を広告する |
| `withdraw-evpn-ad` | `--rd`, `--esi` | `--per-es`, `--ethernet-tag` | EVPN RT1 を撤回する |
| `advertise-evpn-prefix` | `--rd`, `--route-targets`, `--prefix`, `--next-hop` | `--ethernet-tag`, `--gw-ip`, `--sid`, `--color`, `--router-mac`, `--endpoint-behavior`, `--esi` | EVPN RT5（IP Prefix、RFC 9136 / RFC 9252 §6.5）を広告する |
| `withdraw-evpn-prefix` | `--rd`, `--prefix` | `--ethernet-tag` | EVPN RT5 を撤回する |
| `advertise-mup` | `--route-type`（`isd \| dsd \| t1st \| t2st`）、`--rd`, `--next-hop` | `--route-targets`, `--prefix`, `--address`, `--teid`, `--teid-len`（既定 `32`）、`--qfi`, `--rqi`, `--endpoint`, `--source`, `--segment-id2`, `--segment-id4`, `--sid` | BGP MUP（SAFI 85）経路を広告する |
| `withdraw-mup` | `--route-type`, `--rd` | `--prefix`, `--address`, `--teid`, `--teid-len`（既定 `32`）、`--endpoint` | BGP MUP 経路を撤回する |

```bash
# VPNv4 経路の広告と撤回
vinbero bgp advertise-vpn --family vpnv4 --prefix 10.10.0.0/24 \
  --rd 65000:100 --rts 65000:100 --sid fc00:1::dt4 --next-hop 2001:db8::1 --color 100
vinbero bgp withdraw --family vpnv4 --prefix 10.10.0.0/24 --rd 65000:100

# EVPN RT3（IMET）と RT5（IP Prefix）の広告
vinbero bgp advertise-evpn-imet --rd 65000:100 --route-targets 65000:100 \
  --sid fc00:1::dt2m --next-hop 2001:db8::1
vinbero bgp advertise-evpn-prefix --rd 65000:100 --route-targets 65000:100 \
  --prefix 10.20.0.0/24 --sid fc00:1::dt4 --next-hop 2001:db8::1
```

## 8. SR Policy と MUP

どちらも `vinberod --bgp-enabled` を必要とします。

### `sr-policy`（alias: `srp`）

color ベースの steering に使うローカル SR Policy を管理し、データプレーンへのインストールと任意の BGP（SAFI 73）広告を行います。

| subcommand | flag | 説明 |
|---|---|---|
| `create` | `--color`（必須）、`--endpoint`（必須、IPv6）、`--segments`（CSV）または `--list`（反復可、`weight@SID[+SID...]`、どちらか必須）、`--segment-meta`、`--preference`（既定 `0` = RFC 既定 `100`）、`--advertise`（bool、`bgp.global.next_hop` で SAFI 73 広告）、`--route-target`（反復可、headend IPv4 BGP ID。省略時は `NO_ADVERTISE`） | ローカル SR Policy を定義してデータプレーンへ反映する |
| `update` | `create` と同一 | ローカル SR Policy を全体置換する。`--advertise` を省略すると以前の BGP 広告は撤回されるため、広告を維持する場合は再度 `--advertise` を渡す |
| `delete` | `--color`（必須）、`--endpoint`（必須） | ローカル SR Policy を削除する（BGP 学習済みの policy は読み取り専用） |
| `list` | なし（グローバル `--json` 対応） | ローカルおよび BGP 学習済み SR Policy 一覧を表示する（`COLOR`, `ENDPOINT`, `POLICY_ID`, `ORIGIN`, `PREF`, `ACTIVE`, `SEGMENTS`, `WEIGHT`, `INSTALLED`, `INVALID_LISTS`） |

```bash
# 重み付き複数経路のローカル SR Policy を作成し、route reflector 越しに広告する
vinbero srp create --color 100 --endpoint 2001:db8::2 \
  --list 2@fc00:10::1+fc00:20::1 --list 1@fc00:11::1 \
  --preference 200 --advertise --route-target 192.0.2.1
vinbero srp list
```

### `mup`

ローカル BGP MUP（SAFI 85）経路のライフサイクルを管理し、BGP への自動広告・更新・撤回を行います。
`bgp advertise-mup` と異なり、`mup create` / `mup update` では `--next-hop` が任意（省略時はサーバ側の `bgp.global.next_hop` を使用）で、登録内容は `mup list` で一覧できます。

| subcommand | flag | 説明 |
|---|---|---|
| `create` | `--route-type`（必須: `isd \| dsd \| t1st \| t2st`）、`--rd`（必須）、`--route-targets`、`--prefix`、`--address`、`--teid`、`--teid-len`（既定 `32`）、`--qfi`、`--rqi`（保持のみで T1ST NLRI には非載置）、`--endpoint`、`--source`、`--segment-id2`、`--segment-id4`、`--sid`、`--next-hop`（任意、既定 `bgp.global.next_hop`） | ローカル MUP 経路を作成して BGP へ広告する |
| `update` | `create` と同一 | ローカル MUP 経路を置換して再広告する |
| `delete` | `--route-type`（必須）、`--rd`（必須）、`--prefix`（`isd`/`t1st`）、`--address`（`dsd`）、`--teid`（`t2st` 用、`t1st` は `rd + prefix` がキーのため無視）、`--teid-len`（既定 `32`）、`--endpoint`（`t2st`） | ローカル MUP 経路を削除して BGP から撤回する |
| `list` | なし（グローバル `--json` 対応） | このノードが広告している MUP 経路を一覧表示する（`TYPE`, `RD`, `PREFIX/ADDR/ENDPOINT`, `TEID`, `NEXT_HOP`, `SID`, `TEID_LEN`, `RQI`, `ROUTE_TARGETS`, `ROUTE_TARGETS_DERIVED`）。SID がない場合や route target が空の場合は、該当する列に `-` を表示する |

```bash
vinbero mup create --route-type t1st --rd 65000:100 --route-targets 65000:100 \
  --prefix 10.60.0.1/32 --teid 1001 --qfi 9 --endpoint 198.51.100.10 \
  --sid fc00:1::mup
vinbero mup list
vinbero mup delete --route-type t1st --rd 65000:100 --prefix 10.60.0.1/32
```

## 9. デバイス、監視、統計

実行時 attach の制約は [device_attach.md](device_attach.md)、メトリクス設計は [observability.md](observability.md)、カウンタによる障害切り分けは [troubleshooting.md](troubleshooting.md) を参照してください。

### `device`

daemon を再起動せずにネットワーク interface へ XDP / TC プログラムを attach / detach します。

| subcommand | flag | 説明 |
|---|---|---|
| `attach` | `--name`（必須）、`--mode`（`driver \| generic \| offload`、既定は `internal.bpf.device_mode`、グローバル `--json` 対応） | interface に XDP と TC プログラムを attach する（daemon 再起動後も保持） |
| `detach` | `--name`（必須） | `device attach` で取り付けた interface からプログラムを detach する |
| `list` | `--json-array` で配列のみ、グローバル `--json` で `devices` 配列を持つ object | attach 済み interface 一覧を表示する（`NAME`, `IFINDEX`, `MODE`, `SOURCE` は `config` または `api`、`RX_VLAN_OFFLOAD` は `off`, `turned-off`, `on`, `software`, `unknown`） |

```bash
vinbero device attach --name eth3 --mode generic
vinbero device list
vinbero device detach --name eth3
```

### `prober`

ECMP path group の SRv6 死活監視 prober の状態を参照します。
動作には `vinberod --bgp-enabled` と設定ファイルの `prober.enable: true` が必要です。

| subcommand | flag | 説明 |
|---|---|---|
| `status` | なし（グローバル `--json` 対応） | 全 ECMP group の path ごとの死活状態を表示する（`GROUP`, `PATH`, `DST`, `STATE`, `MISS`, `FLAPS`, `RTT`, `LAST REPLY`）。無効時は `prober is disabled (config prober.enable)` と表示 |

```bash
vinbero prober status
vinbero --json prober status
```

### `stats`

XDP のグローバル統計カウンタと tail call slot 別カウンタを参照・リセットします。
0 以外の値を記録するには、設定ファイルで `settings.enable_stats: true` を有効にして `vinberod` を起動する必要があります。

| subcommand | flag | 説明 |
|---|---|---|
| `show` | なし（グローバル `--json` 対応） | アクション・原因別のパケット数とバイト数を表示する（`COUNTER`, `PACKETS`, `BYTES`） |
| `reset` | なし | グローバル統計カウンタをすべて 0 にリセットする |
| `slot show` | `--type`（`endpoint \| headend_v4 \| headend_v6 \| headend_l2 \| service_return`、既定は全種類）、`--all`（0 パケットの slot も表示）、`--top`（int、パケット数上位 N 件）、`--plugin-only`（plugin slot 範囲のみ: `endpoint >= 32`, `headend_* >= 16`）、グローバル `--json` 対応 | tail call slot 別の呼び出し統計を表示する（`MAP`, `SLOT`, `NAME`, `PACKETS`, `BYTES`） |
| `slot reset` | `--type`（`slot show` と同じ、既定は全種類） | slot 統計カウンタを 0 にリセットする |

```bash
vinbero stats show
vinbero stats slot show --type endpoint --plugin-only --top 10
vinbero stats reset
vinbero stats slot reset --type endpoint
```

## 10. `plugin` 管理

XDP plugin の開発と規約は [plugin-sdk.md](plugin-sdk.md)、制御プレーン plugin の設計と実行モデルは [cplane-plugin.md](cplane-plugin.md) を参照してください。

### XDP plugin（`validate` / `register` / `unregister` / `list`）

登録可能な map type は `endpoint`（slot `32..63`）、`headend_v4`、`headend_v6`、`headend_l2`（いずれも slot `16..31`）の 4 種類です。
読み込む BPF ELF ファイルの上限サイズは 4 MiB です。

| subcommand | flag | 説明 |
|---|---|---|
| `validate` | `--prog`（必須、ELF パス）、`--program`（必須、BPF 関数名）、`--type`（任意: 対象 slot 種別） | daemon に接続せずローカルで ELF の plugin 契約（読み取り専用 map 書き込み検査を含む）を検証する。終了コードは `0` = 正常、`1` = 契約違反、`2` = ファイル/ELF 解析エラーまたは未知の `--type` |
| `register` | `--type`（必須）、`--index`（必須、uint）、`--prog`（必須）、`--program`（必須） | XDP plugin を指定 tail call slot に登録する |
| `unregister` | `--type`（必須）、`--index`（必須） | 指定 slot の XDP plugin を解除する |
| `list` | `--type`（任意フィルタ）、`-v` / `--verbose`（`shared_ro`, `shared_rw`, `owned` map の紐付けを表示）、グローバル `--json` 対応 | 登録済み XDP plugin を一覧表示する（`MAP_TYPE`, `SLOT`, `PROGRAM`, `AUX_TYPE`, `REGISTERED`） |

```bash
vinbero plugin validate --type endpoint --prog plugin.o --program plugin_counter
vinbero plugin register --type endpoint --index 32 --prog plugin.o --program plugin_counter
vinbero plugin list --type endpoint --verbose
vinbero plugin unregister --type endpoint --index 32
```

### `plugin aux`

SID 作成と分離して `plugin_aux` index を確保・更新・参照・解放する subcommand 群です。
`--map-type` と `--slot` からサーバ側で所有者タグを導出し、他 slot からの誤操作を防ぎます。ペイロードの上限は 256 バイトです。

| subcommand | flag | 説明 |
|---|---|---|
| `alloc` | `--map-type`（必須）、`--slot`（必須）、および `--json` / `--json-file` / `--raw`（hex）からちょうど 1 つ必須 | aux index を確保してペイロードを書き込み、`plugin_aux_index=<N>` を表示する |
| `update` | `--map-type`（必須）、`--slot`（必須）、`--index`（必須）、および `--json` / `--json-file` / `--raw` から 1 つ必須 | 既存 aux index のペイロードを書き換える |
| `get` | `--map-type`（必須）、`--slot`（必須）、`--index`（必須） | aux index の所有者、BTF aux 型有無、および生バイト列（hex）を表示する |
| `free` | `--map-type`（必須）、`--slot`（必須）、`--index`（必須） | aux index をアロケータへ返却する |
| `purge` | `--map-type`（必須）、`--slot`（必須） | 指定 `(map-type, slot)` が所有するうち、どの SID からも参照されていない aux index を一括解放する |
| `list` | `--map-type`（任意）、`--slot`（任意、`--match-slot` 併用時のみ有効）、`--match-slot`（bool） | 確保中の aux index と所有者一覧を表示する（`INDEX`, `OWNER`）。グローバル `--json` で配列を出力する |

```bash
vinbero plugin aux alloc --map-type endpoint --slot 32 --json '{"prefix":"2001:db8::/32"}'
vinbero plugin aux list --map-type endpoint --slot 32 --match-slot
vinbero plugin aux get --map-type endpoint --slot 32 --index 1
vinbero plugin aux purge --map-type endpoint --slot 32
```

### `plugin cplane`

WebAssembly または組み込み native 実装の制御プレーン plugin を管理します（`vinberod --bgp-enabled` 必須）。
既に稼働中の `--name` を再度 `register` するとアップグレード置換が行われます。

| subcommand | flag | 説明 |
|---|---|---|
| `register` | `--name`（必須）と下表の backend / 権限 / scope flag 群 | 制御プレーン plugin を登録またはアップグレードする。`--wasm` 省略時は `--native`（省略時 `--name`）の native 実装を使う |
| `unregister` | `--name`（必須） | 制御プレーン plugin を停止し、所有状態をすべて撤去する |
| `list` | なし（グローバル `--json` 対応） | 登録済み制御プレーン plugin 名を一覧表示する（停止中を含む。復元失敗分は `stats` に表示） |
| `stats` | `--name`（任意、1 件に絞り込み、グローバル `--json` 対応） | 稼働状態、ドロップ・再起動・隔離件数、クォータ使用量、WASM メモリページ、Scopes、入出力状態、復元失敗 plugin、およびドレイン中ローカル SID を表示する |
| `publications` | `--name`（必須） | plugin が公開している状態と key/value ペアのスナップショットをストリーム出力する |
| `forget` | `--name`（必須）、`--force` | 復元に失敗した plugin を store から削除し、endpoint behavior の claim と MUP / EVPN 経路の保留を解除する。転送状態の撤去には `unregister` を使う。headend の撤去に失敗した場合は、`--force` で headend と owner の記録を map に残したまま登録を破棄できる。他の検査は省略しない |

`plugin cplane register` の全 flag は次のとおりです。

| flag | 型 | 説明 |
|---|---|---|
| `--name` | string | 必須。plugin 名であり書き込みの所有者タグになる |
| `--wasm` | string | WASM モジュールファイルのパス（`--native`、`--native-version` と排他） |
| `--native` | string | daemon に静的リンクされた native 実装 ID（既定は `--name`） |
| `--native-version` | string | native 実装の厳密バージョン（省略時は daemon カタログの既定） |
| `--config` | string | plugin に渡す設定ファイルのパス |
| `--input-policy` | string | input API v1 の入力コンテキスト権限と委譲を記述した JSON ファイルパス |
| `--tick-ms` | uint | 定期コールバック間隔（ms）。省略時はイベント駆動のみ |
| `--family` | string slice | 配信する BGP family（反復可）。省略時は既定 family 群（`ipv4_unicast` は拒否） |
| `--behavior` | string slice | claim する SRv6 endpoint behavior codepoint（反復可、10 進または `0x` 始まり） |
| `--capability` | string slice | 許可する操作（反復可: `headend`, `map`, `publish`, `sr_policy`, `advertise`, `local_sid`, `mup`, `evpn`）。省略時は観測とログのみ |
| `--locator` | string slice | ローカル SID 割り当ておよび IPv6 unicast 広告を許可する locator（反復可） |
| `--vrf` | string slice | VPN 経路、headend、ローカル SID decap に使用を許可する VRF（反復可） |
| `--headend-prefix` | string slice | headend エントリ登録を許可する宛先 prefix CIDR（反復可） |
| `--headend-v4-slot` | uint slice | 利用を許可する `headend_v4` slot（反復可、`16..31`） |
| `--headend-v6-slot` | uint slice | 利用を許可する `headend_v6` slot（反復可、`16..31`） |
| `--endpoint-slot` | uint slice | 利用を許可する `endpoint` slot（反復可、`32..63`） |
| `--prefix-sid-sub-sub-tlv` | uint slice | 付与を許可する独自 SRv6 Prefix-SID Sub-Sub-TLV 型（反復可、`2..254`） |
| `--large-community-admin` | uint slice | 広告を許可する RFC 8092 Large Community の Global Administrator ASN（反復可） |
| `--opaque-family` | string slice | 広告を許可する独自 opaque BGP family 名（反復可） |
| `--advertise-prefix` | string slice | locator 空間外で広告を許可する厳密 IPv6 prefix（反復可） |
| `--observe` | string slice | 観測を許可する対象（反復可: `link:<pattern>`, `route:<vrf>:<prefix>`, `peer:<address>`, `map:<slot type>:<slot>/<name>`, `plugin:<name>`） |
| `--map` | string slice | 操作を許可する独自 XDP map（反復可、例: `headend_v4:16/backends`） |
| `--probe-dst` | string slice | 死活監視を許可する宛先 IPv6 CIDR（反復可） |
| `--sr-policy-color` | string slice | SR Policy の color または範囲（反復可、例: `100-199`） |
| `--sr-policy-endpoint` | string slice | SR Policy の宛先 IPv6 prefix（反復可） |
| `--sr-policy-max-preference` | uint | SR Policy candidate の最大 preference（既定 `100`） |

```bash
# WASM 制御プレーン plugin を登録し、統計と公開値を確認する
vinbero plugin cplane register --name custom-svc \
  --wasm out/cplane-custom-behavior.wasm --config custom.json \
  --capability local_sid --capability advertise \
  --locator LOC1 --vrf vrf100 --endpoint-slot 32 --behavior 0x8001
vinbero plugin cplane list
vinbero plugin cplane stats --name custom-svc
vinbero plugin cplane publications --name custom-svc
```

## 11. シェル補完（`completion`）

`vinbero completion` は bash と zsh 向けの補完スクリプトを標準出力へ出します。
生成されたスクリプトは補完要求時に環境変数 `VINBERO_COMPLETION_REQUEST` と `--generate-bash-completion` を使って候補だけを取得するため、補完操作によって変更系 command が誤実行されることはありません。

| subcommand | 説明 |
|---|---|
| `bash` | bash 向け補完スクリプトを出力する |
| `zsh` | zsh 向け補完スクリプトを出力する |

```bash
# bash で現在のシェルに補完を読み込む
source <(vinbero completion bash)

# zsh で現在のシェルに補完を読み込む
source <(vinbero completion zsh)
```

## 12. 関連ドキュメント

| ドキュメント | 内容 |
|---|---|
| [configuration.md](configuration.md) | `vinberod` の YAML 設定ファイル（`vinbero.yml`）の全フィールドと既定値 |
| [api_sequence.md](api_sequence.md) | L2VPN、L3VPN、SR Policy、MUP などを組むときの CLI / API 呼び出し順序 |
| [rpc_reference.md](rpc_reference.md) | 全 Connect RPC サービスとメッセージ定義のリファレンス |
| [bgp_operations.md](bgp_operations.md) | BGP peer、policy、認証、BFD、dynamic neighbor の運用ガイド |
| [observability.md](observability.md) | `/metrics`、`/health`、構造化ログ、XDP / slot 統計の観測リファレンス |
| [troubleshooting.md](troubleshooting.md) | 起動エラー、BGP 異常、XDP ドロップカウンタの切り分け手順 |
| [vrf.md](vrf.md) | VRF オブジェクトと kernel device、AC、bridge、IRB facet の設計 |
| [device_attach.md](device_attach.md) | 実行時 `device attach` / `detach` の仕組みと制約 |
| [plugin-sdk.md](plugin-sdk.md) | XDP plugin の slot 範囲、検証契約、plugin aux の設計 |
| [cplane-plugin.md](cplane-plugin.md) | 制御プレーン plugin の権限モデル、入力ポリシー、統計の見方 |
