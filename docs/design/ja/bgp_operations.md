# BGP 運用ガイド: Peering、認証、BFD、Route Policy

このドキュメントでは、Vinbero の組み込み GoBGP v4 speaker（`--bgp-enabled` で起動）を用いた BGP peering、transport 認証（TCP-MD5 / TCP-AO）、組み込み BFD、および宣言的な route policy の運用方法と仕様を説明します。

SRv6 サービス（L3VPN、EVPN、SR Policy、MUP）と BGP 経路の対応関係は [srv6_bgp.md](srv6_bgp.md)、YAML スキーマの全項目は [configuration.md](configuration.md)、CLI 全体のコマンド体系は [cli.md](cli.md)、再起動時の状態復元は [persistence.md](persistence.md)、Prometheus metric の詳細は [observability.md](observability.md) を参照してください。

## 起動順序と構成モデル

`vinberod` は `--bgp-enabled` を指定して起動したときだけ組み込み BGP speaker を開始します。`bgp.global.listen_port` のデフォルトは `-1`（TCP/179 を listen しない）であり、ホスト上の既存 BGP daemon と共存できます。passive peer や dynamic neighbor からの着信を受ける場合、または `vinberod` 自身がそのホストの BGP listener を担う場合は、`bgp.global.listen_port: 179`（または任意の TCP port）を設定します。

起動時、`vinberod` は listener を遅延開始（`DeferListen`）し、policy、TCP-AO keychain、peer group、static / runtime peer、保留 neighbor、dynamic neighbor 範囲を依存順にすべて組み込んでから TCP port を開きます。これにより、認証鍵や import policy が揃う前に外部からの BGP 接続を受け入れてしまう状態を防ぎます。

```mermaid
flowchart TD
    S["BGP speaker 起動（listen 保留）"] --> DS["1. defined_sets 登録"]
    DS --> POL["2. policies 登録"]
    POL --> ASG["3. policy_assignments 適用"]
    ASG --> KC["4. tcp_ao_keychains 登録"]
    KC --> PG["5. peer_groups 登録"]
    PG --> P["6. peers と pending hold 登録"]
    P --> DN["7. dynamic_neighbors 登録"]
    DN --> L["8. StartListening（TCP 着信開始）"]
```

BGP 関連オブジェクト（peer、peer group、dynamic neighbor 範囲、TCP-AO keychain、defined set、route policy、policy assignment）はすべて所有権（owner）を持ちます。

- `config`（`config_owned: true`）: `vinbero.yml` で宣言されたオブジェクトです。作成・更新・削除の RPC（`PeerUpdate`、`PeerDelete`、`PeerGroupPut`、`PeerGroupDelete`、`DynamicNeighborDelete`、`TcpAoKeychainPut`、`TcpAoKeychainDelete`、および `BgpPolicyService` の各種変更 RPC）は `FailedPrecondition` を返して拒否します。設定を変更するには `vinbero.yml` を編集して `vinberod` を再起動します。
- `runtime`（`config_owned: false`）: `vinbero` CLI または Connect RPC で動的に作成したオブジェクトです。変更のたびに `state.json` へ atomic に保存され、再起動時に復元されます。後から同じ名前・アドレス・prefix を `vinbero.yml` に宣言して起動すると、`config` 側が優先され、`state.json` の旧 record は警告を出して削除されます。
- `dynamic`（`dynamic: true`）: `dynamic_neighbors` の CIDR 範囲から着信して動的に受け入れられた peer session です。`vinbero bgp peer list` の `OWNER` 列に `dynamic` と表示されます。

session の運用操作（`vinbero bgp peer enable`、`disable`、`reset`）は、`config` と `runtime` のどちらの peer にも実行できます。ただし、`runtime` peer の `enable` / `disable` は `admin_down` を `state.json` に永続化するのに対し、`config` peer の `enable` / `disable` は稼働中の FSM 状態のみを変更し、再起動後は `vinbero.yml` の `admin_down` に戻ります。

## BGP peering のライフサイクルと topology

### Peer の作成、更新、削除、状態確認

peer は `vinbero.yml` の `bgp.peers[]` または `vinbero bgp peer add` で登録します。`neighbor`（unicast IPv4 / IPv6 address）と `neighbor_interface`（unnumbered 用 Linux interface 名）は排他であり、必ずどちらか一方を指定します。

| YAML フィールド | CLI フラグ | デフォルト | 検証規則と挙動 |
|---|---|---|---|
| `neighbor` | `--neighbor` | なし | unicast IPv4 / IPv6 address。`neighbor_interface` と排他 |
| `neighbor_interface` | `--interface` | なし | 1〜15 文字の表示可能 ASCII（空白、`/`、`%` は不可）。`neighbor` と排他 |
| `peer_group` | `--peer-group` | なし | 既存の peer group 名。省略した設定と policy を継承 |
| `peer_asn` | `--peer-asn` | なし | 相手 ASN。`peer_group` も `neighbor_interface` も未指定なら 0 不可 |
| `description` | `--description` | なし | 運用者メモ。GoBGP 外で保持するため更新しても session は切れない |
| `local_address` | `--local-address` | なし | 送信元 IP address |
| `remote_port` | `--remote-port` | `0`（179） | 相手 TCP port（`0..65535`、`0` は `179`） |
| `hold_time_sec` | `--hold-time` | `90` | `0` または `3..65535`。peer group 所属時の `0` は group 値を継承 |
| `keepalive_sec` | `--keepalive` | `hold / 3`（30） | `hold_time_sec` 未満が必須。`hold_time_sec` が `0` のとき単独指定不可 |
| `connect_retry_sec` | `--connect-retry` | `5` | ConnectRetry timer（秒）。peer group 所属時の `0` は group 値を継承 |
| `families` | `--families` | 自動 | `vpnv4`、`vpnv6`、`evpn`、`ipv4_unicast`、`ipv6_unicast`、`sr_policy_ipv6`、`mup_ipv4`、`mup_ipv6`、`ls`、または `bgp.global.opaque_families` の名前 |
| `passive` | `--passive` | `false` | 着信専用（自分から TCP 接続しない） |
| `ebgp_multihop` | `--ebgp-multihop` | `0` | eBGP multihop TTL（`0..255`、`0` は single-hop） |
| `add_paths_receive` | `--add-paths-receive` | `false` | RFC 7911 ADD-PATH 受信を全 family で negotiate |
| `admin_down` | `--admin-down` | `false` | session を管理停止状態に維持 |

`families` を空にした場合、peer group に `families` が定義されていればそれを継承し、なければ numbered peer は相手 address の unicast family（IPv4 なら `ipv4_unicast`、IPv6 なら `ipv6_unicast`）、unnumbered peer は `ipv4_unicast` と `ipv6_unicast` の両方を既定にします。

`vinbero bgp peer update` は `google.protobuf.FieldMask`（`update_mask`）を用いた部分更新であり、コマンドラインで明示したフラグだけを変更します。何も変更フラグを指定しない呼び出しは拒否されます。

- group 設定の明示的オフ: `--passive=false`、`--add-paths-receive=false`、`--ebgp-multihop 0` を渡すと、peer group の値を上書きして無効化できます。
- family の初期化: `--families ""` を渡すと peer 固有の family 指定を消し、group または既定の family に戻します。
- timer の連動: `--hold-time` だけを `--keepalive` なしで指定すると、`keepalive_sec` も `hold / 3` に自動更新されます。
- 単独 peer の group 参加: group 未所属の peer に `--peer-group` を付けて更新すると、指定しなかった項目のうち単独 peer の既定値（address 由来の family、`90/30` の timer、`5` 秒の connect-retry、ADD-PATH receive オフ）は group からの継承に切り替わります。既定値から変更済みの値や、別 group へ移動する member の固有値はそのまま維持されます。
- 認証と BFD の部分更新: `--auth-mode` は `auth` ブロック全体を置き換えるため、必要な `--md5-password-ref` や `--tcp-ao-keychain` / `--tcp-ao-send-id` を同時に渡します。`--md5-password-ref` だけを指定すれば参照 URI だけを差し替えられます。`--bfd=false` は peer 固有の BFD 設定を外します（group の BFD は継続適用）。`--bfd-min-tx-ms` などの個別 BFD フラグは peer 固有の BFD が有効な場合（または同時に `--bfd` を指定した場合）にだけ使用できます。
- 無停止の `description` 更新: GoBGP は `NeighborConfig.Equal` に `Description` を含むためそのまま渡すと session が切断されますが、Vinbero は `description` を GoBGP 外で管理しているため、`description` だけの更新は session を維持したまま完了します。

```bash
# runtime peer を追加
vinbero bgp peer add \
  --neighbor 2001:db8::2 \
  --peer-asn 65002 \
  --description "rr-tokyo-1" \
  --families vpnv4,vpnv6,evpn \
  --add-paths-receive

# description だけを無停止で更新（update_mask に description のみ送信）
vinbero bgp peer update \
  --neighbor 2001:db8::2 \
  --description "rr-tokyo-1-primary"

# 一覧と詳細（--json で family_counts、router_id、flops、BFD 状態を取得）
vinbero bgp peer list
vinbero --json bgp peer get --neighbor 2001:db8::2

# runtime peer を削除
vinbero bgp peer delete --neighbor 2001:db8::2
```

### Peer group による設定共有と継承規則

複数の peer や dynamic neighbor 範囲で共通の timer、family、認証、BFD、route policy を共有するには `bgp.peer_groups[]` または `vinbero bgp peer-group` を使います。`name` は 1〜128 byte で、`/`、空白、制御文字を含められません。

`vinbero bgp peer-group put` は `peer update` とは異なり置換（full replace）です。コマンドラインで省略した項目は既定値にリセットされるため、更新時も必要なフラグをすべて指定します。また、peer（pending の unnumbered peer を含む）または dynamic neighbor 範囲から参照されている peer group は `vinbero bgp peer-group delete` できません。

継承と上書きの規則は次のとおりです。

- `passive`、`ebgp_multihop`、`add_paths_receive`: static peer 側で省略した項目は peer group から継承します。YAML または API で明示的に `false` / `0` を指定すると group の設定を上書きして無効化します。なお、`runtime_bgp_peers` は明示指定を区別するため `state.json` に `passive_set`、`ebgp_multihop_set`、`add_paths_receive_set` を記録します。
- timer（`hold_time_sec`、`keepalive_sec`、`connect_retry_sec`）: member が `hold_time_sec` を省略または `0` にすると group の値を継承します。この場合、`keepalive_sec` だけを単独指定することはできません。member に 0 以外の `hold_time_sec` を書けば `keepalive_sec` も独自設定できます（省略時は `hold / 3`）。
- 認証（`auth`）: member に `auth` がない、または `mode: none` の場合は group の認証を無効化するのではなく継承します。member と group の両方に認証を書いた場合、異なる mode（`md5` と `tcp_ao`）は衝突エラーになります。また、group の `tcp_ao_send_id` が 0 以外のときに member が `tcp_ao_send_id: 0` を指定した場合も衝突エラーになります。
- `description`: peer group の `description` は group 自身の metadata（`PeerGroupList` / `--json` で確認可能）として保持され、member の `description` にはコピーされません。これにより group の `description` 変更で member session が切断されることを防ぎます。
- inline policy: peer group に `import_policies`、`export_policies`、`default_import_action`、`default_export_action` を指定すると、所属する全 member（dynamic neighbor を含む）に適用されます。ある member に対して同じ方向の個別 `policy_assignment` が存在する場合は個別 assignment が group の設定全体を置き換えます。group 側で policy リストと default action の両方が空であれば group 固有の assignment は作られず、`global` assignment が適用されます。policy リストが空でなく default action を省略した場合、一致しなかった経路は `accept` されます。

```yaml
bgp:
  peer_groups:
    - name: spine-rr
      peer_asn: 65000
      local_address: "2001:db8:ffff::1"
      hold_time_sec: 90
      keepalive_sec: 30
      connect_retry_sec: 5
      families: [vpnv4, vpnv6, evpn]
      add_paths_receive: true
      import_policies: [rr-in]
      default_import_action: reject
      bfd:
        enabled: true
        min_tx_ms: 300
        min_rx_ms: 300
        multiplier: 3
        multihop: true
  peers:
    - neighbor: "2001:db8:ffff::10"
      peer_group: spine-rr
      description: "rr-1"
    - neighbor: "2001:db8:ffff::11"
      peer_group: spine-rr
      description: "rr-2"
      passive: true
```

CLI から runtime peer group を作成・確認・削除する例です。

```bash
vinbero bgp peer-group put \
  --name leaves \
  --peer-asn 65100 \
  --families ipv4_unicast,ipv6_unicast \
  --import-policies allow-leaf \
  --default-import-action reject

vinbero bgp peer-group list
vinbero bgp peer-group delete --name leaves
```

### Numbered peer と unnumbered（RFC 5549 / RFC 8950）peer

通常の numbered peer は `--neighbor <IP>` で相手アドレスを指定しますが、point-to-point の IPv6 link-local 接続では `--interface <ifname>`（YAML では `neighbor_interface`）を使って unnumbered BGP peering を構成できます。`peer_asn` を省略または `0` にすると、相手の OPEN メッセージから remote ASN を学習します。

unnumbered peer の動作と注意点は以下のとおりです。

- link-local neighbour の自動発見と priming: GoBGP は Linux の IPv6 neighbour table から当該 interface の link-local neighbour を取得します。新規作成した veth 対などで neighbour cache が空の場合でも解決できるよう、Vinbero は `AddPeer` や再試行時に `ff02::1` 宛ての ICMPv6 Echo Request を送って neighbour cache を prime し、`AddPeer` では最大 500 ms まで短い backoff で再試行します。
- 既定 family と RFC 8950 Extended Next Hop: unnumbered peer で `families` を省略し group 側も空の場合、`ipv4_unicast` と `ipv6_unicast` の両方が自動的に有効化され、IPv4 経路は IPv6 link-local next hop（RFC 5549 / RFC 8950）で交換されます。`vpnv4`（全 transport）または IPv6 session 上の `ipv4_unicast` が Established になった際、相手が Extended Next Hop Encoding（capability 5）を通知していなければ、RFC 8950 Section 4 に従い IPv6 next hop 付き IPv4 経路は送信されないため、`vinberod` は警告ログを出します（FRR 側では `neighbor <peer> capability extended-nexthop` が必要です）。
- pending 状態と再試行: interface が未作成・down、link-local address 未付与、または link-local neighbour が未解決のとき、peer は起動や追加を止めず `pending` としてキューに入り、500 ms 間隔で自動再試行します。interface 上に `FAILED` でない link-local neighbour entry が 2 つ以上ある場合（point-to-point 制約違反）、稼働中の `vinbero bgp peer add` は即座にエラーを返しますが、起動時の復元（`AddBootPeer`）では daemon 起動を止めず `pending` にします。複数 neighbour や読めない secret などの継続的なエラーでは、再試行間隔を 500 ms から倍増して最大 30 秒まで延ばします。
- 即時再試行と stale entry の解消: `vinbero bgp peer list` / `get` の表の下に `pending <interface>: <理由>` が表示されます。古い STALE entry が残っている場合は `ip -6 neigh flush dev <interface>` で消去し、`vinbero bgp peer reset --interface <interface>`（hard reset）を実行すると backoff を待たずに即座に再試行します。
- 稼働中 peer の編集時保護: 登録済みの unnumbered peer やその peer group を更新したとき、interface が down または carrier 喪失中であれば peer をいったん `pending` に戻して変更を受理し、link 復旧後に新設定で再登録します。一方、session が `established` かつ link up / carrier ありで neighbour cache だけが一時的に欠けている状態では、通信中の session を切らないよう peer を残したまま更新をエラーにします。次の KEEPALIVE 等で neighbour entry が戻った後に再実行してください。

```bash
# peer group と組み合わせた unnumbered peer の追加
vinbero bgp peer add \
  --interface eth1 \
  --peer-group leaves \
  --description "uplink-leaf-1"

# --interface エイリアスで状態確認、即時再試行（hard reset）、削除が可能
vinbero bgp peer get --interface eth1
vinbero bgp peer reset --interface eth1 --direction hard
vinbero bgp peer delete --interface eth1
```

### Dynamic neighbor の CIDR 範囲と保護機構

個別の neighbor address を列挙せずに特定の CIDR 範囲からの着信を受け入れるには、`bgp.dynamic_neighbors[]` または `vinbero bgp dynamic-neighbor` を使います。dynamic neighbor は常に着信専用（passive）であるため、`bgp.global.listen_port` に有効な port（例: `179`）を設定しておく必要があります。

- prefix 検証: IPv4 または IPv6 の CIDR を指定します（mask 正規化して保持）。IPv4-mapped IPv6 prefix や、mask 後に重複する同一 prefix は拒否されます。
- 上限管理（`--max-dynamic-peers` / `max_dynamic_peers`）: 1 つの範囲あたりの同時受け入れ上限です。`0` または省略時は `64`、最大値は `4096` です。同一 peer group 内で範囲が重なる場合は最長一致（longest-prefix match）の CIDR に紐付きます。上限に達した後に `OPENSENT` 以降へ進んだ超過 peer は、非同期の eviction worker が `DeletePeer` で切断します（同時着信バースト時は切断完了まで一時的に上限を超えることがあります）。また、ハンドシェイクに失敗して `OPENSENT` 未満（`idle` / `connect` / `active`）に落ちた ghost dynamic peer も自動で掃除されますが、RFC 4724 / RFC 9494 の Graceful Restart helper 状態（`PeerRestarting` または LLGR 動作中）にある peer は掃除対象から除外されます。
- open-import 防止ガード（`--allow-open-import` / `allow_open_import`）: 不特定多数からの経路フラッドを防ぐため、紐付ける peer group に `import_policies`（1 つ以上）または `default_import_action: reject` がない場合、dynamic neighbor 範囲の登録は拒否されます。検証環境などで無制限の import を明示的に許可する場合に限り `--allow-open-import`（YAML では `allow_open_import: true`）を指定します。dynamic neighbor が紐付いた peer group から import 保護を外す更新も同様に拒否されます。
- TCP-AO 非対応と認証変更ロック: `auth.mode: tcp_ao` を使う peer group には dynamic neighbor 範囲を紐付けられません（TCP-MD5 は利用可能）。また、dynamic neighbor 範囲が紐付いている間はその peer group の認証設定を変更できないため、先に該当の dynamic neighbor 範囲を削除してから変更してください。
- 範囲削除時の即時切断と個別 policy 再適用: `vinbero bgp dynamic-neighbor delete` で範囲を削除すると、その範囲から受け入れていた既存の dynamic session も直ちに切断されます。また、dynamic peer の IP に対して個別の `policy_assignment` を設定してある場合、接続・再接続時に policy worker が自動で個別 policy を再適用し、`soft-both` reset を実行します。

```yaml
bgp:
  global:
    local_asn: 65000
    router_id: "198.51.100.1"
    listen_port: 179
  dynamic_neighbors:
    - prefix: "2001:db8:100::/48"
      peer_group: leaves
      max_dynamic_peers: 128
```

```bash
# dynamic neighbor 範囲を追加（import 保護付き peer group を指定）
vinbero bgp dynamic-neighbor add \
  --prefix 10.10.0.0/24 \
  --peer-group leaves \
  --max-dynamic-peers 32

# import 保護なしの group で明示的に許可する場合
vinbero bgp dynamic-neighbor add \
  --prefix 10.20.0.0/24 \
  --peer-group lab-open \
  --allow-open-import

# 一覧と削除
vinbero bgp dynamic-neighbor list
vinbero bgp dynamic-neighbor delete --prefix 10.10.0.0/24 --peer-group leaves
```

### Session 制御、RFC 8203 shutdown communication、soft reset

topology に応じて次のセッションオプションを使い分けます。

- passive mode（`passive: true` / `--passive`）: 自分から TCP SYN を出さず、相手からの着信のみを受けます。iBGP full mesh のペアでは片側だけを `passive: true` にすることで、双方同時接続による TCP 衝突と session flap を防げます。ただし Graceful Restart 有効時に passive peer を構成すると、再起動中に相手 helper が接続開始を待って復旧が遅れる場合があるため、`vinberod` は起動時に警告を出します。
- eBGP multihop（`ebgp_multihop` / `--ebgp-multihop`）: 直接接続でない eBGP（loopback 間など）で IP TTL の上限（`1..255`）を設定します。`0` は single-hop（TTL 1）のままです。
- ADD-PATH receive（`add_paths_receive: true` / `--add-paths-receive`）: RFC 7911 の ADD-PATH 受信を全有効 family で negotiate し、Route Reflector などから同一 prefix に対する複数 path を受け取って ECMP に活用できます。Vinbero 自身は NLRI あたり 1 path を広告するため、ADD-PATH 送信は常に無効です。
- timer 交渉: Hold Time は双方の OPEN 提示値の小さい方に決まり、相手が `0` を提示すると定期 KEEPALIVE は停止します。相手が短い Hold Time を提示した場合、KEEPALIVE はその 3 分の 1 の間隔で送信されます。

稼働中の session は `disable`、`enable`、`reset` で制御します。`disable` と hard `reset` では、`--communication` に RFC 8203 の shutdown communication 文字列（BGP Cease NOTIFICATION に載せる運用メッセージ）を付与できます。

```bash
# RFC 8203 shutdown communication 付きで計画メンテナンス停止
vinbero bgp peer disable \
  --neighbor 2001:db8::2 \
  --communication "planned maintenance #42"

# セッションを再有効化
vinbero bgp peer enable --neighbor 2001:db8::2

# hard reset（RFC 8203 メッセージ付き）
vinbero bgp peer reset \
  --neighbor 2001:db8::2 \
  --direction hard \
  --communication "re-negotiating capabilities"

# TCP を切らずに経路だけ再評価（soft-in / soft-out / soft-both）
vinbero bgp peer reset --neighbor 2001:db8::2 --direction soft-in
vinbero bgp peer reset --neighbor 2001:db8::2 --direction soft-out
vinbero bgp peer reset --neighbor 2001:db8::2 --direction soft-both
```

`vinbero bgp peer update` には inbound soft reset 連携（`--do-soft-reset-in` と応答の `needs_soft_reset_in`）があります。

- `--do-soft-reset-in` なしで実行した場合: GoBGP が inbound soft reset を必要と判定すれば `needs_soft_reset_in=true` を返します（reset は自動実行されません）。運用者はタイミングを見て `vinbero bgp peer reset --neighbor <peer> --direction soft-in` を実行します。
- `--do-soft-reset-in` 付きで実行した場合: GoBGP が必要と判定したときに限り Vinbero が自動で `soft-in` reset を実行し、`needs_soft_reset_in=false` を返します。更新の保存後に reset だけが失敗した場合、更新自体は有効かつ保存済みとして残り、RPC は `soft-in` の再実行を促すエラーを返します。
- outbound 側の注意: `PeerUpdate` は `soft-out` を自動実行しません。peer group の切り替えなどで export policy が変わった場合は、`needs_soft_reset_in` の値にかかわらず手動で `vinbero bgp peer reset --neighbor <peer> --direction soft-out` を実行してください。

## Transport 認証（TCP-MD5 と TCP-AO）

### AuthRef URI と secret の取り扱い

Vinbero は BGP 認証の平文パスワードや master key を設定ファイル、CLI 引数、RPC、および `state.json` に一切受け入れず、保存も返却もしません。すべての認証情報は次の 2 種類の `AuthRef` URI 形式で参照します。

- `file:/abs/path`: ホスト上の secret ファイルへの絶対パス（NUL 文字不可）。
- `env:VAR_NAME`: `vinberod` プロセスの環境変数名（先頭は `[A-Za-z_]`、2 文字目以降は `[A-Za-z0-9_]`）。

`file:` 参照を解決する際、Vinbero は `openat2`（`RESOLVE_NO_SYMLINKS`）で開いたファイル記述子に対して `fstat` を行い、次の条件をすべて満たさない限り fail-closed で拒否します。

1. パス途中に symlink を含まない通常ファイル（regular file）であること。
2. permission の group / other bit がすべて `0`（`mode & 0o077 == 0`、例: `0600` または `0400`）であること。
3. 所有者が `root`（UID 0）または `vinberod` の実効 UID であること。
4. ファイル読み込み上限は 4,096 byte 以内であり、末尾の改行 1 つ（`\r\n` または `\n`）を除いた値が空でなく、Linux kernel 上限の 80 byte 以下（`TCP_MD5SIG_MAXKEYLEN` / `TCP_AO_MAXKEYLEN`）であること。

解決された鍵バイト列はログや JSON 出力で常に `[REDACTED]` になる専用型（`auth.Secret`）で保持され、GoBGP / kernel socket へ渡した直後に `Zero()` でメモリ上書き消去されます。`state.json` や `vinbero --json bgp peer get` / `vinbero bgp tcp-ao list` に記録・表示されるのは `AuthRef` URI のみです。

### TCP-MD5 と TCP-AO の比較と kernel 要件

Vinbero は認証を使用する起動時 preflight および実行時 RPC の前に、対象 socket option の動作を実 kernel に対して fail-closed で probe します。kernel が非対応であれば、GoBGP が listener 側エラーを無視してしまう前に `FailedPrecondition` で明確に失敗させます。

| 項目 | TCP-MD5（`mode: md5`） | TCP-AO（`mode: tcp_ao`） |
|---|---|---|
| 仕様 | RFC 2385 | RFC 5925 / RFC 5926 |
| kernel probe | `setsockopt(TCP_MD5SIG_EXT)` | `setsockopt(TCP_AO_ADD_KEY)`（Linux 6.7 以降、`CONFIG_TCP_AO` 必須） |
| MAC algorithm | MD5 固定 | `hmac-sha-1-96`、`aes-128-cmac-96`、`hmac-sha-256-96`、`hmac-sha-256-128` |
| 鍵の管理 | peer / peer group ごとに `md5_password_ref` を 1 つ指定 | 名前付き `tcp_ao_keychain` に複数 key（`send_id` / `receive_id`）を保持 |
| 無停止 key rotation | 非対応（単一鍵のため切り替え時に切断を伴いやすい） | 対応（複数 key 併用 → `tcp_ao_send_id` 切替 → 旧 key 撤去） |
| dynamic neighbor 対応 | 対応 | 非対応（TCP-AO peer group への dynamic neighbor 紐付けは拒否） |

mode ごとに設定できるフィールドは厳密に検証されます。`none` では `md5_password_ref` も `tcp_ao_keychain` も指定できず、`md5` では `md5_password_ref` のみ、`tcp_ao` では `tcp_ao_keychain`（必須）と `tcp_ao_send_id`（`0..255`、既定 `0`）のみを指定できます。`md5` または `none` で 0 以外の `tcp_ao_send_id` を指定すると警告ログを出して無視されます。また、`tcp_ao` を指定した peer / peer group の `tcp_ao_send_id` は（既定値の `0` を含め）参照先 keychain 内に存在する `send_id` でなければなりません。

```yaml
bgp:
  tcp_ao_keychains:
    - name: core-ao
      keys:
        - send_id: 1
          receive_id: 1
          algorithm: hmac-sha-256-96
          master_key_ref: "file:/etc/vinbero/secrets/ao-key1"
          exclude_tcp_options: false
  peers:
    - neighbor: "2001:db8::2"
      peer_asn: 65002
      auth:
        mode: md5
        md5_password_ref: "file:/etc/vinbero/secrets/md5-rr1"
    - neighbor: "2001:db8::3"
      peer_asn: 65003
      auth:
        mode: tcp_ao
        tcp_ao_keychain: core-ao
        tcp_ao_send_id: 1
```

### TCP-AO keychain の運用と無停止 key rotation

runtime の TCP-AO keychain は `vinbero bgp tcp-ao` で管理します。`--key` の書式は `send_id:recv_id:algorithm:master_key_ref[:true|false]`（末尾の `:true` は `exclude_tcp_options: true`）で、複数回繰り返して指定できます。同一 keychain 内では `send_id` と `receive_id`（それぞれ `0..255`）のどちらも重複できません。

安全ガードとして、`TcpAoKeychainPut` は config / runtime のいずれかの peer または peer group（pending peer を含む）が使用中の `send_id` を落とす更新を `FailedPrecondition` で拒否します。また、`TcpAoKeychainDelete` は 1 つでも peer / peer group に参照されている keychain の削除を拒否します。

既存の keychain を `vinbero bgp tcp-ao put` で更新すると、Vinbero はメモリ上の SHA-256 digest を使って差分を計算し、GoBGP の `UpdateTcpAoKeychain`（`AddKeys` / `DeleteKeys`）を in-place で実行します。これを利用して、確立済みの BGP session を一度も落とさず（`flops` 増加ゼロで）key 1 から key 2 へ無停止ローテーションできます。

```mermaid
sequenceDiagram
    participant L as Local PE (vinberod)
    participant R as Remote PE
    Note over L,R: 確立済み session（send_id=1、key 1 のみ）
    L->>L: 1. tcp-ao put（key 1 + key 2 を同時登録）
    R->>R: 1. 相手側でも key 2 を受信許可に追加
    Note over L,R: 双方で key 1・key 2 の両方を検証可能
    L->>L: 2. peer update --tcp-ao-send-id 2
    R->>R: 2. 相手側でも送信 key を 2 へ切替
    L->>R: key 2 で署名された BGP KEEPALIVE / UPDATE
    R->>L: key 2 で署名された BGP KEEPALIVE / UPDATE
    L->>L: 3. tcp-ao put（key 2 のみに更新し key 1 を撤去）
    R->>R: 3. 相手側でも key 1 を撤去
```

実際の CLI 手順は次のとおりです。

```bash
# 0. 新しい secret ファイルを権限 0600 で配置（両端で同一内容を用意）
install -m 0600 -o root /dev/null /etc/vinbero/secrets/ao-key2
printf '%s\n' 'new-strong-master-key-2' > /etc/vinbero/secrets/ao-key2

# 1. 既存の key 1 を残したまま key 2 を追加（両端で実行）
vinbero bgp tcp-ao put \
  --name core-ao \
  --key 1:1:hmac-sha-256-96:file:/etc/vinbero/secrets/ao-key1 \
  --key 2:2:hmac-sha-256-96:file:/etc/vinbero/secrets/ao-key2

# 2. 送信に使う send_id を 2 へ切替（in-place 更新、session 維持）
vinbero bgp peer update \
  --neighbor 2001:db8::3 \
  --tcp-ao-send-id 2

# 3. 両端が established のままで flops が増えていないこと、send_id=2 を確認
vinbero --json bgp peer get --neighbor 2001:db8::3

# 4. どの peer / peer group も send_id 1 を使っていない状態で key 1 を撤去
vinbero bgp tcp-ao put \
  --name core-ao \
  --key 2:2:hmac-sha-256-96:file:/etc/vinbero/secrets/ao-key2

# keychain の状態確認と不要 keychain の削除
vinbero bgp tcp-ao list
vinbero bgp tcp-ao delete --name unused-ao
```

## 組み込み BFD による高速障害検出

### Single-hop（RFC 5881）と multihop（RFC 5883）の設定

Vinbero は GoBGP 組み込みの BFD エンジンを利用するため、外部の BFD daemon を別途動かす必要はありません。直接接続された peer 向けの single-hop BFD（RFC 5881、UDP port 3784）と、loopback 間 iBGP や multihop eBGP 向けの multihop BFD（RFC 5883、UDP port 4784）の両方に対応します。

| YAML フィールド | CLI フラグ | デフォルト | 範囲と継承規則 |
|---|---|---|---|
| `bfd.enabled` | `--bfd` | `false` | `true` で BFD を有効化。`false` のときは他の BFD 項目の範囲検査を行わない |
| `bfd.min_tx_ms` | `--bfd-min-tx-ms` | `0`（group 値または `1000`） | 希望最小送信間隔（ミリ秒、`0..4294967`） |
| `bfd.min_rx_ms` | `--bfd-min-rx-ms` | `0`（group 値または `1000`） | 要求最小受信間隔（ミリ秒、`0..4294967`） |
| `bfd.multiplier` | `--bfd-multiplier` | `0`（group 値または `3`） | 検出倍率（`0..255`） |
| `bfd.multihop` | `--bfd-multihop` | `false` | `true` で RFC 5883 multihop BFD（UDP 4784）。group が `true` なら `false` 指定でも継承 |

内部では GoBGP API へマイクロ秒単位（`ms * 1000`）で渡すため、`min_tx_ms` と `min_rx_ms` の上限は `4,294,967` ミリ秒（`uint32` 上限の 1/1000）です。peer group で BFD を有効にしておけば、所属 peer は `bfd` を省略するだけで group の BFD 設定を継承します。peer 側で `bfd.enabled: true` かつ各タイマーに `0` を書いた場合も、group に非ゼロ値があればそれを継承し、なければ GoBGP 既定値（`1000 ms` / `1000 ms` / `3`）が使われます。

```yaml
bgp:
  peers:
    - neighbor: "10.200.1.2"
      peer_asn: 65002
      bfd:
        enabled: true
        min_tx_ms: 100
        min_rx_ms: 100
        multiplier: 3
        multihop: false
    - neighbor: "2001:db8:ffff::10"
      peer_asn: 65000
      local_address: "2001:db8:ffff::1"
      bfd:
        enabled: true
        min_tx_ms: 300
        min_rx_ms: 300
        multiplier: 3
        multihop: true
```

CLI から BFD 付き peer を追加・変更する例です。

```bash
# single-hop BFD（100 ms x 3 = 300 ms 検出）付きで peer を追加
vinbero bgp peer add \
  --neighbor 10.200.1.2 \
  --peer-asn 65002 \
  --local-address 10.200.1.1 \
  --families ipv4_unicast \
  --bfd \
  --bfd-min-tx-ms 100 \
  --bfd-min-rx-ms 100 \
  --bfd-multiplier 3

# 既存の BFD 有効 peer のタイマーだけを部分更新（in-place 適用）
vinbero bgp peer update \
  --neighbor 10.200.1.2 \
  --bfd-min-tx-ms 200 \
  --bfd-min-rx-ms 200

# multihop BFD を有効化
vinbero bgp peer update \
  --neighbor 2001:db8:ffff::10 \
  --bfd \
  --bfd-multihop \
  --bfd-min-tx-ms 300 \
  --bfd-min-rx-ms 300 \
  --bfd-multiplier 3
```

### 高速 peer 切断と状態確認

BGP の既定 Hold Time（90 秒）だけに頼ると、L2 スイッチ越しや中間経路のサイレント障害で BGP session が落ちるまで最大 90 秒かかります。組み込み BFD を有効にすると、BFD の検出時間（おおよそ `max(自端 min_rx_ms, 相手 min_tx_ms) * multiplier`、たとえば `100 ms * 3 = 300 ms`）で到達不能を検知し、直ちに BGP session を切断して経路撤去と代替経路への収束を進めます。

BFD の状態は次のコマンドで確認します。

```bash
# 全 BFD session の状態一覧（vinbero bgp bfd でも同じ出力）
vinbero bgp bfd status

# remote_diagnostic、last_failure_time、remote_min_rx_usec を含む JSON 出力
vinbero --json bgp bfd status

# peer 一覧の BFD 列でも確認可能
vinbero bgp peer list
```

`vinbero bgp bfd status` は `NEIGHBOR`、`STATE`、`REMOTE_STATE`、`LOCAL_DIAG`、`TRANSITIONS`、`LOCAL_DISC`、`REMOTE_DISC` の各列を表示します。Prometheus を有効にしている場合は `vinbero_bgp_bfd_session_up`、`vinbero_bgp_bfd_session_state_info`、および BGP 側の `vinbero_bgp_peer_established`、`vinbero_bgp_peer_state_info`、`vinbero_bgp_peer_received_paths` でも監視できます。詳細は [observability.md](observability.md) を参照してください。

## 宣言的な BGP route policy

Vinbero の route policy は、参照用の集合（`defined_sets`）、順序付き statement の列（`policies`）、適用対象への割当（`policy_assignments` または `peer_groups[]` 内の inline policy）の 3 層で構成されます。defined set 名、policy 名、statement 名はいずれも 1〜128 byte で、`/`、空白、制御文字を使えません（GoBGP の内部 statement 空間で `<policy_name>/<stmt_name>` として衝突を防ぐためです）。

### 6 種類の defined set

`bgp.defined_sets[]` または `vinbero bgp policy defined-set` で次の 6 種類を定義できます。どの種別も 1 つ以上の要素が必須であり、同じ `type` と `name` の重複は禁止です。CLI の `--type` はアンダースコア形式とハイフン形式（例: `as_path` / `as-path`）の両方を受け付けます。

| `type` | YAML フィールド | CLI フラグ | 要素の形式と検証規則 |
|---|---|---|---|
| `prefix` | `prefixes[]` | `--prefix` | `CIDR` または `CIDR:min..max`。1 つの set に IPv4 と IPv6 を混在不可、IPv4-mapped IPv6 不可。prefix 長 `P` に対し `P <= min <= max <= 32`（IPv6 は `128`）。両方省略時は `min=max=P`、`min` のみ省略時は `P`、`max` のみ省略時は `32` / `128` |
| `neighbor` | `list[]` | `--entry` | IP address（`/32` または `/128` に正規化）または CIDR prefix。unnumbered peer 向けに link-local IPv6 だけ zone 付き（例: `fe80::1%eth0`、`fe80::%eth0/64`）を許可 |
| `as_path` | `list[]` | `--entry` | 正規表現。`_` は `(^|[,{}() ]|$)` に展開される。CLI の `--entry` はカンマ分割を行わないため `_6500[0-9]{1,2}_` のような量指定子をそのまま渡せる |
| `community` | `list[]` | `--entry` | `ASN:local`、`uint32`、well-known 名（`no-export`、`no-advertise`、`no-export-subconfed`、`no-peer`、`blackhole`、`internet`、`planned-shut`、`accept-own`、`llgr-stale`、`no-llgr`、`route-filter-*`）、または正規表現 |
| `ext_community` | `list[]` | `--entry` | `rt:`、`soo:`、`encap:`、`lb:` で始まる単一値または正規表現。transitive 拡張コミュニティのみ照合対象。単一の有効な RT / SoO は前後固定かつドットをエスケープして一致させ、4-octet AS の 10 進表記（`rt:70000:100`）と点区切り表記（`rt:1.4464:100`）を同じ値として扱う。一致しえない不正形式は API で拒否 |
| `large_community` | `list[]` | `--entry` | `global:local1:local2`（各 `uint32`）または正規表現 |

`ext_community` における 4-octet AS の RT / SoO 正規化と non-transitive 拡張コミュニティの詳しい仕様は [srv6_bgp.md](srv6_bgp.md) を参照してください。

policy から参照中の defined set は削除できません（`FailedPrecondition`）。一方、参照中の defined set を `put` で更新した場合は、Vinbero が GoBGP の `SetPolicies` を用いて policy 条件を atomic に再構築するため、BGP session を切断せずに新しい集合へ反映されます。

```bash
# 1. prefix set（CIDR と mask 長範囲）
vinbero bgp policy defined-set put \
  --type prefix --name customer-v4 \
  --prefix 10.0.0.0/8:16..24 \
  --prefix 192.0.2.0/24

# 2. neighbor set（unicast IP、CIDR、link-local zone 付き）
vinbero bgp policy defined-set put \
  --type neighbor --name uplink-peers \
  --entry 2001:db8::2 \
  --entry fe80::%eth1/64

# 3. as_path set（カンマ付き正規表現量指定子もそのまま保持）
vinbero bgp policy defined-set put \
  --type as_path --name transit-as \
  --entry '_6500[0-9]{1,2}_'

# 4. community set
vinbero bgp policy defined-set put \
  --type community --name scrub-tags \
  --entry '65001:100' \
  --entry no-export

# 5. ext_community set
vinbero bgp policy defined-set put \
  --type ext_community --name tenant-rts \
  --entry 'rt:65000:100' \
  --entry 'rt:70000:200'

# 6. large_community set
vinbero bgp policy defined-set put \
  --type large_community --name region-lc \
  --entry '65000:1:100'

# 一覧（--type で絞り込み可能）と削除
vinbero bgp policy defined-set list --type prefix
vinbero bgp policy defined-set delete --type prefix --name customer-v4
```

### Policy statement の条件、action、評価順序

1 つの route policy は名前付き statement の配列を持ちます。各 statement 内の `conditions` に指定した条件はすべて AND で評価され、`conditions` が空の statement はすべての経路に一致します。

| 条件（`conditions`） | CLI フラグ | 指定値と制約 |
|---|---|---|
| `prefix_set` | `--prefix-set` / `--prefix-option` | `option` は `any`（既定）または `invert`（`all` は不可） |
| `neighbor_set` | `--neighbor-set` / `--neighbor-option` | `option` は `any`（既定）または `invert`（`all` は不可） |
| `as_path_set` | `--as-path-set` / `--as-path-option` | `option` は `any`、`all`、`invert` |
| `community_set` | `--community-set` / `--community-option` | `option` は `any`、`all`、`invert` |
| `ext_community_set` | `--ext-community-set` / `--ext-community-option` | `option` は `any`、`all`、`invert` |
| `large_community_set` | `--large-community-set` / `--large-community-option` | `option` は `any`、`all`、`invert` |
| `as_path_length` | `--as-path-length` | `op` は `eq`（`=`）、`ge`（`>=`）、`le`（`<=`）。CLI は `le:5` 形式 |
| `families` | `--families` | BGP family のリスト（重複不可） |

条件に一致した statement は、`actions` に指定された属性変更を経路へ適用します。

| Action（`actions`） | CLI フラグ | 指定値と制約 |
|---|---|---|
| `disposition` | `--disposition` | `accept`、`reject`、または省略（次の statement へ継続、`list` では `continue` と表示） |
| `local_pref` | `--local-pref` | `1..4294967295`（GoBGP が 0 を未設定扱いするため `0` は拒否） |
| `med` | `--med-op` / `--med` | `set`（`0..4294967295`）または `add`（0 以外の `-4294967295..4294967295` の差分） |
| `as_prepend` | `--as-prepend-asn` / `--as-prepend-repeat` | `repeat` は `1..32`。`asn: 0` は既存 `AS_PATH` の最左 ASN を前置（`use_left_most`） |
| `community` | `--community-op` / `--community-values` | `add`、`remove`、`replace`（空リスト不可）。`add` / `replace` は厳密値、`remove` は正規表現可 |
| `ext_community` | `--ext-community-op` / `--ext-community-values` | `add`、`remove`、`replace`。`add` / `replace` は `rt:`、`soo:`、`encap:`、`lb:` または `valid` / `not-found` / `invalid` |
| `large_community` | `--large-community-op` / `--large-community-values` | `add`、`remove`、`replace`。`add` / `replace` は `global:local1:local2`、`remove` は正規表現可 |
| `next_hop` | `--next-hop` | `self` または zone なしの unicast IP address |

statement は先頭から順に評価されます。条件が一致したとき、`disposition` が `accept` または `reject` ならその時点で最終判定が確定します。`disposition` を省略した場合（next / `continue` 動作）は属性変更を保持したまま次の statement（および割当リスト内の次の policy）へ進みます。どの statement も `accept` / `reject` を返さなかった経路は、assignment の `default_action` に従います。

```mermaid
flowchart TD
    R["対象経路（import または export）"] --> P1{"個別 neighbor assignment あり？"}
    P1 -->|はい| L1["個別 policy リストを適用"]
    P1 -->|いいえ| P2{"peer group に policy または default あり？"}
    P2 -->|はい| L2["peer group の policy リストを適用"]
    P2 -->|いいえ| L3["global assignment を適用"]
    L1 --> EV["statement を先頭から順に評価"]
    L2 --> EV
    L3 --> EV
    EV --> M{"conditions に一致？"}
    M -->|いいえ| NXT["次の statement または次の policy へ"]
    M -->|はい| ACT["属性 action を適用（LP / MED / AS prepend / community / next-hop）"]
    ACT --> DISP{"disposition の指定は？"}
    DISP -->|accept| ACC["経路を受理（終了）"]
    DISP -->|reject| REJ["経路を拒否（終了）"]
    DISP -->|省略 next| NXT
    NXT --> END{"残りの statement / policy あり？"}
    END -->|はい| EV
    END -->|いいえ| DEF["assignment の default_action で確定"]
```

複数の statement を持つ policy は `--from-file` に YAML または JSON ファイルを渡して登録します（厳格な未知キー検査 `KnownFields(true)` を行います。`--name` を併用するとファイル内の `name` を上書きできます）。単一 statement の policy は CLI フラグだけで直接作成できます。

```yaml
# /etc/vinbero/policies/inbound-peer.yaml
name: inbound-peer
statements:
  - name: "10-tag-and-continue"
    conditions:
      community_set:
        name: scrub-tags
        option: any
    actions:
      local_pref: 250
      community:
        op: add
        values: ["65000:999"]
  - name: "20-accept-customer"
    conditions:
      prefix_set:
        name: customer-v4
        option: any
      families: [ipv4_unicast]
    actions:
      disposition: accept
  - name: "30-reject-other"
    actions:
      disposition: reject
```

```bash
# YAML / JSON ファイルから複数 statement の policy を登録
vinbero bgp policy put --from-file /etc/vinbero/policies/inbound-peer.yaml

# 単一 statement を CLI フラグだけで直接登録
vinbero bgp policy put \
  --name export-prepend \
  --statement 10 \
  --prefix-set customer-v4 \
  --as-path-length le:5 \
  --families ipv4_unicast,vpnv4 \
  --as-prepend-asn 65000 \
  --as-prepend-repeat 2 \
  --med-op set --med 50 \
  --next-hop self \
  --disposition accept

# 一覧と削除（assignment または peer group から参照中の policy は削除不可）
vinbero bgp policy list
vinbero bgp policy delete --name export-prepend
```

### Assignment のスコープ、優先順位、soft reset

route policy の適用スコープは 3 段階あり、優先順位は「個別 neighbor assignment > peer group の inline policy > `global` assignment」です。

- 個別 neighbor（`target: <unicast IP>`）: その neighbor と方向（`import` または `export`）について peer group の policy 一覧全体を置き換えます。group 側の policy も残したい場合は個別 assignment に明示的に列挙します。zone 付き link-local（`%eth0`）は指定できません。なお、peer を `PeerAdd` する前や dynamic neighbor が着信する前でも事前登録（pre-stage）しておけます。個別 assignment を削除すると、その peer が peer group に属していて group にその方向の policy があれば自動的に group の policy へ戻ります。
- peer group（`import_policies` / `export_policies` / `default_import_action` / `default_export_action`）: 個別 assignment がないすべての static / dynamic member に適用されます。
- global（`target: global`）: 個別 assignment も peer group policy も設定されていない peer・方向に対する既定の割当です。`global` assignment を削除すると、GoBGP の既定動作が全拒否にならないよう Vinbero が `accept` の既定状態へ戻します。

`vinbero bgp policy assign set` および `delete` に `--soft-reset` を付けると、適用直後に該当方向の soft reset（`import` なら `soft-in`、`export` なら `soft-out`）を実行し、既存 session の経路へ即座に新しい policy を反映します。変更の保存後に soft reset だけが失敗した場合（途中で dynamic neighbor が切断したなど）、assignment 自体は有効かつ保存済みとして残り、RPC は reset のエラーを返すため、必要に応じて対象 peer へ手動で `vinbero bgp peer reset --direction soft-in`（または `soft-out`）を実行してください。

```bash
# 特定 neighbor の import 方向へ割当し、即座に soft-in を実行
vinbero bgp policy assign set \
  --target 2001:db8::2 \
  --direction import \
  --policy inbound-peer \
  --default-action reject \
  --soft-reset

# global の export 方向へ割当
vinbero bgp policy assign set \
  --target global \
  --direction export \
  --policy export-prepend \
  --default-action accept \
  --soft-reset

# 割当の一覧と削除
vinbero bgp policy assign list
vinbero bgp policy assign delete \
  --target 2001:db8::2 \
  --direction import \
  --soft-reset
```

`vinbero.yml` で defined set、policy、policy assignment を一括宣言する例です。設定読み込み時に DAG 全体の整合性（存在しない set や policy の参照、重複名など）が検証されます。

```yaml
bgp:
  defined_sets:
    - type: prefix
      name: customer-v4
      prefixes:
        - cidr: "10.0.0.0/8"
          mask_length_min: 16
          mask_length_max: 24
    - type: ext_community
      name: tenant-rts
      list:
        - "rt:65000:100"
  policies:
    - name: allow-customer
      statements:
        - name: "10-mark-lp"
          conditions:
            ext_community_set:
              name: tenant-rts
              option: any
          actions:
            local_pref: 200
        - name: "20-accept-v4"
          conditions:
            prefix_set:
              name: customer-v4
              option: any
            families: [ipv4_unicast]
          actions:
            disposition: accept
  policy_assignments:
    - target: "192.0.2.2"
      direction: import
      policies: [allow-customer]
      default_action: reject
```

## 永続化、再起動、pending 状態の復旧

CLI / RPC で作成した runtime の BGP オブジェクトは、`settings.pin_maps.enabled` の設定にかかわらず、`settings.state_path`（既定 `/var/lib/vinbero/state.json`）の次のフィールドに保存されます。

- `runtime_bgp_peers`、`runtime_bgp_peer_groups`、`runtime_bgp_dynamic_neighbors`
- `runtime_tcp_ao_keychains`
- `runtime_bgp_defined_sets`、`runtime_bgp_policies`、`runtime_bgp_policy_assignments`

認証情報はすべて `AuthRef` URI のみを記録し、平文 secret は一切書き出しません。また、`--bgp-enabled` なしで起動した場合はこれらのフィールドに触れずそのまま保持します。

再起動時に `vinbero.yml` から参照先が削除されたなどの理由で、保存済み runtime record の依存先（peer group、TCP-AO keychain または `send_id`、opaque family、defined set、policy）が欠けている場合、`vinberod` は起動全体を止めるのではなく、該当 record を fail-closed の `pending` 状態にして `state.json` に残します。

- pending peer: GoBGP に管理停止（administratively down）の hold neighbor を登録してアドレスを占有し、dynamic neighbor 範囲へ誤って取り込まれるのを防ぎます。
- pending policy assignment: 保存済みの `default_action` が `accept` であっても経路を一切通しません。個別 peer address 宛ての pending assignment はそのアドレスを管理停止状態で閉じ、peer の追加・更新・削除・有効化をブロックします。`global` および link-local アドレス宛ての pending assignment は、その向きの全経路を拒否する仮の assignment で置き換えます。
- 待機中の dynamic neighbor 範囲: pending 範囲や hold neighbor を置けなかったアドレスを包含する dynamic neighbor 範囲（`vinbero.yml` 宣言分を含む）は、閉じておくべき相手を受け入れないよう登録を保留します。

欠けていた policy や peer group を `vinbero.yml` または API で戻して `vinberod` を再起動すれば、pending record は自動的に組み込まれます。pending peer を削除して作り直す手順やダウングレード時の互換性注意事項の詳細は、[persistence.md](persistence.md) を参照してください。

## 関連ドキュメント

- [srv6_bgp.md](srv6_bgp.md): L3VPN、EVPN、SR Policy、MUP の経路交換と RD / RT・拡張コミュニティの仕様
- [configuration.md](configuration.md): `vinbero.yml` の `bgp.*` 全セクションのリファレンス
- [cli.md](cli.md): `vinbero` CLI 全体のコマンド一覧と共通フラグ
- [persistence.md](persistence.md): `state.json` の復元順序、pending record の復旧手順、Graceful Restart との連携
- [observability.md](observability.md): BGP peer、BFD session、経路数の Prometheus metric とログ監視
