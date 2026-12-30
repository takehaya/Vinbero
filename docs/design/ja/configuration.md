# Configuration (`vinbero.yml`)

Vinbero の daemon (`vinberod`) は YAML ファイル 1 本で設定します (`-c <path>` で指定、デフォルトは `/etc/vinbero/vinbero.yaml`)。ランタイム状態 (SID / Headend / FDB 等) は API / CLI 経由で投入する想定で、YAML には **起動時に固定したい値** だけを書きます。

## ファイル構造

起動時に XDP を attach する interface を `internal.devices` に並べます。
例えば `eth0` だけなら、次の設定で始められます。

```yaml
internal:
  devices: [eth0]
```

起動後に attach する場合は `devices` を省略できます。
`internal` には BPF、待受アドレス、log の設定も書けます。
動作と map 容量は `settings`、起動時の VRF は `vrfs`、ECMP path group の死活監視は `prober` で指定します。
`bgp` の speaker は `--bgp-enabled` で起動しますが、キー、peer の timer、`vrf_bindings` は常に検査します。

未知のキーがあると起動できません。
`vinbero.yml: invalid config` に続く `line 2: unknown key vrfs.default_denny` などを見て、キーを直すか削除します。
以前は `default_denny` や `graceful_restart.enable` などの誤記を無視し、既定値で起動していました。
検査結果は先頭 20 件と残りの件数 (`and 5 more` など) を表示します。
`hold_time_sec: 9s` などの型の誤りは、その後の読み込みで件数制限なく報告します。

以前は次の場合も値が失われました。
今は起動時にエラーになります。

- リストの `-` だけの行や `null` は、要素が消えて後続の添字がずれていました。
- 整数欄の `hold_time_sec: 0.5` は切り捨てで 0 になり、既定の 90 が使われました。float64 が丸める `9007199254740993.0` や int64 の範囲外の `-9223372036854775809` も拒否します。`int` や `int64` の `9223372036854775808.0` は最小値になっていました。符号なしの `-9.0` や `block_len: 256.0` は以前からエラーですが、今は行に加えてキーも示します。
- alias で同じキーを繰り返すと、`families` など名前が自由なキーでは先の値が上書きされました。
- そのキーを `220:` のように数字で書くと、`<<` で merge した同名の null 以外の値が優先されました。タグなしで `"220":` と書けば指定した値が残ります。
- `---` 以降の YAML document は読み飛ばされました。空の document は今も使えます。

トップレベルの `x-` で始まるキーだけは読み飛ばします。YAML の anchor を置いておき、下で参照するために使えます。

```yaml
x-uplink: &uplink {interface: eth1}
vrfs:
  entries:
    - name: vrf-a
      acs: [*uplink]
```

## 全フィールド一覧

### `internal.devices`

XDP をアタッチするインターフェース名の配列。`make bpf-gen` 済みの BPF オブジェクトが各デバイスの ingress に attach されます。起動後に作られる interface は `vinbero device attach` で追加できます ([device_attach.md](device_attach.md))。

```yaml
internal:
  devices:
    - eth0
    - eth1
```

### `internal.bpf.*`

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `device_mode` | enum | `driver` | XDP attach mode。`generic` / `driver` / `offload` |
| `verifier_log_level` | int | `0` | eBPF verifier のログレベル。0 で無効、1 で branch、2 で命令単位 |
| `verifier_log_size` | uint32 | `0` | verifier log バッファの初期サイズ。0 で cilium/ebpf の既定に任せ、上限は 64 MiB |
| `fib_lookup_tbid` | string | `auto` | tenant VRF の AC から来たパケットの encap の外側の引き方。`auto` は kernel の `bpf_fib_lookup` が `BPF_FIB_LOOKUP_TBID` を受け付ければ main table を直接引き、VRF の table を unreachable default で閉じる。`off` は受け付けない kernel と同じく入口の interface で引き、VRF の table を閉じない ([vrf.md](vrf.md#encap-の外側の経路)) |
| `fib_lookup_global` | string | `rules` | global VRF (vrf_id 0) の FIB lookup の引き方。`rules` はすべて kernel の full lookup (ip rule を通す)。`auto` は vinberod が netns の ip rule、local table、IPv4 の default table、VRF の table を見張り、full lookup と同じ答えになる間だけ family ごとに direct lookup (rule を読まない) で引く。`fib_lookup_tbid` が使えないときは `rules` になる ([vrf.md](vrf.md#global-vrf-の-direct-lookup-fib_lookup_global)) |

```yaml
internal:
  bpf:
    device_mode: generic       # veth / netns テスト時は generic
```

`verifier_log_level` は既定で無効です。ログはプログラムごとに生成されるため、有効にすると load が目に見えて遅くなります。検証に失敗した場合は指定しなくても cilium/ebpf が branch レベルのログ付きで再試行するので、通常は触る必要がありません。設定が変えるのは失敗時の error に載るログの詳細度で、2 にすると命令単位になります。load に成功したプログラムのログは出力しません。

`device_mode` の使い分け:
- `generic`: どの NIC / veth でも動く汎用モード。dev / test 向け。試験用の PE 同士は veth で直結せず、bridge を挟んでつなぎます。既定の [`bum_mode`](bum_mode.md) の `tc` では、tc が BUM の複製を redirect で送ります。veth で直結すると対向の generic XDP は redirect されたフレームを処理しないので、flood が届きません
- `driver`: NIC ドライバ (XDP native) モード。本番パフォーマンス最大
- `offload`: NIC HW へ offload (対応 NIC のみ)

### `internal.server.*`

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `bind` | string | `0.0.0.0:8080` | Connect RPC サーバの待受アドレス |

```yaml
internal:
  server:
    bind: "127.0.0.1:8080"
```

`bind` で listen できない場合 (port が使用中、address が interface に無いなど)、vinberod は `start server: listen tcp ...` の error で終了します。`Vinbero started successfully` の log は、listen を始めた後に出ます。起動後に API の待受が止まった場合は error を log に残し、転送と BGP は続けます。API への新しい接続は vinberod を再起動するまで受け付けません。

上の例では `GET http://127.0.0.1:8080/health` で生存確認ができます (正常時は `200 OK`)。
同じアドレスの `/metrics` から Prometheus の指標を取得できます。
[HTTP の制限と指標](#http-の制限と指標) を参照してください。

### `internal.logger.*`

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `level` | enum | `info` | `debug` / `info` / `warn` / `error` |
| `format` | enum | `text` | `text` / `json`。どちらも level と logger 名を出す (JSON では `level` と `logger` の key)。JSON は `error` 以上で stack trace も出す (`stacktrace`)。text は 1 件 1 行で、stack trace は出さない。ほかの値は `text` として扱い、`level` によらず警告を出す |
| `no_color` | bool | `false` | 色出力を無効化 (journal 等) |
| `add_caller` | bool | `false` | caller file:line を付ける (debug 用) |

```yaml
internal:
  logger:
    level: debug
    format: text
    no_color: false
    add_caller: true
```

### `settings.enable_stats`

`true` で action ごとの統計 (`stats_map`) と slot ごとの呼び出し統計 (`slot_stats_*`) を有効にします。
vinberod は BPF のロード時に `const volatile enable_stats` を設定します。
既定の `false` では verifier が統計の書き込み処理を除くため、パケット処理に負荷がかかりません。

```yaml
settings:
  enable_stats: true
```

有効化しないと `vinbero stats show` / `stats slot show` は全ゼロを返します。各カウンタの意味と切り分け手順、`bpf-ninja` を使ったパケット単位の追跡については [troubleshooting.md](troubleshooting.md) を参照してください。

### `settings.pin_maps.*`

制御状態 BPF map を `/sys/fs/bpf/` に pin して **daemon 再起動後もデータを残す**オプション。デフォルト無効 (従来通り in-memory)。詳細と運用上の注意は [persistence.md](persistence.md) を参照。

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `enabled` | bool | `false` | pin を有効化 |
| `path` | string | `/sys/fs/bpf/vinbero` | pin 先ディレクトリ (bpffs 上) |

```yaml
settings:
  pin_maps:
    enabled: true
    path: /sys/fs/bpf/vinbero
```

pin 対象は `pkg/bpf/bpf.go` の `pinnedControlMaps` に並ぶ制御 map です。SID (`sid_function_map`、`sid_aux_map`)、headend (`headend_v4_map`、`headend_v6_map`、`headend_l2_map`)、FDB と bd_peer、MUP F-TEID、`dx2v_map`、`sr_policy_map`、ECMP group、`service_ingress_map` と、それぞれの owner map がこれにあたります。Ethernet Segment の `esi_map` と `esi_peer_map` (`pinnedRebuiltMaps`) も pin しますが、中身を残すのは graceful restart だけで、layout の違う pin は起動を止めずに作り直します ([persistence.md](persistence.md#ethernet-segment))。stats / slot_stats / PROG_ARRAY / `ecmp_live_map` などは pin しません (`settings.graceful_restart` では、PROG_ARRAY を load ごとの名前で pin します。[persistence.md](persistence.md#xdp-program-の-attach))。既存の pin を使える条件 (key サイズを含む) は [persistence.md](persistence.md#pin-の互換条件) を参照してください。

### `settings.graceful_restart.*`

vinberod を再起動しても (計画した停止でも crash でも)、転送を続けるためのオプションです。XDP / TC の link を pin して停止の間も attach したままにし、BGP で学んだ経路の転送を受け直すまで続けます。デフォルト無効で、`settings.pin_maps.enabled` が必要です (無ければ設定の読み込みで失敗します)。仕組みと対象は [persistence.md の graceful restart](persistence.md#graceful-restart) と [srv6_bgp.md の graceful restart](srv6_bgp.md#graceful-restart) を参照してください。BGP を使わない daemon でも、data plane の保持は効きます。この load の tail-call の table を pin できないときは、link も pin しません。vinberod は `graceful restart: the data plane detaches when vinberod stops` を log に出し、その実行の停止で data plane が外れます。

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `enabled` | bool | `false` | graceful restart を有効にする |
| `restart_time_sec` | uint32 | `120` | BGP の Graceful Restart Capability で相手に伝える Restart Time (1..4095 秒)。再起動した vinberod が、相手の End-of-RIB を待って前回の状態を保つ上限にも使います |
| `families` | 文字列の list | すべて | Graceful Restart を negotiate する family。`vpnv4`、`vpnv6`、`evpn`、`sr_policy_ipv6`、`mup_ipv4`、`mup_ipv6`、`ipv4_unicast`、`ipv6_unicast` と `bgp.global.opaque_families` の名前を書けます。キーがなければ、そのすべてです。BGP-LS も含めるには `ls` を明示します。`enabled` のとき、知らない名前があると設定の読み込みで失敗します |
| `long_lived.enabled` | bool | `false` | Long-Lived Graceful Restart (RFC 9494) も negotiate する。`enabled` が必要です |
| `long_lived.restart_time_sec` | uint32 | `3600` | 相手に伝える Long-lived Stale Time (1..16777215 秒)。Restart Time が尽きたあと、相手がこの node の経路を LLGR_STALE として保つ長さです |
| `long_lived.families` | 文字列の list | Graceful Restart の family | Long-Lived Graceful Restart を negotiate する family。Graceful Restart が有効な family から選びます。ここで `ls` を指定するときは `graceful_restart.families` にも `ls` を入れます |

```yaml
settings:
  pin_maps:
    enabled: true
  graceful_restart:
    enabled: true
    restart_time_sec: 120
```

相手の vinberod も有効にすると、互いの再起動の間、相手の経路を保ちます。

`long_lived` を有効にすると、Restart Time が過ぎた相手の経路を Long-lived Stale Time の間保ち、LLGR_STALE を付けて届け直します。転送に使う組み込みのすべての family (`vpnv4`、`vpnv6`、`ipv4_unicast`、`ipv6_unicast`、`sr_policy_ipv6`、`evpn`、`mup_ipv4`、`mup_ipv6`) で、applier は RFC 9494 §4.4 のとおり LLGR_STALE の付かない経路を付いた経路より優先し、NO_LLGR の付いた stale の経路は削除します。MUP では、複数の RD が共有するエントリをどの RD のセッションが持つかもこれで決まります ([srv6_bgp.md](srv6_bgp.md#srv6-mup-mobile-user-plane))。

peer に `passive: true` を指定した場合や group からその設定を引き継いだ場合、再起動後は相手からの接続を待ちます。相手によっては Restart Time が過ぎるまで接続してこないので、[srv6_bgp.md の graceful restart](srv6_bgp.md#graceful-restart) を参照してください。

### `settings.state_path`

ネットワークリソース (Bridge / VRF) の **管理状態を永続化する JSON ファイル**。詳しくは [persistence.md](persistence.md) を参照。

| 型 | デフォルト | 説明 |
|---|---|---|
| string | `/var/lib/vinbero/state.json` | state ファイルパス |

```yaml
settings:
  state_path: /var/lib/vinbero/state.json
```

### `settings.fdb_aging_seconds`

End.DT2 が学習したリモート MAC など、動的な FDB entry を削除するまでの秒数です。
`0` 以下でも学習は続きますが、リモート MAC は時間が経っても削除されません。
tc モードで bridge が保持するローカル MAC の寿命は bridge の `ageing_time` で決まります。
それ以外のローカル MAC は、`0` 以下でも [XDP モードの BD](bum_mode.md) や [監視中の bridge](bridge_domain.md) では 300 秒で削除されます。

| 型 | デフォルト |
|---|---|
| int | `300` (5 分) |

```yaml
settings:
  fdb_aging_seconds: 300
```

### `settings.sid_hold_time_sec`

削除した SID のアドレスを元の所有者のために保留する秒数を指定します (uint32、0〜86400)。
既定の `0` はすぐに解放し、起動時に以前の保留も解除します。
次の例では 60 秒間保留します。

```yaml
settings:
  sid_hold_time_sec: 60
```

保留中は SID の entry を保留の印に置き換え、同じ所有者だけに再登録を許します。
`vinbero sid hold list` で確認し、`vinbero sid hold release` で解除できます。
BGP、EVPN、`vinbero sid create --locator-ref`、plugin が locator から自動で割り当てるときは、他者の保留を避けて次の function を試します。
他者の保留中の function を明示すると保留中というエラーになります。

plugin の SID は、記録された plugin 名、SID 名とその世代、decap 先の VRF が一致すれば、module を差し替えても同じアドレスを使えます。
SID の登録時に decap 先の VRF ID が未保存だと所有者を特定できず、保留が終わるまで誰も使えません。
同名の VRF を作り直した場合も、旧 SID を使いながら同名の SID を別のアドレスに移して世代が変わった場合も、元のアドレスは取り戻せません。

再起動後も保留するには `settings.pin_maps.enabled: true` を指定します。
期限は保存しないため、起動時に pin した map で見つけた印から改めて指定秒数を数えます。
既定の pin なしでは、保留を設定すると起動時に警告が出ます。
停止時に保留が切れ、他の node がまだ送信中でも別の VRF や plugin にアドレスが渡り得ます。

保留の印は、既定 VRF でより長い SID に一致しない IPv6 パケットを SRv6 以外も含めて捨てます。
`::/0` などで広範囲の通信を止めないよう、/48 未満は即時に解放して info に記録し、旧版の保留も起動時に解除します。
通常の SID は /48 以上です (F3216 の uN、uT、End.LBS は /48)。
短い classic locator や短い block の REPLACE-C-SID (block 16、node 8、function 8 なら /32) も同じ基準です。

[満杯の LPM trie の更新を拒む kernel](getting_started.md#前提条件) では、`sid_function_map` が満杯だと削除してから印を書きます。
書けなければ保留せず、`SID removed without a hold` と警告します。
所有者が取り戻す際に削除後の SID も印も書けなければ、印のない保留になり、再起動で消えます。
他者は同じアドレスを使えませんが、より短い prefix の SID は登録でき、該当するパケットはその SID に届きます。

### `settings.l2.*`

Bridge Domain の BUM 複製モード。詳細は [bum_mode.md](bum_mode.md) を参照してください。

| フィールド | 型 | デフォルト | 説明 |
|---|---|---|---|
| `bum_mode` | string | `tc` | 全 BD の既定。`tc` か `xdp`。`xdp` は `internal.bpf.device_mode` が `generic` か `driver` のときに使え、PREEMPT_RT のカーネルでは使えない。generic XDP の broadcast のコピーがバッファを共有するカーネルでは、起動時に検出して tc で動く |
| `bridge_domains[].bd_id` | uint16 | - | 設定を上書きする BD (1〜65535、重複不可) |
| `bridge_domains[].bum_mode` | string | 既定に従う | その BD のモード |
| `bridge_domains[].max_learned_macs` | uint32 | `0` (上限なし) | その BD が `fdb_map` に持てる動的なエントリーの数の上限。data plane が circuit や core から学習した MAC と、kernel の bridge が通知した MAC を数えます (bridge 自身の FDB には上限を設けません)。上限を超えると、新しい MAC からのフレームは転送しますが MAC は `fdb_map` に書かず、その MAC 宛てのフレームは flood します。tc モードの BD では、bridge が学習した port にそのフレームを届けます。route や RPC が書いたエントリーは数えません |

```yaml
settings:
  l2:
    bum_mode: xdp
    bridge_domains:
      - bd_id: 200
        bum_mode: tc
      - bd_id: 300
        max_learned_macs: 500
```

`fdb_map` は全 BD の MAC で共有する 1 つの table です (`settings.entries.fdb.capacity`)。上限がないと、多くの送信元 MAC からフレームを送る circuit が 1 つあれば table が埋まり、どの BD も新しい MAC を学習できなくなり、route や RPC によるエントリーの書き込みも失敗します。`max_learned_macs` で BD ごとの取り分を抑えられます。vinberod がエントリーを消すと (ageing、circuit の喪失、bridge の通知、flush)、その分はすぐに空きます。上限は厳密ではありません。同時に学習する CPU があるときや、vinberod が数を書く間に data plane が数を足したときは、30 秒ごとに数え直すまで、BD が上限をいくらか超えることがあります。上限に達した BD では、ほかの PE からこの PE に移ってきたホストも引き継ぎません。ほかの PE の RT2 のエントリーは、その PE が RT2 を取り下げるまで残ります。BD が上限に達すると vinberod は warning を log に出します。

ageing で古い entry を削除したあとも `fdb_map` が満杯なら、vinberod は warning を 1 回出します。XDP が学習した MAC も数に含みます。bridge からの登録が `E2BIG` で失敗したときも同じ warning を出し、次の ageing 以降に空きを確認すると info を出します。`settings.fdb_aging_seconds: 0` で、登録した bridge、xdp モードの BUM、ローカル MAC の通知先、ローカル MAC を引き取る経路の applier がどれもない場合、ローカルの ageing は map を走査しません。bridge のない tc モードの headend でも XDP は MAC を学習します。このときに XDP の学習で map が埋まっても warning は出ません。

すぐに空きを作るには、不要な FDB entry を削除します。pin した map の `settings.entries.fdb.capacity` を増やすには、転送を止める時間を確保して [map を作り直し](persistence.md#pin-した-map-の作り直し)、状態を入れ直します。capacity だけを変更すると起動できません。

### `settings.entries.*.capacity`

`capacity` は 0〜4294967295 の整数で指定します。
`ecmp_group.capacity` は 1 group に 8 path 分の領域が必要なため、上限は 536870911 です。

各 BPF map の `max_entries` で、ロード時に決まります。キーがなければ下の表のデフォルトになり、ELF にコンパイルした値より小さいことがあります。ELF では `fdb_map` が 8192、ECMP group の table が 4096 (`ecmp_path_map` は 32768) ですが、ロード時は 1024 (`ecmp_path_map` は 8192) です。`capacity: 0` と書くと ELF の値のままです。pin した map は作ったときの大きさのままなので、capacity を変えると pin と合わなくなります ([persistence.md](persistence.md#pin-の互換条件))。

| キー | デフォルト | 対応 map |
|---|---|---|
| `sid_function.capacity` | `1024` | `sid_function_map` (LPM_TRIE), `sid_function_owner_map`, `sid_aux_map`, `aux_owner_map`, `plugin_endt_vrf_map` |
| `headendv4.capacity` | `1024` | `headend_v4_map`, `headend_v4_owner_map` |
| `headendv6.capacity` | `1024` | `headend_v6_map`, `headend_v6_owner_map` |
| `local_prefix.capacity` | `16384` | pin しない `local_prefix_v4_map` と `local_prefix_v6_map` それぞれの上限。[長い prefix](vrf.md#connected-prefix-と自分のアドレス) を優先します。同じ長さなら operator や plugin の entry と MUP の gate、local prefix、BGP 経路の順です。 |
| `headend_l2.capacity` | `1024` | `headend_l2_map`, `headend_l2_ext_map`, `bd_local_esi_map`, `bd_es_port_map` |
| `fdb.capacity` | `1024` | `fdb_map`, `fdb_owner_map`。全 BD の MAC で共有します (`settings.l2.bridge_domains[].max_learned_macs` を参照) |
| `bd_peer.capacity` | `1024` | `bd_peer_map`, `bd_peer_owner_map`, `bd_peer_reverse_map`, `bd_peer_l2_ext_map` |
| `vlan_table.capacity` | `1024` | `dx2v_map` |
| `sr_policy.capacity` | `1024` | `sr_policy_map` |
| `ecmp_group.capacity` | `1024` | `ecmp_group_map`, `ecmp_group_owner_map`, `ecmp_live_map` (`ecmp_path_map` はこの 8 倍) |
| `service_ingress.capacity` | `1024` | `service_ingress_map` と `ad_cache_map` (どちらも proxy circuit がキー) |
| `max_segments` | `10` | 効果はありません。segment list は最大 10 個で、data plane の build 時に決まります。別の値も受け付け、vinberod は起動時に warning を出します |

```yaml
settings:
  entries:
    sid_function:
      capacity: 8192
    fdb:
      capacity: 65536
```

### `settings.cplane_plugins.*`

[control-plane plugin](cplane-plugin.md) を登録して実行するには、vinberod を `--bgp-enabled` で起動します。
`enabled` は登録の保存と復元を切り替えます。
BGP を無効にしても、`enabled: true` なら保存済みの local SID は予約されますが、plugin は復元されません。

`quotas` は plugin ごとに保持できる件数、`limits` は実行時の上限を決めます。
どちらも各項目を省略するか `0` にすると既定値を使います。

| キー | デフォルト | 説明 |
|---|---|---|
| `enabled` | `true` | `true` なら登録を `path` に保存し、BGP の起動時に復元する。`false` でも BGP が動いていれば登録と実行ができるが、登録はメモリにしか残らず、再起動で失われる |
| `native_enabled` | `true` | daemon に組み込んだ native controller の登録を許す |
| `path` | `/var/lib/vinbero/cplane-plugins` | 登録の保存先。directory がなく作れないときも起動は止めず、store なしで動いて plugin の RPC を断る ([persistence.md](persistence.md)) |
| `quotas.max_headend_entries` | `4096` | plugin ごとに、group を含む v4 と v6 の headend の key、MUP uplink、EVPN peer、MAC entry を合計する。同じ内容の service 宣言は 1 つの key を共有する。逆引きの entry、共有する MUP gate と graceful restart のためだけに残している EVPN peer と MAC entry は数えない。負の値で無制限。1 回の宣言は 131072 件まで。quota にかかわらず、family ごとの数が headend map の容量 (`headendv4.capacity` / `headendv6.capacity`、既定 1024) を超える宣言は、追加と更新を拒否する |
| `quotas.max_ecmp_groups` | `256` | plugin ごとに [受け入れた宣言](cplane-plugin.md#headend-の経路の切り替え) に含まれる異なる path 集合の数。両 family の合計。撤去待ちを含め、全 plugin で 1024 group まで。差し替えには空きが 1 つ必要。BGP の group は追い出さない |
| `quotas.max_probe_targets` | `256` | plugin ごとに受け入れた宣言に含まれる probe の宛先と通過する segment 列の組み合わせの数。prober が無効でも数える。どちらの plugin ごとの上限も負の値で無制限 |
| `quotas.max_advertised_routes` | `4096` | 1 plugin が広告できる経路の数。負の値で無制限。1 回の宣言は 131072 件まで |
| `quotas.max_local_sids` | `256` | 1 plugin が確保できる local SID の数。負の値で無制限。1 回の宣言は 131072 件まで |
| `quotas.max_observed_keys` | `1024` | 1 回の登録で許可する `link`、`route`、`peer` の key 数の合計の上限。`self` は対象外。1〜1024 の範囲外は既定値を使う。まだ存在しない key も数えるので、登録を拒否されたら link のパターン、prefix、peer を絞る。この 3 つの topic には 1024 byte 以上の buffer が必要 |
| `quotas.max_map_entries` | `131072` | controller が全 map に宣言する key の合計。0 は既定値、負の値で quota を外す。1 回の宣言には byte 上限と 131072 件の上限が残る |
| `quotas.max_sr_policy_candidates` | `256` | plugin ごとの (color, endpoint) の組数の上限。負の値で quota を外しても、1 回の宣言は 131072 件まで |
| `quotas.max_publications` | `1024` | plugin ごとの公開値の件数。負の値でこの quota を外せます。key は 1～256 byte、値は 4096 byte までです。1 回の宣言は 65536 件までで、値の合計は 4 MiB までです。 |
| `sr_policy_pool` | `256` | node 全体で plugin の candidate がある key の数の上限 (1〜1024)。複数の plugin が同じ key を使っても 1 件と数える。map の 1024 件を LOCAL と BGP とで共有し、plugin 用の枠は予約しない |
| `limits.max_module_bytes` | `16777216` (16 MiB) | 読み込む WASM module の大きさの上限 |
| `limits.max_memory_pages` | `1024` (64 MiB) | WASM の linear memory の上限。単位は 64 KiB の page。最大 65536 (4 GiB) で、それを超える値は起動時に拒否する |
| `limits.call_timeout_ms` | `2000` | guest を 1 回呼ぶときの時間の上限。guest の code とそのための host の処理を数え、commit がほかの plugin の reconcile を待つ時間は数えない。超えると instance を作り直す |
| `limits.max_buffer_bytes` | `4194304` (4 MiB) | 1 回の event batch や返り値、`apply_put` の chunk の大きさの上限。Go SDK は chunk を 32 KiB までにまとめるので、32768 未満にすると、daemon は起動時に warning を出し、native の controller は chunk をこの上限に合わせます。WASM の plugin の大きすぎる chunk は拒否し、log に出します |

```yaml
settings:
  cplane_plugins:
    limits:
      max_memory_pages: 2048   # 128 MiB
```

宣言ごとに、各 headend map の容量に収まるように entry 数を決めてください。
容量を超えると、vinberod はその宣言の headend の entry を 1 件も書かずに書き込みを拒否します。
合成の宣言では、この時点ですでに以前の経路を撤回し、新しい宣言にない service の entry を削除していることがあります。
書き込みを拒否しても、これらの経路や entry は元に戻りません。

`max_local_sids` を下げて再起動すると、新しい quota より多くの local SID を持ったままの plugin があり得ます。そうした plugin でも、拒否するのは持っている数を増やす宣言だけです。持っている数を超えない宣言は受け付けます。同じ集合や減らした集合のほか、名前を入れ替えた集合も通ります。plugin は quota に向けて減らせ、scope を狭めたときの撤去も止まりません。持っている数は `vinbero plugin cplane stats` の `SIDS` 列に `持っている数/quota` で出ます。

`limits` は登録の時点の値を登録と一緒に保存します。再起動後の restore は保存した値を使うので、設定を変えた値はその後に登録した plugin に効きます。登録済みの plugin に当てるには登録し直します。設定で指定しなかった項目は保存せず、その時点の設定か既定値を使います。native controller は `max_module_bytes` と `max_memory_pages` の対象外で、`call_timeout_ms` は host の関数を呼んだときと処理が戻ったときに確かめるだけです (実行中の処理は止めません)。

`max_memory_pages` は WASM の instance ごとに linear memory の上限を決めます。
上の `2048` は 128 MiB、既定の `1024` は 64 MiB で、既定のまま 8 個動かすと最大 512 MiB です。
`vinbero plugin cplane stats` の [`MEM_PAGES`](cplane-plugin.md#運用) で現在、ピーク、上限の page 数を確認できます。

上限まで事前に確保することはなく、guest がメモリを再利用できれば上限を上げても使用量は増えません。
ただし、異常な plugin や呼び出し中に GC が進まない旧 SDK の module は上限まで使うことがあります。
daemon の Go heap で拡張中の新旧 buffer が重なると、RSS が増加分の約 3 倍増えることがあります。
同名で再登録すると、新しい instance を作ってから古い方を閉じるので、linear memory も table も一時的に 2 個分必要です。

WebAssembly の table には別の固定上限があります。
1 instance の合計で 1,048,576 entry までです (wazero の Go heap で 1 entry 8 byte、計 8 MiB と `table.grow` 用の余剰分)。
SDK の例は table 1 個で Go は約 6,400〜8,300 entry、TinyGo は数百です。
初期値の合計が上限を超えると登録を拒否し、上限を表示します。
残りは table 順に、宣言した最大値まで各初期値に加えます。
割り当てを超える `table.grow` は失敗し、guest に -1 を返します。

host は compile 前に次の固定上限を検査し、超過時は上限を示して登録を拒否します。
その前に、section、名前、関数や element、data の vector の長さや件数が module の byte 数に収まらない宣言も拒否します。
wazero が検査前にメモリを確保するためです。

| module が宣言するもの | 上限 | SDK の例での最大 |
|---|---|---|
| 関数 1 つの local | 50,000 | 671 (TinyGo。Go では 20) |
| 全関数の local | 1,048,576 | 18,400 ほど |
| 関数の型の引数 | 1,000 | 60 (TinyGo。Go では 9) |
| 関数の型の戻り値 | 16 | 1 |
| 関数 1 つの block、loop、if (host が置く code (counter の差し引き 1 つを 2 つと数える) と、型が関数の型である block の引数と戻り値を含む) | 10,000 | 2,448 (Go。TinyGo では 1,771) |
| 型 | 10,000 | 98 |
| import | 10,000 | 25 |
| 関数 | 100,000 | 4,133 |
| table | 100 | 1 |
| global | 1,000 | 8 |
| 可変の global | 100 | 8 (Go。TinyGo では 1) |
| export | 10,000 | 13 |
| element segment | 10,000 | 1 |
| 全 element segment の entry | 1,048,576 | table の大きさより少ない |
| data segment | 1,048,576 | 71,761 |
| name section の entry | 1,048,576 | 1,310 (TinyGo。Go は書かない) |

host が受け付けるのは WebAssembly 2.0 の encoding です。
table や global を import する module は登録できません。
`max_module_bytes` は読み込む module の大きさの上限です。
host は compile の前に、`call_timeout_ms` で呼び出しを止めるための終了検査を module に挿入します。
挿入後の大きさが元の 3 倍に 64 KiB を足した値を超えると、この上限を示す error で登録を拒否します。

compile には module の大きさを大幅に上回る memory が必要になることがあります。
`call_timeout_ms` は compile の時間には適用されません。
WASM の登録時は 1 件ずつ compile します。
登録要求を取り消すと呼び出し元にはすぐに制御が戻りますが、次の登録は実行中の compile が終わるまで待ちます。
compile 中でも plugin の登録を解除したり daemon を停止したりできます。

上限の目安として、MUP の合成 controller (`sdk/examples/cplane-route-composition`) で session (ST1) の数ごとに測った linear memory の大きさ (replay と 200 回の更新の後、複数回の最大) を示します。

| session | Go 1.27.3 で build | Go 1.25.5 で build |
|---:|---:|---:|
| 512 | 12 MiB | 14 MiB |
| 2,048 | 19 MiB | 24 MiB |
| 4,095 | 26 MiB | 32 MiB を超えることがある (最大 36 MiB を観測) |
| 8,192 | 44 MiB | 48 MiB |
| 16,384 | 64 MiB を超える | 64 MiB を超える |

既定の 64 MiB は、この controller の 8,192 session 分の memory に当たります。その session 数を持つには、ほかの上限も合わせて上げます。

- `max_paths` (input policy、既定 4096) を session の数に ISD などの経路を足した数以上に。
- `quotas.max_headend_entries` (既定 4096) を下りの entry と上りの entry の合計以上に (共有される MUP の gate は数えません)。
- `max_memory_pages` (既定 1024、64 MiB) を、その session 数について上の表が示す MiB の 16 倍 (1 MiB は 16 page) 以上にし、余裕を足す。
- `headendv4.capacity` と `headendv6.capacity`（既定は各 1024）は、family ごとに下りの entry 数を数えて決めます。
  IPv4 では VRF ごとに、上りの endpoint のアドレス 1 つにつき `/32` を 1 件足します。
  同じ VRF で同じアドレスを使う上りはこの entry を共有します。
  pin した map の容量を変える前に、[map を作り直す](persistence.md#pin-した-map-の作り直し)時間を確保してください。
  容量が合わないと vinberod は起動できません。
- `call_timeout_ms` (既定 2000): replay の後に経路が変わる呼び出しは毎回すべての session を評価し直し、replay を終えてすべての session を初めて評価する呼び出しが最も長くかかります。負荷の高い server の 2 core では、8,192 session で既定の大半を使い、16,384 session で超えました。8,192 前後より多い session を持つときや、遅い host、負荷の高い host では、memory と合わせて上げます。

timeout を過ぎた呼び出しは instance を止めて出力を撤去し、再起動後の replay も同じだけかかるので、再起動を繰り返した後に plugin は止まったままになります。

host は call timeout を WASM の instance に configure の envelope で渡し、SDK の評価はそれに合わせて許す work を決めます (2 秒で 2^19 単位、同じ割合で 2^31 - 1 単位まで)。この field を読む SDK で作った guest では、timeout を上げると、評価が入力を不完全だと報告するまでに行える work も増えます。

controller、build の toolchain、host で値は変わるので、実際の値は harness の `MemoryStats`、`MEM_PAGES`、replay にかかる時間で確かめ、余裕を足して決めます。input の上限そのものは [route API の大きさ](../../../sdk/cplane-route-api.ja.md) にあります。

### `settings.validate.*`

`PluginRegister` が、data plane の読む map への書き込みを validator が見つけた plugin をどう扱うか。

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `ro_enforce` | string | `warn` | `PluginRegister` が、validator の見つけた書き込みをどう扱うか。`warn` は log に出して登録を続けるが、`BPF_F_RDONLY_PROG` を持つ共有の読み取り専用 map 25 個への書き込みは kernel が拒否するので、読み込めるのは `headend_l2_ext_map` と、[plugin-sdk.md](plugin-sdk.md#kernel-が拒否する-ro-map) に並ぶ helper 経由の書き込みだけです。integrity map (`sid_function_map`、`sid_aux_map`、`tailcall_ctx_map`、`fdb_map`、`bd_peer_map`、`bd_peer_reverse_map`、`esi_peer_map`、`mup_uplink_v4_map`、`mup_uplink_v6_map`、`sr_policy_map` と dispatch の PROG_ARRAY 4 つ) への書き込みは、このキーによらず拒否します。`enforce` はどちらの登録も拒否します。空の値は warning を出さずに `warn` として扱い、それ以外の値は warning を出して `warn` として扱います |

`vinbero plugin validate` は、このキーによらず常に `enforce` として報告します ([plugin-sdk.md](plugin-sdk.md#kernel-が拒否する-ro-map))。

続いて `bgp.*` の各セクションです。in-process の speaker は `--bgp-enabled` のときだけ動きますが、この section はその場合もそうでない場合も起動時に読み、検査します (キー、peer の timer、`vrf_bindings`)。ファイルは起動時に読むので、変更は次の起動で効きます。それぞれの値で protocol がどう動くかは [srv6_bgp.md](srv6_bgp.md) にあります。

### `bgp.global.*`

speaker 自身の identity と、何を originate するかの設定です。

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `local_asn` | uint32 | — | この node が名乗る AS |
| `router_id` | string | — | BGP Identifier で、IPv4 の address です。BGP を有効にしたときは必須で、正しい値が無いと speaker は起動しません |
| `listen_port` | int32 | `-1` | 相手からの session を受ける TCP の port。`-1` は listener を開かず、host の BGP daemon と同居して自分からだけ接続します。`0` は 179 です。listener は設定した peer を追加した後に開きます |
| `source_locator` | string | — | locator の名前。BGP が設定した headend は、この locator の base を SRv6 encap の外側の送信元に使います。prober も `next_hop` を省略したときだけこの base を使います。先に受けた経路は locator の登録時に書き込みます |
| `auto_advertise` | bool | `false` | binding の `redistribute` が選ぶ VRF 内の経路を、`BgpRouteService` の呼び出しなしで広告する |
| `evpn_auto_advertise` | bool | `false` | ローカルで学習した bridge の MAC (RT2)、bridge domain の RT3、`rd` を持つ local attached の Ethernet Segment ごとの RT4 を、RPC なしで広告する |
| `next_hop` | string | — | exporter が originate する経路の BGP next hop。EVPN の RT4 だけは、どの PE も DF の候補を同じ順に並べられるよう、Ethernet Segment の `local_pe_src_addr` を使います。この PE 自身の、local な interface に付いた address です。`auto_advertise` では必須で、広告に使える IPv6 address が無いと exporter は起動しません。EVPN auto-advertise でも、これが無いと bridge domain を有効にできませんが、起動時はその失敗を log に出して node の残りは起動します。IPv4、`::`、loopback、link-local、multicast は拒否し、locator の base は使えません |
| `underlay_redistribute` | 文字列の list | 空 | main table の IPv6 prefix を IPv6 unicast として広告する protocol。`connected` (kernel の経路) と `static` (`RTPROT_STATIC` だけ。`ip route add` をそのまま使うと `RTPROT_BOOT` になり、広告しません)。空なら underlay の広告はしません。`auto_advertise` のときだけ効きます |
| `underlay_max_prefixes` | uint32 | `0` | 広告する underlay の prefix の上限。0 で無制限 |
| `sr_policy_max_policies` | uint32 | `0` | `SrPolicyService` が持つ local の SR Policy の上限。0 で無制限。超える作成は、このキーを示す error で失敗します |
| `mup_max_routes` | uint32 | `0` | `MupService` が originate する local の MUP 経路の上限。0 で無制限。超える作成は、このキーを示す error で失敗します |
| `mup_default_allow` | bool | `false` | import RT に一致しない T1ST と T2ST を global VRF に入れる |
| `opaque_families[]` | list | 空 | plugin が定義する MP-BGP の family。session の開始前に登録します (下記) |

T1ST と T2ST は `mup_ipv4` と `mup_ipv6` に分けて絞り込みます。
対象は、いずれかの binding に RT が 1 つ以上ある family です。
export 専用の RT も数えます。
`mup_ipv4: {}` のような空の指定では RT は増えません。
import RT に一致しない経路は、その family に RT がないか `mup_default_allow` が `true` なら global VRF に入ります。
それ以外の場合、一致しない経路は破棄します。
ISD と DSD はこの絞り込みの対象外です。

他の PE が End.DT2 でこの PE の背後の MAC を学習できるのは、`source_locator` と各 EVPN binding の `default_locator` の base が同じときだけです。
base が異なると vinberod は警告を出しますが、広告は続けます。
この PE が RT2 で広告した MAC は、他の PE の FDB に入ります。広告していない MAC は学習されず、その MAC 宛ての unicast は flood されます。

```yaml
bgp:
  global:
    local_asn: 65000
    router_id: 10.0.0.1
    listen_port: 179
    source_locator: LOC1
    auto_advertise: true
    evpn_auto_advertise: true
    next_hop: "2001:db8::1"
```

`auto_advertise` のとき、`redistribute` の無い binding は、VRF 自身の prefix (VPN と RT5) については受信だけになり、ある binding は並べた protocol の prefix を広告します ([srv6_bgp.md](srv6_bgp.md#広報と取り消し))。これは EVPN の自動広告を止めません。`evpn_auto_advertise` では、EVPN の export RT を持つ binding がその bridge domain の RT2 と RT3 を広告し、`rd` を持つ local attached の Ethernet Segment がそれぞれ RT4 を広告します。

### `bgp.global.opaque_families[]`

NLRI を control-plane plugin が定義する family です。session の開始前に GoBGP へ登録するので、`families` の list、policy の statement の `conditions.families`、graceful restart のキーから名前で指定でき、RD を持つ family は `vrf_bindings` からも指定できます。

`ls` は BGP-LS のために予約しています。以前の設定で opaque family に `ls` と名付けていた場合、BGP が無効なら `vinberod` はその宣言を読み飛ばし、警告を 1 回出します。BGP を有効にする前に family の名前と参照先を変更してください。名前が重複したままでは起動できません。

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `name` | string | — | `families` と status で使う名前。必須で、組み込みの family の名前は使えません |
| `afi` / `safi` | uint16 / uint8 | — | AFI と SAFI。どちらも 0 以外で、組み込みの family が使う組み合わせは使えません |
| `fixed_len` | int | `0` | NLRI の byte 数。0 は長さで区切る形式です |
| `header_before_len` | int | `0` | 長さの field より前の byte 数 |
| `length_field_len` | int | `0` | 長さの field の byte 数。`fixed_len` が 0 のときは 1 か 2 で、`fixed_len` とは併用できません |
| `key_bytes` | int | `0` | NLRI のうち key になる byte 数 (下記) |
| `has_rd` / `rd_offset` | bool / int | `false` / `0` | NLRI が RD を持ち、その位置がこの byte 目です (0..248) |

NLRI は 256 byte までです。これらの規則に反する指定は起動を止めます。

固定長の場合は `fixed_len` を指定し、`header_before_len` と `length_field_len` は省略します。
NLRI の先頭から `key_bytes` byte が key です。
`key_bytes` の上限は `fixed_len` です。
0 なら NLRI 全体を使います。

長さで区切る形式（`fixed_len: 0`）でも、`key_bytes: 0` なら NLRI 全体が key です。
0 以外の `key_bytes` は `header_before_len + length_field_len` 以上で、かつ `length_field_len` より大きい値にします。
NLRI の先頭からその byte 数だけ取り、長さの field を除いたものが key です。
header がなく長さが 1 byte なら、`key_bytes: 1` は key が空になるため指定できません。
`[2,44,45]` に `key_bytes: 2` を指定すると key は `44` です。

`has_rd: true` のときは、どちらの形式でも RD の 8 byte すべてを key に収めます。
RD と長さの field は重ねられません。

### `bgp.peers[]`

neighbor 1 つにつき 1 つの entry です。`neighbor` と `neighbor_interface` はどちらか一方だけを書きます。Hold Time と KEEPALIVE の間隔は次の節にあります。

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `neighbor` | string | - | 相手の unicast IP address |
| `neighbor_interface` | string | — | この interface の link-local の neighbor と組む unnumbered peer (下記)。15 文字以下の表示可能な ASCII で、空白、`/`、`%` は使えません |
| `peer_group` | string | — | 設定を引き継ぐ `bgp.peer_groups[]` の entry |
| `peer_asn` | uint32 | — | 相手の AS |
| `description` | string | — | peer の status に出す自由な文章 |
| `local_address` | string | — | session の送信元 address |
| `remote_port` | uint32 | `0` (179) | 相手の TCP port。0..65535 で、0 は 179 |
| `families` | 文字列の list | 空 | negotiate する family。`vpnv4`、`vpnv6`、`ipv4_unicast`、`ipv6_unicast`、`sr_policy_ipv6`、`evpn`、`mup_ipv4`、`mup_ipv6`、`ls` と `bgp.global.opaque_families` の名前。空なら peer group の list、それが無ければ相手の address の unicast family (unnumbered peer では両方) |
| `passive` | bool | `false` | 自分からは接続せず、相手の接続だけを受ける |
| `connect_retry_sec` | uint32 | `5` | ConnectRetry の timer |
| `add_paths_receive` | bool | `false` | ADD-PATH receive (RFC 7911) を negotiate し、1 つの prefix に複数の path を受け取れるようにする |
| `ebgp_multihop` | uint32 | `0` | multihop の eBGP session の TTL (0..255)。0 は single-hop です |
| `admin_down` | bool | `false` | peer を設定したまま、session を開始しない |
| `auth.*` | block | — | TCP-MD5 か TCP-AO (下記) |
| `bfd.*` | block | — | BFD (下記) |

link の準備ができていない unnumbered peer は、起動を止めずに pending として待ちます (timer の次の節)。

BGP-LS (AFI 16388、SAFI 71) を受け取るには、専用の peer に `families: [ls]` を設定するか、既存の一覧に `ls` を加えます。
peer group から `ls` を継承することもできます。
デフォルトの unicast family だけでは LS は有効になりません。
plugin は LS の経路を読むだけですが、GoBGP は受け取った経路を別の LS peer に広告することがあります。
広告を止めるには、export policy で `conditions.families: [ls]` と `actions.disposition: reject` を指定し、LS の経路を受理する規則より前に置きます。
[plugin に渡す](cplane-plugin.md#bgp-ls-の-topology-を受け取る)には、input policy で受信元の peer と `max_paths` を指定します。
1,000 node で約 8,000 path なら 16,384 以上を指定します。
読み取り専用の例は SR Policy の entry を消費しません。

### `bgp.peers[]` の timer

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `hold_time_sec` | uint32 | `90` | OPEN で申し出る Hold Time。3 から 65535 まで。0 は省略と同じ |
| `keepalive_sec` | uint32 | `hold_time_sec` の 3 分の 1 (秒未満は切り捨て) | session の Hold Time が `hold_time_sec` のときの KEEPALIVE の間隔。`hold_time_sec` より小さくする。0 は省略と同じ |

Hold Time は、両端が OPEN で申し出た値の小さいほうになります。相手が 0 を申し出た session では、KEEPALIVE を定期的に送りません。相手が短い Hold Time を申し出たときは、`keepalive_sec` によらずその 3 分の 1 の間隔で KEEPALIVE を送ります。`hold_time_sec` だけを短くした場合も、省略した `keepalive_sec` はその 3 分の 1 (秒未満は切り捨て、`hold_time_sec: 5` なら 1 秒) になります。以前の版は省略された `keepalive_sec` を 30 秒とし、範囲を検査しませんでした。そのため、`hold_time_sec: 9` だけを書き、相手がそれより長い Hold Time を申し出た session は、UPDATE が 9 秒途切れると相手に切られ、65535 を超える `hold_time_sec` は OPEN で切り詰められていました。範囲を外れる値と、`hold_time_sec` 以上の `keepalive_sec` は、この版から読み込みで止まります。

### `bgp.peers[].neighbor_interface`

`neighbor` の代わりに `neighbor_interface` を書いた peer (unnumbered peer) は、その interface の IPv6 link-local の neighbour を相手にします。相手の address は Linux の neighbour table から決めるので、GoBGP が扱える point-to-point link でだけ使えます。

相手が決まらない peer は、起動を止めずに pending として待たせ、決まった時点で追加します。次の場合がこれにあたります。

- interface が無いか down している。link-local address や neighbour entry がまだ無い。
- FAILED でない link-local の neighbour entry が 2 つ以上ある。vinberod を止めている間に相手を入れ替えると、古い entry が STALE のまま残ってこうなります。相手が link-local address を 2 つ使っている場合も同じです。古い entry は `ip -6 neigh flush dev <interface>` で消せます。

pending の peer は、`vinbero bgp peer get` と `list` の表の下に `pending <interface>: <理由>` の行として出ます (Connect RPC では `BgpPeerStatus.pending_reason`)。log には、pending にしたときと、続く error の理由が変わったときだけ warning を出します。link の準備を待つ間は 0.5 秒ごとに試します。理由が続く error (neighbour entry が 2 つ以上ある、MD5 の secret が読めない、GoBGP に TCP-AO の keychain や send_id が無いなど) のときは、試すたびに間隔を倍にして 30 秒まで延ばします。peer やその peer group の設定を変えたときと、`vinbero bgp peer reset --neighbor <interface>` (hard reset) のときは、すぐに試し直します。古い neighbour entry を消したときや secret を読めるように戻したときなど、peer の外で原因を直したときは、この reset で待ち時間を待たずに試し直せます。

追加済みの unnumbered peer の設定や、その peer が属す peer group を変えるときも、GoBGP は相手を引き直します。interface が down しているか carrier を失っていれば、peer を pending に戻して変更を受け付け、link が戻ったところで新しい設定で追加します。session が Established で、link が up のまま neighbour entry だけが無いとき (手で flush した直後や、Hold Time より短い carrier の断の後) は、session を切らないように peer を残し、変更をエラーにします。entry は相手へ次に packet (KEEPALIVE など) を送ったときに戻り、その後に同じ変更を送り直せば通ります。

起動したあとの `vinbero bgp peer add` (PeerAdd) では、neighbour entry が 2 つ以上ある interface の peer はエラーになり、追加されません。neighbour table を見なくても誤りとわかる設定 (読めない MD5 の secret や、無い peer group など) は、以前と同じく起動を止めます。

### `bgp.peers[].auth.*`

session 1 つ分の TCP-MD5 か TCP-AO です。secret は参照だけを書き、ここには書きません。

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `mode` | string | `none` | `none`、`md5` (TCP-MD5)、`tcp_ao` (TCP-AO、RFC 5925) |
| `md5_password_ref` | string | — | MD5 の secret の在りか。`file:/絶対 path` か `env:変数名` です。secret そのものは拒否します |
| `tcp_ao_keychain` | string | — | `bgp.tcp_ao_keychains[]` の entry の名前。`tcp_ao` では必須です |
| `tcp_ao_send_id` | uint32 | `0` | この peer が送信に使う key (0..255) |

mode ごとに書ける field は決まっています。`none` は secret も keychain も取らず、`md5` は `md5_password_ref` だけ、`tcp_ao` は keychain と send ID だけです。
MD5 を使う場合や認証しない場合に `tcp_ao_send_id` が 0 以外なら、vinberod は警告を出してその値を無視します。
peer group と違う mode は、どちらも `md5` か `tcp_ao` を書いたときに衝突します。`mode: none` や `auth` の無い peer は、group の認証を切るのではなく、group の mode と secret を引き継ぎます。send ID が 0 の `tcp_ao` の peer は、send ID が 0 でない group と衝突します。secret は session の開始前に読み、読めなければ起動を止めます。pending の peer だけは待ち続け、その理由で再試行します。`file:` の secret は、絶対 path の通常のファイルで、末尾の改行を 1 つ除いた値が 80 byte 以下でなければなりません。root か daemon の利用者が所有し、path に symlink が無く、group と other の permission bit が 0 でなければなりません。そうでなければ起動に失敗します。keychain の `master_key_ref` も同じ規則です。`tcp_ao` の peer の send ID は、既定の 0 でも、その keychain の key でなければなりません。

### `bgp.peers[].bfd.*`

session 1 つ分の BFD です。

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `enabled` | bool | `false` | この session で BFD を動かす |
| `min_tx_ms` / `min_rx_ms` | uint32 | `0` | 送信の最小間隔と、受信に必要な最小間隔 (ミリ秒、最大 4,294,967) |
| `multiplier` | uint32 | `0` | 検出の multiplier (0..255) |
| `multihop` | bool | `false` | multihop の session |

`enabled: true` のとき、`min_tx_ms`、`min_rx_ms`、`multiplier` に書いた 0 は、所属する group が BFD を有効にして値を設定していればその値になり、無ければ GoBGP の既定 (1000 ミリ秒、1000 ミリ秒、3) になります。範囲の検査は BFD を有効にしたときだけ行います。

### `bgp.peer_groups[]`

複数の peer で共有する設定です。group を書いた peer は、書かなかった field を group の値で埋めます。

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `name` | string | — | 必須で、重複できません。128 byte までで、`/`、空白、制御文字は使えません |
| `peer_asn` | uint32 | — | 所属する peer の AS |
| `description` | string | — | peer group に持つ自由な文章で、`PeerGroupList` が返します (`vinbero --json bgp peer-group list` で出ます)。所属する peer には渡さず、peer の status は自分の `description` を出します |
| `local_address` | string | — | 所属する peer の session の送信元 address |
| `hold_time_sec` | uint32 | `90` | 3..65535 |
| `keepalive_sec` | uint32 | `hold_time_sec` の 3 分の 1 | `hold_time_sec` より小さくします |
| `connect_retry_sec` | uint32 | `5` | ConnectRetry の timer |
| `families` | 文字列の list | 空 | negotiate する family。peer と同じです |
| `ebgp_multihop` | uint32 | `0` | multihop の eBGP session の TTL (0..255) |
| `add_paths_receive` | bool | `false` | ADD-PATH receive を negotiate する |
| `passive` | bool | `false` | 所属する peer は自分から接続しない |
| `auth.*` / `bfd.*` | block | — | peer と同じです |
| `import_policies` / `export_policies` | 文字列の list | 空 | 所属する peer の session に順に当てる policy。peer ごとの assignment は、その neighbor と向きについてこれを置き換えます (`bgp.policy_assignments[]` を参照) |
| `default_import_action` / `default_export_action` | string | 空 | どの policy にも一致しなかった経路の扱い。`accept` か `reject` で、空ならそのまま通します |

peer が `hold_time_sec` を省略するか 0 にすると、group の値を引き継ぐため、`keepalive_sec` だけは指定できません。
peer に 0 以外の `hold_time_sec` を指定すれば、`keepalive_sec` も指定できます。
省略時はその 3 分の 1 です。

静的な peer は、`passive`、`ebgp_multihop`、`add_paths_receive` のうち省略した項目を peer group から引き継ぎます。
peer に `families` を指定した場合も同じです。
dynamic neighbor は常に passive です。

**更新時に YAML の peer 設定を確認してください。**
更新後は `passive: false` の peer が自分から接続するようになります。
`ebgp_multihop: 0` の peer は 1 hop で接続します。
引き続き group の値を使うには、起動時の警告に出た項目を peer の設定から削除します。
group で ADD-PATH の受信が有効なら、`families` を指定した peer も更新後はその設定を引き継ぎます。
受信を無効のままにするには、peer に `add_paths_receive: false` を指定します。
実行時に追加して保存した peer で独自の family を指定していた場合は、更新前の ADD-PATH の受信設定が残ります。

**以前の版に戻す前に**、vinberod を停止して `state.json` のバックアップを取ります。
以前の版は `runtime_bgp_peers` に `passive_set`、`ebgp_multihop_set`、`add_paths_receive_set` があると起動できません。
保存した peer からこの 3 項目を削除し、対象の peer の設定を確認してから起動してください。

### `bgp.dynamic_neighbors[]`

neighbor を 1 つずつ設定せずに、範囲からの接続を受け入れます。

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `prefix` | string | — | 接続を受け入れる送信元の範囲 (CIDR)。IPv4-mapped の IPv6 は拒否します |
| `peer_group` | string | — | 受け入れた peer に当てる group。必須です |
| `max_dynamic_peers` | uint32 | `64` | その範囲から受け入れる session の上限 (0 なら 64、最大 4096) |
| `allow_open_import` | bool | `false` | import policy を持たない group でも受け入れる |

group に `import_policies` か `default_import_action: reject` があるか、この entry が `allow_open_import: true` を持つ必要があります。`tcp_ao` の group は dynamic neighbor に使えません。mask した後に同じになる 2 つの prefix は起動を止めます。

### `bgp.tcp_ao_keychains[]`

TCP-AO の key です。peer の `auth.tcp_ao_keychain` が名前で指定します。

| キー | 型 | 説明 |
|---|---|---|
| `name` | string | 必須で、重複できません |
| `keys[].send_id` / `keys[].receive_id` | uint32 | 送信と受信の key ID (0..255)。keychain の中でそれぞれ重複できません |
| `keys[].algorithm` | string | `hmac-sha-1-96`、`aes-128-cmac-96`、`hmac-sha-256-96`、`hmac-sha-256-128` |
| `keys[].master_key_ref` | string | `file:/絶対 path` か `env:変数名` |
| `keys[].exclude_tcp_options` | bool | TCP の option を対象にしない |

keychain には key が 1 つ以上必要です。

### `bgp.defined_sets[]`

policy が照合する名前付きの集合です。runtime では同じものを `BgpDefinedSetPut` で書きます ([bgp_policy.proto](../../../proto/vinbero/v1/bgp_policy.proto))。ここで宣言した集合は RPC で put も delete もできず、`FailedPrecondition` を返します。ファイルを直して再起動してください。

| キー | 型 | 説明 |
|---|---|---|
| `type` | string | `prefix`、`neighbor`、`as_path`、`community`、`ext_community`、`large_community` |
| `name` | string | 必須で、128 byte まで。`/`、空白、制御文字は使えません |
| `list` | 文字列の list | `prefix` 以外の集合の要素 |
| `prefixes[].cidr` | string | `prefix` の集合の要素。1 つの集合に 1 つの family だけを入れます |
| `prefixes[].mask_length_min` / `mask_length_max` | uint32 | 一致させる mask の長さ。prefix の長さ P について P ≤ min ≤ max で、max が IPv4 では 32、IPv6 では 128 以下でなければ、集合は読み込みに失敗します (下記) |

`prefix` の集合は `prefixes` だけを取り、`list` は取りません。どの集合も要素が 1 つ以上必要です。type と名前が同じ集合が 2 つあると起動を止めます。

mask の長さをどちらも省略すると、その prefix 自身の長さです。`mask_length_min` だけを省略すると prefix の長さ、`mask_length_max` だけを省略すると family の幅になります。この検査は設定の読み込み時に行うので、`mask_length_max: 33` を書いた /24 は、BGP を有効にしていなくても読み込みに失敗します。

### `bgp.policies[]`

経路 policy です。条件と action を持つ statement を順に並べます。runtime では同じものを `BgpPolicyPut` で書きます。ここで宣言した policy は RPC で put も delete もできず、`FailedPrecondition` を返します。ファイルを直して再起動してください。

| キー | 型 | 説明 |
|---|---|---|
| `name` | string | 必須で、重複できません。使える文字は集合の名前と同じです |
| `statements[].name` | string | 必須で、policy の中で重複できません。128 byte までで、`/`、空白、制御文字は使えません |
| `statements[].conditions.*_set` | block | `prefix_set`、`neighbor_set`、`as_path_set`、`community_set`、`ext_community_set`、`large_community_set`。それぞれ `{name, option}` で、`option` は `any` (既定)、`all` (address と照合する 2 つでは使えません)、`invert` です |
| `statements[].conditions.as_path_length` | block | `{op, value}`。`op` は `eq`、`ge`、`le` です |
| `statements[].conditions.families` | list | これらの family の経路だけに当てる |
| `statements[].actions.disposition` | string | `accept` か `reject`。空なら次の statement に渡します |
| `statements[].actions.local_pref` | uint32 | 設定する LOCAL_PREF (1..4,294,967,295。0 は拒否します) |
| `statements[].actions.med` | block | `{op, value}`。`op` が `set` なら 0..4,294,967,295、`add` なら 0 でなく、絶対値が 4,294,967,295 以下の差分です |
| `statements[].actions.as_prepend` | block | `{asn, repeat}`。`repeat` は 1..32 です |
| `statements[].actions.community` / `ext_community` / `large_community` | block | `{op, values}`。`op` は `add`、`remove`、`replace` です。`values` は空にできません。`remove` は正規表現を、`add` と `replace` はそのままの値を受け取ります |
| `statements[].actions.next_hop` | string | 設定する next hop。`self` か、zone の無い unicast の IP address です |

無い集合を指す policy と、名前が重複する policy は起動を止めます。

### `bgp.policy_assignments[]`

どの session に (または全体に)、どちらの向きで、どの policy を当てるかです。runtime では同じものを `BgpPolicyAssignmentSet` で書きます。ここで宣言した assignment は RPC で set も delete もできず、`FailedPrecondition` を返します。ファイルを直して再起動してください。

| キー | 型 | 説明 |
|---|---|---|
| `target` | string | `global` か、neighbor の IP address。`%interface` を付けた link-local など、zone のある address は拒否します |
| `direction` | string | `import` か `export` |
| `policies` | 文字列の list | 順に当てる policy。どれも存在し、1 回だけ書きます |
| `default_action` | string | 必須。どの policy にも一致しなかった経路の扱いで、`accept` か `reject` です |

target と direction が同じ assignment が 2 つあると起動できません。
peer に assignment を指定すると、その向きの group の policy 一覧を置き換えます。
残したい group の policy は assignment にも並べます。
すべての経路を `default_action` だけで決めるのは、一覧が空（`policies: []`）のときです。

### `bgp.vrf_bindings[]`

VRF と route target の binding を、BGP session が経路を受け取り始める前に作ります。1 つの VRF の binding は 1 つで、使う family はすべて 1 つの `families` に書きます。

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `vrf_name` | string | — | binding が属する VRF。必須で、ファイルの中で重複できません |
| `rd` | string | — | auto-advertise が originate する経路の route distinguisher。auto-advertise には必須で、受信だけの binding は省略できます |
| `default_locator` | string | — | VRF の service SID を作る locator。auto-advertise では `endpoint_behavior` が plugin の SID を指す場合を除いて必須で、EVPN auto-advertise でも必須です。受信だけの binding は省略できます。End.DT2 で MAC を学習するには `bgp.global.source_locator` と base を揃えます |
| `families.<name>.route_targets[].rt` | string | — | その family の route target。`<name>` は `vpnv4`、`vpnv6`、`evpn`、`mup_ipv4`、`mup_ipv6`、または RD を持つ opaque family です |
| `families.<name>.route_targets[].direction` | string | both | `import`、`export`、`both`。空は `both` です |
| `import_rts` / `export_rts` | 文字列の list | 空 | 旧形式の平らな書き方。`vpnv4` と `vpnv6` にだけ展開するので、EVPN の binding は `families` で書きます。`families` とは併用できません |
| `redistribute` | 文字列の list | 空 | この VRF 自身の prefix のうち auto-advertise が originate する protocol。`connected` と `static` です。Vinbero 自身が入れた経路は広告し直しません。RT5 にもこの list が必要です |
| `max_prefixes` | uint32 | `0` | この VRF について auto-advertise が originate する prefix の上限で、その bridge domain の RT2 の広告にも別に同じ値が効きます。どちらも 0 で無制限です。MAC だけの経路と MAC+IP の経路はそれぞれ 1 つを使い、VPN と RT5 の prefix は 1 つの数え上げを共有します |
| `mup_gtp4_source_prefix` | string | 空 | IPv6 の prefix で、/96 まで。MUP の GTP4 downlink の外側の送信元で、session の IPv4 anchor の前に置きます (RFC 9433 §6.6)。`rd` が必要です |
| `endpoint_behavior` | uint32 | `0` | `0` は `default_locator` の service SID を使う組み込みの End.DT4 / End.DT6。それ以外は control-plane plugin が使う 0x8000–0xFFFE の codepoint で、plugin が SID を持つまで何も広告しません |
| `evpn_rt5.enabled` | bool | `false` | この VRF の prefix を EVPN RT5 でも広告する。RT5 には `auto_advertise`、空でない `redistribute`、この binding の EVPN の export RT が必要です。EVPN の RT がなければ RT5 は送りませんが、VPNv4 と VPNv6 の経路はそれぞれの family の export RT で広告します。`endpoint_behavior` とは併用できません |
| `evpn_rt5.use_dt46` | bool | `false` | VRF の End.DT4 / End.DT6 ではなく End.DT46 の SID で広告する |
| `evpn_rt5.router_mac` | string | — | RT5 に載せる Router の MAC address (48 bit) |

`vrf_name` が空の entry と、同じ `vrf_name` の entry が 2 つある設定は、BGP を有効にしていなくても読み込みで止まります。同じ VRF の 2 つ目の entry は 1 つ目を置き換えてしまい、1 つ目の route target が警告なしに失われるからです。route target、RD、family の名前、direction、`endpoint_behavior` がこの規則の外にあるときも読み込みで止まります。

### `bgp.locators[]`

SRv6 の locator を、BGP session が始まる前の起動時に登録します。auto-advertise が各 binding の `default_locator` を見つけられるようにするためです。キーは `vinbero locator create` (`LocatorCreate`) と同じです。

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `name` | string | — | locator の名前 |
| `prefix` | string | — | IPv6 prefix。長さは block と node の bit 数の和 |
| `block_len` / `node_len` / `function_len` / `argument_len` | uint8 | — | SID 構造の bit 長 |
| `behavior` | string | `classic` | `classic`、`usid`、`replace_csid` (`replace-csid` も可) |
| `function_auto_start` / `function_auto_end` | uint32 | `behavior` による | 自動割り当ての下限と上限 (両端を含む)。どちらも `function_len` に収まり、下限は上限以下 |

16 bit の `usid` は両方省略し、node C-SID を 0xE000 未満、手動の function を 0xFE00 以上にします。
自動割り当てには [LIB の範囲](usid.md#自動の-function-の範囲-gib--lib) 0xE000〜0xFDFF (7,680 個) を使います。
32 bit なら 0xE0000000〜0xFDFFFFFF です。

16 bit の function を 7,680 個より多く自動で割り当てるには両端を書きます。
次の例では手動用の 0xFE00〜0xFFFE も自動で使います。

```yaml
bgp:
  locators:
    - name: LOC1
      prefix: "fc00:0:b002::/48"
      block_len: 32
      node_len: 16
      function_len: 16
      behavior: usid
      function_auto_start: 0xe000
      function_auto_end: 0xfffe
```

範囲を使い切ると、エラーに locator、範囲、両方のキーが出ます。
片方だけ省略するか 0 にすると、`usid` でも下限は 16、上限は 65534 で補います。
`function_auto_end: 0xfffe` だけでは 16〜65534 になり、node C-SID と重なり得ます。
両方 0 なら自動割り当てを止めます。

`classic` と `replace_csid` で両方省略すると 16〜65534 です。
16 bit 未満では最大値の 1 つ手前まで、16 が入らなければ 1 からです (1 bit なら 1 のみ)。

[旧版からの更新](usid.md#前の版からの-upgrade) 前は両方省略しても両方 0 でも 16〜65534 でした。
この範囲を保つには `function_auto_start: 16` と `function_auto_end: 65534` を指定します。
`usid` で LIB 未満の値を使うと起動ごとに警告が出ます。
同じ block の node C-SID が範囲内にあっても警告が出ます。

両方省略した 16 bit の `usid` では新しい割り当てが 0xE000 から始まります。
初回起動時に graceful restart または state file の `service_sids` で復元した service SID は値を保ち、経路も撤回されません。
起動時に自動で割り当てた値を後から手動で指定すると使用中のため失敗します。

### `vrfs.*`

VRF オブジェクトを boot 時に宣言します (設計は [vrf.md](vrf.md) を参照)。runtime の変更は `vinbero vrf` / `VrfService` で行い、この section は加算的です。entry を消しても作成済みの kernel device は消えません (削除は明示的な `vinbero vrf delete`)。

| キー | 型 | 説明 |
|---|---|---|
| `vrfs.default_deny` | bool | 未分類の ingress AC に `deny_action` を適用する (既定は `false`) |
| `vrfs.deny_action` | string | default-deny 時の動作。`drop` (デフォルト) か `pass` |
| `vrfs.entries[].name` | string | VRF 名。予約名 `global` は vrf_id 0 (underlay) に対応し、AC は持てるが kernel device は持てない |
| `vrfs.entries[].table_id` | uint32 | 0 以外で kernel VRF device を作成 (既存 device は adopt)。End.DT4/DT6/DT46 の FIB lookup 先。kernel が予約する 253 (default)、254 (main)、255 (local) は使えず、指定すると起動を止める ([vrf.md](vrf.md#kernel-device-facet)) |
| `vrfs.entries[].members` | []string | device に enslave する interface。`table_id` が必要 |
| `vrfs.entries[].enable_l3mdev_rule` | bool | 省略: AC を持つ間、l3mdev ip rule が無ければ prio 1000 に足す。`true`: device の作成と adopt でも足す。`false`: 足さず、AC を持つ間は warning を出す。`table_id` が必要 ([vrf.md](vrf.md#l3mdev-rule)) |
| `vrfs.entries[].no_unreachable_default` | bool | device の table に IPv4 / IPv6 の `unreachable default` を足さない。既定 (false) では足すので、table に無い宛先は main table へ進まずに止まる。値は起動時に state の記録より優先して当てはめ、変えた値は次の起動で効く (opt-out にすると Vinbero が足した経路を外す)。`table_id` が必要 |
| `vrfs.entries[].acs[].interface` | string | この VRF に分類する ingress interface |
| `vrfs.entries[].acs[].vlan` | uint16 | VLAN ID (0..4095, 0 = untagged) |
| `vrfs.entries[].bridge.name` | string | L2 facet の bridge device 名。End.DT2/DT2M の配送先 |
| `vrfs.entries[].bridge.bd_id` | uint32 | Bridge Domain ID (1..65535)。EVPN の bridge domain はこの facet が唯一の出所で、同じ VRF の binding が受信した EVPN route はこの bd に install される |
| `vrfs.entries[].bridge.members` | []string | bridge に enslave する interface。2 つの device に書いた interface は最後の device に入り、警告が出る ([vrf.md](vrf.md#config)) |
| `vrfs.entries[].irb.l3_vrf` | string | gateway の経路を入れる VRF の kernel device。既定は同じ entry の VRF で、`table_id` を持つ VRF が必要です。`global` は使えません |
| `vrfs.entries[].irb.anycast_mac` | string | 必須の gateway の MAC。48 bit で、unicast かつ 0 以外です |
| `vrfs.entries[].irb.anycast_ipv4` / `anycast_ipv6` | string | gateway の address を CIDR で書きます。どちらか一方は必須です。prefix の長さは IPv4 が 1..32、IPv4-mapped でない IPv6 が 1..128 で、`/0` は拒否します。未指定、loopback、link-local、multicast の address は拒否し、IPv4 では /30 までの prefix の network と broadcast、および 255.255.255.255 も拒否します |
| `vrfs.entries[].irb.mode` | string | `symmetric` (既定) か `asymmetric` の EVPN IRB |
| `vrfs.entries[].irb.arp_nd_suppression` | bool | 受けた RT2 の MAC+IP の経路から gateway の neighbour table を埋め、遠くの host 宛ての通信をその MAC に送る。`asymmetric` では常に有効です |

```yaml
vrfs:
  default_deny: false
  entries:
    - name: vrf-cust          # kernel device + ingress 分類の両 facet
      table_id: 100
      enable_l3mdev_rule: true
      acs:
        - interface: eth1
          vlan: 100
    - name: vpn-a             # deviceless (ingress 分類のみ、MUP gateway 等)
      acs:
        - interface: eth2
```

`default_deny: true` で既定の `drop` を使うときは、underlay と control plane の interface も VRF (通常は `global`) に割り当てます。
未分類のままでは host 宛の BGP や NDP も届きません。
`pass` なら未分類のパケットを Linux に渡します。

`default_deny` と `deny_action` を両方省略すると、保存済みの API の設定があれば復元します。
片方でも指定するとファイルの設定を使い、API の設定を state file から削除します。

`irb` には同じ entry の `bridge` facet と、1..65535 の `bd_id` が要ります。`bd_id` と `anycast_mac` が同じ entry が 2 つあると拒否します。gateway は、すべての VRF device と bridge ができた後の起動時に attach するので、entry の順番は問いません。entry を消しても detach しません (`vinbero vrf irb-detach`)。gateway を持てない bridge (CNI の L2 の network が使っている、gateway が `anycast_ipv6` を持つのに IPv6 が切ってある、など) は log に出し、node の残りは起動します。IPv4 の address だけを持つ gateway は、IPv6 を切った bridge にも attach します。IRB の gateway を持つ bridge domain は、xdp を設定していても BUM を tc モードで複製します ([bum_mode.md](bum_mode.md#xdp-モードで失う-bridge-の機能))。

### `prober.*`

[plugin の headend](cplane-plugin.md#headend-の経路の切り替え) では、宛先と通過する segment 列が同じ path は 1 つの probe を共有します。probe のない path は常に生きているものとして扱います。

ECMP path group の SRv6 liveness prober を設定します。有効にすると group member ごとに ICMPv6 echo の self-probe を送り、応答が途絶えた path を `ecmp_live_map` でマスクします。BGP applier (`--bgp-enabled`) と、この node 自身が持つ probe の送信元が前提です。送信元は `bgp.global.next_hop` があればそれ、無ければ `bgp.global.source_locator` の base です。echo の応答は SRv6 を通らずにその address へ戻るので、address は interface に付いていなければなりません。満たせない場合は warning を出し、prober を無効のまま起動します。詳細は ecmp.md の prober 節を参照してください。

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `enable` | bool | `false` | prober を起動する |
| `interval_ms` | uint32 | `100` | 1 つの path を probe する間隔。0 は 100 |
| `multiplier` | uint32 | `3` | path を down にする連続の無応答の回数と、up に戻す連続の応答の回数。0 は 3 |

```yaml
prober:
  enable: true
  interval_ms: 100   # per-path の probe 間隔 (既定 100)
  multiplier: 3      # down/up 判定の連続回数 (既定 3)
```

## 最小構成サンプル

```yaml
internal:
  devices:
    - eth0
    - eth1
  bpf:
    device_mode: driver
  server:
    bind: "0.0.0.0:8080"
  logger:
    level: info

settings:
  enable_stats: true
  entries:
    sid_function:
      capacity: 1024
```

## デモ / 開発向けサンプル

`sdk/examples/plugin-counter/vinbero_config.yaml` のように veth + netns 環境では:

```yaml
internal:
  devices:
    - plgcnt-rt2rt1
    - plgcnt-rt2rt3
  bpf:
    device_mode: generic          # veth は native XDP 非対応
  server:
    bind: "127.0.0.1:8082"
  logger:
    level: debug
    format: text
    add_caller: true

settings:
  enable_stats: true
  entries:
    sid_function:
      capacity: 1024
    headendv4:
      capacity: 1024
    headendv6:
      capacity: 1024
```

## 起動

```bash
sudo ./out/bin/vinberod -c vinbero.yml
```

vinberod は位置引数を取りません。フラグ以外の余分な語があると、起動せずエラーで終了します。余分な語より後ろのフラグは読まれないため、そのまま起動すると `vinberod --bgp-enabled false -c vinbero.yml` が BGP を有効にし、既定のパスの設定を使ってしまうからです。真偽値のフラグの値は `--bgp-enabled=false` のように `=` でつなぎます。`help`、`--help`、`--version` は表示だけで終わり、daemon を起動しません。

以前の版は、余分な語があっても誤った設定のまま起動していました。unit file や起動スクリプトに余分な語が残っていると、この版からは daemon が起動しなくなります。エラーに出る語を取り除き、それが真偽値のフラグの値なら `=` でつないでください (`--bgp-enabled false` から `false` だけを消すと BGP が有効になります)。

YAML に書かない動的設定 (SID function / Headend / Bridge / VRF / FDB / plugin 等) は [`vinbero` CLI](getting_started.md) もしくは Connect RPC で daemon に投入します。

## HTTP の制限と指標

RPC の要求は圧縮時も展開後も 16 MiB までです。
`PluginService` の上限は 64 MiB です。
`settings.cplane_plugins.limits` の `max_module_bytes` と `max_buffer_bytes` (省略時は既定値) の合計の 2 倍がこれを超えれば、その値を使います。
`CplanePluginRegister` の入力 policy と scope も含みます。
超過すると `resource_exhausted` になるので、独立した項目は分けて送ります。
集合や policy 全体を置き換える `BgpDefinedSetPut` と `BgpPolicyPut`、操作をまとめて適用する `BatchModifyRouteTargets` は分割できません。

受信の制限は `/health` と `/metrics` にも適用します。
ただし、`CplanePluginPublications` は同時に 8 本の stream まで受け付け、応答全体の書き込み期限を 60 秒に設定します。
8 本とも使用中なら、新しい要求には `resource_exhausted` を返します。
ほかの RPC では、handler の実行と client の応答読み取りに時間制限はありません。

| 期限 | 対象 |
|---|---|
| 10 秒 | 接続から HTTP/1.1 の最初の header または HTTP/2 の preface の受信完了まで |
| 10 秒 | HTTP/1.1 の次の要求の先頭 4 byte から header の末尾まで |
| 5 分 | HTTP/1.1 の要求 (先頭の数 byte から) または HTTP/2 の body (header の後から)。受信中も延長なし |
| 2 分 | 次の要求待ち (HTTP/1.1 は先頭 4 byte まで) |

HTTP/2 で header が途切れると、ほかの要求がなくなって 2 分後に接続を閉じます。
body の時間切れはその要求だけが失敗し、接続は残ります。

停止時、`vinberod` は新しい要求の受け付けをやめ、HTTP 接続の終了に 10 秒の猶予を設けます。
経路の replay が実行中なら、期限を過ぎても replay が終わるまで待ってから残った接続を閉じます。
接続を閉じた後、`vinberod` は handler の終了をさらに最大 5 秒待ってから BGP を停止し、map を閉じます。
5 秒たっても実行中の handler があれば、その数を警告ログに記録し、停止処理を続けます。残った handler が停止処理中に経路や map を書き換えることがあります。

`GET /metrics` は要求ごとに次の指標を集め、Prometheus 形式で返します。

- データプレーン: `vinbero_xdp_stats_enabled`、`vinbero_xdp_packets_total{counter}`、`vinbero_xdp_bytes_total{counter}`、`vinbero_xdp_slot_packets_total{map_type,slot,name}`、`vinbero_xdp_slot_bytes_total{map_type,slot,name}`
- BPF map 使用量: `vinbero_bpf_map_entries{map}`、`vinbero_bpf_map_max_entries{map}`
- BGP / Exporter: `vinbero_bgp_enabled`、`vinbero_bgp_peer_established{neighbor,peer_asn}`、`vinbero_bgp_peer_state_info{neighbor,peer_asn,state}`、`vinbero_bgp_export_prefixes{vrf}`、`vinbero_bgp_export_limit_reached{vrf}`、`vinbero_bgp_underlay_export_prefixes`、`vinbero_bgp_underlay_export_limit_reached`、`vinbero_bgp_evpn_export_macs{bd_id,vrf}`、`vinbero_bgp_evpn_export_rt3_advertised{bd_id,vrf}`、`vinbero_bgp_evpn_export_limit_reached{bd_id,vrf}`、`vinbero_bgp_evpn_export_ethernet_segments`
- Prober / Control-plane plugin / スクレイプ状態: `vinbero_prober_enabled`、`vinbero_prober_path_up{group_id,path_index,dst}`、`vinbero_prober_path_rtt_seconds{group_id,path_index,dst}`、`vinbero_prober_path_transitions_total{group_id,path_index,dst}`、`vinbero_prober_path_miss_streak{group_id,path_index,dst}`、`vinbero_cplane_plugin_*`、`vinbero_scrape_success{subsystem}`
- Go / Process ランタイム: `go_*`、`process_open_fds`、`process_resident_memory_bytes` 等 (`prometheus/client_golang` 標準 Collector)

次の指標で BGP session と経路の取り込みを確認できます。VPN の経路表では、同じ path を 2 つの VRF に取り込むと 2 件と数えます。予備の path やデータプレーンへの書き込み待ちの path も含むので、複数の path が 1 つの転送エントリを共有する場合でも取り込み状況を確認できます。

| 指標 | 確認すること |
| --- | --- |
| `vinbero_bgp_bfd_session_up{neighbor}` | BFD を有効にした neighbor で 0 が続いたら通知します。BFD session が up なら 1 です。 |
| `vinbero_bgp_bfd_session_state_info{neighbor,state}` | 自側の現在の状態が 1 になります。`init` のまま進まない session を探せます。 |
| `vinbero_bgp_peer_received_paths{neighbor,peer_asn,family}` | import policy 適用前の Adj-RIB-In の path 数が急減していないか確認します。Add-Paths では 1 prefix に複数の path が届きます。Established 以外では GoBGP は 0 を返します。 |
| `vinbero_bgp_gr_active{neighbor,peer_asn,family}` | graceful restart の helper が GR または LLGR の間は 1 です。復旧にかかる時間を確認できます。 |
| `vinbero_bgp_gr_phase_info{neighbor,peer_asn,family,phase}` | helper の現在の段階が 1 になります。`stale` から `idle` に戻る前に `llgr_stale` に移ったかが分かります。 |
| `vinbero_bgp_llgr_stale_vpn_paths{family}` | 復旧後も VPN の経路表に残る stale path を `vpnv4`、`vpnv6`、`evpn` 別に確認します。RT5 は gateway の stale 状態も引き継ぎます。 |
| `vinbero_bgp_evpn_rt5_paths` | import route target の変更後に VPN の経路表にある RT5 の path 数を確認します。 |
| `vinbero_bgp_evpn_rt5_pending_gateway_paths` | 増え続ける場合は、取り込み先のどの VRF にも gateway に一致する RT2 がない RT5 が増えています。受信した path ごとに 1 件と数えます。 |
| `vinbero_bgp_evpn_irb_host_paths` | IRB で VPN の経路表に取り込んだ RT2 のホスト経路の path 数を確認します。 |
| `vinbero_bgp_evpn_irb_svi_neighbors` | applier が設定済みと記録している SVI の neighbour 数です。転送できないときはカーネルの neighbour table と照合します。 |
