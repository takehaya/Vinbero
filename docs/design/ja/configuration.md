# Configuration (`vinbero.yml`)

Vinbero の daemon (`vinberod`) は YAML ファイル 1 本で設定します (`-c <path>` で指定、デフォルトは `/etc/vinbero/vinbero.yaml`)。ランタイム状態 (SID / Headend / FDB 等) は API / CLI 経由で投入する想定で、YAML には **起動時に固定したい値** だけを書きます。

## ファイル構造

トップレベルは 5 セクション:

```yaml
internal:    # daemon 内部 (デバイス, BPF, server bind, logger)
  ...
settings:    # 挙動フラグと map capacity
  ...
bgp:         # in-process BGP (speaker は --bgp-enabled で起動したときだけ動く。キー、peer の timer、vrf_bindings の検査は常に行う)
  ...
vrfs:        # boot 時に宣言する VRF
  ...
prober:      # ECMP path group の liveness prober
  ...
```

この一覧にないキーがあると、vinberod は起動せずエラーで終了します。エラーはファイル名と、キーの名前と行を示します (`vinbero.yml: invalid config: line 2: unknown key vrfs.default_denny` など)。この検査で見つかった問題が 20 を超えるときは、最初の 20 を示し、残りは数だけを `and 5 more` のように示します。値の型が合わないもの (`hold_time_sec: 9s` など) は、この検査を通ったあとの読み込みで以前と同じエラーになり、こちらは数を絞りません。以前の版は知らないキーを黙って読み飛ばしていたため、`default_denny` や `graceful_restart.enable` のような綴りの誤りがあると、その設定は既定値のまま起動していました。この版からは、そうしたキーが残っていると daemon が起動しなくなります。エラーに出たキーを直すか、消してください。

次の書き方も、以前の版では警告なしに値が落ちていたため、エラーで止めます。

- 値のないリストの要素 (`-` だけの行や `null`)。要素ごと落ち、後ろの要素の番号がずれていました。
- 整数のキーに書いた小数 (`hold_time_sec: 0.5` など)。小数点以下が切り捨てられ、この例では既定値の 90 になっていました。小数として読まれる数のうち、float64 で丸められるもの (`9007199254740993.0` や、int64 の範囲を外れる `-9223372036854775809`) も同じ扱いです。キーの型の範囲を外れる小数のうち、`int` や `int64` のキーに書いた `9223372036854775808.0` は、以前の版では警告なしに負の最小値へ変わっていました。それより狭い型のキーに書いたもの (符号なしのキーの `-9.0` や `block_len: 256.0` など) は以前の版でもエラーでしたが、行だけを示してキーを示さなかったので、ほかの値と同じ形でキーも示すようにしました。
- 同じキーを alias でもう一度書いたもの。`families` のように名前が自由なキーでは、先に書いた値が置き換わっていました。
- `families` のように名前が自由なキーを数字のまま書き (`220:` など)、同じ名前のキーに null 以外の値を merge (`<<`) でも渡したもの。merge で渡した値が置き換えていました。キーをタグなしの引用符で囲むと (`"220":`)、書いた値が残ります。
- `---` で区切った 2 つ目以降の YAML document (中身のないものは除く)。読まれるのは最初の document だけでした。

トップレベルの `x-` で始まるキーだけは読み飛ばします。YAML の anchor を置いておき、下で参照するために使えます。

```yaml
x-uplink: &uplink {interface: eth1}
vrfs:
  entries:
    - name: vrf-a
      acs: [*uplink]
```

## 全フィールド一覧

### `internal.devices` (必須)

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
- `generic`: どの NIC / veth でも動く汎用モード。dev / test 向け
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

同じ HTTP サーバに以下の運用エンドポイントを公開します。

- `GET /health`: 生存確認 (`200 OK`)
- `GET /metrics`: Prometheus exposition format のメトリクス (スクレイプ時にオンデマンド収集)
  - データプレーン: `vinbero_xdp_stats_enabled`、`vinbero_xdp_packets_total{counter}`、`vinbero_xdp_bytes_total{counter}`、`vinbero_xdp_slot_packets_total{map_type,slot,name}`、`vinbero_xdp_slot_bytes_total{map_type,slot,name}`
  - BPF map 使用量: `vinbero_bpf_map_entries{map}`、`vinbero_bpf_map_max_entries{map}`
  - BGP / Exporter: `vinbero_bgp_enabled`、`vinbero_bgp_peer_established{neighbor,peer_asn}`、`vinbero_bgp_peer_state_info{neighbor,peer_asn,state}`、`vinbero_bgp_export_prefixes{vrf}`、`vinbero_bgp_export_limit_reached{vrf}`、`vinbero_bgp_underlay_export_prefixes`、`vinbero_bgp_underlay_export_limit_reached`、`vinbero_bgp_evpn_export_macs{bd_id,vrf}`、`vinbero_bgp_evpn_export_rt3_advertised{bd_id,vrf}`、`vinbero_bgp_evpn_export_limit_reached{bd_id,vrf}`、`vinbero_bgp_evpn_export_ethernet_segments`
  - Prober / Control-plane plugin / スクレイプ状態: `vinbero_prober_enabled`、`vinbero_prober_path_up{group_id,path_index,dst}`、`vinbero_prober_path_rtt_seconds{group_id,path_index,dst}`、`vinbero_prober_path_transitions_total{group_id,path_index,dst}`、`vinbero_prober_path_miss_streak{group_id,path_index,dst}`、`vinbero_cplane_plugin_*`、`vinbero_scrape_success{subsystem}`
  - Go / Process ランタイム: `go_*`、`process_open_fds`、`process_resident_memory_bytes` 等 (`prometheus/client_golang` 標準 Collector)

1 つの RPC の要求の大きさは、圧縮した状態でも展開後でも 16 MiB までです。plugin を登録する `PluginService` だけは 64 MiB までで、`settings.cplane_plugins.limits` の `max_module_bytes` と `max_buffer_bytes` (書かなければ既定値) の合計の 2 倍が 64 MiB を超えるときは、その大きさまで受け付けます。`CplanePluginRegister` の input policy と scope も、この大きさに含みます。超えた要求は `resource_exhausted` で失敗します。独立した entry を多数送る client は、要求を分けてください。1 つの defined set や policy を置き換える `BgpDefinedSetPut` と `BgpPolicyPut`、まとめて適用する `BatchModifyRouteTargets` は分けられないので、この大きさが上限です。

client が送信を止めた接続は、次の時間で閉じます。`/health` と `/metrics` への接続も同じです。handler の実行時間と、client が応答を読む時間は制限しません。

| 対象 | 時間 |
|---|---|
| 接続してから、HTTP/1.1 は最初の要求の header、HTTP/2 は接続の始めに送る preface を受け取り終えるまで | 10 秒 |
| HTTP/1.1 の 2 つ目以降の要求で、最初の 4 byte から header の終わりまで | 10 秒 |
| 要求の受信 (HTTP/1.1 は要求の最初の数 byte が届いてから、HTTP/2 は header の後の body) | 5 分 |
| 次の要求を待つ接続 (HTTP/1.1 は次の要求の最初の 4 byte まで) | 2 分 |

5 分は、data が届き続けていても延びません。HTTP/2 では、header が途中で止まった接続も、ほかに処理中の要求が無くなってから 2 分で閉じます。body の受信が 5 分を超えたときは、その要求だけが失敗し、接続は残ります。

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

`true` で per-action global stats (`stats_map`) と per-slot invocation stats (`slot_stats_*`) を有効化します。BPF 側は `const volatile enable_stats` としてコンパイル時置換され、`false` 時は stats 書き込み経路自体が dead code 化 (hot path コスト 0)。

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

vinberod を再起動しても (計画した停止でも crash でも)、転送を続けるためのオプションです。XDP / TC の link を pin して停止の間も attach したままにし、BGP で学んだ経路の転送を受け直すまで続けます。デフォルト無効で、`settings.pin_maps.enabled` が必要です (無ければ設定の読み込みで失敗します)。仕組みと対象は [persistence.md の graceful restart](persistence.md#graceful-restart) と [srv6_bgp.md の graceful restart](srv6_bgp.md#graceful-restart) を参照してください。BGP を使わない daemon でも、data plane の保持は効きます。

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `enabled` | bool | `false` | graceful restart を有効にする |
| `restart_time_sec` | uint | `120` | BGP の Graceful Restart Capability で相手に伝える Restart Time (1..4095 秒)。再起動した vinberod が、相手の End-of-RIB を待って前回の状態を保つ上限にも使います |
| `families` | 文字列の list | すべて | Graceful Restart を negotiate する family。`vpnv4`、`vpnv6`、`evpn`、`sr_policy_ipv6`、`mup_ipv4`、`mup_ipv6`、`ipv4_unicast`、`ipv6_unicast` と `bgp.global.opaque_families` の名前を書けます。キーがなければ、そのすべてです。`enabled` のとき、知らない名前があると設定の読み込みで失敗します |
| `long_lived.enabled` | bool | `false` | Long-Lived Graceful Restart (RFC 9494) も negotiate する。`enabled` が必要です |
| `long_lived.restart_time_sec` | uint | `3600` | 相手に伝える Long-lived Stale Time (1..16777215 秒)。Restart Time が尽きたあと、相手がこの node の経路を LLGR_STALE として保つ長さです |
| `long_lived.families` | 文字列の list | Graceful Restart の family | Long-Lived Graceful Restart を negotiate する family。`families` を書いたときは、そのどれかでなければなりません |

```yaml
settings:
  pin_maps:
    enabled: true
  graceful_restart:
    enabled: true
    restart_time_sec: 120
```

相手の vinberod も有効にすると、互いの再起動の間、相手の経路を保ちます。

`long_lived` を有効にすると、Restart Time が過ぎた相手の経路を Long-lived Stale Time の間保ち、LLGR_STALE を付けて届け直します。組み込みのすべての family (`vpnv4`、`vpnv6`、`ipv4_unicast`、`ipv6_unicast`、`sr_policy_ipv6`、`evpn`、`mup_ipv4`、`mup_ipv6`) で、applier は RFC 9494 §4.4 のとおり LLGR_STALE の付かない経路を付いた経路より優先し、NO_LLGR の付いた stale の経路は削除します。MUP では、複数の RD が共有するエントリをどの RD のセッションが持つかもこれで決まります ([srv6_bgp.md](srv6_bgp.md#srv6-mup-mobile-user-plane))。

`bgp.peers[].passive` を付けた neighbor とは、再起動の後の再接続を相手に任せます。相手によっては Restart Time が過ぎるまで接続してこないので、[srv6_bgp.md の graceful restart](srv6_bgp.md#graceful-restart) を参照してください。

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

End.DT2 の FDB エントリを aging で削除する秒数。`0` で aging 無効 (静的 FDB のみ)。ただし `settings.l2.bum_mode: xdp` の BD のローカルの MAC は、`0` のときも bridge の既定と同じ 300 秒で消します ([bum_mode.md](bum_mode.md) 参照)。tc モードの BD で bridge が持っているローカルの MAC には効きません。その寿命は bridge の `ageing_time` で決まります。bridge が持っていないローカルの MAC は `0` のときも 300 秒で消します ([bridge_domain.md](bridge_domain.md) 参照)。

| 型 | デフォルト |
|---|---|
| int | `300` (5 分) |

```yaml
settings:
  fdb_aging_seconds: 300
```

### `settings.sid_hold_time_sec`

削除した SID のアドレスを、その SID を入れた主体のために保留しておく秒数です。保留中のアドレスに届いたパケットは捨て、そこへ SID を入れ直せるのは同じ主体だけです。保留は `vinbero sid hold list` で確認でき、`vinbero sid hold release` で終えられます。`0` では削除したアドレスをすぐに空け、起動時には前回の実行が残した保留も終えます。保留は SID の entry を保留の印で置き換えます。満杯の LPM trie の entry の書き換えを拒む kernel ([getting_started.md](getting_started.md#前提条件)) では、満杯の `sid_function_map` に印を書くときに entry を消してから書き、その書き込みに失敗すると、SID を保留せずに消して warning (`SID removed without a hold`) を出します。同じように、そこで主体が保留中のアドレスを取り戻すとき、消した後に新しい SID も印も書けなければ、アドレスは entry の無いまま、その主体のために保留を続けます。そのアドレスではほかの主体をこれまでどおり拒否しますが、そのアドレスへの packet は捨てずに、それを覆う SID があればそこへ届きます。それを覆う短い prefix の SID も拒否しません。再起動するとこの保留は終わります。

保留が再起動を越えて続くのは `settings.pin_maps.enabled: true` のときだけです。保留中のアドレスは pin した map に残ります。保留の終わる時刻は保存しないので、起動は見つけた保留中のアドレスをそれぞれ改めて保留時間いっぱい保留します。`pin_maps` が無効 (既定) なら、保留はすべて vinberod の停止で終わります。再起動の後は、直前に削除した SID のアドレスが、ほかの node がまだそこへ送っている間に別の VRF や plugin に割り当てられることがあります。この設定が `0` でなく `pin_maps` が無効なら、vinberod は起動時に warning を出します。

prefix が /48 より短い SID は保留しません。どの値でもすぐに空けて info の log を出し、以前の版が残したその保留も起動時に終えます。保留中のアドレスは、その下にある既定の VRF の IPv6 パケットのうち、より長い SID に一致しないものをすべて捨てます。そのため `::/0` などの短い prefix を保留すると、SRv6 かどうかによらず、その下のすべてのアドレスへの通信を保留の間ずっと捨ててしまいます。通常の locator が与える SID は /48 以上です (F3216 の uSID locator の uN、uT、End.LBS が /48 です)。prefix の短い classic の locator や、block の短い REPLACE-C-SID の locator は、より短い SID を与えることがあり (block 16、node 8、function 8 なら /32)、その SID も保留しません。

`0` 以外の値を設定したとき、保留中のアドレスを割り当てで避けるのは、BGP、EVPN、`vinbero sid create --locator-ref`、plugin が locator から SID を割り当てる処理です。これらは、ほかの主体のために保留中のアドレスを使わずに、次の function の値を割り当てます。function の値を指定した要求は、そのアドレスが保留中であることを示して拒否します。

plugin の SID の主体は、plugin の名前、SID の名前、decap 先の VRF で決まり、plugin のモジュールは主体に含みません。そのため、同じ名前で登録し直した plugin は、モジュールが変わっていても、前の plugin のために保留中のアドレスを取り戻します。decap 先の VRF は VRF の object で、削除して同じ名前で作り直した VRF は別の主体です。古い VRF へ decap していた plugin の SID は取り戻さず、plugin の宣言には新しいアドレスを割り当てます。

| 型 | デフォルト | 範囲 |
|---|---|---|
| uint | `0` (保留しない) | 0..86400 |

```yaml
settings:
  sid_hold_time_sec: 0
```

### `settings.l2.*`

Bridge Domain の BUM 複製モード。詳細は [bum_mode.md](bum_mode.md) を参照してください。

| フィールド | 型 | デフォルト | 説明 |
|---|---|---|---|
| `bum_mode` | string | `tc` | 全 BD の既定。`tc` か `xdp`。`xdp` は `internal.bpf.device_mode` が `generic` か `driver` のときに使え、PREEMPT_RT のカーネルでは使えない。generic XDP の broadcast のコピーがバッファを共有するカーネルでは、起動時に検出して tc で動く |
| `bridge_domains[].bd_id` | int | - | 上書きする BD |
| `bridge_domains[].bum_mode` | string | 既定に従う | その BD のモード |
| `bridge_domains[].max_learned_macs` | int | `0` (上限なし) | その BD が `fdb_map` に持てる動的なエントリーの数の上限。data plane が circuit や core から学習した MAC と、kernel の bridge が通知した MAC を数えます (bridge 自身の FDB には上限を設けません)。上限を超えると、新しい MAC からのフレームは転送しますが MAC は `fdb_map` に書かず、その MAC 宛てのフレームは flood します。tc モードの BD では、bridge が学習した port にそのフレームを届けます。route や RPC が書いたエントリーは数えません |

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

各 BPF map の `max_entries` で、ロード時に決まります。キーがなければ下の表のデフォルトになり、ELF にコンパイルした値より小さいことがあります。ELF では `fdb_map` が 8192、ECMP group の table が 4096 (`ecmp_path_map` は 32768) ですが、ロード時は 1024 (`ecmp_path_map` は 8192) です。`capacity: 0` と書くと ELF の値のままです。pin した map は作ったときの大きさのままなので、capacity を変えると pin と合わなくなります ([persistence.md](persistence.md#pin-の互換条件))。

| キー | デフォルト | 対応 map |
|---|---|---|
| `sid_function.capacity` | `1024` | `sid_function_map` (LPM_TRIE) |
| `headendv4.capacity` | `1024` | `headend_v4_map` |
| `headendv6.capacity` | `1024` | `headend_v6_map` |
| `local_prefix.capacity` | `16384` | pin しない `local_prefix_v4_map` と `local_prefix_v6_map` それぞれの上限。[長い prefix](vrf.md#connected-prefix-と自分のアドレス) を優先します。同じ長さなら operator や plugin の entry と MUP の gate、local prefix、BGP 経路の順です。 |
| `headend_l2.capacity` | `1024` | `headend_l2_map` |
| `fdb.capacity` | `1024` | `fdb_map`。全 BD の MAC で共有します (`settings.l2.bridge_domains[].max_learned_macs` を参照) |
| `bd_peer.capacity` | `1024` | `bd_peer_map` |
| `vlan_table.capacity` | `1024` | `dx2v_map` |
| `sr_policy.capacity` | `1024` | `sr_policy_map` |
| `ecmp_group.capacity` | `1024` | `ecmp_group_map` / owner / live (`ecmp_path_map` はこの 8 倍) |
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

control-plane plugin ([cplane-plugin.md](cplane-plugin.md)) の保存先と、1 つの plugin が持てる量 (quota) と実行に使える量 (limits) を決めます。`0` または省略で既定値になります。

| キー | デフォルト | 説明 |
|---|---|---|
| `enabled` | `true` | 登録を `path` に保存し、daemon の再起動後に戻す。`false` でも登録と実行はできる |
| `native_enabled` | `true` | daemon に組み込んだ native controller の登録を許す |
| `path` | `/var/lib/vinbero/cplane-plugins` | 登録の保存先。directory がなく作れないときも起動は止めず、store なしで動いて plugin の RPC を断る ([persistence.md](persistence.md)) |
| `quotas.max_headend_entries` | `4096` | 1 plugin が持てる headend の key (v4 と v6 の合計)。負の値で無制限。1 回の宣言は 131072 件まで。quota にかかわらず、family ごとの数が headend map の容量 (`headendv4.capacity` / `headendv6.capacity`、既定 1024) を超える宣言は、書き込む前に拒否する |
| `quotas.max_advertised_routes` | `4096` | 1 plugin が広告できる経路の数。負の値で無制限。1 回の宣言は 131072 件まで |
| `quotas.max_local_sids` | `256` | 1 plugin が確保できる local SID の数。負の値で無制限。1 回の宣言は 131072 件まで |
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

`max_local_sids` を下げて再起動すると、新しい quota より多くの local SID を持ったままの plugin があり得ます。そうした plugin でも、拒否するのは持っている数を増やす宣言だけです。持っている数を超えない宣言は受け付けます。同じ集合や減らした集合のほか、名前を入れ替えた集合も通ります。plugin は quota に向けて減らせ、scope を狭めたときの撤去も止まりません。持っている数は `vinbero plugin cplane stats` の `SIDS` 列に `持っている数/quota` で出ます。

`limits` は登録の時点の値を登録と一緒に保存します。再起動後の restore は保存した値を使うので、設定を変えた値はその後に登録した plugin に効きます。登録済みの plugin に当てるには登録し直します。設定で指定しなかった項目は保存せず、その時点の設定か既定値を使います。native controller は `max_module_bytes` と `max_memory_pages` の対象外で、`call_timeout_ms` は host の関数を呼んだときと処理が戻ったときに確かめるだけです (実行中の処理は止めません)。

WASM の plugin が使っている memory は `vinbero plugin cplane stats` の `MEM_PAGES` に `現在/最大/上限` の page 数で出ます ([cplane-plugin.md](cplane-plugin.md#運用))。

`max_memory_pages` は上限で、前もって確保はしません。linear memory は guest が使った分だけ伸びるので、memory を回収できる plugin なら、上限を上げても使う量は変わりません。その代わり、異常な plugin 1 つが使える memory も上限まで増えます (既定で 64 MiB。8 plugin なら最悪 512 MiB)。GC が呼び出しの間に動かない古い SDK で作った module は、上限まで heap を伸ばすことがあります。同じ名前で登録し直すときは新しい instance を作ってから古いものを閉じるので、その間は 1 plugin が上限の 2 倍まで持ちえます。linear memory は daemon の Go heap に載り、伸ばす間は古い buffer と新しい buffer が一時的に並ぶので、daemon の RSS は linear memory の増分の 3 倍ほどまで増えることがあります。

WebAssembly の table は linear memory ではなく、`max_memory_pages` の対象外です。wazero は table を daemon の Go heap に 1 entry 8 byte で持つので、host は設定の無い固定の上限で別に抑えます。1 つの plugin の table は全部合わせて 1,048,576 entry (8 MiB。`table.grow` で table を伸ばすときは Go が余分の容量を持つことがあります) までです。table の初期の大きさの合計がそれを超える module は登録の時点で拒否し、error に上限を書きます。上限から初期の大きさの合計を引いた残りは伸ばせる分で、table の順に配ります。各 table の最大値は、初期の大きさに前の table が残した伸ばせる分を足した値で、table が宣言した最大値のほうが小さければその値です。最大値を超える `table.grow` は失敗して guest に -1 を返します。linear memory と同じく上限は instance ごとなので、登録し直す間は古い instance と新しい instance で一時的に 2 倍まで持ちえます。SDK の例を Go で build した module は 6,400 から 8,300 entry ほどの table を 1 つ、TinyGo で build した module は数百 entry の table を 1 つ使います。

host は module が宣言するほかのものも compile の前に読みます。section、名前、関数や element や data の vector の長さや数が module 自身の byte に収まらない module は拒否します。wazero はそれを確かめる前に確保するからです。wazero は module が宣言する項目ごとに、encoding がどれだけ短くても構造体を持ち、項目によってはそれ以上のことをします。local は 7 byte で 2^32 − 1 個を宣言でき、compiler は関数の引数の数の 2 乗に沿って時間と memory を使い、1 つの関数の中の block、loop、if の数の 2 乗に沿って時間を使い、call のたびに戻り値 1 つにつき値を 1 つ持ち、型ごとに入口の関数を compile し、global をすべての関数で宣言し、call のたびに可変の global をすべて読み直します。そこで host は、宣言が次の固定の上限を超える module を拒否し、error に上限を書きます。上限に設定はありません。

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

これで wazero が module のために確保して持ち続ける量は、宣言された数ではなく module の大きさに比例して増え、`max_module_bytes` で抑えられます。ただし、その量は module の大きさの何倍にもなりえます。wazero が compile するのは、plugin の設計で述べる counter と検査を host が加えた module の写しです。SDK の例では写しは元より 11 から 20 % 大きくなります。counter からの差し引きは 1 つ 20 byte ほどで、2 byte の call の後にも置くので、call だけの module は 12 倍になりえます。そこで host は、写しが元の 3 倍と 64 KiB を超える module を、上限を示す error で拒否します。写しの compile にはその大きさの何倍もの memory と時間がかかり、`call_timeout_ms` はそれを対象にしません。差し引きはそれぞれ call を中に持つ if なので、関数 1 つの block、loop、if の上限に 2 つと数え、検査は loop なので 1 つと数えます。これで、それらが関数 1 つの compile に足す費用を抑えます (上限いっぱいの、差し引きを伴う 4,999 個の call は 0.5 秒で compile できました)。ただし、そうした関数の多い module の compile 全体は抑えません。また、可変の global の上限と合わせて、call の後に wazero が可変の global を読み直すための memory を関数 1 つあたり 200 MiB ほどに抑えます。counter は host が加える可変の global で、この上限には数えません。型が関数の型である block、loop、if (multi-value block。対応する toolchain はどれも出力しません) は、その型の引数と戻り値の数も同じ上限に数えます。wazero の compiler は loop の先頭でそれぞれに値を 1 つ持つからです (同じ型の block と if も同じく数えます)。引数が 1,000 個の型の loop を 3,000 個持つ 12 KB の関数は、compile に 3.6 秒と 391 MiB かかりました。TinyGo は関数の中の map literal の entry をそれぞれ call にするので、数千 entry のそうした literal は上限を超えます (6,000 entry のもので 18,017)。package の水準で宣言すれば、TinyGo は plugin の compile の時点で map を作ります。これらの上限は wazero の compiler が module の大きさより速く増やす費用のすべてを抑えるわけではありません。分岐や、後ろへ分岐する loop の後で読む local も、byte 数よりはるかに大きな費用がかかります。1,000 個の local を 1,000 個のそうした loop の後で読む 11 KB の関数は compile に約 3 秒と 240 MiB、loop が 2,000 個の 18 KB の関数は 6 秒と 475 MiB かかりました。数百 KB の module でも、daemon が compile に数分と数 GB を使うことがありえます。host は、登録、登録の解除、daemon の停止が共有する lock を取る前に、module を 1 つずつ compile します。そのため、これらはどれも compile を待たず、2 つの compile がその時間と memory を同時に使うこともありません。要求を取り消した登録はすぐに戻りますが、wazero は始めた compile を止めません。compile は最後まで走り、次の登録の compile はそれを待ちます。host は WebAssembly 2.0 の encoding だけを読み、それより後のもの (typed reference、recursive type、table の初期化式) は拒否します。対応する toolchain はどれもそれを出力しません。table や global を import する module も拒否します。host も WASI もそれを提供しないからです。

上限の目安として、MUP の合成 controller (`sdk/examples/cplane-route-composition`) で session (ST1) の数ごとに測った linear memory の大きさ (replay と 200 回の更新の後、複数回の最大) を示します。

| session | Go 1.27.3 で build | Go 1.25.5 で build |
|---:|---:|---:|
| 512 | 12 MiB | 14 MiB |
| 2,048 | 19 MiB | 24 MiB |
| 4,095 | 26 MiB | 32 MiB を超えることがある (最大 36 MiB を観測) |
| 8,192 | 44 MiB | 48 MiB |
| 16,384 | 64 MiB を超える | 64 MiB を超える |

既定の 64 MiB はこの controller の 8,192 session 分の memory に当たります。それだけの session を持つには、input policy の `max_paths` (既定 4096) を session の数に ISD などの経路を足した数以上に、`quotas.max_headend_entries` (既定 4096) を下りの entry と上りの entry の合計以上に上げます (共有される MUP の gate は数えません)。session の数は時間でも制限されます。replay の後に経路が変わる呼び出しは毎回すべての session を評価し直し、replay を終えてすべての session を初めて評価する呼び出しが最も長くかかります。負荷の高い server の 2 core では、8,192 session で `call_timeout_ms` の既定 (2 秒) の大半を使い、16,384 session で超えました。timeout を過ぎた呼び出しは instance を止めて出力を撤去し、再起動後の replay も同じだけかかるので、再起動を繰り返した後に plugin は止まったままになります。8,192 前後より多い session を持つときや、遅い host、負荷の高い host では、memory と合わせて call timeout も上げます。host は call timeout を WASM の instance に configure の envelope で渡し、SDK の評価はそれに合わせて許す work を決めます (2 秒で 2^19 単位、同じ割合で 2^31 - 1 単位まで)。そのため、この field を読む SDK で作った guest では、timeout を上げると、評価が入力を不完全だと報告するまでに行える work も増えます。controller、build の toolchain、host で値は変わるので、実際の値は harness の `MemoryStats`、`MEM_PAGES`、replay にかかる時間で確かめ、余裕を足して決めます。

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

### `bgp.vrf_bindings[]`

VRF と route target の binding を、BGP session が経路を受け取り始める前に作ります。1 つの VRF の binding は 1 つです。vpnv4 と evpn のように複数の family を使う VRF は、1 つの entry の `families` にまとめて書きます。`vrf_name` が空の entry と、同じ `vrf_name` の entry が 2 つある設定は、BGP を有効にしていなくても読み込みで止まります。同じ VRF の 2 つ目の entry は 1 つ目を置き換えてしまい、1 つ目の route target が警告なしに失われるからです。

### `bgp.locators[]`

SRv6 の locator を、BGP session が始まる前の起動時に登録します。auto-advertise が各 binding の `default_locator` を見つけられるようにするためです。キーは `vinbero locator create` (`LocatorCreate`) と同じです。

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `name` | string | — | locator の名前 |
| `prefix` | string | — | IPv6 prefix。長さは block と node の bit 数の和 |
| `block_len` / `node_len` / `function_len` / `argument_len` | uint8 | — | SID 構造の bit 長 |
| `behavior` | string | `classic` | `classic`、`usid`、`replace_csid` のいずれか |
| `function_auto_start` / `function_auto_end` | uint32 | `behavior` の既定 (下記) | 自動で渡す function の範囲 (両端を含む)。0 と 0 は自動の割り当てなし。それ以外で片方の境界を書いたときは、書いていない境界と 0 を書いた境界は、`usid` の locator でも 16 または 65534 になる |

どちらも書かない場合、`usid` の locator は LIB の帯 0xE000〜0xFDFF (function が 32 bit なら 0xE0000000〜0xFDFFFFFF) を使います。この帯の function は、0xE000 より下で番号付けした node C-SID と一致しません。`classic` と `replace_csid` は 16〜65534 で、function が 16 bit より狭いときは、その最大値の手前で終わります ([usid.md](usid.md#自動の-function-の範囲-gib--lib))。帯には 7,680 個の function が入ります。それより多く使うノードは、たとえば次のように両方の境界を書きます。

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

両方を書いてください。片方だけを書くと、書いていない境界は `usid` の locator でも 16 または 65534 と読みます。`function_auto_end: 0xfffe` だけなら範囲は前の版と同じ 16〜65534 になり、その function は block の node C-SID と一致しえます。上の範囲は 0xFE00 以上も含みます。既定の範囲は、ここを手で pin する function のために空けています。

範囲がいっぱいになると、自動の割り当ては、locator の名前、その範囲、この 2 つのキーを含み、両方を書くよう求めるエラーで失敗します。

upgrade の注意: 前の版は、これらのキーのない locator に 16〜65534 を与えていました。これからは、キーのない `usid` の locator は新しい function を 0xE000 から渡します。前の版が割り当てた service SID は、最初の起動で値を保ちます (graceful restart と state file の `service_sids`)。そのため、それらの経路は撤回されません。前の版は、これらのキーに書いた 0 を書いていないものとして読んでいたので、`0` と `0` は 16〜65534 になりました。これからは自動の割り当てなしを意味します。片方のキーだけに書いた 0 は、今も 16 または 65534 と読みます。前の範囲を保つには `function_auto_start: 16` と `function_auto_end: 65534` を書きます。このときは、起動のたびに LIB の帯より下の function が使われているという警告が log に出ます。範囲が block の uSID locator の node C-SID を含めば、その警告も出ます。これらのキーのない `usid` の locator では、手で pin した 0xE000〜0xFDFF の function が、自動で渡した function とぶつかることがあります。起動時に作る service SID などの自動の SID が 0xE000 から先に取るので、その後に登録する pin した function は使用中として失敗します。function は、既定の範囲が空けている 0xFE00 以上に pin してください ([usid.md](usid.md#前の版からの-upgrade))。

### `vrfs.*`

VRF オブジェクトを boot 時に宣言します (設計は [vrf.md](vrf.md) を参照)。runtime の変更は `vinbero vrf` / `VrfService` で行い、この section は加算的です。entry を消しても作成済みの kernel device は消えません (削除は明示的な `vinbero vrf delete`)。

| キー | 型 | 説明 |
|---|---|---|
| `vrfs.default_deny` | bool | どの VRF にも分類されない ingress AC のパケットを drop する (global default-deny) |
| `vrfs.deny_action` | string | default-deny 時の動作。`drop` (デフォルト) か `pass` |
| `vrfs.entries[].name` | string | VRF 名。予約名 `global` は vrf_id 0 (underlay) に対応し、AC は持てるが kernel device は持てない |
| `vrfs.entries[].table_id` | uint32 | 0 以外で kernel VRF device を作成 (既存 device は adopt)。End.DT4/DT6/DT46 の FIB lookup 先。kernel が予約する 253 (default)、254 (main)、255 (local) は使えず、指定すると起動を止める ([vrf.md](vrf.md#kernel-device-facet)) |
| `vrfs.entries[].members` | []string | device に enslave する interface。`table_id` が必要 |
| `vrfs.entries[].enable_l3mdev_rule` | bool | 省略: AC を持つ間、l3mdev ip rule が無ければ prio 1000 に足す。`true`: device の作成と adopt でも足す。`false`: 足さず、AC を持つ間は warning を出す。`table_id` が必要 ([vrf.md](vrf.md#l3mdev-rule)) |
| `vrfs.entries[].no_unreachable_default` | bool | device の table に IPv4 / IPv6 の `unreachable default` を足さない。既定 (false) では足すので、table に無い宛先は main table へ進まずに止まる。値は起動時に state の記録より優先して当てはめ、変えた値は次の起動で効く (opt-out にすると Vinbero が足した経路を外す)。`table_id` が必要 |
| `vrfs.entries[].acs[].interface` | string | この VRF に分類する ingress interface |
| `vrfs.entries[].acs[].vlan` | uint16 | VLAN ID (0 = untagged) |
| `vrfs.entries[].bridge.name` | string | L2 facet の bridge device 名。End.DT2/DT2M の配送先 |
| `vrfs.entries[].bridge.bd_id` | uint16 | Bridge Domain ID (1..65535)。EVPN の bridge domain はこの facet が唯一の出所で、同じ VRF の binding が受信した EVPN route はこの bd に install される |
| `vrfs.entries[].bridge.members` | []string | bridge に enslave する interface |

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

default_deny を有効にする場合、underlay や control plane が使う interface も必ずどこかの VRF (通常は `global`) に map してください。未分類 AC が drop されるため、忘れると host 宛の BGP/NDP が通らなくなります。

### `prober.*`

ECMP path group の SRv6 liveness prober を設定します。有効にすると group member ごとに ICMPv6 echo の self-probe を送り、応答が途絶えた path を `ecmp_live_map` でマスクします。BGP applier (`--bgp-enabled`) と `bgp.global.source_locator` の解決が前提で、満たせない場合は warning を出して無効のまま起動します。詳細は ecmp.md の prober 節を参照してください。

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
