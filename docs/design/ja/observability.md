# オブザーバビリティと Prometheus メトリクス

`vinberod` は HTTP 経由で Prometheus メトリクスを公開し、`stderr` へ構造化ログを出力し、さらに `vinbero stats` CLI からリアルタイムの XDP / TC 統計を提供します。このページでは、`/metrics` の scrape アーキテクチャ、全サブシステムにわたる 43 種類の `vinbero_*` メトリクス、実践的な Prometheus の scrape 設定とアラートルール、`internal.logger` による構造化ログ、および `vinbero stats` と `bpf-ninja` を使ったライブパケット切り分けをまとめます。

## 1. `/metrics` の scrape アーキテクチャ

`internal.server.bind`（既定は `0.0.0.0:8080`、HTTP/1.1 および平文 HTTP/2 に対応）で起動する HTTP サーバーは、Connect RPC API、生存確認用エンドポイント `GET /health`（ステータス `200 OK`、本文 `OK`）、および Prometheus 公開エンドポイント `GET /metrics` を同じ listener 上に配置します。

`metrics.NewHandler`（`pkg/metrics/collector.go`）はプロセス全体の既定 registry を使わず、独立した `prometheus.NewRegistry` を生成して次の 3 つの collector を登録します。

- `collectors.NewGoCollector()`（`go_goroutines`、`go_memstats_*`、`go_gc_*` などの Go ランタイム指標）
- `collectors.NewProcessCollector(...)`（`process_cpu_seconds_total`、`process_open_fds`、`process_resident_memory_bytes` などの OS プロセス指標）
- `metrics.NewCollector(src)`（Vinbero 独自のオンデマンド collector）

HTTP handler はこの registry を `promhttp.HandlerFor(reg, promhttp.HandlerOpts{MaxRequestsInFlight: 4})` でラップします。並列に処理できる scrape は最大 4 件で、5 件目の同時要求には `503 Service Unavailable` を返します。

各 scrape では、バックグラウンドの定期ポーリングではなく要求のたびにカーネルの BPF map と制御プレーンの状態をスナップショットします。GoBGP の peer 状態取得（`BGPPeers.Peers`）には明示的な 2 秒の context timeout（`scrapeTimeout = 2 * time.Second`）を設け、BGP 側の応答遅延で scrape 全体が詰まらないようにしています。HTTP サーバーの受信期限（`ReadHeaderTimeout` 10 秒、`ReadTimeout` 5 分、`IdleTimeout` 2 分）は `/health` と `/metrics` にも適用されます。詳細は [configuration.md](configuration.md) を参照してください。

```mermaid
flowchart LR
    Prom["Prometheus"] -->|"GET /metrics"| HTTP["HTTP サーバー（MaxRequestsInFlight: 4）"]
    HTTP --> Reg["独立した Prometheus Registry"]
    Reg --> Go["Go / プロセス collector"]
    Reg --> VC["Vinbero Collector"]
    VC -->|"BPF map"| DP["XDP / TC 統計、slot、制御 map"]
    VC -->|"2 秒 timeout"| BGP["GoBGP peer、BFD、GR / LLGR"]
    VC --> Imp["Applier 取り込みと exporter"]
    VC --> Prb["ECMP prober"]
    VC --> Cpl["Control-plane plugin"]
```

### データプレーン統計の有効化ゲート（`settings.enable_stats`）

データプレーンのパケット数・バイト数カウンタ（`stats_map` と `slot_stats_*`）は `vinbero.yml` の `settings.enable_stats` で制御します。この値はプログラムのロード時に eBPF の `.rodata` 定数 `const volatile enable_stats` に書き込まれます。既定値の `false` ではカーネルの BPF verifier がカウンタ書き込み処理をデッドコードとして除去するため、高速パスの負荷はゼロになり、すべての `vinbero_xdp_*` パケット数・バイト数カウンタは `0` のままになります。

```yaml
settings:
  enable_stats: true
```

`vinbero_xdp_stats_enabled` はこの起動設定を `1` または `0` で公開します。これにより、ダッシュボードやアラートで「ドロップが 0 件」なのか「データプレーン統計が無効」なのかを区別できます。

### サブシステム別 scrape 成否（`vinbero_scrape_success`）

1 つのサブシステムで取得に失敗しても、`/metrics` 応答全体は失敗しません。代わりに `vinbero_scrape_success` でサブシステム単位の成否を報告し、正常な指標を取り込みながら部分障害を検知できます。

| メトリクス | 型 | label | 説明 |
|---|---|---|---|
| `vinbero_scrape_success` | `gauge` | `subsystem` | 対象サブシステムの scrape に成功したか（`1`）失敗したか（`0`）。 |

`subsystem` label には最大 4 つの値が出力されます。

- `xdp_stats`: `ReadStats()` による `stats_map` の読み取り。失敗時はその scrape で `vinbero_xdp_packets_total` と `vinbero_xdp_bytes_total` を省略します。
- `xdp_slot_stats`: 5 種類の `slot_stats_*` map（`endpoint`、`headend_v4`、`headend_v6`、`headend_l2`、`service_return`）の読み取り。いずれかの種別で失敗した場合はその種別だけを飛ばし、残りの種別は出力したうえで `vinbero_scrape_success{subsystem="xdp_slot_stats"}` を `0` にします。
- `bpf_maps`: `ReadMapUsage()` による制御 BPF map のエントリ数集計。一部の map で失敗した場合（FDB の激しい書き換えによる走査打ち切りなど）でも、残りの map の結果は出力し、`vinbero_scrape_success{subsystem="bpf_maps"}` を `0` にします。
- `bgp_peers`: 2 秒の timeout 以内での GoBGP peer 状態の取得。`--bgp-enabled` 有効時のみ出力します。エラーや timeout が起きた場合は peer 単位の session / BFD / GR 指標を省略し、`vinbero_scrape_success{subsystem="bgp_peers"}` を `0` にします（取り込み指標と exporter 指標は引き続き出力します）。

VPN / EVPN の取り込み統計、自動広告 exporter、ECMP prober、control-plane plugin のインメモリスナップショットは個別に失敗しないため、`vinbero_scrape_success` の系列は持ちません。

## 2. Prometheus メトリクス一覧

上記の `vinbero_scrape_success` と標準の Go（`go_*`）・プロセス（`process_*`）collector に加えて、Vinbero は 6 つのサブシステムにわたり 42 種類の指標（合計 43 種類の `vinbero_*` メトリクス）を公開します。

### データプレーンと tail-call slot

以下の 5 指標は `.rodata` ゲート、全体の XDP / TC カウンタ、および tail-call slot ごとの実行カウンタを表します。

| メトリクス | 型 | label | 説明 |
|---|---|---|---|
| `vinbero_xdp_stats_enabled` | `gauge` | なし | `settings.enable_stats` が有効か（`1` または `0`）。 |
| `vinbero_xdp_packets_total` | `counter` | `counter` | カウンタ名ごとの XDP / TC データプレーン合計パケット数。 |
| `vinbero_xdp_bytes_total` | `counter` | `counter` | カウンタ名ごとの XDP / TC データプレーン合計バイト数。 |
| `vinbero_xdp_slot_packets_total` | `counter` | `map_type`, `slot`, `name` | tail-call `PROG_ARRAY` slot ごとの合計パケット数。 |
| `vinbero_xdp_slot_bytes_total` | `counter` | `map_type`, `slot`, `name` | tail-call `PROG_ARRAY` slot ごとの合計バイト数。 |

label と出力の仕様は次のとおりです。

- `counter` は `StatsCounterName`（`pkg/bpf/maps.go`）に定義された 60 種類のカウンタ名を小文字化した値です（`rx_packets`、`pass`、`drop`、`redirect`、`aborted`、`vrf_deny_drop`、`srh_invalid_drop`、`decap_fib_drop` など）。各ドロップ・フォールバックカウンタの原因と対処は [troubleshooting.md](troubleshooting.md) を参照してください。
- `map_type` は tail-call `PROG_ARRAY` の種別です。`endpoint`（64 slot: 組み込み `0..31`、plugin `32..63`）、`headend_v4`（32 slot: 組み込み `0..15`、plugin `16..31`）、`headend_v6`（32 slot: 組み込み `0..15`、plugin `16..31`）、`headend_l2`（32 slot: 組み込み `0..15`、plugin `16..31`）、`service_return`（8 slot: `End.AS`、`End.AD`、`End.AM` の組み込み専用）があります。
- `name` は `resolveSlotLabel`（`pkg/metrics/collector.go`）で解決されます。対象の `(map_type, slot)` に動的 XDP plugin が登録されていれば `plugin:<program_name>` が優先され、それ以外の組み込み slot は整形済みの behavior 名（`End`、`End.DT4`、`End.B6.Encaps`、`H.Encaps`、`H.Encaps.Red`、`End.AS` など）になります。パケット数が `0` で `name` も空の未割り当て slot はカーディナリティを抑えるため省略されます。登録解除後も過去のカウントが残っている slot は、リセットするまで `name=""` で出力されます。
- `vinbero stats reset` や `vinbero stats slot reset` を実行するとカーネル側の `PERCPU_ARRAY` map がゼロクリアされます。Prometheus の `rate()` と `increase()` は counter リセットを自動で補正します。

### BPF 制御 map の容量

以下の 2 指標は、Vinbero が管理する 21 種類の制御 BPF map について現在のエントリ数と最大容量（`max_entries`）を公開します。テーブル満杯による書き込み失敗を事前に検知できます。

| メトリクス | 型 | label | 説明 |
|---|---|---|---|
| `vinbero_bpf_map_entries` | `gauge` | `map` | 制御 BPF map に現在格納されている有効エントリ数。 |
| `vinbero_bpf_map_max_entries` | `gauge` | `map` | 制御 BPF map に設定された最大容量（`max_entries`）。 |

監視対象の `map` 名（`pkg/bpf/map_usage.go`）は、`sid_function_map`、`headend_v4_map`、`headend_v6_map`、`local_prefix_v4_map`、`local_prefix_v6_map`、`headend_l2_map`、`fdb_map`、`bd_peer_map`、`dx2v_map`、`sr_policy_map`、`sr_policy_lists_map`、`ecmp_group_map`、`ecmp_path_map`、`service_ingress_map`、`mup_uplink_v4_map`、`mup_uplink_v6_map`、`esi_map`、`ingress_vrf_map`、`bd_irb_gw_map`、`svi_to_bd_map`、`sid_aux_map` の 21 種類です。

計測上の注意点は次のとおりです。

- Hash map と LPM trie map は scrape ごとに `BPF_MAP_GET_NEXT_KEY` で走査します。走査ステップ数の上限は `4 * max_entries` です。並列の鍵更新が激しく走査のやり直しが続く場合や、見つけた鍵数が `max_entries` を超えた場合はその map の集計を打ち切り、`vinbero_scrape_success{subsystem="bpf_maps"}` を `0` にします（他の map の値はそのまま出力します）。
- `sid_aux_map` は `ARRAY` map のため、番兵の slot `0`（aux なし）を除き、`aux_owner_map` で所有者タグが非空の要素数を数えます。
- `sr_policy_lists_map` は差し替え用の予約 slot 1 件を除いた `max_entries - 1` を容量として報告します。
- 容量の調整は `vinbero.yml` の `settings.entries.*.capacity` で行います（[configuration.md](configuration.md)）。pin 済み map の容量変更には pin の組み立て直しが必要です。

### BGP session、BFD、Graceful Restart、VPN / EVPN 取り込み

以下の 13 指標は、in-process GoBGP speaker の稼働状態、peer ごとの session / BFD 状態、Graceful Restart（GR）と Long-Lived Graceful Restart（LLGR、RFC 9494）の helper 状態、および applier の VPN / EVPN 経路取り込み数を監視します。

| メトリクス | 型 | label | 説明 |
|---|---|---|---|
| `vinbero_bgp_enabled` | `gauge` | なし | in-process BGP speaker（`--bgp-enabled`）が有効か（`1` または `0`）。常に出力します。 |
| `vinbero_bgp_peer_established` | `gauge` | `neighbor`, `peer_asn` | BGP peer session が `established` 状態か（`1` または `0`）。 |
| `vinbero_bgp_peer_state_info` | `gauge` | `neighbor`, `peer_asn`, `state` | BGP peer の現在の FSM 状態に `1` を立てる info 指標。 |
| `vinbero_bgp_bfd_session_up` | `gauge` | `neighbor` | BFD session が `up` か（`1` または `0`）。BFD 有効な peer のみ出力します。 |
| `vinbero_bgp_bfd_session_state_info` | `gauge` | `neighbor`, `state` | 自側の現在の BFD session 状態に `1` を立てる info 指標。BFD 有効な peer のみ出力します。 |
| `vinbero_bgp_peer_received_paths` | `gauge` | `neighbor`, `peer_asn`, `family` | import policy 適用前の Adj-RIB-In の path 数。GR / LLGR 中に保持している stale path も含みます。 |
| `vinbero_bgp_gr_active` | `gauge` | `neighbor`, `peer_asn`, `family` | GR helper が対象 peer / family の stale path を保持中か（`1` または `0`）。 |
| `vinbero_bgp_gr_phase_info` | `gauge` | `neighbor`, `peer_asn`, `family`, `phase` | GR helper の現在の段階に `1` を立てる info 指標。 |
| `vinbero_bgp_llgr_stale_vpn_paths` | `gauge` | `family` | VPN 経路表に保持されている LLGR-stale な path 数。取り込み先の VRF ごとに数えます（`vpnv4`、`vpnv6`、`evpn`）。 |
| `vinbero_bgp_evpn_rt5_paths` | `gauge` | なし | VPN 経路表に保持されている EVPN Type 5 の path 数。取り込み先の VRF ごとに数えます。 |
| `vinbero_bgp_evpn_rt5_pending_gateway_paths` | `gauge` | なし | 取り込み先のどの VRF でも RT2 gateway 解決を待っている受信済み EVPN Type 5 の path 数。 |
| `vinbero_bgp_evpn_irb_host_paths` | `gauge` | なし | VPN 経路表に保持されている EVPN Type 2 IRB ホスト経路の path 数。取り込み先の VRF ごとに数えます。 |
| `vinbero_bgp_evpn_irb_svi_neighbors` | `gauge` | なし | EVPN applier が設定済みとして記録している SVI の neighbour 数。 |

label の値と集計ルールは次のとおりです。

- `vinbero_bgp_peer_state_info` の `state` は GoBGP の FSM 状態の小文字表記です（`unspecified`、`idle`、`connect`、`active`、`opensent`、`openconfirm`、`established`）。未確定の unnumbered peer はインターフェース名を `neighbor` とし、`active`（`admin_down: true` の場合は `idle`）として出力されます。
- `vinbero_bgp_bfd_session_state_info` の `state` は自側の BFD 状態の小文字表記です（`unspecified`、`up`、`down`、`admin_down`、`init`）。`bfd.enabled: true` かつ BFD 状態が存在する peer にのみ出力されます。
- `vinbero_bgp_peer_received_paths`、`vinbero_bgp_gr_active`、`vinbero_bgp_gr_phase_info` の `family` は Vinbero の family 名（`vpnv4`、`vpnv6`、`ipv4_unicast`、`ipv6_unicast`、`sr_policy_ipv6`、`evpn`、`mup_ipv4`、`mup_ipv6`、`ls`、および設定済みの `opaque_families`）です。ADD-PATH 有効時は 1 prefix に対する複数 path を個別に数えます。
- `vinbero_bgp_gr_phase_info` の `phase` は `idle`（通常時、`vinbero_bgp_gr_active == 0`）、`stale`（通常の MP-GR で stale 経路を保持中、`vinbero_bgp_gr_active == 1`）、`llgr_stale`（RFC 9494 LLGR で stale 経路を保持中、`vinbero_bgp_gr_active == 1`）の 3 種類です。
- applier の VPN 経路表を集計する指標（`vinbero_bgp_llgr_stale_vpn_paths`、`vinbero_bgp_evpn_rt5_paths`、`vinbero_bgp_evpn_irb_host_paths`）では、1 つの path を 2 つの VRF に取り込むと VRF ごとに 1 件ずつ数え、予備 path やデータプレーン書き込み待ちの path も含みます。EVPN RT5 の path は stale な gateway の状態を引き継ぐことがあります。一方、`vinbero_bgp_evpn_rt5_pending_gateway_paths` は、取り込み先のどの VRF でも RT2 gateway を解決できていない受信済み RT5 path を 1 件として数えます。
- 対称 / 非対称 IRB の転送異常を調べるときは、`vinbero_bgp_evpn_irb_svi_neighbors` と Linux カーネルの neighbour table（`ip neigh show dev <bridge>`）を照合します。

### 自動広告 exporter

以下の 9 指標は、L3VPN / アンダーレイの自動広告 exporter（`bgp.global.auto_advertise: true`）と EVPN の自動広告 exporter（`bgp.global.evpn_auto_advertise: true`）の状態を公開します。対応する exporter が有効なときだけ出力されます。

| メトリクス | 型 | label | 説明 |
|---|---|---|---|
| `vinbero_bgp_export_prefixes` | `gauge` | `vrf` | 対象 VRF から VPNv4 / VPNv6 および EVPN RT5 として現在自動広告している prefix 数。 |
| `vinbero_bgp_export_limit_reached` | `gauge` | `vrf` | 対象 VRF の自動広告 exporter が `max_prefixes` 上限に達しているか（`1` または `0`）。 |
| `vinbero_bgp_underlay_export_prefixes` | `gauge` | なし | main table から現在自動広告している IPv6 アンダーレイ prefix 数。 |
| `vinbero_bgp_underlay_export_limit_reached` | `gauge` | なし | IPv6 アンダーレイ自動広告 exporter が `underlay_max_prefixes` 上限に達しているか（`1` または `0`）。 |
| `vinbero_bgp_evpn_export_macs` | `gauge` | `bd_id`, `vrf` | 対象 bridge domain で EVPN RT2 として現在自動広告しているローカル MAC 数。 |
| `vinbero_bgp_evpn_export_rt3_advertised` | `gauge` | `bd_id`, `vrf` | 対象 bridge domain で EVPN RT3（Inclusive Multicast）を現在広告中か（`1` または `0`）。 |
| `vinbero_bgp_evpn_export_limit_reached` | `gauge` | `bd_id`, `vrf` | 対象 EVPN bridge domain の exporter が `max_prefixes` 上限に達しているか（`1` または `0`）。 |
| `vinbero_bgp_evpn_export_ethernet_segments` | `gauge` | なし | EVPN RT4 として現在自動広告しているローカル Ethernet Segment 数。 |
| `vinbero_bgp_evpn_export_rt4_pending_withdrawals` | `gauge` | なし | 再試行待ちの EVPN RT4 取り下げ件数。 |

運用上の補足は次のとおりです。

- `vinbero_bgp_export_prefixes` は、その VRF について originate している VPNv4 / VPNv6 と EVPN RT5 の prefix 数の合計です。L3 の再配布を行わない IRB 専用の VRF は VRF export スナップショットから除外されます。
- `vinbero_bgp_underlay_export_prefixes` と `vinbero_bgp_underlay_export_limit_reached` は、`bgp.global.auto_advertise: true` とあわせて `bgp.global.underlay_redistribute` を設定している場合にのみ出力されます。
- `vinbero_bgp_evpn_export_rt4_pending_withdrawals` は、設定変更や削除された Ethernet Segment の旧 RD を含め、取り下げに失敗して次回の FDB パスでの再試行を待っている RT4 件数を表します。0 以外の状態が続く場合はログで BGP 取り下げ失敗の原因を確認してください。

### ECMP path prober

以下の 5 指標は、SRv6 ECMP path group 向けの ICMPv6 echo self-prober（`prober.enable: true`、`--bgp-enabled` とローカルに割り当て済みの送信元アドレスが必要。詳細は [ecmp.md](ecmp.md)）の状態を公開します。

| メトリクス | 型 | label | 説明 |
|---|---|---|---|
| `vinbero_prober_enabled` | `gauge` | なし | アクティブな SRv6 ECMP path prober が有効か（`1` または `0`）。常に出力します。 |
| `vinbero_prober_path_up` | `gauge` | `group_id`, `path_index`, `dst` | 監視対象 ECMP path の死活状態（`1` = up、`0` = down）。 |
| `vinbero_prober_path_rtt_seconds` | `gauge` | `group_id`, `path_index`, `dst` | 対象 ECMP path の直近の probe 往復遅延（秒）。 |
| `vinbero_prober_path_miss_streak` | `gauge` | `group_id`, `path_index`, `dst` | 対象 ECMP path の連続無応答回数。 |
| `vinbero_prober_path_transitions_total` | `counter` | `group_id`, `path_index`, `dst` | 対象 ECMP path で観測された up / down 状態遷移の累計回数。 |

label と出力の仕様は次のとおりです。

- `vinbero_prober_path_rtt_seconds` は、probe 対象でありかつ 1 回以上応答を受け取った path にだけ出力されます。未応答の path や probe 対象外の path では RTT 系列を出力しません。
- probe 対象外の path（probe 宛先なしで宣言された plugin の path など）でも、`vinbero_prober_path_up` は `1`、`vinbero_prober_path_miss_streak` は `0`、`vinbero_prober_path_transitions_total` は `0` として出力され、宛先アドレス未設定時は `dst=""` になります。

### Control-plane plugin

以下の 8 指標は、稼働中の control-plane plugin（`--bgp-enabled`）の生存状態、保持リソース数、イベントドロップ、連続再起動回数、および WASM linear memory 使用量を公開します。ライフサイクルの詳細は [cplane-plugin.md](cplane-plugin.md) と [plugin_status.md](plugin_status.md) を参照してください。

| メトリクス | 型 | label | 説明 |
|---|---|---|---|
| `vinbero_cplane_plugin_alive` | `gauge` | `name`, `backend` | 登録済み control-plane plugin が稼働中（`1`）か停止済み（`0`）か。 |
| `vinbero_cplane_plugin_headend_entries` | `gauge` | `name`, `backend` | plugin が現在保持している headend 転送エントリ数。 |
| `vinbero_cplane_plugin_advertised_routes` | `gauge` | `name`, `backend` | plugin が現在 originate している BGP 経路数。 |
| `vinbero_cplane_plugin_local_sids` | `gauge` | `name`, `backend` | plugin が現在保持している local SID 数。 |
| `vinbero_cplane_plugin_dropped_events_total` | `counter` | `name`, `backend` | 処理が追いつかず破棄されたイベントバッチの累計件数。 |
| `vinbero_cplane_plugin_quarantined_events_total` | `counter` | `name`, `backend` | plugin が隔離したイベントの累計件数。 |
| `vinbero_cplane_plugin_restarts` | `gauge` | `name`, `backend` | 直近の正常処理以降の連続インスタンス再起動・連続失敗回数。 |
| `vinbero_cplane_plugin_memory_bytes` | `gauge` | `name`, `backend` | WASM plugin の現在の linear memory サイズ（バイト。`native` では常に `0`）。 |

運用上の注意点は次のとおりです。

- すべての系列に `name`（登録名）と `backend`（`wasm` または `native`）が付きます。
- `vinbero_cplane_plugin_memory_bytes` は稼働中インスタンスの `MemoryPages` に WebAssembly の 1 ページサイズである `65536` バイト（64 KiB）を掛けた値です。WASM の linear memory は縮小しないため、稼働中インスタンスの最大使用量を示します。上限の `settings.cplane_plugins.limits.max_memory_pages * 65536`（既定は `1024 * 65536` = 64 MiB）と比較してください。`backend="native"` では常に `0` です。
- `vinbero_cplane_plugin_restarts` は `counter` ではなく `gauge` です。直近の正常な配送以降に発生した連続失敗数（インスタンス再起動、tick 失敗、observation 失敗、publication 失敗の最大値）を表し、正常処理に戻ると `0` にリセットされます。上限を超えると `vinbero_cplane_plugin_alive` が `0` になります。
- 起動時の復元に失敗した plugin は稼働中レジストリに入らないため、これらのメトリクスには現れません。復元失敗は `vinbero plugin cplane stats` で確認します（[plugin_status.md](plugin_status.md)）。

## 3. Prometheus の scrape 設定とアラートルール

### Scrape 設定

Prometheus から各ノードの `internal.server.bind` 上の `/metrics` を scrape します。`scrape_timeout` は BGP peer 取得の 2 秒 timeout と BPF map 走査時間を十分に上回る値（たとえば `10s`）にし、`MaxRequestsInFlight: 4` の制限を超えないよう同一 `vinberod` に対する並列スクレイパー数を 4 以下に保ちます。

```yaml
scrape_configs:
  - job_name: vinbero
    metrics_path: /metrics
    scrape_interval: 15s
    scrape_timeout: 10s
    static_configs:
      - targets:
          - 192.0.2.10:8080   # pe1 の internal.server.bind
          - 192.0.2.11:8080   # pe2 の internal.server.bind
```

生存確認（systemd watchdog 補助、Kubernetes の probe、ロードバランサーのヘルスチェックなど）には `GET /health` を使い、BPF map 全件走査が走らないようにします。

### 推奨アラートルール

次のルールグループ（例: `vinbero-alerts.yml`）を保存し、`prometheus.yml` の `rule_files` から読み込みます。`for` の継続時間やドロップレートの閾値は環境のベースラインに合わせて調整してください。

```yaml
groups:
  - name: vinbero
    rules:
      - alert: VinberoScrapeSubsystemFailed
        expr: vinbero_scrape_success == 0
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "Vinbero metrics subsystem scrape failed"
          description: "Subsystem {{ $labels.subsystem }} on {{ $labels.instance }} failed to scrape."

      - alert: VinberoBpfMapSaturationHigh
        expr: (vinbero_bpf_map_entries / (vinbero_bpf_map_max_entries > 0)) > 0.85
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "Vinbero BPF map occupancy above 85%"
          description: "Map {{ $labels.map }} on {{ $labels.instance }} is above 85% capacity."

      - alert: VinberoBgpPeerDown
        expr: vinbero_bgp_peer_established == 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "Vinbero BGP peer is not established"
          description: "BGP peer {{ $labels.neighbor }} (AS {{ $labels.peer_asn }}) on {{ $labels.instance }} is down."

      - alert: VinberoBgpBfdSessionDown
        expr: vinbero_bgp_bfd_session_up == 0
        for: 30s
        labels:
          severity: critical
        annotations:
          summary: "Vinbero BFD session is down"
          description: "BFD session to {{ $labels.neighbor }} on {{ $labels.instance }} is not up."

      - alert: VinberoBgpExportLimitReached
        expr: >-
          (vinbero_bgp_export_limit_reached == 1)
          or (vinbero_bgp_underlay_export_limit_reached == 1)
          or (vinbero_bgp_evpn_export_limit_reached == 1)
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "Vinbero auto-advertise prefix or MAC limit reached"
          description: "Auto-advertise export cap reached on {{ $labels.instance }}."

      - alert: VinberoEvpnRt5PendingGatewaySustained
        expr: vinbero_bgp_evpn_rt5_pending_gateway_paths > 0
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "EVPN RT5 paths stuck waiting for RT2 gateway resolution"
          description: "{{ $value }} RT5 paths on {{ $labels.instance }} have no resolved gateway."

      - alert: VinberoCplanePluginDead
        expr: vinbero_cplane_plugin_alive == 0
        for: 30s
        labels:
          severity: critical
        annotations:
          summary: "Vinbero control-plane plugin is dead"
          description: "Plugin {{ $labels.name }} ({{ $labels.backend }}) on {{ $labels.instance }} stopped after repeated failures."

      - alert: VinberoCplanePluginRestarting
        expr: vinbero_cplane_plugin_restarts > 0
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "Vinbero control-plane plugin restart streak active"
          description: "Plugin {{ $labels.name }} ({{ $labels.backend }}) on {{ $labels.instance }} has {{ $value }} consecutive restarts."

      - alert: VinberoCplanePluginDroppedEvents
        expr: increase(vinbero_cplane_plugin_dropped_events_total[5m]) > 0
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "Vinbero control-plane plugin is dropping event batches"
          description: "Plugin {{ $labels.name }} ({{ $labels.backend }}) on {{ $labels.instance }} dropped event batches."

      - alert: VinberoXdpDropRateHigh
        expr: >-
          rate(vinbero_xdp_packets_total{counter="drop"}[5m]) > 0
          and on(job, instance) vinbero_xdp_stats_enabled == 1
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "Vinbero XDP data-plane drops detected"
          description: "XDP drop rate on {{ $labels.instance }} is {{ $value }} pps."
```

各アラートの意味と最初に確認する項目は次のとおりです。

| アラート | 発火条件 | 最初に確認すること |
|---|---|---|
| `VinberoScrapeSubsystemFailed` | `vinbero_scrape_success == 0` が 2 分継続 | `subsystem` label（`bgp_peers` の timeout、`bpf_maps` の FDB 競合、`xdp_*` の読み取り失敗）と `vinberod` のログを確認します。 |
| `VinberoBpfMapSaturationHigh` | map 使用率が `85%` 超過で 5 分継続 | 圧迫している map（`fdb_map`、`headend_v4_map`、`sid_function_map` など）を特定し、`max_learned_macs` や経路数を確認して [configuration.md](configuration.md) に従い容量増設を計画します。 |
| `VinberoBgpPeerDown` | peer が 1 分間 `established` でない | `vinbero bgp peer list` を実行し、`vinbero_bgp_peer_state_info` と `vinbero_bgp_gr_phase_info` を確認します。 |
| `VinberoBgpBfdSessionDown` | BFD session が 30 秒間 `up` でない | `vinbero bgp bfd list` を実行し、`vinbero_bgp_bfd_session_state_info`（`init` や `down` で停滞していないか）を確認します。 |
| `VinberoBgpExportLimitReached` | VRF / アンダーレイ / EVPN BD の上限到達が 1 分継続 | `vinbero.yml` の `max_prefixes` / `underlay_max_prefixes` を確認し、経路リークや MAC フラッディングがないか調べます。 |
| `VinberoEvpnRt5PendingGatewaySustained` | gateway 未解決の RT5 が 5 分継続 | 対向 PE の RT2 広告、EVPN の import RT、および `vinbero vrf-bgp list` を確認します。 |
| `VinberoCplanePluginDead` | plugin が 30 秒間停止状態（`alive == 0`） | `vinbero plugin cplane stats --name <name>` と停止直前のログを確認します（[plugin_status.md](plugin_status.md)）。 |
| `VinberoCplanePluginRestarting` | `restarts > 0` が 2 分継続 | guest の trap、`call_timeout_ms` 超過、および `vinbero_cplane_plugin_memory_bytes` による WASM の OOM 兆候を調べます。 |
| `VinberoCplanePluginDroppedEvents` | 5 分間でイベントバッチのドロップが発生 | guest の CPU 負荷や処理時間、および `vinbero plugin cplane stats` の配送遅延や `pending_declarations` を確認します。 |
| `VinberoXdpDropRateHigh` | 5 分間の XDP ドロップレートが 0 超過 | 原因別カウンタ（`*_drop`）で内訳を確認し、[troubleshooting.md](troubleshooting.md) で原因を特定します。 |

### 調査に使える PromQL クエリ

```promql
# XDP ドロップ原因の上位 5 件（パケット毎秒）
topk(5, rate(vinbero_xdp_packets_total{counter=~".*_drop"}[5m]) > 0)

# tail-call slot ごとのトラフィックレート（組み込みと plugin）
sum by (instance, map_type, slot, name) (rate(vinbero_xdp_slot_packets_total[5m]))

# BPF 制御 map の使用率（0.0 から 1.0）
vinbero_bpf_map_entries / (vinbero_bpf_map_max_entries > 0)

# prober が down と判定している ECMP path
vinbero_prober_path_up == 0

# WASM control-plane plugin の linear memory 使用量（MiB）
vinbero_cplane_plugin_memory_bytes{backend="wasm"} / (1024 * 1024)
```

## 4. デーモンの構造化ログ（`internal.logger`）

`vinberod` は `vinbero.yml` の `internal.logger`（`pkg/config/internal.go`）から `pkg/logger/logger.go` で `zap` の logger を構築します。出力先は常に `stderr` 固定で、`internal.logger` に `output` キーはありません。systemd の `journald` やコンテナのログドライバ、ログ転送エージェントが標準エラー出力をそのまま収集します。

| キー | 型 | デフォルト | 説明 |
|---|---|---|---|
| `level` | enum | `info` | 出力する最小レベル。`debug`、`info`、`warn`（`warning` も可）、`error`。不正な値は起動時にエラーになります。 |
| `format` | enum | `text` | 出力形式。`text` または `json`。それ以外の値は `level` によらず警告を出し、`text` 形式で出力します。 |
| `no_color` | bool | `false` | `text` 形式での ANSI 色出力を無効化します（`journald` やファイル保存向け。`json` 形式では無視されます）。 |
| `add_caller` | bool | `false` | 呼び出し元の短い `file:line`（`caller` フィールド）を付与します。`level: debug` では自動的に有効になります。 |

どちらの形式でも、RFC 3339 の時刻（`ts`）、ログレベル（`level`）、コンポーネントの logger 名（`logger`: `bgp_route`、`sid_function`、`mup` など）、およびメッセージ（`msg`）を出力します。`json` 形式では `error` 以上で `stacktrace` フィールドも出力されますが、`text` 形式は 1 件 1 行を保つため stack trace を省きます。

本番環境でログ基盤へ取り込む場合の推奨設定は次のとおりです。

```yaml
internal:
  logger:
    level: info
    format: json
    no_color: true
    add_caller: false
```

systemd 配下で `format: json` を使っている場合は、`jq` で警告とエラーだけを抽出できます。

```bash
journalctl -u vinberod -o cat --since "15 min ago" |
  jq 'select(.level == "warn" or .level == "error") | {ts, level, logger, msg}'
```

YAML 設定の全項目は [configuration.md](configuration.md) を参照してください。

## 5. `vinbero stats` と `bpf-ninja` によるライブパケット切り分け

Prometheus メトリクスで「いつ・どのサブシステムで」異常が起きたかを把握したあと、`vinbero stats` と [bpf-ninja](https://github.com/takehaya/bpf-ninja) を組み合わせると、データプレーンのドロップをカウンタ名、tail-call slot、実際のパケットヘッダーまで絞り込めます。

1. `settings.enable_stats: true` が有効であること（`vinbero_xdp_stats_enabled == 1`）を確認します。
2. `vinbero stats` で全体カウンタと slot 別の実行回数を確認します。`--type`、`--top`、`--plugin-only`、`--all`、`--json` を使うと、対象の hook や独自 XDP plugin の slot だけに絞って観測できます（全フラグは [cli.md](cli.md) を参照してください）。
3. 再現パケットを送る前にカウンタをリセットし、再現に伴う増分だけを切り出します。
4. 増えているカウンタ名を [troubleshooting.md](troubleshooting.md) で引き、ドロップやカーネルへのフォールバック条件と制御プレーン側の確認先を特定します。
5. Vinbero の高速パスは遅延と命令数を最小限に保つため、リングバッファによるパケット単位のトレース機能を内蔵していません。実際のヘッダーと各フックの返り値（`XDP_DROP`、`XDP_PASS`、`XDP_REDIRECT`）をリアルタイムに追うには、対象インターフェースや XDP / TC プログラム（`vinbero_main`、`tailcall_endpoint_*`、`tailcall_headend_*`、`vinbero_tc_ingress`）に対して `bpf-ninja` を実行します。

```bash
# 全体の XDP / TC カウンタと実行回数の多い tail-call slot を確認する
vinbero stats show
vinbero stats slot show --top 10

# endpoint や headend の plugin slot だけを JSON 形式で表示する
vinbero --json stats slot show --type endpoint --plugin-only

# 最小限の再現パケットを送る前にカウンタをリセットする
vinbero stats reset
vinbero stats slot reset
```

関連ドキュメント:

- [troubleshooting.md](troubleshooting.md): 全 60 種類の XDP / TC 統計カウンタ、症状別トラブルシューティング、および `bpf-ninja` の手順
- [configuration.md](configuration.md): `internal.server.bind`、`internal.logger`、`settings.enable_stats`、`settings.entries.*.capacity`、および HTTP の制限
- [cli.md](cli.md): `vinbero` CLI のコマンド・フラグリファレンス（`stats`、`bgp`、`prober`、`plugin`）
- [cplane-plugin.md](cplane-plugin.md): control-plane plugin の quota、メモリ上限、イベント配送の仕組み
- [plugin_status.md](plugin_status.md): `vinbero plugin cplane stats` の読み方と停止・復元失敗の切り分け
- [ecmp.md](ecmp.md): ECMP path group の死活監視と fast reroute
