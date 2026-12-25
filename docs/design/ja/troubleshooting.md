# トラブルシューティングと統計カウンタ

このドキュメントは、Vinbero の XDP / TC データプレーンでパケットがドロップまたはカーネルへフォールバックした原因を、統計カウンタから切り分ける手順を説明します。

## 1. 統計カウンタの有効化と確認

`vinbero.yml` で `settings.enable_stats: true` を設定して `vinberod` を起動します。`enable_stats` は `.rodata` の `const volatile` 変数として定義されており、既定値 (`false`) では BPF プログラムのロード時にカーネルの BPF verifier がカウンタ更新経路を dead-code 除去するためホットパスのコストは 0 になり、カウンタはすべて 0 を返します。

```yaml
settings:
  enable_stats: true
```

起動後、グローバルカウンタと slot 別カウンタを確認します。

```bash
# グローバル統計 (パケット数・バイト数)
vinbero stats show

# tail-call slot 別の実行回数 (endpoint / headend_v4 / headend_v6 / headend_l2 / service_return)
vinbero stats slot show

# カウンタのリセット (再現前後の差分確認用)
vinbero stats reset
vinbero stats slot reset
```

`stats show` の `DROP` や `PASS` が増えている場合は、以下の原因別カウンタでどの経路が発火したかを特定します。これらのグローバルカウンタと slot 別カウンタは、HTTP サーバの `GET /metrics` ([configuration.md](configuration.md)) からも Prometheus 形式 (`vinbero_xdp_packets_total{counter}`、`vinbero_xdp_bytes_total{counter}`、`vinbero_xdp_slot_packets_total{map_type,slot,name}`) で取得できます。

## 2. 統計カウンタ一覧と対処

### 全体アクション

| カウンタ | 意味 |
|---|---|
| `RX_PACKETS` | XDP エントリ (`vinbero_main`) が受信した全パケット数 |
| `PASS` | `XDP_PASS` でカーネルスタックへ渡したパケット数 |
| `DROP` | `XDP_DROP` で破棄したパケット数 |
| `REDIRECT` | `XDP_REDIRECT` で出力インターフェースへ転送したパケット数 |
| `ABORTED` | `XDP_ABORTED` が発生した回数 (BPF 実行異常) |

### Ingress VRF / パース / SRH / Hop Limit

| カウンタ | 原因 | 確認・対処 |
|---|---|---|
| `VRF_DENY_DROP` | `vrfs.default_deny: true` で、どの VRF の AC にも属さない入力ポート/VLAN のパケットを破棄した | `vinbero vrf show` で AC 設定を確認する。underlay ポートは `global` VRF の AC に登録する |
| `VLAN_UNMAPPED_DROP` | テナント VRF に属するポートに未登録の VLAN タグが到着した、または End.DX2V で内側フレームが非 VLAN タグ / VLAN テーブル未登録だった | 必要な VLAN を `vinbero vrf ac-add`、`vinbero hl2 create`、または `vinbero vt create` で登録する |
| `PKT_PARSE_DROP` | パケット長不足、必須 aux 欠落、`bpf_xdp_adjust_head` 失敗、segment 数の不正で破棄した | 入力フレームの MTU・VLAN タグ長と、対象 SID / Headend エントリの aux 設定を確認する |
| `SRH_INVALID_DROP` | SRH の `segments_left > first_segment + 1` (reduced SRH を含む範囲超過)、`hdrlen` 不足、または PSP/USP の SRH 除去に失敗した。End.M.GTP6.E (0 か 1) や End.M.GTP4.E (0) が受け付けない Segments Left が届いたときと、End.M.GTP6.E の Segments Left が 1 で SRH が SRH[0] を持たないほど短いときも数える | 送信元ノードが生成した SRH の `Hdr Ext Len`・`Last Entry`・`Segments Left` を確認する |
| `HOP_LIMIT_DROP` | Hop Limit / TTL が 1 以下だった。対象は、トランジット SID (End / End.X / End.T / uN / uA / uT / REPLACE / End.B6.Insert / End.B6.Encaps / End.AD / End.AM / End.M.GTP6.D)、End.X USD の内側パケット、End.DT4/DT6/DT46、End.DX4/DX6、USD が SID を結び付けた device (VRF device など) で引いた内側パケット、End.AS や End.AD の復路の回線で service が返したパケット、L3 headend が encap するパケットのうち、入口の kernel の table での経路が blackhole、unreachable、prohibit (VRF の unreachable default など) か encap する経路のもの | ルーティングループの有無と送信側の初期 Hop Limit / TTL を確認する |
| `SLOT_EMPTY_DROP` | SID または L3 の headend entry が program の無い plugin の slot を指しており (plugin が未登録、または起動時の load し直しに失敗した)、kernel が届いたままのパケットを転送するところだった。headend entry ならトンネルの外へ、SID ならその SID を覆う経路へ出て行く。kernel が転送しないパケット (この node のアドレスあて、kernel 自身の seg6local や seg6 encap の経路、経路の無い宛先、転送しないポート) はこれまでどおり進む。kernel へ渡し、SID のパケットならその前に global VRF の覆う headend entry にかかる。tenant の VRF の headend entry のパケットも kernel へ渡し、kernel がその VRF で経路を引く | `vinbero plugin list` で slot を、起動時の log で load に失敗した plugin を確認し、`vinbero plugin register` で登録し直す |
| `SEGMENTS_LEFT_DROP` | segment list を終える SID (End.DX4 / DX6 / DT4 / DT6 / DT46 / DX2 / DX2V / DT2 / DT2M) に、SRH の Segments Left が 0 より大きいパケットが届き、RFC 8986 のとおり破棄した。kernel へ渡すと、kernel が変更の無いまま転送するか、SID が End であるかのように segment list を進める | 送信側の headend が作る segment list を確認する。service SID は最後の segment でなければならない |

### Headend 外側カプセル化 / ECMP

| カウンタ | 原因 | 確認・対処 |
|---|---|---|
| `HOP_LIMIT_KERNEL` | L3 headend (H.Encaps、H.Encaps.Red、H.Insert、H.Insert.Red) が、TTL か Hop Limit が 1 以下の VLAN tag 付きパケットを、そのまま kernel へ渡した。kernel は port の VLAN device の table で応答する。VLAN device の無い `{port, vlan}` の AC では、他の host あてのフレームとして捨て、port の `rx_otherhost_dropped` にしか数えない | ルーティングループの有無と送信側の初期 TTL / Hop Limit を確認する。送信側に ICMP Time Exceeded を返すには、AC の VLAN device を作る |
| `ENCAP_FIB_DROP` | Headend 外側 IPv6 の `bpf_fib_lookup` が `blackhole` / `unreachable` / `prohibit` を返した (L2 Headend および End.AS / End.AD 復路では隣接未解決も含む) | `ip -6 route get <SID>` でアンダーレイ経路を確認する |
| `ENCAP_NO_NEIGH_PASS` | L3 Headend や End.AM 復路の外側 IPv6 経路はあるが隣接 (NDP) が未解決のため、NDP 解決を促す目的でカーネルへ `XDP_PASS` した。End.M.GTP4.E / End.M.GTP6.E では、gNB への経路はあるが隣接 (ARP / NDP) が未解決のため、lookup の答えを付けて TC へ引き継いだ。TC はそれを `bpf_redirect_neigh` で送る (`DECAP_TC_NEIGH` に計上される) | `ip -6 neigh show` (IPv4 の gNB では `ip neigh show`) でネクストホップの状態を確認する。定常的に増える場合は L2 到達性を確認する |
| `ECMP_DEAD_DROP` | 自身の segment を持たず ECMP グループだけを参照するエントリで、グループを解決できなかった (`ecmp_group_map` にグループが無いか、path の slot が無い。生存パスが 0 本のときは drop せず全パスへ fail open する) | `vinbero prober status` と BGP 経路の受信状態を確認する |

### Decap / Adjacency / 機能別ドロップ

| カウンタ | 原因 | 確認・対処 |
|---|---|---|
| `DECAP_REDIRECT` | End.DT4/DT6/DT46・nexthop の無い End.DX4/DX6 の decap 後 FIB 転送が成功した (nexthop があればパケットはその adjacency へ送り、`ADJ_*` の行が当てはまる) | 正常系 |
| `DECAP_FIB_DROP` | decap 後の内側 FIB が `blackhole` / `unreachable` / `prohibit` で破棄した | `ip route show table <vrf_table>` で VRF 内の経路を確認する |
| `DECAP_KERNEL` | decap 後のパケットをカーネルへ渡した (同一ポートまたは TC 経由の `NO_NEIGH`) | 一時的な ARP/NDP 解決で増える。継続する場合は隣接到達性を確認する |
| `DECAP_NOT_HANDED` | VRF table での decap 後 lookup が転送不可 (`NOT_FWDED` 等) またはエラーで破棄した | VRF デバイスの `forwarding` sysctl と経路種別を確認する |
| `DECAP_META_FAIL` | VRF 内の `NO_NEIGH` で XDP metadata 領域を確保できず破棄した | NIC ドライバの XDP headroom / metadata 対応状況を確認する |
| `DECAP_TC_NEIGH` | TC へ引き継いだ decap パケット、または End.M.GTP4.E / End.M.GTP6.E の GTP-U パケットを `bpf_redirect_neigh` で送信した | 正常な隣接解決フォールバック |
| `DECAP_PROTO_DROP` | End.DT46 / L2 decap (End.DX2・End.DX2V・End.DT2・End.DT2M) で未対応の内側プロトコル (`nexthdr`) を受信した。SRH の有無によらず、L2 decap が受け取るのは Ethernet フレームだけで、nexthop 付きの End.DX4 / End.DX6 が受け取るのは nexthop と同じ IP version の内側パケットだけ。L2 decap は、SRH の無い IPv4 や IPv6 の payload のうち、kernel が転送しないもの (この node のアドレスあて) を kernel へ渡す | 送信側 Headend の encap モードと受信側 SID action の組み合わせを確認する |
| `ADJ_HANDED` / `ADJ_TC_NEIGH` | uA / End.X(REP) / End.X USD / nexthop 付きの End.DX4・End.DX6 の隣接未解決を TC の `bpf_redirect_neigh` へ引き継いだ。link-local の nexthop へは End.X も含めて毎パケット引き継ぐ | 一時的な NDP 解決で増える。link-local の adjacency ではパケットごとに増える |
| `ADJ_DROP` / `ADJ_META_FAIL` | 設定した adjacency への経路が解決不能、または XDP metadata 確保失敗で破棄した。nexthop が data plane の転送しないもの (interface の無い link-local、multicast、loopback) で、作成時に警告を log に残して受け付けた SID では、shift する uA、End.X(REP)、USD がすべてのパケットをここで破棄する | SID に設定した `nexthop` への経路、作成時の log の警告、NIC の metadata 対応を確認する |
| `USID_DROP` | uN / uA / uT で aux の block 長不正、LBS 変換失敗、held SID、uT の未解決 FIB、またはローカル再ディスパッチに失敗した | `vinbero sid get --trigger-prefix <SID>` または `vinbero --json sid list` で uSID prefix・block 長・VRF 紐付けを確認する |
| `REPLACE_CSID_DROP` | REPLACE-CSID で aux 設定不正、コンテナ境界超過、または未解決 FIB | C-SID 長 (16/32 bit) と SRH コンテナ構成を確認する |
| `LOCAL_HANDOFF_DROP` | 次の segment がこのノードの SID だった (End、End.T、End.AN、REPLACE-CSID、End.M.GTP6.D、End.B6、service proxy の復路の後) が、その SID が撤去のため保持中だったか、slot への引き渡しに失敗した (kernel が 1 パケットに許す tail call 33 回の上限、または program の無い slot) | `vinbero sid get --trigger-prefix <SID>` で SID を、segment list で上限を超える数の local SID が続いていないかを確認する |
| `GTP_DROP` | H.M.GTP4.D / H.M.GTP6.D / End.M.GTP6.D / End.M.GTP4.E / End.M.GTP6.E で GTP-U 長さ不正、`args_offset` 範囲外、または内側プロトコル異常で破棄した。End.M.GTP6.D では、GTP-U header を解釈できたうえで、外側 IPv6 の Payload Length が SRH、UDP と GTP-U の header、内側 IPv4 packet の 20 byte（IPv6 なら 40 byte）を覆わないとき、またはフレームがその Payload Length より短いときも破棄する。H.M.GTP6.D と、SRH の無い GTP-U を受けた End.M.GTP6.D では、フレームが外側の Payload Length より短いとき、または Payload Length が UDP と GTP-U のヘッダと内側の IP ヘッダを覆わないときに破棄する。End.M.GTP4.E / End.M.GTP6.E では、gNB の隣接が未解決で tc へ引き継ぐときに、ドライバが XDP の metadata の書き込みを許さなかったときも破棄する | GTP-U パケット形式、外側 IPv6 の Payload Length、SID/Headend の `args_offset` を確認する |
| `SERVICE_PROXY_DROP` | End.AS / End.AD / End.AM の往路または復路 (`service_return`) でキャッシュ未学習・プロトコル不一致・aux 不正が発生した (復路の外側 FIB 失敗は `ENCAP_FIB_DROP` / `ENCAP_NO_NEIGH_PASS` に計上される) | `vinbero sid list` の `IFACE_IN` / `OIF` / `INNER` とサービス側 IF の設定を確認する |
| `REDIRECT_TC_HANDED` / `REDIRECT_TC_TX` | XDP の redirect を受けない device (bridge、VLAN device など) への redirect を tc へ渡し、tc が送った ([forwarding_model.md](forwarding_model.md#xdp-の-redirect-を受けない-device-への転送)) | 正常。GRO が渡したフレームを 1 つの skb にまとめるので、`TX` が `HANDED` より少ないこともある。`HANDED` が増えても `TX` が 0 のままなら、入口のポートで tc が動いていないか、その前の TCX の program が chain を終えているか、driver が XDP の metadata を skb へ移していない |
| `REDIRECT_TC_META_FAIL` | driver が XDP の metadata を書かせず、そうした redirect を tc へ渡せなかった。native XDP では破棄される | NIC driver が XDP の metadata に対応しているか確認する |
| `L2_HAIRPIN_DROP` | XDP モード BD で学習済み出力ポートが入力ポートと一致したためヘアピン防止で破棄した | `vinbero fdb list` で MAC 学習先インターフェースを確認する |
| `L2_NO_FLOOD_DROP` | End.DT2 / End.DT2M が、bridge (`bridge_name`) も xdp モードの port の map も無い BD でフレームを flood するところだった (宛先 MAC が FDB に無いか、remote PE の向こうにある) ので破棄した。kernel へ渡すと、tenant のフレームが受信した uplink の stack に入る | SID に `bridge_name` を設定するか、BD を xdp モードにして port を入れ、flood 先の port を用意する。local の FDB entry あての既知のユニキャストには影響しない |

### L2VPN BUM / Multi-homing

| カウンタ | 意味 |
|---|---|
| `SPLIT_HORIZON_TX` / `SPLIT_HORIZON_RX` | Multi-homing の Split-Horizon で複製をスキップまたは受信破棄した回数。port ごとに判定する BD では、tc が flood で外した port の数も `RX` に数える |
| `NON_DF_DROP` | 非 DF (Designated Forwarder) PE で DT2M の BUM フレームを破棄した回数。port ごとに判定する BD では、tc が flood で外した port の数も数える |
| `ES_FLOOD_HANDED` / `ES_FLOOD_TC_TX` | segment の port を一部だけ外す End.DT2M の flood を tc へ渡した回数と、tc が残りの port へ送った clone の数 ([srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon))。`HANDED` が増えても `TC_TX` が増えないなら、入口のポートで tc が動いていないか、driver が XDP の metadata を skb へ移していない |
| `ES_FLOOD_META_FAIL` | driver が XDP の metadata を書かせず、そうした flood を tc へ渡せなかった。そのフレームは port ごとの判定をする前と同じく、BD の segment の判定を BD のすべての port に使って送るか drop する |
| `BUM_XDP_FLOOD` / `BUM_XDP_LOCAL_FLOOD` / `BUM_XDP_FALLBACK` | XDP モード BUM の複製回数と TC パスへのフォールバック回数 |
| `BUM_EGRESS_TX` / `BUM_EGRESS_DROP` / `BUM_EGRESS_NO_NEIGH` | devmap egress でのリモート PE 向け複製成功・失敗・隣接未解決数 |
| `BUM_UPLINK_MISMATCH` / `BUM_PLAN_STALE` / `BUM_PLAN_SURPLUS` / `BUM_SHARED_BUFFER` / `BUM_XDP_META_FAIL` | XDP モード BUM 複製計画の不一致・共有バッファ検出・metadata 確保失敗 |

## 3. パケット単位のライブ追跡には `bpf-ninja` を使う

Vinbero のデータプレーンはホットパスの遅延と命令数を最小限に保つため、リングバッファや perf イベントによるパケットごとのトレース送信機能を内蔵していません。

統計カウンタで「どのドロップ理由が増えているか」を絞り込んだあと、**実際のパケットヘッダや XDP / TC / カーネル関数ごとの返り値 (`XDP_DROP` / `XDP_PASS` / `XDP_REDIRECT`) をリアルタイムに追跡したい場合**は、専用の eBPF パケットトレーサである **[bpf-ninja](https://github.com/takehaya/bpf-ninja)** を併用してください。

1. `vinbero stats show` と `vinbero stats slot show` で、増えているドロップ理由カウンタと実行 slot を特定する。
2. `bpf-ninja` を対象ノードで実行し、該当インターフェースや XDP / TC プログラム (`vinbero_main`、`tailcall_endpoint_*`、`tailcall_headend_*`、`vinbero_tc_ingress`) を通過するパケットのヘッダ内容と各フックの verdict をライブ観測する。
3. 必要に応じて `vinbero stats reset` 後に最小限の再現パケットを流し、カウンタ増分と `bpf-ninja` のトレースを突き合わせる。
