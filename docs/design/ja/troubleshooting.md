# トラブルシューティングと統計カウンタ

このドキュメントは、起動や control plane の異常を症状から切り分ける手順を説明します。あわせて、XDP / TC データプレーンでパケットがドロップまたはカーネルへフォールバックした原因を統計カウンタから特定する手順をまとめます。

## 1. 症状から切り分ける

まず `vinberod` の起動出力と daemon の log で起動拒否や警告を確認し、セッションや binding が正常でも通信できない場合は下の `vinbero stats show` を確認します。この表に出てくる `VRF_DENY_DROP` や `SLOT_EMPTY_DROP` などのカウンタは、`settings.enable_stats: true` を設定しないと 0 のままです ([2 章](#2-統計カウンタの有効化と確認))。

| 症状 | log または確認先 | 原因と対処 |
|---|---|---|
| 設定やフラグのエラーで `vinberod` が起動しない | `invalid config: line N: unknown key ...` または `unexpected argument "..."` | `vinbero.yml` に未知の key、空のリスト要素、小数の整数値があるか、コマンドラインに位置引数が入っている。示された key を直し、真偽値フラグの値は `--bgp-enabled=false` のように `=` でつなぐ ([configuration.md](configuration.md)) |
| lock や listen のエラーで `vinberod` が起動しない | `another vinberod is running with the ...` または `start server: listen tcp ...` | 別の `vinberod` が同じ `settings.state_path`、`settings.pin_maps.path`、`internal.server.bind` を使っている。別プロセスを止めるか、インスタンスごとに `state_path`、`pin_maps.path`、`cplane_plugins.path`、`server.bind` を分ける ([persistence.md](persistence.md)) |
| pin 済み BPF map の検査で `vinberod` が起動しない | `pinned maps in ... do not match this build`、`aux_owner_map lacks the builtin owner tag`、または `hold Ethernet Segment peers in the flood [0, 32) range` | `settings.entries.*.capacity` を変えたか、map のレイアウトが違うビルドに入れ替えたか、`aux_owner_map` の owner tag が欠けたか、flood slot 0–31 に ES peer が残っている。capacity を変えたのなら、まず元の値に戻す。owner の無い ES peer なら `--bgp-enabled` で一度起動すると消える。作り直す場合は転送を止める時間を確保し、[pin した map の作り直し](persistence.md#pin-した-map-の作り直し) に従って状態を入れ直す。 |
| `state.json`、VRF、XDP attach の検査で `vinberod` が起動しない | `unknown field`、`table N is reserved by the kernel`、`link ... not a VRF device`、bridge の `members` 欠落、または XDP attach の `device or resource busy` | `state.json` の未対応の記録を修正・削除し、予約済み table 253–255 や同名デバイスの衝突を避け、設定した interface が存在することを確かめる。別プロセスの XDP が載っている場合は `ip link set dev <iface> xdp off` で外す ([persistence.md](persistence.md)、[vrf.md](vrf.md)) |
| `vinberod` の起動時に kernel が警告を出し、`/proc/sys/kernel/tainted` に 512 (`W`) が加わる | `dmesg` の `verifier bug: REG INVARIANTS VIOLATION` (OS の起動ごとに 1 回) | v0.2.0 と v0.2.1 を Linux 6.17、6.18.17 より前の 6.18、6.19.7 より前の 6.19 で動かすと出る。program は load され、転送も正しく動く。Vinbero を更新するか、この範囲にない kernel を使う。`kernel.panic_on_warn=1` の host はこの警告で停止するので、`vinberod` を起動する前に対処する |
| BGP セッションが確立しない (`vinbero bgp peer list`) | BGP の RPC が `FailedPrecondition` を返す、TCP 179 が listen していない、または `VRF_DENY_DROP` が増える | `--bgp-enabled` を付けて起動し、着信を受ける場合は `bgp.global.listen_port: 179` にする (既定値 `-1` は listen なし)。両端を `passive: true` にしない。Graceful Restart 有効時の passive peer は相手からの再接続か `restart_time_sec` 満了まで待つ。`src <next_hop>` 付きで対向 loopback への経路を入れ、`vrfs.default_deny: true` では underlay ポートを `global` VRF の AC に登録する ([cni.md](cni.md)、[srv6_bgp.md](srv6_bgp.md)) |
| BGP 経路を受信している、またはローカル経路があるのに転送・広告されない | `not installed until the source locator is registered`、`VRF BGP binding has no access circuits`、`EVPN route not installed: the bridge domain has no free peer index`、または `VRF prefix limit reached` / `bridge domain MAC limit reached` | `vinbero vrf-bgp list` で RT を確認する。export のみでも、その family に RT を 1 つ設定した時点で default-allow は終わる。顧客ポートを `vinbero vrf ac-add` で VRF の AC に登録し、`bgp.global.source_locator` を登録する。空きの無い peer の範囲は log の `error` に出る。flood (RT3) は 32、unicast (RT2) は 64 の index があり、あふれた経路はその範囲に空きが出た時点で入る。`vinbero_bgp_export_limit_reached` または `vinbero_bgp_evpn_export_limit_reached` が 1 なら `max_prefixes` を引き上げ、`redistribute static` で広告する経路には `proto static` を付ける ([srv6_bgp.md](srv6_bgp.md)、[vrf.md](vrf.md)) |
| [対称 IRB の例](srv6_bgp.md#rt5-と-irb-で-subnet-間をルーティングする) で PE 1 の `vinbero headend-v4 list --vrf blue` に host の `10.2.0.20/32` がない | PE 2 の `vinbero vrf irb-list` で `BRIDGE` を調べ、`ip neigh show dev br200` で host の IP と MAC を確認する | SVI が ARP で学習した host が広報対象。固定の neighbour は広報しない。学習済みなら mode、L3 VRF、両方の自動広報、L3 VRF の export RT を確認する |
| ECMP prober が動かない (`vinbero prober status`) | `prober.enable requires --bgp-enabled` または `prober disabled: cannot resolve probe source` | `--bgp-enabled` を付けて起動する。probe の送信元アドレス (`bgp.global.next_hop`、未設定なら `bgp.global.source_locator` の先頭アドレス) は起動時にしか確かめないので、起動前に `lo` などこの node の interface に付けておく。起動後に付けた場合は `vinberod` を再起動する ([configuration.md](configuration.md)、[ecmp.md](ecmp.md)) |
| 静的 L2VPN の bridge domain でユニキャストが flood し続ける | `vinbero peer create` で足した peer の向こうの MAC が `vinbero fdb list` に `remote` として出ない | `vinbero peer create` に対向 PE の送信元アドレスを `--remote-src-addr <far-pe-src>` で渡し、End.DT2 が外側送信元から内側送信元 MAC を学習できるようにする ([bridge_domain.md](bridge_domain.md)) |
| 再起動後に XDP plugin が動かない、または削除した SID 宛てが drop し続ける | `could not load a recorded XDP plugin again; its slot stays empty` (`SLOT_EMPTY_DROP`)、または `vinbero sid hold list` に prefix が残っている | `vinbero plugin list` を確認し、`vinbero plugin register` で登録し直す ([plugin-sdk.md](plugin-sdk.md))。削除した SID のアドレスは `settings.sid_hold_time_sec` が切れるか `vinbero sid hold release <prefix>` で解放するまで保持され、到着パケットを破棄する ([configuration.md](configuration.md)) |

## 2. 統計カウンタの有効化と確認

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

NEXT の argument が 0 になったパケットや service SID の畳み込みについては、[C-SID のパケット数](usid.md#c-sid-のパケット数)を参照してください。

## 3. 統計カウンタ一覧と対処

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
| `PKT_PARSE_DROP` | パケット長不足 (decap 時の SRH や内側の header の途中で切れた場合を含む)、必須 aux 欠落、`bpf_xdp_adjust_head` 失敗、segment 数の不正、または XDP で EVPN IRB がルーティングしたパケットの送り先 headend slot に program が無かったため破棄した | 入力フレームの MTU・VLAN タグ長と、対象 SID / Headend エントリの aux 設定および headend slot を確認する |
| `SRH_INVALID_DROP` | SRH の `segments_left > first_segment + 1` (reduced SRH を含む範囲超過)、`hdrlen` 不足、または PSP/USP の SRH 除去に失敗した。End.M.GTP6.E (0 か 1) や End.M.GTP4.E (0) が受け付けない Segments Left が届いたときと、End.M.GTP6.E の Segments Left が 1 で SRH が SRH[0] を持たないほど短いときも数える | 送信元ノードが生成した SRH の `Hdr Ext Len`・`Last Entry`・`Segments Left` を確認する |
| `HOP_LIMIT_PASS` | [NEXT の shift または REPLACE の更新](usid.md) 後、hop limit 切れのパケットを XDP が Linux に渡した | IPv6 forwarding と更新後の DA への経路を確認する。traceroute に `*` が残る場合は ICMPv6 の filter と rate limit を確認する。classic SID と uB6 は応答せずに drop する |
| `HOP_LIMIT_DROP` | Hop Limit / TTL が 1 以下だった。対象は、kernel に渡せなかった C-SID のパケット、トランジット SID (End / End.X / End.T / End.B6.Insert / End.B6.Encaps / End.AD / End.AM / End.M.GTP6.D)、End.X USD の内側パケット、End.DT4/DT6/DT46、End.DX4/DX6、USD が SID を結び付けた device (VRF device など) で引いた内側パケット、End.AS や End.AD の復路の回線で service が返したパケット、L3 headend が encap するパケットのうち、入口の kernel の table での経路が blackhole、unreachable、prohibit (VRF の unreachable default など) か encap する経路のもの、XDP で EVPN IRB がルーティングしたパケット | ルーティングループの有無と送信側の初期 Hop Limit / TTL を確認する |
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
| `DECAP_KERNEL` | decap 後のパケットをカーネルへ渡した (同一ポートまたは TC 経由の `NO_NEIGH`) | 一時的な ARP/NDP 解決で増える。継続する場合は neighbour への到達性と、内側の宛先が multicast や limited broadcast かを確認する |
| `DECAP_NOT_HANDED` | VRF table での decap 後 lookup が転送不可 (`NOT_FWDED` 等) またはエラーで破棄した | VRF デバイスの `forwarding` sysctl と経路種別を確認する |
| `DECAP_META_FAIL` | VRF 内の `NO_NEIGH` で XDP metadata 領域を確保できず破棄した | NIC ドライバの XDP headroom / metadata 対応状況を確認する |
| `DECAP_TC_NEIGH` | TC へ引き継いだ decap パケット、または End.M.GTP4.E / End.M.GTP6.E の GTP-U パケットを `bpf_redirect_neigh` で送信した | 正常な隣接解決フォールバック |
| `DECAP_PROTO_DROP` | 内側の protocol が SID に合わない。SRH の有無にかかわらず、End.DT4 と End.DX4 は IPv4、End.DT6 と End.DX6 は IPv6、End.DT46 はそのどちらか、End.DX2、End.DX2V、End.DT2、End.DT2M は Ethernet を受け取る。L2 decap は、SRH の無い IPv4 や IPv6 の payload のうち、kernel が転送しないもの (この node のアドレスあて) を kernel へ渡す。End、End.AN、End.T、End.X、uN、uT、uA、REPLACE-C-SID、End.B6、End.B6.Encaps (uB6 を含む)、End.M.GTP6.D、End.M.GTP6.D.Di は、進める segment がなく、IPv4、IPv6、Ethernet の payload を包んだままのパケットを kernel が転送するときもここに数える。SRH がない場合と Segments Left が 0 の場合が該当する。この判定は経路を port で引き、tag 付きパケットの VLAN device では引かないので、その VLAN device が選ぶ table (VRF に enslave されているか、`iif` rule が指すとき) で kernel が自ノードあてとして受け取るパケットも数えることがある | 送信側 Headend の encap モードと受信側 SID action の組み合わせを確認する |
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
| `NON_DF_DROP` | 非 DF (Designated Forwarder) PE で DT2M の BUM フレームを破棄した回数。port ごとに判定する BD では、tc が flood で外した port の数も数える。`rfc7432` では各 PE の `vinbero es list` で `DF_STATUS`、origin、V、順位、DF かどうかを確認してください。 |
| `ES_FLOOD_HANDED` / `ES_FLOOD_TC_TX` | segment の port を一部だけ外す End.DT2M の flood を tc へ渡した回数と、tc が残りの port へ送った clone の数 ([srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon))。`HANDED` が増えても `TC_TX` が増えないなら、入口のポートで tc が動いていないか、driver が XDP の metadata を skb へ移していない |
| `ES_FLOOD_META_FAIL` | driver が XDP の metadata を書かせず、そうした flood を tc へ渡せなかった。そのフレームは port ごとの判定をする前と同じく、BD の segment の判定を BD のすべての port に使って送るか drop する |
| `BUM_TC_COPY_DROP` / `BUM_TC_CLONE_FAIL` | tc モードの BUM のコピーを copy device の上、または送信元の AC に戻った先で破棄した数 (BD や slot が範囲外、peer が無いか flood が外す peer、tc が受け取らなかったコピー、GSO の packet、tag が多すぎる、外側のヘッダーを置く場所が無い、外側のヘッダーの route や neighbour が無い) と、`bpf_clone_redirect` が作れなかった、または届けられなかった clone の数。`CLONE_FAIL` がまとまって増えるなら、CPU ごとの backlog があふれている ([bum_mode.md](bum_mode.md#統計カウンタ)) |
| `BUM_XDP_FLOOD` / `BUM_XDP_LOCAL_FLOOD` / `BUM_XDP_FALLBACK` | XDP モード BUM の複製回数と TC パスへのフォールバック回数 |
| `BUM_EGRESS_TX` / `BUM_EGRESS_DROP` / `BUM_EGRESS_NO_NEIGH` | devmap egress でのリモート PE 向け複製成功・失敗・隣接未解決数 |
| `BUM_UPLINK_MISMATCH` / `BUM_PLAN_STALE` / `BUM_PLAN_SURPLUS` / `BUM_SHARED_BUFFER` / `BUM_XDP_META_FAIL` | XDP モード BUM 複製計画の不一致・共有バッファ検出・metadata 確保失敗 |

## 4. パケット単位のライブ追跡には `bpf-ninja` を使う

Vinbero のデータプレーンはホットパスの遅延と命令数を最小限に保つため、リングバッファや perf イベントによるパケットごとのトレース送信機能を内蔵していません。

統計カウンタで「どのドロップ理由が増えているか」を絞り込んだあと、**実際のパケットヘッダや XDP / TC / カーネル関数ごとの返り値 (`XDP_DROP` / `XDP_PASS` / `XDP_REDIRECT`) をリアルタイムに追跡したい場合**は、専用の eBPF パケットトレーサである **[bpf-ninja](https://github.com/takehaya/bpf-ninja)** を併用してください。

1. `vinbero stats show` と `vinbero stats slot show` で、増えているドロップ理由カウンタと実行 slot を特定する。
2. `bpf-ninja` を対象ノードで実行し、該当インターフェースや XDP / TC プログラム (`vinbero_main`、`tailcall_endpoint_*`、`tailcall_headend_*`、`vinbero_tc_ingress`) を通過するパケットのヘッダ内容と各フックの verdict をライブ観測する。
3. 必要に応じて `vinbero stats reset` 後に最小限の再現パケットを流し、カウンタ増分と `bpf-ninja` のトレースを突き合わせる。
