# トラブルシューティングと統計カウンタ

このページでは、`vinberod` の起動失敗や制御プレーンの異常を症状から切り分ける手順を説明します。
あわせて、XDP と TC のデータプレーンでパケットが破棄またはカーネルへフォールバックした原因を統計カウンタから特定する方法をまとめます。

## 1. 症状から切り分ける

まず `vinberod` の起動出力とログでエラーや警告を確認します。
BGP セッションやバインディングが正常なのに通信できない場合は、`vinbero stats show` でドロップ理由を確認します。
表に出てくる `VRF_DENY_DROP` や `SLOT_EMPTY_DROP` などのカウンタは、`settings.enable_stats: true` を設定しないと 0 のままになります。有効化手順は [2 章](#2-統計カウンタの有効化と確認) を参照してください。

| 症状 | ログまたは確認先 | 原因と対処 |
|---|---|---|
| 設定ファイルやフラグのエラーで `vinberod` が起動しない | `invalid config: line N: unknown key ...` または `unexpected argument "..."` | `vinbero.yml` に未知のキー、空のリスト要素、小数の整数値があるか、コマンドラインに不要な位置引数が入っています。示されたキーを修正し、真偽値フラグの値は `--bgp-enabled=false` のように等号でつなぎます。詳細は [configuration.md](configuration.md) を参照してください。 |
| lock や待受ポートのエラーで `vinberod` が起動しない | `another vinberod is running with the ...` または `start server: listen tcp ...` | 別の `vinberod` が同じ `settings.state_path`、`settings.pin_maps.path`、`internal.server.bind` を使っています。既存プロセスを停止するか、インスタンスごとに保存先と待受アドレスを分けます。詳細は [persistence.md](persistence.md) を参照してください。 |
| pin 済み BPF マップの検査で `vinberod` が起動しない | `pinned maps in ... do not match this build`、`aux_owner_map lacks the builtin owner tag`、または `hold Ethernet Segment peers in the flood [0, 32) range` | `settings.entries.*.capacity` を変更した、マップ構造が異なるビルドへ入れ替えた、または古い pin が残っています。capacity を変えただけなら元の値に戻します。マップを作り直す場合は通信断の時間を確保したうえで [pin した map の作り直し](persistence.md#pin-した-map-の作り直し) に従います。 |
| `state.json`、VRF、XDP attach の検査で `vinberod` が起動しない | `unknown field`、`table N is reserved by the kernel`、`link ... not a VRF device`、Bridge の `members` 欠落、または XDP attach の `device or resource busy` | 予約済みテーブル（253〜255）や同名デバイスの衝突、インターフェース欠落がないか確認します。別プロセスの XDP が残っている場合は `ip link set dev <iface> xdp off` で外します。詳細は [persistence.md](persistence.md) と [vrf.md](vrf.md) を参照してください。 |
| `vinberod` の起動時にカーネル警告が出て `/proc/sys/kernel/tainted` に 512（W）が付く | `dmesg` の `verifier bug: REG INVARIANTS VIOLATION`（起動ごとに1回） | Vinbero v0.2.0 / v0.2.1 を Linux 6.17、6.18.17 未満の 6.18、6.19.7 未満の 6.19 で動かすと発生します。転送自体は動きますが、`kernel.panic_on_warn=1` のホストは停止するため、Vinbero を更新するか対象外のカーネルを使います。 |
| BGP セッションが確立しない（`vinbero bgp peer list`） | BGP RPC が `FailedPrecondition` を返す、TCP 179 が待ち受けていない、または `VRF_DENY_DROP` が増える | `--bgp-enabled` を付けて起動し、着信を受ける構成では `bgp.global.listen_port: 179` にします。両端を `passive: true` にしないでください。対向ループバックへの経路に `src <next_hop>` を付け、`vrfs.default_deny: true` の環境ではアンダーレイポートを `global` VRF の AC に登録します。詳細は [cni.md](cni.md) と [srv6_bgp.md](srv6_bgp.md) を参照してください。 |
| BGP 経路を受信済み、またはローカル経路があるのに転送・広告されない | `not installed until the source locator is registered`、`VRF BGP binding has no access circuits`、`no free peer index`、または prefix / MAC 上限到達ログ | `vinbero vrf-bgp list` で Route Target（RT）を確認します。そのファミリに export 専用でも RT を1つ設定すると既定の自動取り込みは終了します。顧客ポートを `vinbero vrf ac-add` で登録し、`bgp.global.source_locator` を登録してください。`redistribute static` は `proto static` 付きの経路のみを対象にします。上限到達メトリクスが 1 の場合は `max_prefixes` や peer 空きを確認します。詳細は [srv6_bgp.md](srv6_bgp.md) と [vrf.md](vrf.md) を参照してください。 |
| [対称 IRB の例](srv6_bgp.md#rt5-と-irb-で-subnet-間をルーティングする) で PE 1 の `vinbero headend-v4 list --vrf blue` にホスト経路 `/32` が入らない | PE 2 の `vinbero vrf irb-list` と `ip neigh show dev br200` | SVI が ARP で動的学習したホストだけが広告対象になり、固定 neighbour は広告されません。学習済みなのに出ない場合は、IRB の mode、L3 VRF、自動広告の有効化、L3 VRF の export RT を確認します。 |
| ECMP prober が動かない（`vinbero prober status`） | `prober.enable requires --bgp-enabled` または `prober disabled: cannot resolve probe source` | `--bgp-enabled` を付けて起動します。probe 送信元アドレス（`bgp.global.next_hop`、未設定時は `bgp.global.source_locator` の先頭アドレス）は起動時に確認されるため、起動前に `lo` などのローカルインターフェースへ割り当てておきます。詳細は [configuration.md](configuration.md) と [ecmp.md](ecmp.md) を参照してください。 |
| 静的 L2VPN の Bridge Domain でユニキャストが flood し続ける | `vinbero fdb list` に対向 PE 先の MAC が `remote` として載らない | `vinbero peer create` で対向 PE の外側送信元アドレスを `--remote-src-addr <far-pe-src>` として指定し、`End.DT2` が逆引きで MAC を学習できるようにします。詳細は [bridge_domain.md](bridge_domain.md) を参照してください。 |
| 再起動後に XDP プラグインが動かない、または削除した SID 宛てが破棄され続ける | `could not load a recorded XDP plugin again; its slot stays empty`（`SLOT_EMPTY_DROP`）、または `vinbero sid hold list` にプレフィックスが残る | `vinbero plugin list` で状態を確認し、`vinbero plugin register` で登録し直します（[plugin-sdk.md](plugin-sdk.md)）。削除した SID は `settings.sid_hold_time_sec` が経過するか `vinbero sid hold release <prefix>` で解放するまで保留され、到着パケットを破棄します（[configuration.md](configuration.md)）。 |

## 2. 統計カウンタの有効化と確認

`vinbero.yml` で `settings.enable_stats: true` を設定して `vinberod` を起動します。
`enable_stats` は eBPF の `.rodata` 定数として定義されています。
既定値の `false` では、ロード時にカーネルの BPF verifier がカウンタ更新処理を除去するため、転送時のオーバーヘッドはゼロになり、すべてのカウンタは 0 を返します。

```yaml
settings:
  enable_stats: true
```

起動後は、次のコマンドでグローバルカウンタと slot 別カウンタを確認・リセットできます。

```bash
# グローバル統計 (パケット数・バイト数)
vinbero stats show

# tail-call slot 別の実行回数 (endpoint / headend_v4 / headend_v6 / headend_l2 / service_return)
vinbero stats slot show

# カウンタのリセット (再現前後の差分確認用)
vinbero stats reset
vinbero stats slot reset
```

`stats show` で `DROP` や `PASS` が増えている場合は、次章の原因別カウンタを見てどの処理経路で発生したかを特定します。
これらの統計は HTTP サーバーの `GET /metrics` からも Prometheus 形式（`vinbero_xdp_packets_total`、`vinbero_xdp_bytes_total`、`vinbero_xdp_slot_packets_total`）で取得できます。詳細は [configuration.md](configuration.md) を参照してください。

C-SID 固有のパケット数計測については、[C-SID のパケット数](usid.md#c-sid-のパケット数) を参照してください。

## 3. 統計カウンタ一覧と対処

### 全体アクション

| カウンタ | 意味 |
|---|---|
| `RX_PACKETS` | XDP の入口プログラム（`vinbero_main`）が受信した全パケット数 |
| `PASS` | `XDP_PASS` で Linux カーネルスタックへ渡したパケット数 |
| `DROP` | `XDP_DROP` で破棄したパケット数 |
| `REDIRECT` | `XDP_REDIRECT` で出力インターフェースへ転送したパケット数 |
| `ABORTED` | BPF 実行異常により `XDP_ABORTED` が発生した回数 |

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
| `VRF_DENY_DROP` | `vrfs.default_deny: true` の環境で、どの VRF の AC にも属さないポートや VLAN のパケットを破棄した | `vinbero vrf show` で AC 設定を確認します。アンダーレイポートは `global` VRF の AC に登録してください。 |
| `VLAN_UNMAPPED_DROP` | テナント VRF に属するポートへ未登録の VLAN タグが届いた、または `End.DX2V` で内側フレームが非タグまたは VLAN テーブル未登録だった | 必要な VLAN を `vinbero vrf ac-add`、`vinbero hl2 create`、または `vinbero vt create` で登録します。 |
| `PKT_PARSE_DROP` | パケット長不足、必須 aux 欠落、`bpf_xdp_adjust_head` 失敗、セグメント数不正、または EVPN IRB 転送先の headend slot にプログラムが無く破棄した | 入力フレームの MTU と VLAN タグ長、および対象 SID / Headend エントリの aux と slot 設定を確認します。 |
| `SRH_INVALID_DROP` | SRH の `Segments Left` 範囲超過、`Hdr Ext Len` 不足、PSP / USP の SRH 除去失敗、または GTP-U endpoint（`End.M.GTP6.E` / `End.M.GTP4.E`）が受け付けない `Segments Left` だった | 送信元ノードが生成した SRH の `Hdr Ext Len`、`Last Entry`、`Segments Left` を確認します。 |
| `HOP_LIMIT_PASS` | [NEXT-C-SID の shift または REPLACE-C-SID の更新](usid.md) 後に Hop Limit が切れたパケットを、ICMPv6 Time Exceeded 応答のため Linux へ渡した | IPv6 フォワーディングと更新後の宛先への経路を確認します。`traceroute` に `*` が残る場合は ICMPv6 フィルタやレート制限を確認してください。classic SID と `uB6` は応答せず破棄します。 |
| `HOP_LIMIT_DROP` | 転送対象のパケットで Hop Limit または TTL が 1 以下だった。中継 SID、デカプセル化後の内側パケット、Service Proxy 復路、EVPN IRB、および入口のカーネル経路表で `blackhole` / `unreachable` / `prohibit` / `encap` 経路に一致する L3 Headend パケットなどが該当する | ルーティングループの有無と送信側の初期 Hop Limit / TTL を確認します。詳細な判定条件は [forwarding_model.md](forwarding_model.md) を参照してください。 |
| `SLOT_EMPTY_DROP` | SID または L3 Headend エントリが未登録のプラグイン slot（または起動時の再ロードに失敗した slot）を指しており、そのままカーネルへ渡すとカプセル化や SID 処理なしで転送されてしまうため破棄した | `vinbero plugin list` で slot 状態を確認し、起動ログで失敗理由を調べたうえで `vinbero plugin register` で登録し直します。 |
| `SEGMENTS_LEFT_DROP` | セグメント列を終端する SID（`End.DX4` / `DX6` / `DT4` / `DT6` / `DT46` / `DX2` / `DX2V` / `DT2` / `DT2M`）に `Segments Left > 0` の SRH が届いたため、RFC 8986 に従って破棄した | 送信側 Headend のセグメントリストを確認します。サービス SID はセグメント列の末尾に配置してください。 |

### Headend 外側カプセル化 / ECMP

| カウンタ | 原因 | 確認・対処 |
|---|---|---|
| `HOP_LIMIT_KERNEL` | L3 Headend（`H.Encaps` / `H.Insert` 系）が、TTL または Hop Limit が 1 以下の VLAN タグ付きパケットをそのままカーネルへ渡した | ルーティングループと送信側の初期 TTL / Hop Limit を確認します。送信側へ ICMP Time Exceeded を返すには、対象 AC の VLAN デバイスを Linux 側に作成してください。 |
| `ENCAP_FIB_DROP` | Headend の外側 IPv6 に対する `bpf_fib_lookup` が `blackhole`、`unreachable`、`prohibit` を返した（L2 Headend と `End.AS` / `End.AD` 復路では隣接未解決も含む） | `ip -6 route get <SID>` でアンダーレイ経路を確認します。 |
| `ENCAP_NO_NEIGH_PASS` | L3 Headend や `End.AM` 復路で外側 IPv6 経路はあるが隣接（NDP）が未解決だったためカーネルへ `XDP_PASS` した、または `End.M.GTP4.E` / `End.M.GTP6.E` で gNB の隣接解決を TC（`bpf_redirect_neigh`）へ引き継いだ | `ip -6 neigh show`（IPv4 の gNB は `ip neigh show`）で次ホップの隣接状態を確認します。定常的に増える場合は L2 到達性を調べます。 |
| `ECMP_DEAD_DROP` | 自身のセグメント列を持たず ECMP グループだけを参照するエントリで、グループまたはパス slot を解決できなかった（生存パスが 0 本の場合は破棄せず全パスへ fail-open する） | `vinbero prober status` と BGP 経路の受信状態を確認します。 |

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
| `DECAP_REDIRECT` | `End.DT4` / `DT6` / `DT46` や nexthop 指定なしの `End.DX4` / `DX6` で、デカプセル化後の FIB 転送に成功した | 正常系のカウンタです。 |
| `DECAP_FIB_DROP` | デカプセル化後の内側 FIB 検索で `blackhole`、`unreachable`、`prohibit` が返り破棄した | `ip route show table <vrf_table>` で VRF 内の経路を確認します。 |
| `DECAP_KERNEL` | デカプセル化後のパケットをカーネルへ渡した（同一ポート折り返しや TC 経由の隣接解決待ちを含む） | 一時的な ARP / NDP 解決で増えます。増え続ける場合は隣接到達性を確認します。 |
| `DECAP_NOT_HANDED` | VRF テーブルでのデカプセル化後 lookup が転送不可（`NOT_FWDED` など）またはエラーとなり破棄した | VRF デバイスの `forwarding` sysctl と経路種別を確認します。 |
| `DECAP_META_FAIL` | VRF 内の隣接未解決パケットを TC へ引き継ぐ際に、XDP metadata 領域を確保できず破棄した | NIC ドライバの XDP headroom と metadata 対応状況を確認します。 |
| `DECAP_TC_NEIGH` | TC へ引き継いだデカプセル化パケットや GTP-U パケットを `bpf_redirect_neigh` で送信した | 正常な隣接解決フォールバックです。 |
| `DECAP_PROTO_DROP` | L2 デカプセル化や `End.DT46` / `End.DX4` / `End.DX6` で未対応の内側プロトコル（`nexthdr`）を受信した、または SRH の無いトンネルペイロードをデカプセル化しない SID が転送防止のため破棄した | 送信側 Headend のカプセル化モードと、受信側 SID の action や flavor（USD の有無）の組み合わせを確認します。 |
| `ADJ_HANDED` / `ADJ_TC_NEIGH` | `uA`、`End.X(REP)`、`End.X` USD、nexthop 付き `End.DX4` / `DX6` で隣接未解決のパケットを TC の `bpf_redirect_neigh` へ引き継いだ（link-local の nexthop では `End.X` を含め毎パケット引き継ぐ） | 一時的な NDP 解決で増えます。link-local の adjacency ではパケットごとに加算されます。 |
| `ADJ_DROP` / `ADJ_META_FAIL` | 設定した adjacency への経路が解決できない、データプレーンで転送できない nexthop だった、または XDP metadata 確保に失敗して破棄した | SID に設定した `nexthop` への経路、SID 作成時の警告ログ、NIC の metadata 対応を確認します。 |
| `USID_DROP` | `uN` / `uA` / `uT` で aux のブロック長不正、LBS 変換失敗、保留中 SID への一致、`uT` の FIB 未解決、またはローカル再ディスパッチに失敗した | `vinbero sid get --trigger-prefix <SID>` または `vinbero --json sid list` で uSID プレフィックス、ブロック長、VRF 紐付けを確認します。 |
| `REPLACE_CSID_DROP` | REPLACE-C-SID で aux 設定不正、コンテナ境界超過、または FIB 未解決により破棄した | C-SID 長（16 / 32 bit）と SRH のコンテナ構成を確認します。 |
| `LOCAL_HANDOFF_DROP` | 次のセグメントが自ノードの local SID だったが、その SID が保留中だった、または tail call 引き渡しに失敗した（1パケットあたり 33 回の tail call 上限超過、または空 slot） | `vinbero sid get --trigger-prefix <SID>` で対象 SID を確認し、セグメント列に自ノードの SID が過剰に連続していないか調べます。 |
| `GTP_DROP` | GTP-U 系 behavior（`H.M.GTP4.D` / `GTP6.D` / `End.M.GTP6.D` / `GTP4.E` / `GTP6.E`）で GTP-U 長さ不正、外側 IPv6 Payload Length 不足、`args_offset` 範囲外、内側プロトコル異常、または TC 引き継ぎ時の metadata 書き込み失敗により破棄した | GTP-U パケット形式、外側 IPv6 の Payload Length、SID / Headend の `args_offset`、および NIC の metadata 対応を確認します。 |
| `SERVICE_PROXY_DROP` | `End.AS` / `End.AD` / `End.AM` の往路または復路（`service_return`）で、キャッシュ未学習、プロトコル不一致、または aux 不正により破棄した（復路の外側 FIB 失敗は `ENCAP_FIB_DROP` / `ENCAP_NO_NEIGH_PASS` に計上） | `vinbero sid list` の `IFACE_IN`、`OIF`、`INNER` とサービス側インターフェース設定を確認します。 |
| `REDIRECT_TC_HANDED` / `REDIRECT_TC_TX` | native XDP の redirect を受けないデバイス（bridge や VLAN デバイスなど）への転送を TC へ引き継ぎ、TC が送信した（[forwarding_model.md](forwarding_model.md#xdp-の-redirect-を受けない-device-への転送)） | 正常動作です。GRO で複数フレームがまとまるため `TX` が `HANDED` より少なくなることがあります。`HANDED` だけが増えて `TX` が 0 のままなら、入口ポートの TCX 動作やドライバの metadata 引き継ぎを確認します。 |
| `REDIRECT_TC_META_FAIL` | ドライバが XDP metadata を書き込めず、仮想デバイス向け redirect を TC へ引き継げなかった（native XDP では破棄される） | NIC ドライバの XDP metadata 対応状況を確認します。 |
| `L2_HAIRPIN_DROP` | XDP モードの BD で、学習済み出力ポートが入力ポートと一致したためヘアピン防止で破棄した | `vinbero fdb list` で MAC アドレスの学習先インターフェースを確認します。 |
| `L2_NO_FLOOD_DROP` | `End.DT2` / `End.DT2M` でフレームを flood する際に、`bridge_name` も XDP モードのポートマップも設定されていなかったため破棄した | SID に `bridge_name` を指定するか、BD を XDP モードにしてポートを登録し、flood 先を用意します。 |

### L2VPN BUM / Multi-homing

| カウンタ | 意味 |
|---|---|
| `SPLIT_HORIZON_TX` / `SPLIT_HORIZON_RX` | マルチホームの Split-Horizon で複製をスキップまたは受信破棄した回数。ポートごとに判定する BD では TC が flood 対象から除外したポート数も `RX` に加算する |
| `NON_DF_DROP` | 非 DF（Designated Forwarder）PE で `End.DT2M` の BUM フレームを破棄した回数。`rfc7432` モードでは `vinbero es list` で `DF_STATUS`、origin、順位を確認する |
| `ES_FLOOD_HANDED` / `ES_FLOOD_TC_TX` | 一部のポートだけを除外する `End.DT2M` の flood を TC へ渡した回数と、TC が残りのポートへ送ったクローン数（[srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon)） |
| `ES_FLOOD_META_FAIL` | ドライバが XDP metadata を書けず、ポート単位の除外 flood を TC へ引き継げなかった回数 |
| `BUM_TC_COPY_DROP` / `BUM_TC_CLONE_FAIL` | TC モードの BUM 複製で、範囲外 slot・GSO パケット・ヘッダー領域不足・経路や隣接未解決などによりコピーを破棄した数と、`bpf_clone_redirect` が失敗した数。`CLONE_FAIL` がまとまって増える場合は CPU ごとの backlog あふれを疑う（[bum_mode.md](bum_mode.md#統計カウンタ)） |
| `BUM_XDP_FLOOD` / `BUM_XDP_LOCAL_FLOOD` / `BUM_XDP_FALLBACK` | XDP モード BUM の複製回数と TC パスへのフォールバック回数 |
| `BUM_EGRESS_TX` / `BUM_EGRESS_DROP` / `BUM_EGRESS_NO_NEIGH` | devmap egress での対向 PE 向け複製成功数、失敗数、隣接未解決数 |
| `BUM_UPLINK_MISMATCH` / `BUM_PLAN_STALE` / `BUM_PLAN_SURPLUS` / `BUM_SHARED_BUFFER` / `BUM_XDP_META_FAIL` | XDP モード BUM の複製計画不一致、共有バッファ検出、metadata 確保失敗の件数 |

## 4. パケット単位のライブ追跡には `bpf-ninja` を使う

Vinbero のデータプレーンは高速パスの遅延と命令数を最小限に保つため、リングバッファや perf イベントによるパケット単位のトレース送信機能を内蔵していません。

統計カウンタで増えているドロップ理由を絞り込んだあと、実際のパケットヘッダーや各フックの返り値（`XDP_DROP` / `XDP_PASS` / `XDP_REDIRECT`）をリアルタイムに追跡したい場合があります。
そのような場合は、専用の eBPF パケットトレーサーである [bpf-ninja](https://github.com/takehaya/bpf-ninja) を併用してください。

1. `vinbero stats show` と `vinbero stats slot show` で、増えているドロップ理由カウンタと実行 slot を特定します。
2. 対象ノードで `bpf-ninja` を実行し、該当インターフェースや XDP / TC プログラム（`vinbero_main`、`tailcall_endpoint_*`、`tailcall_headend_*`、`vinbero_tc_ingress`）を通過するパケットのヘッダーと判定結果を観測します。
3. 必要に応じて `vinbero stats reset` のあとに最小限の再現パケットを流し、カウンタ増分と `bpf-ninja` のトレースを突き合わせます。
