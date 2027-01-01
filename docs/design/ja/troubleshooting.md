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
| 再起動後に XDP plugin が動かない、または削除した SID 宛てが破棄され続ける | `could not load a recorded XDP plugin again; its slot stays empty`、または `vinbero sid hold list` にプレフィックスが残る | `vinbero plugin list` で状態を確認し、`vinbero plugin register` で登録し直します（[plugin-sdk.md](plugin-sdk.md)）。削除した SID は `settings.sid_hold_time_sec` が経過するか `vinbero sid hold release <prefix>` で解放するまで保留され、到着パケットを破棄します（[configuration.md](configuration.md)）。 |

### 空の plugin slot の設定を調べる

`vinbero plugin list` には登録中の program だけが出ます。空の slot は起動ログで `map_type` と `slot` を探します。`action` は info の `configured empty plugin slot`（`auto` または `drop`）か、警告の `empty plugin slot passes packets to Linux`（`linux`）で確認してください。`ignoring` とある項目は適用されません。有効な設定がなければ `auto` です。`settings.empty_plugin_slots` の警告の `index` は 0 から数えます。

`auto` は VLAN device、bridge、macvlan の先の VRF を受信ポートから判断できません。[設定](configuration.md#settingsempty_plugin_slots) で `drop` を指定すると必ず破棄し、`linux` を指定すると後続の headend 判定をせず Linux に渡します。どちらも FIB の判定を省きます。

稼働中の plugin を差し替えるときは、先に登録を解除せず、同じ slot に登録し直してください。
plugin の処理が必須なら `drop` を選びます。`linux` を選べるのは、その slot を共有するすべての entry でホストの経路を使っても安全な場合だけです。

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
これらの統計は HTTP サーバーの `GET /metrics` からも Prometheus 形式（`vinbero_xdp_packets_total`、`vinbero_xdp_bytes_total`、`vinbero_xdp_slot_packets_total`、`vinbero_xdp_slot_bytes_total`）で取得できます。詳細は [configuration.md](configuration.md) を参照してください。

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
| `VRF_DENY_DROP` | `vrfs.default_deny: true` の環境で、どの VRF の AC にも属さないポートや VLAN のパケットを破棄した | `vinbero vrf show` で AC 設定を確認します。アンダーレイポートは `global` VRF の AC に登録してください。 |
| `VLAN_UNMAPPED_DROP` | テナント VRF に属するポートへ未登録の VLAN タグが届いた、または `End.DX2V` で内側フレームが非タグまたは VLAN テーブル未登録だった | 必要な VLAN を `vinbero vrf ac-add`、`vinbero hl2 create`、または `vinbero vt create` で登録します。 |
| `PKT_PARSE_DROP` | パケット長不足（decap 時に SRH や内側の header が途中で切れた場合を含む）、L3 または L2 の decap 時に SRH が IPv6 の Payload Length を超えたか Last Entry が Hdr Ext Len の範囲を超えた、必須 aux 欠落、`bpf_xdp_adjust_head` 失敗、segment 数の誤り、または SID または headend の dispatch context の書き込み失敗で破棄します | 入力フレームの MTU と VLAN タグ長、および必須の aux と tail call 用の context map を確認します。 |
| `SRH_INVALID_DROP` | SRH の `Segments Left` 範囲超過、`Hdr Ext Len` 不足、転送時に SRH がフレームまたは IPv6 の Payload Length を超えた、PSP / USP の SRH 除去失敗、または GTP-U endpoint（`End.M.GTP6.E` / `End.M.GTP4.E`）が受け付けない `Segments Left` だった。[NEXT-C-SID の shift](usid.md)（Argument が 0 でない uN、uT、uA）は SRH を調べない | 送信元ノードが生成した SRH の `Hdr Ext Len`、`Last Entry`、`Segments Left` を確認します。 |
| `HOP_LIMIT_PASS` | [NEXT-C-SID の shift または REPLACE-C-SID の更新](usid.md) 後に Hop Limit が切れたパケットを、ICMPv6 Time Exceeded 応答のため Linux へ渡した。対象は VLAN tag も VRF の指定もなく、次の SID がローカルでなく、FIB 検索が成功または `NO_NEIGH` の場合で、CPU ごとに毎秒 50 packet（burst 8）まで。条件外や上限超過は `HOP_LIMIT_DROP` に数える | IPv6 フォワーディングと更新後の宛先への経路を確認します。`traceroute` に `*` が残る場合は ICMPv6 フィルタやレート制限を確認してください。classic SID と `uB6` は応答せず破棄します。 |
| `HOP_LIMIT_DROP` | 転送対象のパケットで Hop Limit または TTL が 1 以下だった。中継 SID、デカプセル化後の内側パケット、Service Proxy 復路、EVPN IRB、および入口のカーネル経路表で `blackhole` / `unreachable` / `prohibit` / `encap` 経路に一致する L3 Headend パケットなどが該当する | ルーティングループの有無と送信側の初期 Hop Limit / TTL を確認します。詳細な判定条件は [forwarding_model.md](forwarding_model.md) を参照してください。 |
| `SLOT_EMPTY_DROP` | 空の slot で `drop` を指定したか、`auto` で入口の SID または global VRF の L3 headend が転送経路を検出した。L2 headend（回線と BD peer）や IRB で空の slot を選んだ場合も含む。asymmetric IRB から L3 転送に切り替わった場合も同じ | `vinbero plugin list` と起動ログで登録状態と `action` を確認し、必要なら `vinbero plugin register` で登録し直す |
| `SEGMENTS_LEFT_DROP` | セグメント列を終端する SID（`End.DX4` / `DX6` / `DT4` / `DT6` / `DT46` / `DX2` / `DX2V` / `DT2` / `DT2M`）に `Segments Left > 0` の SRH が届いたため、RFC 8986 に従って破棄しました。`End.M.GTP6.D` は、`Segments Left > 0` で変換の対象にならず、送り返されるだけのパケットをここに数えます。VLAN tag がなく、kernel が受信した port から送信元の MAC アドレスへ送り返すパケットです。`End.M.GTP6.D` が変換するのは、160 byte 以下の SRH の後ろにある GTP-U のユーザーパケット (G-PDU) です。`End.M.GTP6.D.Di` は何も変換せず、UDP 以外の payload に同じ規則を適用します。ほかのパケットはすべて kernel へ渡すので、次のループはここでは止まらず、Hop Limit が尽きるまで続きます。tag 付きパケット (VLAN ID 0 の priority tag を含む) のループ、別の interface を通るループ、VRRP などの仮想ルーター MAC アドレスを持つ next hop を通るループです | 送信側 Headend のセグメントリストを確認します。サービス SID はセグメント列の末尾に配置してください。`End.M.GTP6.D.Di` では、SID を `seg6_enabled` を有効にしたこの node のアドレスにするか、SID に `seg6local` の経路を設定し、kernel が SRH を処理するようにしてください。ここに数えないループを止めるには、この node に locator の blackhole 経路を追加します。SID は kernel が経路を引く前に XDP が処理し、SID のアドレスや `seg6local` の経路は locator の経路より詳細なので、影響を受けません。XDP が port と区別できない device が別の VRF や network namespace で SID を持つ場合も、同じ経路が必要です。ipvlan device、passthru mode の macvlan device、XDP の前に NIC が tag を外す VLAN device ([RX VLAN offload](device_attach.md#rx-vlan-offload)) が該当します。 |

SRH がフレームや IPv6 の Payload Length より長いとき、または `Last Entry` が示す segment list が `Hdr Ext Len` に収まらないときは、処理経路によって増えるカウンタが異なります。
End.DT4/DT6/DT46、End.DX4/DX6、End.DX2/DX2V/DT2/DT2M では `PKT_PARSE_DROP` を確認します。
End.DT2M は、split horizon と DF の判定に先立ち、`Segments Left`、`Next Header`、SRH の長さをこの順に確認します。
全 port が除外対象でも、最初に見つかった異常を数えます。
`Segments Left` が 0 以外なら `SEGMENTS_LEFT_DROP`、Ethernet 以外なら `DECAP_PROTO_DROP`、SRH の長さが不正なら `PKT_PARSE_DROP` です。
ただし USD 付きの SID と adjacency を指定した End.DX4/DX6 では `SRH_INVALID_DROP`、End.M.GTP4.E と End.M.GTP6.E では `GTP_DROP`、End.AS、End.AD、End.AM では `SERVICE_PROXY_DROP` が増えます。
`Segments Left` が 1 の End.M.GTP6.E は先に `SRH[0]` から gNB のアドレスを読みます。このため、segment list が `Hdr Ext Len` に収まらないときと、フレームが `SRH[0]` の途中で切れているときは `SRH_INVALID_DROP` が増えます。

### Headend 外側カプセル化 / ECMP

| カウンタ | 原因 | 確認・対処 |
|---|---|---|
| `HOP_LIMIT_KERNEL` | L3 Headend（`H.Encaps` / `H.Insert` 系）が、TTL または Hop Limit が 1 以下の VLAN タグ付きパケットをそのままカーネルへ渡した | ルーティングループと送信側の初期 TTL / Hop Limit を確認します。送信側へ ICMP Time Exceeded を返すには、対象 AC の VLAN デバイスを Linux 側に作成してください。 |
| `ENCAP_FIB_DROP` | Headend の外側 IPv6 に対する `bpf_fib_lookup` が `blackhole`、`unreachable`、`prohibit` を返した（L2 Headend と `End.AS` / `End.AD` 復路では経路なしや neighbour 未解決を含め、FIB 検索の結果が redirect 以外ならすべて数える） | `ip -6 route get <SID>` でアンダーレイ経路を確認します。 |
| `ENCAP_NO_NEIGH_PASS` | L3 Headend や `End.AM` 復路で外側 IPv6 経路はあるが隣接（NDP）が未解決だったためカーネルへ `XDP_PASS` した、または `End.M.GTP4.E` / `End.M.GTP6.E` で gNB の隣接解決を TC（`bpf_redirect_neigh`）へ引き継いだ | `ip -6 neigh show`（IPv4 の gNB は `ip neigh show`）で次ホップの隣接状態を確認します。定常的に増える場合は L2 到達性を調べます。 |
| `ECMP_DEAD_DROP` | 自身のセグメント列を持たず ECMP グループだけを参照するエントリで、グループまたはパス slot を解決できなかった。`fail_closed` の plugin group で全 path が停止した場合も該当する。ほかの group は生存する path が 0 本なら全 path を候補に戻す | `vinbero prober status` と BGP 経路の受信状態を確認します。 |

### Decap / Adjacency / 機能別ドロップ

| カウンタ | 原因 | 確認・対処 |
|---|---|---|
| `DECAP_REDIRECT` | `End.DT4` / `DT6` / `DT46` や nexthop 指定なしの `End.DX4` / `DX6` で、デカプセル化後の FIB 転送に成功した | 正常系のカウンタです。 |
| `DECAP_FIB_DROP` | デカプセル化後の内側 FIB 検索で `blackhole`、`unreachable`、`prohibit` が返り破棄した | `ip route show table <vrf_table>` で VRF 内の経路を確認します。 |
| `DECAP_KERNEL` | デカプセル化後のパケットをカーネルへ渡した（同一ポート折り返しや TC 経由の隣接解決待ちを含む） | 一時的な ARP / NDP 解決で増えます。増え続ける場合は隣接到達性と、内側の宛先が multicast や limited broadcast かどうかを確認します。 |
| `DECAP_NOT_HANDED` | VRF テーブルでのデカプセル化後 lookup が転送不可（`NOT_FWDED` など）またはエラーとなり破棄した | VRF デバイスの `forwarding` sysctl と経路種別を確認します。 |
| `DECAP_META_FAIL` | VRF 内の隣接未解決パケットを TC へ引き継ぐ際に、XDP metadata 領域を確保できず破棄した | NIC ドライバの XDP headroom と metadata 対応状況を確認します。 |
| `DECAP_TC_NEIGH` | TC へ引き継いだデカプセル化パケットや GTP-U パケットを `bpf_redirect_neigh` で送信した | 正常な隣接解決フォールバックです。 |
| `DECAP_PROTO_DROP` | 内側の protocol が SID に合いません。SRH の有無にかかわらず、End.DT4 と End.DX4 は IPv4、End.DT6 と End.DX6 は IPv6、End.DT46 はそのどちらか、End.DX2、End.DX2V、End.DT2、End.DT2M は Ethernet を受け取ります。L2 decap は、SRH の無い IPv4 や IPv6 の payload を、パケットが送り返されるだけの場合に限ってここに数え、それ以外は kernel へ渡します。End、End.AN、End.T、End.X、uN、uT、uA、REPLACE-C-SID、End.B6、End.B6.Encaps (uB6 を含む)、End.M.GTP6.D、End.M.GTP6.D.Di も、進める segment がなく、IPv4、IPv6、Ethernet の payload を包んだままにするときは同じ扱いです。SRH がない場合と Segments Left が 0 の場合が該当します。送り返されるだけのパケットとは、VLAN tag がなく、kernel が受信した port から送信元の MAC アドレスへ送り返すものです | 送信側 Headend のカプセル化モードと、受信側 SID の action や flavor（USD の有無）の組み合わせを確認します。送り返されるかどうかの判定の限界は `SEGMENTS_LEFT_DROP` と同じです。tunnel 以外のパケットが Segments Left 0 で Linux に渡った場合や、SRH なしで通常の End に届いた場合は、宛先を含む経路で Hop Limit が尽きるまでループすることがあります。受信 port の table に locator 宛ての blackhole 経路を設定し、到達させたい宛先にはそれより長い prefix の経路を残してください。 |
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
2. 対象ノードで `bpf-ninja` を実行し、該当インターフェースや XDP / TC プログラム（`vinbero_main`、`tailcall_endpoint_*`、`tailcall_headend_*`、`tailcall_service_return_*`、`bum_remote_egress`、`vinbero_tc_ingress`）を通過するパケットのヘッダーと判定結果を観測します。
3. 必要に応じて `vinbero stats reset` のあとに最小限の再現パケットを流し、カウンタ増分と `bpf-ninja` のトレースを突き合わせます。
