# API利用シーケンス

以下の各節では、設定項目を 1 件ずつ示します。列挙値の名前は略記しています。JSON で送るときは、End.DT2 なら `SRV6_LOCAL_ACTION_END_DT2`、PSP なら `SRV6_LOCAL_FLAVOR_PSP`、H.Encaps なら `SRV6_HEADEND_BEHAVIOR_H_ENCAPS` のように正式な名前を使います。表の RPC では、1 件だけ送る場合も表に示したリクエストのフィールドに配列で指定します。次のリソースを設定する前に、処理結果と項目ごとのエラーを確認してください。

Connect は JSON の未知のフィールドをエラーにせず読み飛ばします。たとえば `VrfCreate` で `"member":"eth0"` と書き間違えても、port が追加されないまま VRF の作成に成功することがあります。`"members":["eth0"]` と指定してください。未知の列挙値の名前も同じように読み飛ばします。`"flavor":"PSP"` と略記すると、`SidFunctionCreate` は成功しますが、SID には PSP が付きません。

| RPC | リクエストのフィールド | 応答のフィールド |
|---|---|---|
| `SidFunctionCreate` | `sid_functions` | `created`、`errors` |
| `VrfCreate` | `vrfs` | `created`、`errors` |
| `LocatorCreate` | `locators` | `created`、`errors` |
| `Headendv4Create` | `headendv4s` | `created`、`errors` |
| `Headendv6Create` | `headendv6s` | `created`、`errors` |
| `HeadendL2Create` | `headend_l2s` | `created`、`errors` |
| `BdPeerCreate` | `peers` | `created`、`errors` |
| `VlanTableCreate` | `entries` | `created`、`errors` |
| `VrfBgpBind` | `bindings` | `bound`、`errors` |
| `BgpAdvertiseVpn` | `routes` | `advertised`、`errors` |
| `SrPolicyCreate` | `policies` | `errors` |
| `BgpAdvertiseSrPolicy` | `policies` | `advertised`、`errors` |

## 目次

- [L2VPN（P2MP）セットアップ](#l2vpnp2mpセットアップ)
- [L2VPN（P2P）セットアップ](#l2vpnp2pセットアップ)
- [L3VPN セットアップ](#l3vpn-セットアップ)
- [BGP L3VPN (VPNv4/VPNv6) セットアップ](#bgp-l3vpn-vpnv4vpnv6-セットアップ)
- [SR Policy (color steering)](#sr-policy-color-steering)
- [L3VPN + SR Policy (BGP 学習)](#l3vpn--sr-policy-bgp-学習)
- [L3 Headend (IPv4)](#l3-headend-ipv4)
- [L3 Headend (IPv6)](#l3-headend-ipv6)
- [End.DX4 / End.DX6 (L3クロスコネクト)](#enddx4--enddx6-l3クロスコネクト)
- [End.X (Nexthopクロスコネクト)](#endx-nexthopクロスコネクト)
- [End.B6 / End.B6.Encaps (ポリシーバインディング)](#endb6--endb6encaps-ポリシーバインディング)
- [GTP-U/SRv6 統合 (RFC 9433)](#gtp-usrv6-統合-rfc-9433)
- [FDB 動的学習フロー](#fdb-動的学習フロー)
- [FDB 静的エントリ管理](#fdb-静的エントリ管理)
- [plugin 拡張](#plugin-拡張)
- [統計観測](#統計観測)
- [エラーハンドリングとBulk操作](#エラーハンドリングとbulk操作)
- [L2 VLAN Cross-connect（End.DX2V）セットアップ](#l2-vlan-cross-connectenddx2vセットアップ)
- [リソース削除](#リソース削除)
- [再起動時のReconcile](#再起動時のreconcile)

---

## L2VPN（P2MP）セットアップ

Bridge Domain を使用したマルチポイント L2VPN の構成です。MAC 学習と BUM フラッディングにより、複数の PE で 1 つの L2 セグメントを共有します。

両端のルータで、下表の自ノードの列を使って順に設定します。

1. `VrfBridgeAttach` に `vrf_name=evi-100` を指定します。リクエスト内の `bridge` に `name=br100` と `bd_id=100` を設定し、`members` にローカルの port を配列で渡します。この port が bridge の member になり、FDBWatcher が監視を始めます。bridge の ifindex は応答の `vrf.bridge.ifindex` で確認できます。
2. `SidFunctionCreate` で自ノードの `trigger_prefix` に `action=End.DT2`、`bd_id=100`、`bridge_name=br100` を指定します。
3. `HeadendL2Create` で回線を追加します。`interface_name` にローカルの port を指定し、`vlan_id=100`、`bd_id=100` とします。`bd_id` を省くと P2P の回線になります。
4. `BdPeerCreate` で対向 PE を追加します。`bd_id=100` と、表の下 3 行の `src_addr`、`remote_src_addr`、`segments` を指定します。

| 設定 | R1 | R3 |
|---|---|---|
| ローカルの port (`bridge.members` と `interface_name`) | `eth0` | `eth1` |
| 自ノードの `trigger_prefix` | `fc00:1::2/128` | `fc00:3::3/128` |
| `src_addr` | `fc00:1::1` | `fc00:3::3` |
| `remote_src_addr` | `fc00:3::3` | `fc00:1::1` |
| `segments` | `fc00:2::1` → `fc00:3::3` | `fc00:2::2` → `fc00:1::2` |

`bd_id > 0` の回線は、BD peer の `src_addr` と `segments` を使って encap します (回線自身の値は使いません)。`BdPeerCreate` の `remote_src_addr` に対向 PE の外側送信元アドレスを指定すると `bd_peer_reverse_map` に登録され、End.DT2 がその PE から届いたフレームの送信元 MAC を学習します。

各 `segments` の末尾が対向 PE の local SID と一致していることを確認してください。たとえば R1 側に SID が登録されていなければ、R3 からのトラフィックは `fc00:1::2` に届いても decap されません。

---

## L2VPN（P2P）セットアップ

`bd_id=0` を指定すると、BD や MAC 学習を使わないシンプルな P2P L2VPN を構成できます。受信したフレームはすべてそのまま SRv6 に encap されます。

まず両端のルータで `SidFunctionCreate` を呼び、`action=End.DX2` と表の 2 列目の `trigger_prefix`、`oif` を指定します。`oif` は受信側で出力する interface の ifindex で、SID の aux に記録されます。続いて `HeadendL2Create` で `vlan_id=0`、`bd_id=0` と表の右 2 列を指定し、両端にタグなしの回線を作ります。

| ルータ | `trigger_prefix` と `oif` | `interface_name` と `src_addr` | `segments` |
|---|---|---|---|
| R1 | `fc00:1::2/128`、5 | `eth0`、`fc00:1::1` | `fc00:2::1` → `fc00:3::3` |
| R3 | `fc00:3::3/128`、3 | `eth1`、`fc00:3::3` | `fc00:2::2` → `fc00:1::2` |

**P2MPとの違い:**
- Bridge や FDBWatcher の作成が不要です
- End.DT2（MAC 学習テーブル参照）ではなく、End.DX2（固定 OIF）を使います
- BdPeer の登録が不要です（BUM 複製なし）
- `HeadendL2Create` 自身の `src_addr` と `segments` で直接 encap します (`src_addr` を省略すると送信元は `::` になります)

---

## L3VPN セットアップ

VRF を使用した L3VPN の構成です。End.DT4/DT6/DT46 で decap したパケットを VRF のルーティングテーブルで転送します。

受信側の R3 で `VrfCreate` を呼び、`name=vrf100`、`table_id=100`、`members=["eth0"]`、`enable_l3mdev_rule=true` を指定します。Vinbero が Linux の VRF device、到達不能のデフォルト経路、rule を設定し、応答には Vinbero 内部の `vrf_id` と device の `ifindex` がそれぞれ返ります。

続いて `SidFunctionCreate` で `trigger_prefix=fc00:3::3/128` に `action=End.DT4` と `vrf_name=vrf100` を指定します。Vinbero は VRF 名から decap 先 device の ifindex を解決します。

End.DT6 と End.DT46 も同様のフローで、`action` を変えるだけで設定できます。

---

## BGP L3VPN (VPNv4/VPNv6) セットアップ

前節の L3VPN を BGP で自動化する構成です。Vinbero は in-process の BGP speaker (gobgp) を持ち、`--bgp-enabled` で起動します。リモート PE (ここでは FRR) と iBGP を張り、VPNv4/VPNv6 経路を交換します。受信した VPN 経路は SRv6 service SID (End.DT4/DT6) を運び、applier がそれを headend_v4/v6 map の encap entry に変換します。RFC 9252 の SRv6 L3VPN です。

経路には RD と route target が付き、service SID は RFC 9252 §4 の transposition で運ばれます。Vinbero は decode 時に transposition を戻し、full SID へ encap します。

まず pe-tokyo で `LocatorCreate` を呼び、`name=LOC1`、`prefix=fd00:100::/48`、`behavior=CLASSIC` を指定します。各部の長さは bit 単位で `block_len=32`、`node_len=16`、`function_len=16`、`argument_len=64` に設定します。encap 時の送信元に使う `bgp.global.source_locator` には `LOC1` を指定します。

次に `vrf-cust` の device を作ってから、`SidFunctionCreate` で `trigger_prefix=fd00:100:0:1::/128`、`action=End.DT4`、`vrf_name=vrf-cust` を指定します。

CE 側の回線をこの VRF に収容するには、`VrfAcAdd` に `name=vrf-cust` と回線の `ac.interface_name`、`ac.vlan` を指定します。`VrfBgpBind` では `vrf_name=vrf-cust` とし、`families["vpnv4"]` の `route_targets` に、`rt` が対向の export RT と一致し、`direction=import` の項目を追加します。2 台の PE は AS 65100 の iBGP で接続し、この例では VPNv4 を有効にします。

```mermaid
sequenceDiagram
    participant T as pe-tokyo
    participant O as pe-osaka
    T->>O: OPEN
    O->>T: OPEN
    T->>O: KEEPALIVE
    O->>T: KEEPALIVE
    T->>O: VPNv4 · 10.1.0.0/24
    O->>T: VPNv4 · 10.2.0.0/24
```

セッションが確立したら、`BgpAdvertiseVpn` で `prefix=10.1.0.0/24` を広報します。`family=vpnv4` とし、`rd` に RD、`route_targets` に export RT の一覧、`next_hop` に広報元 PE の IPv6 アドレス、`srv6_sid` に `fd00:100:0:1::` を指定します。対向から `10.2.0.0/24` を受け取ると、applier は [headend の entry より先に ECMP group を書き込み](srv6_bgp.md#vinbero-での実装)、ce-tokyo からのトラフィックが対向の service SID へ向かうようになります。

その family に RT が 1 つも設定されていない間は、受信経路は既定で global VRF 0 に取り込まれます。export 専用であっても RT が 1 つでも設定されると、import RT が一致する VRF だけが取り込みの対象になります。VPNv6 では両端で VPNv6 を有効にし、binding にも `vpnv6` を設定します。`family=vpnv6` を指定し、IPv6 prefix を End.DT6 の SID とともに広報します。

---

## SR Policy (color steering)

color extended community (RFC 9012) が付いた VPN 経路を、SR Policy (RFC 9256 / RFC 9830) の transport segment list に乗せて転送する構成です。SR Policy は {color, endpoint} で識別し、operator の設定、BGP の学習経路、[control plane plugin](cplane-plugin.md) の宣言から candidate を選びます。本節は operator 定義の例です。BGP 学習は次節で扱います。

XDP は `policy_id` で transport SID のリストを引き、service SID の手前に並べて送出します (RFC 9252 §8 / RFC 9256 §8)。transport を切り替えるときは policy の map を更新するだけで済み、経路側の entry は書き直しません。

まず前節の BGP L3VPN のセッションを確立します。ローカルでのみ使う場合も、`SrPolicyCreate` には in-process の BGP speaker (`--bgp-enabled`) が必要です。

`SrPolicyCreate` では `color=100` とし、`endpoint` に pe-osaka の IPv6 loopback、`segments` に transport SID の一覧を指定します。pe-osaka がその next hop と color を付けて `10.2.0.0/24` を広告すると、applier は path を追加する前に policy の参照を取得します。path の追加が拒否された場合は新しい参照を解放し、更新時は転送 entry の差し替えが済むまで古い参照を保ちます。policy ID は ECMP の path に書き込まれ、先頭の path であれば headend の entry にも書き込まれます。

別に BGP で広報する場合は、`BgpAdvertiseSrPolicy` に `color`、`endpoint`、`segments`、`distinguisher`、`next_hop` を指定します。

SR Policy が未着またはwithdrawの場合、sr_policy_map の lookup が miss し、経路は bare な service SID へ fallback します。policy_id は steering 経路を refcount し、参照も candidate も無くなった時点で回収して再利用します。

`SrPolicyCreate` に `advertise: true` を指定すると、ローカル定義の policy を distinguisher 0 としてそのまま BGP へ広報できます。同じ `{color, endpoint}` の distinguisher 0 に対しては、`SrPolicyCreate{advertise: true}` と `BgpAdvertiseSrPolicy` (`BgpWithdrawSrPolicy` を含む) は互いを拒否し、片方の service だけが広報を管理します。広報には in-process の BGP speaker (`--bgp-enabled`) と有効な IPv6 の `bgp.global.next_hop` が必要です。

vinberod がローカルの policy を適用した後に初回の広報に失敗すると、その policy はローカルに残り、route target なしで保存されます。
すでに広報した policy を `SrPolicyCreate` または `SrPolicyUpdate` で差し替えたり、広報を取り下げたりするのに失敗すると、vinberod はローカルの candidate を元に戻します。
保存済みの segment、preference、route target は変わらず、再起動後も同じ headend に元の policy を広報します。

最初の segment は policy を入れた headend での外側の宛先です。それが loopback、link-local、multicast の address のように、ほかの node から届かない address のときも、広報はそのまま送り、vinberod は address ごとに多くても 1 回 warning を出します。2 番目以降の segment は packed C-SID container でもよいので、この検査をしません。

> 注記: 広報先の FRR 10.2 は SR Policy (SAFI 73) を受信しません。`BgpAdvertiseSrPolicy` の相互接続は SR Policy を受信できる実装 (Cisco IOS XR / Nokia SR OS / GoBGP / Vinbero) を peer に置いた場合に実現できます。

---

## L3VPN + SR Policy (BGP 学習)

SR Policy を operator がローカル定義するのではなく、別の controller が BGP (SAFI 73) で広報し、Vinbero PE が受信 (origin BGP) して steering する構成です。controller は SR Policy を話せる実装なら何でもよく、ここでは Vinbero を controller 役に置いています。これは前節のローカル定義版に対する、受信・decode 経路の検証構成です。

vinberod は `--bgp-enabled` を付けて起動します。FRR とのセッションでは VPNv4 (IPv6 経路なら VPNv6) を、controller とのセッションでは `sr_policy_ipv6` (SAFI 73) を有効にします。

controller は SR Policy NLRI に distinguisher、color 100、IPv6 の endpoint を載せ、Tunnel Encapsulation 属性で preference と Type B の segment list を広報します。一方、対向の FRR は自身の loopback を next hop とし、color 100 と service SID を付けて `10.2.0.0/24` を広告します。この 2 つはどちらが先に届いても構いません。VPN 経路が先に届いた場合は、[対応する policy](srv6_bgp.md#policy_id-という間接参照) から transport が届くまで、XDP は service SID だけで転送します。

受信時の best-path 選定は、まず `LLGR_STALE` でない候補を優先し (RFC 9494 §4.4)、その上で RFC 9256 §2.9 に従います。Preference が高い候補、次に protocol-origin (local > BGP > PCEP > plugin)、次に originator (AS 番号とアドレス) の小さい候補、最後に distinguisher の大きい候補が active になります。operator 定義 (origin local) と BGP 学習 (origin BGP) は同一の {color, endpoint} テーブルで競合し、同じ規則で選定されます。

---

## L3 Headend (IPv4)

IPv4 トラフィックを SRv6 バックボーンに挿入します。`trigger_prefix` に一致した IPv4 パケットに SRv6 ヘッダを付与します。

たとえば `Headendv4Create` に 2 件を渡し、`trigger_prefix` にそれぞれ `10.0.0.0/24` と `10.1.0.0/24` を指定します。どちらも `src_addr=fc00:1::1` とし、`segments` に `fc00:2::1`、`fc00:3::3` の順で並べます。`10.0.0.0/24` の `mode` を H.Encaps にすると両方の SID が SRH に入り、`10.1.0.0/24` を H.Encaps.Red にすると先頭の SID は外側の宛先だけに入ります (SID が 1 個だけなら SRH を省きます)。登録した両方の mode は `Headendv4List` の `headendv4s` で確認できます。

`mode` は、その map の `PROG_ARRAY` に組み込みの program がある値と plugin の slot (`16-31`) だけを受け付け、`UNSPECIFIED`、IPv4 の `H.Insert`、L2 の mode などは作成時に拒否します。作成時点では slot に plugin が登録されているかは検査しません。登録するまでの間、global VRF の entry では kernel が転送するパケットを encap なしで出さないよう drop (`SLOT_EMPTY_DROP`) し、転送しないパケット (自ノード宛て、経路の無い宛先) は kernel へ渡します。tenant VRF の entry のパケットも kernel がその VRF で経路を引きますが、IRB のパケットは tail call に失敗した時点で drop (`PKT_PARSE_DROP`) します ([troubleshooting.md](troubleshooting.md#ingress-vrf--パース--srh--hop-limit))。

| service と `mode` | `segments` の個数 | `src_addr` の検査 |
|---|---|---|
| `Headendv4`: `H.Encaps`、`H.Encaps.Red`、`H.M.GTP4.D`<br/>`Headendv6`: `H.Encaps`、`H.Encaps.Red`、`H.M.GTP6.D` | 1〜10 個 | IPv6 ユニキャスト (IPv4、IPv4-mapped、loopback、link-local、multicast、zone 付きは拒否。到達性は検査しません)、または空文字 / `::` (このとき送信元は `::` で送出) |
| `Headendv6`: `H.Insert` | 1〜9 個 (元の宛先も SRH に入るため) | パケットに書かない (元の送信元を維持)。空文字または IP アドレスとして読めることだけを検査 |
| `Headendv6`: `H.Insert.Red` | 1〜10 個 | `H.Insert` と同じ |
| `Headendv4`: `H.M.GTP4.D` (F-TEID)<br/>`Headendv6`: `H.M.GTP6.D` (F-TEID) | 0〜10 個 (session の segment を使用) | パケットに書かない (session の送信元を使用)。空文字または IP アドレスとして読めることだけを検査 |
| plugin slot (`16-31`、`Headendv4` / `Headendv6`) | 0〜10 個 (CLI では `--segments` を省略可) | `H.Encaps` と同じ (空文字と `::` も可) |

`segments` では空文字と `::` は常に拒否します。先頭の要素は外側の宛先になるため、他のノードから到達できる IPv6 ユニキャストに限ります (IPv4、IPv4-mapped、loopback、link-local、multicast、zone 付きは拒否)。API が検査するのはアドレスの種類とスコープだけなので、到達性は運用者が確認してください。2 個目以降は SRH にだけ入るため、RFC 9800 の packed REPLACE-C-SID container (128 bit が上の範囲と同じ値になりうる) を許し、IPv4、`::`、zone 付きだけを拒否します。`Get` は指定した prefix ちょうどの entry だけを返し (それを含む広い prefix しか無ければ `NotFound`)、`Delete` もその prefix の entry が無ければ `not found` で始まるエラーを返します。

headend の entry は `{vrf_id, prefix}` で区別されます。`vrf_name` を省略した要求は、List と Flush を含めて global VRF (vrf_id 0) の entry を扱い、全 VRF は `all_vrfs` で指定します。名前を指定するとその VRF の entry になり、存在しない VRF は拒否します (VRF は作りません)。data plane はパケットを入口の AC の VRF の entry で引きます ([vrf.md](vrf.md#headend-entry-の-vrf))。

たとえば先ほどの global VRF の `10.0.0.0/24` を残したまま、作成済みの `tenant-a` にも同じ prefix を追加できます。`Headendv4Create` に `vrf_name=tenant-a` を指定すると、`headend_v4_map` への書き込みが終わるまで VRF は削除されません。VRF の ID が 3 なら、応答の `created` に `vrf_id=3` が入ります。未登録の `tenant-x` を指定した項目は項目ごとのエラーになります。`Headendv4List` を指定なしで呼ぶと、この prefix は global VRF の entry だけが返ります。`all_vrfs=true` を指定すると両方が返ります (`vrf_name` とは併用できません)。削除時も `Headendv4Delete` に `vrf_name=tenant-a` を指定し、`trigger_prefixes` にこの prefix を渡すと、`deleted_trigger_prefixes` に同じ prefix が返り、global VRF の entry は残ります。

---

## L3 Headend (IPv6)

IPv6 トラフィックに SRv6 を適用する設定です。H.Insert は既存の IPv6 ヘッダに SRH を挿入し、H.Encaps は外側の IPv6 ヘッダでパケット全体をカプセル化します。

H.Insert と H.Insert.Red は、Hop-by-Hop Options header があるパケットにも、IPv6 header の直後に SRH を挿入します。このパケットを宛先まで届けるには、policy の最後の SID で PSP を有効にします。PSP で SRH を取り除くと、Hop-by-Hop Options header が再び IPv6 header の直後に来ます。SRH が残っていると、Hop-by-Hop Options header がほかの拡張 header の後ろにあるため、宛先はパケットを破棄します (RFC 8200 第 4.1 節)。H.Encaps は元のパケットを外側の IPv6 header で包むので、この制約はありません。

たとえば `Headendv6Create` で `trigger_prefix` と `mode` の組を `2001:db8::/32` (H.Insert) と `2001:db8:1::/48` (H.Encaps) の 2 件にし、共通の `segments` に `fc00:2::1`、`fc00:3::3` を指定します。H.Insert は元の送信元を保ち、H.Encaps は `src_addr=fc00:1::1` を使います。`Headendv6Get` で `trigger_prefix=2001:db8::/32` を指定すると `headendv6` に H.Insert の entry が返りますが、その範囲に含まれる未登録の /64 を引くと `NotFound` になります。

---

## End.DX4 / End.DX6 (L3クロスコネクト)

VRF を使わずに、SRv6 パケットを decap して特定の次ホップへ直接転送する L3 クロスコネクトです。`vrf_name` は使いません。付けても SID は作られますが (存在する device の名前に限ります)、保存されず、vinberod はそのような SID を作ったときに警告をログに出します。VRF の table で引くには End.DT4 / End.DT6 を使います。

R3 では、表の各行の右 3 列を `SidFunctionCreate` に渡して 2 つの SID を登録します。R1 では、先頭列の RPC に同じ列の `trigger_prefix` と `mode=H.Encaps`、`src_addr=fc00:1::1` を指定します。`segments` の先頭には `fc00:2::1`、次に R3 の SID から `/128` を除いたアドレスを置きます。

| R1 の RPC と `trigger_prefix` | R3 の `trigger_prefix` | `action` | `nexthop` |
|---|---|---|---|
| `Headendv4Create` · `192.168.0.0/24` | `fc00:3::10/128` | End.DX4 | `192.0.2.1` |
| `Headendv6Create` · `2001:db8:a::/48` | `fc00:3::20/128` | End.DX6 | `fc00:34::4` |

**End.DT4/DT6 との違い:** DT系はVRFテーブルで宛先をルーティング、DX系はVRFを使わず、`nexthop` が指す adjacency へ内側のパケットを送ります (RFC 8986 Sec.4.4、4.5)。End.DX4 は IPv4 の nexthop を、End.DX6 は IPv6 の nexthop を取ります。End.DX6 の link-local の nexthop は、End.X と同じく interface を指定します。adjacency は End.X の USD flavor と同じように引きます ([adjacency への転送](forwarding_model.md#adjacency-への転送))。neighbour が未解決なら tc へ渡し、経路の無い nexthop と、もう一方の IP version の内側パケットは drop します。data plane が転送できない nexthop (interface の無い link-local のもの、multicast、loopback、予約済みのもの、もう一方の family のもの) は警告を log に残して受け付けますが保存せず、`nexthop` が無いときや `::`、`0.0.0.0` (Linux と同じく nexthop 無しの意味) のときと同じく内側のパケットを入口の interface で引き、拒否するのは IP アドレスでない値と、実在しない interface か互いに違う interface を指す zone と `oif` だけです。この変更の前は、作成時に指定した nexthop を保存せず、その SID もこの lookup で転送していました。作成し直した時点から nexthop へ送ります (再起動をまたいで残った SID は、それまで以前の entry のままです)。v0.1.1 以前の daemon が `plugin_aux_raw` か `plugin_aux_json` を付けて作った DX の SID は、作成し直してください。その bytes を nexthop として読むからです。

---

## End.X (Nexthopクロスコネクト)

SRv6 パケットを指定した nexthop に転送するクロスコネクトです。Flavor（PSP/USP/USD）も適用できます。

たとえば link-local の隣接先を指定するときは、`SidFunctionCreate` で `trigger_prefix=fc00:1::a/128`、`action=End.X` と `nexthop=fe80::1%eth0` を渡します。`SidFunctionGet` にも同じ `trigger_prefix` を指定します。eth0 の ifindex が 2 であれば、応答の `sid_function` には `action=End.X`、ゾーンを外した `nexthop=fe80::1`、`oif=2`、既定の `flavor=UNSPECIFIED` が入ります。PSP を使う場合は、`trigger_prefix=fc00:1::b/128`、`action=End.X`、 `nexthop=fc00:12::2` と `flavor=PSP` を指定します。

**Flavor一覧:**
- PSP (Penultimate Segment Pop): SL=1 の時に SRH を除去して転送します
- USP (Ultimate Segment Pop): SL=0 の時に SRH を除去し、次のヘッダの処理を kernel に任せます
- USD (Ultimate Segment Decapsulation): SL=0 の時に、IPv4 か IPv6 の payload なら外部ヘッダごと除去します。それ以外の payload (SID あての ICMPv6 echo request など) は、USD の無い SID と同じく kernel へ渡します

global の nexthop は `bpf_fib_lookup` で引きます。link-local の nexthop には interface を zone (`fe80::1%eth0`、ifindex なら `%2`) か `oif` で指定し、そこへのパケットは毎回 tc へ渡して `bpf_redirect_neigh` で送ります ([adjacency への転送](forwarding_model.md#adjacency-への転送))。Get と List は、zone を外した `nexthop` と ifindex の `oif` を返します。uA と End.X(REP) も nexthop を同じように受け取ります。data plane が転送できない nexthop (interface の無い link-local のもの、multicast と loopback のもの) は、従来どおり警告を log に残して受け付けます。End.X と、container の最後の uSID の uA はそのパケットを kernel へ渡して DA の経路で届け、shift する uA、End.X(REP)、USD flavor は drop します。global の nexthop に付けた zone は拒否します。

---

## End.B6 / End.B6.Encaps (ポリシーバインディング)

SID に別の SRv6 ポリシーをバインドし、階層的な SRv6 構成を実現します。

`SidFunctionCreate` では、`trigger_prefix` と `action` を次のように指定し、両方の SID の `segments` に `fc00:4::1`、`fc00:5::1` をこの順に並べます。policy は各 SID の aux に格納されます。

- `trigger_prefix=fc00:2::b6/128` (End.B6.Encaps、`headend_mode=H.Encaps`、`src_addr=fc00:2::1`): 元の SRH を進めたうえで、新しい IPv6 header と SRH で包みます。
- `trigger_prefix=fc00:2::b7/128` (End.B6、`headend_mode=H.Insert`): 元の送信元を保ったまま、既存の SRH の手前に新しい SRH を挿入します。

**ユースケース:** ドメイン境界でのSRv6ポリシーの切り替え（inter-domain SRv6）

挿入した SRH は、その前に置かれた SRH の次の segment で終わります。policy は PSP なしで終えてもかまいません。Segments Left 0 の SRH の後ろに別の SRH がある packet を受けた SID は、RFC 8986 Sec.4.1 が次の header へ進むとおり、使い終えた SRH を除いて後ろの SRH を処理します。そのため、挿入した policy の最後の segment は End.DT4 でも、元の SRH に沿って進む End でもかまいません。network から届いた packet でも、この node の End や uN の shift が渡した packet でも同じです。除くのは使い終えた SRH 1 つで、その後ろの 2 つ目は SID の behavior に任せます。uB6 は先頭の SRH で処理する C-SID が残っていないことを確かめてから、その SRH を除きます。ほかの C-SID の behavior (uN、uA、uT、REPLACE-CSID) と plugin の SID には、届いたままの packet を渡すので、これらで終わる policy は PSP で終えます。

作成時の検査: End.B6 は 1〜9 個の segment と `H_INSERT` か `H_INSERT_RED`、End.B6.Encaps は 1〜10 個の segment と `H_ENCAPS` か `H_ENCAPS_RED` だけを受け付けます (`UNSPECIFIED` は `H_INSERT` / `H_ENCAPS` として動きます)。segment が無い、多すぎる、または action が実行しない mode の SID は data plane がすべての packet を捨てるか別の mode で動くので、作成を失敗させます。End.DX2 も同じ理由で 0 でない `oif` を必須とします。End.B6.Encaps は `src_addr` を外側の IPv6 header の送信元に書くので、IPv6 address (`::` 以外) を必須とします。End.B6 の insert は `src_addr` を読まないので、省略できます。最初の segment は外側の宛先なので IPv6 address でなければならず、IPv4、IPv4-mapped、`::`、zone 付きの address を拒否します。2 番目以降の segment は SRH の中だけを運ばれ、128 bit が IPv4-mapped address に見える packed REPLACE-C-SID container でもよいので、IPv4、`::`、zone 付きの address だけを拒否します。`Get` と `List` はそうした container を IPv4-mapped の形 (`::ffff:0.3.0.2`) で返し、`Create` はそれをそのまま受け付けます。End.AS と End.M.GTP6.D の segment も同じ規則に従います。

[圧縮した SID 列の binding SID (uB6)](usid.md) を作るには、`END_B6_ENCAPS_NEXT` または `END_B6_ENCAPS_REPLACE` を選び、End.B6.Encaps と同じ項目で policy を指定します。prefix と長さはそれぞれ uA、End(REPLACE) と同じです。`locator_ref` を渡して function を割り当てることもできます。Get と List は指定した action と、bit 単位の block 長、C-SID 長を返します。

---

## GTP-U/SRv6 統合 (RFC 9433)

モバイルバックホールの GTP-U トンネルと SRv6 を相互変換します。`args_offset` で SID 内の GTP セッション情報の位置を指定します。

以下では、上りと下りの設定例を方向ごとに独立して示します。上りの例では、どちらも`src_addr=fc00:1::1` とし、`segments` に `fc00:2::1`、`fc00:3::3` をこの順に並べます。`Headendv4Create` では `mode=H.M.GTP4.D`、`trigger_prefix=10.0.0.0/24`、`args_offset=7` を指定します。`SidFunctionCreate` では `action=End.M.GTP6.D`、`trigger_prefix=fc00:1::6d/128`、`args_offset=8` を指定します。

下りでは、引数を運ぶ SID に一致するよう、`SidFunctionCreate` の `trigger_prefix` を指定します。`action=End.M.GTP6.E` には `fc00:1:6e::/64`、`args_offset=8`、`src_addr=fc00:1::1`、`dst_addr=fc00:3::1` を指定し、`action=End.M.GTP4.E` には `fc00:1:4e::/56`、`args_offset=7`、`gtp_v4_src_addr=10.0.0.1` を指定します。

`Args.Mob.Session` (TEID などのセッション情報) は 128 bit SID の `args_offset` バイト目から格納され、範囲外の値は作成時に API が拒否します。

| behavior / mode | `Args.Mob.Session` | 受け付ける `args_offset` | `Args.Mob.Session` の読み書き位置 | `trigger_prefix` の条件 |
|---|---|---|---|---|
| `H.M.GTP4.D` (`Headendv4`) | 9 バイト | `1`〜`7` (送り先 SID の locator を上書きしないよう `0` は拒否) | `segments` の最後の SID (`SRH[0]`) に書き、segment が 1 個のときだけ外側 DA にも書く | IPv4 prefix |
| `H.M.GTP6.D` (`Headendv6`) | 5 バイト | `1`〜`11` (`0` は拒否) | `H.M.GTP4.D` と同じ | IPv6 prefix |
| `End.M.GTP6.D` (`SidFunction`) | 5 バイト | `1`〜`11` (`0` は拒否) | 最後の SID (`SRH[0]`) に書き、次の SID が最後のときだけ外側 DA にも書く (自身の SID には書かない) | `/128` で登録可 |
| `End.M.GTP4.E` / `End.M.GTP6.E` (`SidFunction`) | 9 バイト (`GTP4.E`) / 5 バイト (`GTP6.E`) | `0`〜`7` (`GTP4.E`) / `0`〜`11` (`GTP6.E`) | 自身の宛先アドレスから読む | `args_offset × 8` bit 以下 (`7` なら `/56` 以下、`8` なら `/64` 以下) |
| `End.M.GTP6.D.Di` (`SidFunction`) と `Args.Mob.Session` を書かない headend mode | 不使用 | `0`〜`11` (`GTP6.D.Di`、`Headendv6`) / `0`〜`15` (`Headendv4`) | 無視 | 通常の prefix 条件 |
| F-TEID の gate: `H.M.GTP4.D` (F-TEID、`Headendv4`) / `H.M.GTP6.D` (F-TEID、`Headendv6`) | gate では不使用 | `0`〜`15` (`Headendv4`) / `0`〜`11` (`Headendv6`) | 無視。送信元、segment、offset は session の entry が決め、`MUP_ARGS_OFFSET_NONE` なら引数を書き込まない | IPv4 / IPv6 prefix |

`SRH[0]` より手前の SID は設定した値のまま送るため、`/128` の SID にも一致します (上の例では `fc00:3::3` に引数が入り、外側宛先の `fc00:2::1` は変わりません)。

End.M.GTP6.D が受け取る入力には 2 つの形があります。従来の gNB が SID 宛てに送る SRH の無い GTP-U/IPv6 (RFC 9433 §6.3) は、H.M.GTP6.D が headend の entry に対して行うのと同じく、`segments` の SR policy に `src_addr` を送信元として encap します。宛先は最初の SID で、引数は最後の SID に入ります。`segments` を指定せずに作った SID は、これまでどおり、そのようなパケットを kernel へ渡すか、SID を含む prefix の H.M.GTP6.D の headend に任せます。Segments Left が 1 以上の SRH の後ろに GTP-U を運ぶ形は Vinbero 独自のもので、SID は UDP と GTP-U のヘッダを取り除き、その SRH の次の SID へ送ります。これは `segments` の有無によりません。Segments Left が 0 の SRH の後ろの GTP-U は変換しません。End.M.GTP6.D.Di は SR policy を持ちません。`segments` と `src_addr` を受け付けますが使わず、`SidFunctionCreate` はそれらを指定して作った SID を挙げて警告を記録します。

---

## FDB 動的学習フロー

たとえば BD 100 の eth1 に、送信元 `aa:bb:cc:dd:ee:01` のフレームが届いたとします。MAC 学習では `(100, aa:bb:cc:dd:ee:01)` をキーとするエントリを更新し、フレーム自体の転送先は [宛先 MAC](srv6_bgp.md#data-plane-の分担) で決めます。

- アクセス回線では、XDP が unicast の送信元 MAC を直接 `fdb_map` に記録します。観測のたびに `last_seen` を更新し、ローカルの MAC が別の port へ移動したら出力 port も更新します。
- decap 時には、End.DT2 が BD と外側の送信元アドレスから対向 peer を特定し、遠端の unicast 送信元 MAC を学習できます。静的なエントリや、Ethernet Segment の peer を指す遠端のエントリは上書きしません。
- これとは別に、FDBWatcher が登録済み bridge の `RTM_NEWNEIGH` (`AF_BRIDGE`) イベントを選び、port の ifindex を渡して `LearnFdb` を呼びます。古くなった動的なエントリはタイマーで掃除します。

`fdb_map` の値は `fdb_entry` です。`is_remote` が転送先の種類を選び、どちらもフレームが届く前から学習または設定できます (`FdbCreate`、BGP RT2、control-plane plugin)。
- `is_remote=0`: ローカルの port `oif` (H.Encaps.L2 や FDBWatcher が学習したもの、`FdbCreate` が書いたもの) と、`peer_index` の場所に置くその先の回線の VLAN ([bridge_domain.md](bridge_domain.md#コアから届くフレームに回線の-tag-を付ける))
- `is_remote=1`: `peer_index` (外側送信元が `bd_peer_reverse_map` に一致したときに End.DT2 が学習したもの、BGP RT2 や plugin が書いたもの)。EVPN peer では、service SID を locator 長でマスクしたアドレス (SID に使える構造が無ければ `/48`) を reverse map のキーにするため、SID の locator の外から送信する PE は一致しません。`BdPeerCreate` は `remote_src_addr` を登録し、省略時は `src_addr` を使います。

ローカル・リモートとも、新しい動的 entry には BD の学習上限 (`settings.l2.bridge_domains[].max_learned_macs`) の空きが要ります。上限に達すると、新しい MAC からのフレームは転送しますが MAC は学習せず、その MAC 宛てのフレームは flood します。End.DT2 は plugin 所有の peer (owner tag が `plugin:` で始まる) を学習しません。この除外は peer の dispatch 先ではなく owner tag で決まるため、plugin slot を使う operator の peer からは学習します。

`settings.fdb_aging_seconds` の既定値は 300 秒です。`0` にすると全体のエージングは止まりますが、xdp mode の BD と、FDBWatcher に bridge を登録した tc mode の BD では、30 秒周期の pass が 300 秒を超えたローカルの動的 entry をエージングします。kernel の bridge がまだ持っている entry は残します。bridge を登録していない tc mode の BD はこの pass の対象外です。

---

## FDB 静的エントリ管理

静的な FDB エントリは運用者が手動で追加・削除するもので、エージングでは消えません。グループ MAC を登録した場合は警告をログに記録し、その MAC 宛てのフレームは引き続き flood します。

追加時は `FdbCreate` に `bd_id=100`、`mac=aa:bb:cc:dd:ee:01`、実在する interface の ifindex である `oif=5` を指定します。`FdbList` の `entries` には`is_static=true`、`is_remote=false` の行が現れ、`last_seen=0` で `age_ns` は付きません。一方、遠端から学習した `aa:bb:cc:dd:ee:02` のようなエントリでは、`is_static=false`、`is_remote=true`、`age_ns=5000000000` (5 秒) のように表示されます。削除時は `FdbDelete` に `bd_id` と `mac` を指定します。

**last_seen と age_ns:**
- `last_seen`: `bpf_ktime_get_ns()` の値です。vinberod が動くホストの起動時刻から数えるため、別のホストの時計とは比べられません
- `age_ns`: 最後に観測してからの経過時間（ナノ秒）です。vinberod が応答を作るときに自ホストの時計で計算します。エージングの対象にならないエントリ（静的エントリ、`last_seen=0`）では省略されます

`vinbero fdb list` の AGE 列は `age_ns` を表示します。`age_ns` がないとき（この項目を持たない古い vinberod に接続した場合を含む）は `-` になります。

---

## plugin 拡張

XDP データプレーンの tail call dispatch を利用して、ユーザー定義の BPF plugin を実行時に登録します。

1. `PluginRegister` に `map_type=endpoint`、`index=32`、`program=my_counter` と、ELF バイナリを入れた `bpf_elf` を渡します。Vinbero は program を検査し、`tailcall_ctx_map` や `stats_map` を共有の map に差し替えてロードしたうえで、FD を slot 32 に書きます。
2. `SidFunctionCreate` で `trigger_prefix=fd00:2::4/128` と `action=32` を指定します。global VRF でこの SID 宛ての SRH 付きパケットを受けると、[XDP が slot 32 の program を呼びます](cplane-plugin.md#何のためにあるか)。
3. `SidFunctionDelete` に `trigger_prefixes=["fd00:2::4/128"]` を渡して SID を削除してから、`map_type=endpoint` と `index=32` を指定して `PluginUnregister` を呼びます。slot から program は外れますが、独立 aux はそのまま残ります。
4. `PluginAuxList` に `map_type=endpoint`、`slot=32`、`match_slot=true` を指定して残った entry を確認します。`match_slot` を省くと、endpoint の全 slot が `entries` の対象になります。
5. slot が空になってから `PluginAuxPurge` に `map_type=endpoint` と `slot=32` を指定すると、どの SID からも参照されていない index を解放し、残りを `in_use_indices` に入れて返します。

**slot 範囲:**
- endpoint: 32-63（SID の action で選ぶ dispatch 先）
- headend_v4: 16-31（IPv4 headend の mode で選ぶ dispatch 先）
- headend_v6: 16-31（IPv6 headend の mode で選ぶ dispatch 先）
- headend_l2: 16-31（BD peer の mode で選ぶ dispatch 先）

**plugin 実装の制約:** 出口ごとに `tailcall_epilogue()` を経由して return する（統計を記録する）か、登録した slot と同じ種類の PROG_ARRAY へ `bpf_tail_call` で渡します（登録時にサーバが検査しますが、簡単な静的検査なので素の return を見逃すことがあります。[plugin-sdk.md](plugin-sdk.md#戻りの契約)）

`PluginUnregister` は SID、L3 headend entry、BD peer がその slot を参照していても拒否せず、その slot 向けに確保した独立 aux も解放しません。独立 aux が残っていれば警告をログに出すため、`PluginAuxFree` または `PluginAuxPurge` で解放します。slot が空の間、最初の dispatch に失敗したパケットのうち kernel が転送するものは drop (`SLOT_EMPTY_DROP`) します。headend entry では転送しないパケットをそのまま kernel へ渡し、SID では後段の global VRF の `headend_v6_map` を引いてから一致しなければ kernel へ渡します。SRH が無いとき、endpoint の plugin slot に入るのは内側が IPv4、IPv6、Ethernet のパケットだけです。behavior から次の local SID への引き渡しに失敗したパケットは drop し、`LOCAL_HANDOFF_DROP` を数えます。tenant VRF の L3 headend entry のパケットは通常 kernel がその VRF で経路を引きますが、IRB のパケットは tail call に失敗した時点で drop (`PKT_PARSE_DROP`) し、空の `headend_l2` slot を使う BD peer 宛ての既知ユニキャストも drop (`PKT_PARSE_DROP`) されます。

### plugin aux (SID 単位の設定値)

plugin 作者が C で `struct <program>_aux { ... };` を宣言し `VINBERO_PLUGIN_AUX_TYPE` マクロでアンカーすると、コンパイル後の BTF に型情報が残ります。サーバは SID 作成時に BTF を使って JSON をバイト列へ encode し、`sid_aux_entry.plugin_raw` に書き込みます。

`SidFunctionCreate` で plugin に設定値を渡すときは、次の 3 つから 1 つを選びます。

| RPC のフィールド | 型と値 | `vinbero sid create` のオプション |
|---|---|---|
| `plugin_aux_json` | string（JSON をサーバーが BTF に従って変換） | `--plugin-aux-json` または `--plugin-aux-json-file` |
| `plugin_aux_raw` | bytes (256B 以内) | `--plugin-aux-hex` |
| `plugin_aux_index` | uint32（`PluginAuxAlloc` が返した独立 aux の index） | `--plugin-aux-index` |

`--plugin-aux-hex` を使うと、CLI が 16 進文字列をバイト列に変換してから RPC を呼びます。
上限は変換後の長さに適用されます。

たとえば `my_plugin_aux` 型を BTF に持つ `my_plugin` を登録します。
`PluginRegister` で `map_type=endpoint`、`index=32`、`program=my_plugin` を指定し、`bpf_elf` に ELF バイナリを渡します。
続いて `SidFunctionCreate` で `trigger_prefix=fc00:1::100/128` と `action=32` を指定し、`plugin_aux_json` に `{"limit": 100, "src_mac": "aa:bb:cc:dd:ee:ff"}` を文字列として渡します。
サーバーは map type と slot から型を引きます。
BTF に型がない場合や構造体が `plugin_aux_raw` の上限を超える場合は、その SID の作成に失敗します。

well-known typedef (`vinbero_mac_t` / `vinbero_ipv4_t` / `vinbero_ipv6_t` / `vinbero_ipv4_prefix_t` / `vinbero_ipv6_prefix_t`) を使うと、encoder が文字列形式 (`"aa:bb:cc:dd:ee:ff"` / `"10.0.0.0/24"` 等) を自動でパースします。

---

## 統計観測

XDP パケット処理のカウンタを参照・リセットします。設定で `enable_stats: true` を有効にしておく必要があります。

`StatsShow` はキーごとに全 CPU のパケット数とバイト数を合算し、`counters` にまとめて返します (たとえば `name=RX_PACKETS` で `packets=10000`、`bytes=1500000` のように返ります)。`StatsReset` は全 CPU の `stats_map` のキーをクリアしますが、slot ごとのカウンタはそのまま残します。

`StatsShow` は `stats_map` の全カウンタを返します。全体アクションの 5 カウンタ (`RX_PACKETS`、`PASS`、`DROP`、`REDIRECT`、および BPF 実行異常時の action である `ABORTED`) に加え、原因別の drop・引き継ぎ・BUM カウンタもすべて含まれます ([troubleshooting.md](troubleshooting.md))。tail-call target slot ごとの実行回数は `StatsSlotShow` / `vinbero stats slot show` で取得します (組み込みと plugin 共通)。

---

## エラーハンドリングとBulk操作

一括操作の RPC では一部の項目だけが成功することがあるため、成功した項目とエラーを別々に確認します。

たとえば `Headendv4Create` の各項目の `trigger_prefix` として、正しい `10.0.0.0/24` と `10.2.0.0/24` の間に `INVALID` を挟んで渡すと、有効な 2 件は `created` に入り、不正な prefix は `errors` に記録されます。続けて `Headendv4Delete` の `trigger_prefixes` に最初の prefix と未登録の `10.99.0.0/24` を渡した場合も、`deleted_trigger_prefixes` に入るのは最初の 1 件だけで、未登録の prefix には `not found` で始まる理由が返ります。

参照が残っている VRF の削除も項目ごとに報告されます。`VrfDelete` の `names` に VRF 名を渡すと、SID `fc00:3::3/128` から `vrf100` への参照や、`tenant-a` に残る headend を該当する VRF 名とともに `errors` に記録します。運用者が登録した IPv4 entry を個別に消すには `vinbero headend-v4 delete --trigger-prefix 10.0.0.0/24 --vrf tenant-a` を、その VRF にある運用者所有および owner のない IPv4 entry をまとめて消すには `vinbero headend-v4 flush --yes --vrf tenant-a` を使います (`--vrf` を省略するとどちらも global VRF が対象です)。

一方、`VrfBridgeDetach` に `vrf_name=evi-100` を渡すと、 SID の entry から aux をたどって参照の有無を調べ、`br100` の削除を妨げる参照が残っていれば RPC を `FailedPrecondition` で失敗させます。

`VrfDelete` は ingress AC、`vrf-bgp` binding、attach 済みの bridge facet、この VRF に付いた IRB facet (または別の VRF からこの L3 VRF を参照する IRB facet)、この VRF に残る headend entry、SID 参照、plugin の decap-VRF grant のいずれかが残っている間は拒否します。先に `VrfAcRemove`、`VrfBgpUnbind`、`VrfIrbDetach`、`VrfBridgeDetach`、`Headendv4/v6Delete` または `Flush`、`SidFunctionDelete`、または control-plane plugin の宣言からの除去や `CplanePluginUnregister` で参照を外してから削除します ([vrf.md](vrf.md#削除))。headend の entry が消えても RPC や plugin の所有者記録だけが残っていることがあり、その記録があるだけでも削除は拒否されます。RPC の記録は対象 VRF の scoped flush (`Headendv4Flush` / `Headendv6Flush`) で、plugin の記録は所有する plugin 側 (宣言の変更または登録解除) で消してください。

**エラーレスポンス構造:**
```
OperationError {
  trigger_prefix: string  // 失敗したエントリの識別子
  reason: string          // エラー理由
}
```

---

## L2 VLAN Cross-connect（End.DX2V）セットアップ

End.DX2V は 1 つの SID で複数の VLAN を異なる出力ポートへ振り分けるクロスコネクトです。MAC アドレス学習、FDB、フラッディングは行いません（RFC 8986 Sec.4.10）。

まず R3 で `VlanTableCreate` の `entries` に 2 件を渡します。どちらも `table_id=1` とし、`vlan_id=100` には `interface_name=eth1`、`vlan_id=200` には `interface_name=eth2` を指定します。Vinbero は名前から ifindex を解決して `dx2v_map` に書き込みます。次に `SidFunctionCreate` で `trigger_prefix=fc00:3::3/128`、`action=End.DX2V` と同じ `table_id=1` を指定します。VLAN タグが付いていないフレームや未登録の VLAN は drop します。

---

## リソース削除

bridge を削除するときは、先に各 PE でそこへの参照を次の順で外します。

1. `BdPeerDelete` の `bd_ids` に 100 を指定し、運用者の peer を削除します。BGP と plugin の peer は残ります。
2. `HeadendL2Delete` の `targets` に `vlan_id=100` と自ノードの `interface_name` (R1 は `eth0`、R3 は `eth1`) を指定して回線を削除します。
3. `SidFunctionDelete` の `trigger_prefixes` に自ノードの SID (R1 は `fc00:1::2/128`、R3 は `fc00:3::3/128`) を指定して SID を削除します。
4. `vrf_name=evi-100` で `VrfBridgeDetach` を呼ぶと、残っている参照を確認したうえで bridge を削除し、FDBWatcher への登録を外します。VRF も消すときは、続けて `VrfDelete` の `names` に `evi-100` を渡します。

`VrfBridgeDetach` は bridge facet を外して bridge を削除するだけで、VRF オブジェクト自体は残ります。VRF ごと消すときは最後に `VrfDelete` を呼びます。SID の `bridge_name` と `vrf_name` は Linux の interface 名で解決するため、失敗するのは interface が無いときだけです (`uT` / `End.T(REP)` では VRF でない link も拒否します)。headend の `vrf_name` は登録済みの VRF ID でなければなりません。

| 順序を誤った呼び出し | 返されるエラー |
|---|---|
| `interface` の無い `bridge_name` を指定して `SidFunctionCreate` (`End.DT2` / `End.DT2M`) | entry ごとのエラー: `bridge "<name>": ...` (interface 未存在) |
| `interface` の無い `vrf_name` を指定して `SidFunctionCreate` (`End.DT4` / `DT6` / `DT46` / `End.T` / `uT` / `End.T(REP)`) | entry ごとのエラー: `vrf "<name>": ...` (interface 未存在)。`uT` / `End.T(REP)` は VRF でない link も `"<name>" is a <type> device, not a vrf` で拒否 |
| 登録済みでない `vrf_name` を指定して `Headendv4Create` / `Headendv6Create` | entry ごとのエラー: `unknown VRF "<name>"` |
| `PluginRegister` より前に `plugin_aux_json` 付きで `SidFunctionCreate` | entry ごとのエラー: `plugin at slot <N> does not declare <program>_aux BTF; register a plugin that uses VINBERO_PLUGIN_AUX_TYPE` |
| IRB facet が残る、exporter 以外の End.DT2/DT2M が bridge の ifindex を参照している、または実行時に追加した port (`VrfBridgeMemberAdd`) がまだ enslave されている状態で `VrfBridgeDetach` | `FailedPrecondition` (残っている IRB facet、参照中の SID、または実行時追加 port を通知) |
| AC、binding、bridge、IRB、headend entry、SID、plugin の decap-VRF grant が残っている、または headend の値の無い RPC / plugin の所有者記録が残ったまま `VrfDelete` | entry ごとのエラー (残っている参照を通知し、AC・binding・facet・headend entry では外し方も併記) |

### 一括削除 (Flush)

`SidFunctionFlush` は現在の SID を一覧にしてから、対象の entry を 1 件ずつ削除します。組み込みの aux は解放し、独立 aux はそのまま残します。正常に完了すると、削除した SID の数が `deleted_count` に返ります。途中の 1 件で失敗しても残りの削除や指定された運用者 hold の解除は続けるため、RPC がエラーを返した時点でも一部の変更は反映済みになっていることがあります。

範囲を絞った flush にも対応しています。`Headendv4Flush` と `Headendv6Flush` は `vrf_name` (省略時は global VRF) または `all_vrfs` で対象を選び、BGP や plugin の entry は残して RPC 所有および所有者記録の無い entry を削除します。`SidFunctionFlush` も RPC 所有および所有者記録の無い SID を削除し、`release_holds` を付けると operator の hold も解除します。`FdbFlush` は `bd_id` / `keep_static` で、`BdPeerFlush` は `bd_id` で、`VlanTableFlush` は `table_id` で範囲を絞れます。CLI では `--yes` が必須です (`vinbero sid flush --yes`)。

---

## 再起動時のReconcile

`state.json` からは、管理対象の kernel device (Bridge、VRF、IRB facet、実行時に attach した device) に加え、VRF ID、実行時の AC と ingress policy、API で作った L2 headend 回線 (`HeadendL2Create`)、Ethernet Segment (`EsCreate`)、実行時の locator、実行時の `vrf-bgp` binding を復元します。`--bgp-enabled` で起動したときは、さらに自動広報の service SID、ローカル SR Policy、MUP 経路、明示的な BGP 広報、実行時の BGP peer・keychain・policy も復元します。消えた管理対象の Bridge と VRF は作り直します。実行時に attach した device は、残っていれば reattach し、消えていれば記録を削除します。保存した L2 回線は、保存時と同じ ifindex、名前、MAC を持つ interface にだけ戻します。どれかが変わっていれば、その記録と entry を削除し、`pin_maps` が有効でも回線を作り直す必要があります。`settings.pin_maps.enabled` を有効にすると、pin された制御 BPF map も `settings.pin_maps.path` (既定 `/sys/fs/bpf/vinbero`) から再利用し、map だけに書かれる entry (SID、L3 headend、静的 FDB、operator の BD peer、VLAN table、SID hold) も引き継がれます。

1. pin 済みの制御用 map があればそれを開き、なければ新しく作成して、aux の index と SID hold を復元します。
2. `state.json` を読み込み、Ethernet Segment を `esi_map` に復元してから、それを参照する `runtime_l2_circuits` の回線を `headend_l2_map` に復元します。
3. 管理対象の device を Linux の状態と照合し、更新された ifindex を保存します (状態が空なら保存は行いません)。必須リソースの復元や状態の保存に失敗した場合は起動を中止します。
4. `vrf_objects` から AC、続いて binding、`runtime_locators` から locator の順に復元し、BGP が有効ならその状態も復元します。

詳細は [persistence.md](persistence.md) を参照してください。pin が無効のとき、`state.json` に記録を持たない BPF map 直接書き込みの entry (`sid create`、`hv4` / `hv6 create`、`peer create`、`vt create`、`fdb create`、SID hold) は空で起動するため、外部コントローラから再投入します。`settings.sid_hold_time_sec` の既定値は `0` で、hold は無効です。正の値なら、削除した `/48` 以上の SID をその時間だけ保持します。hold が再起動を越えるのは `pin_maps` があるときだけで、再起動時は pin 済みの hold の期間を最初から数え直します。pin しない hold は再起動で消え、外部のコントローラから再投入することもできません。
