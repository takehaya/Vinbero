# 対応機能と RFC マトリクス

このページでは、`main` における SRv6 データプレーン behavior、圧縮 SID、BGP control plane の address family と運用機能、拡張性、および対象外の仕様について、RFC や Internet-Draft との対応、設計ドキュメント、実行可能な実例を一覧でまとめます。

## 実装状況の表記

| 状況 | 意味 |
|---|---|
| `Supported` | 実装済みであり、単体テスト、network namespace 実例、または containerlab 相互接続シナリオで検証しています。 |
| `Partial` | 一部の範囲を実装済み、または備考と関連設計ドキュメントに示す制約のもとで対応しています。 |
| `Not planned` | Vinbero の eBPF SRv6 アーキテクチャでは対象外です。独自のパケット処理や制御ロジックは XDP plugin と control-plane plugin で追加できます。 |

## SRv6 headend behavior

| behavior | 状況 | 仕様 | 実装範囲 | 設計ドキュメント | 実例 |
|---|---|---|---|---|---|
| `H.Encaps` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 5.1 | IPv4 / IPv6 パケットを外側 IPv6 ヘッダーと SRH（最大 10 segment）でカプセル化します。重み付き ECMP path group（最大 8 経路）と RFC 6437 の外側 flow label エントロピーに対応します。 | [forwarding_model.md](forwarding_model.md)、[ecmp.md](ecmp.md) | [headend-v4](../../../examples/headend-v4/README.ja.md)、[headend-v6](../../../examples/headend-v6/README.ja.md)、[headend-ecmp](../../../examples/headend-ecmp/README.ja.md) |
| `H.Encaps.Red` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 5.2 | IPv4 / IPv6 向けの短縮 SRH カプセル化です。単一 segment または単一 C-SID container の場合は SRH を省略します。 | [forwarding_model.md](forwarding_model.md)、[usid.md](usid.md) | [usid-l3vpn-2site](../../../examples/interop-clab/scenarios/usid-l3vpn-2site/README.ja.md)、[usid-te-3node](../../../examples/interop-clab/scenarios/usid-te-3node/README.ja.md) |
| `H.Insert` | `Supported` | [draft-filsfils-spring-srv6-net-pgm-insertion](https://datatracker.ietf.org/doc/draft-filsfils-spring-srv6-net-pgm-insertion/) | 既存の IPv6 パケットへ直接 SRH（最大 9 segment）を挿入します。 | [forwarding_model.md](forwarding_model.md)、[api_sequence.md](api_sequence.md) | - |
| `H.Insert.Red` | `Supported` | [draft-filsfils-spring-srv6-net-pgm-insertion](https://datatracker.ietf.org/doc/draft-filsfils-spring-srv6-net-pgm-insertion/) | 既存の IPv6 パケットへ短縮 SRH を挿入します。 | [forwarding_model.md](forwarding_model.md)、[api_sequence.md](api_sequence.md) | - |
| `H.Encaps.L2` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 5.3 | 入力ポート、VLAN、Bridge Domain ごとに L2 Ethernet フレームを外側 IPv6 と SRH（最大 9 segment）でカプセル化します。 | [fdb_vrf.md](fdb_vrf.md)、[bridge_domain.md](bridge_domain.md) | [headend-l2](../../../examples/headend-l2/README.ja.md)、[end-dt2](../../../examples/end-dt2/README.ja.md) |
| `H.Encaps.L2.Red` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 5.4 | L2 フレーム向けの短縮 SRH カプセル化です。EVPN で NEXT-C-SID の service SID を使う際に利用します。 | [fdb_vrf.md](fdb_vrf.md)、[usid.md](usid.md) | [evpn-irb-usid-ha](../../../examples/interop-clab/scenarios/evpn-irb-usid-ha/README.ja.md) |
| `H.M.GTP4.D`（prefix モード） | `Supported` | [RFC 9433](https://www.rfc-editor.org/rfc/rfc9433.html) Sec. 6.7 | 非フラグメントの GTP-U/IPv4 パケット（UDP ポート 2152）を宛先 prefix 一致で SRv6 へ変換し、`Args.Mob.Session` の埋め込みと TEID の外側 flow label 反映を行います。外側送信元には gNB の IPv4 埋め込みではなく headend の `src_addr` を使います。 | [srv6_bgp.md](srv6_bgp.md)、[api_sequence.md](api_sequence.md) | [gtp4-encap](../../../examples/gtp4-encap/README.ja.md) |
| `H.M.GTP4.D_TEID`（F-TEID モード） | `Supported` | [RFC 9433](https://www.rfc-editor.org/rfc/rfc9433.html) Sec. 6.7、[draft-mpmz-bess-mup-safi](https://datatracker.ietf.org/doc/draft-mpmz-bess-mup-safi/) | BGP MUP T2ST で駆動する 2 段階の GTP-U/IPv4 上り変換です。VRF ごとの endpoint gate を経て `mup_uplink_v4_map` を `{VRF, endpoint, TEID prefix}` で最長一致検索します。 | [srv6_bgp.md](srv6_bgp.md) | [mup-2site](../../../examples/interop-clab/scenarios/mup-2site/README.ja.md)、[mup-2site-multivrf](../../../examples/interop-clab/scenarios/mup-2site-multivrf/README.ja.md) |
| `H.M.GTP6.D`（prefix モード） | `Supported` | [RFC 9433](https://www.rfc-editor.org/rfc/rfc9433.html) | 非フラグメントの GTP-U/IPv6 パケットを宛先 prefix 一致で SRv6 へ変換します。 | [srv6_bgp.md](srv6_bgp.md)、[api_sequence.md](api_sequence.md) | [gtp6-encap](../../../examples/gtp6-encap/README.ja.md) |
| `H.M.GTP6.D_TEID`（F-TEID モード） | `Supported` | [RFC 9433](https://www.rfc-editor.org/rfc/rfc9433.html)、[draft-mpmz-bess-mup-safi](https://datatracker.ietf.org/doc/draft-mpmz-bess-mup-safi/) | BGP MUP T2ST で駆動する 2 段階の GTP-U/IPv6 上り変換です。VRF ごとの endpoint gate と `mup_uplink_v6_map` を使います。 | [srv6_bgp.md](srv6_bgp.md) | - |

## SRv6 endpoint behavior と flavor

### classic endpoint behavior

| behavior | 状況 | 仕様 | 実装範囲 | 設計ドキュメント | 実例 |
|---|---|---|---|---|---|
| `End` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.1 | Segments Left を減算し DA を更新したうえで、カーネル FIB または自ノード内の再 dispatch で転送します。 | [forwarding_model.md](forwarding_model.md)、[packet_walk.md](packet_walk.md) | [end](../../../examples/end/README.ja.md) |
| `End.X` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.2 | 指定した IPv6 adjacency への L3 cross-connect を行います。隣接未解決および link-local next hop は TC（`bpf_redirect_neigh`）へ引き継ぎます。 | [forwarding_model.md](forwarding_model.md) | [end-x](../../../examples/end-x/README.ja.md) |
| `End.T` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.3 | 指定した VRF の経路表で IPv6 FIB を検索する endpoint です。 | [forwarding_model.md](forwarding_model.md)、[vrf.md](vrf.md) | [end-t](../../../examples/end-t/README.ja.md) |
| `End.DX6` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.4 | 外側 IPv6 と SRH をデカプセル化し、内側 IPv6 を任意の IPv6 adjacency（省略時は入力インターフェースでの FIB 検索）へ転送します。 | [forwarding_model.md](forwarding_model.md) | [end-dx6](../../../examples/end-dx6/README.ja.md) |
| `End.DX4` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.5 | 外側 IPv6 と SRH をデカプセル化し、内側 IPv4 を任意の IPv4 adjacency（省略時は入力インターフェースでの FIB 検索）へ転送します。 | [forwarding_model.md](forwarding_model.md) | [end-dx4](../../../examples/end-dx4/README.ja.md) |
| `End.DT6` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.6 | デカプセル化し、指定した VRF の経路表で内側 IPv6 パケットを検索します。 | [fdb_vrf.md](fdb_vrf.md)、[vrf.md](vrf.md) | [end-dt6](../../../examples/end-dt6/README.ja.md) |
| `End.DT4` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.7 | デカプセル化し、指定した VRF の経路表で内側 IPv4 パケットを検索します。 | [fdb_vrf.md](fdb_vrf.md)、[vrf.md](vrf.md) | [end-dt4](../../../examples/end-dt4/README.ja.md)、[l3vpn-2site](../../../examples/interop-clab/scenarios/l3vpn-2site/README.ja.md) |
| `End.DT46` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.8 | デカプセル化し、指定した VRF の経路表で内側 IPv4 または IPv6 パケットを検索します。EVPN RT5 と対称 IRB（`evpn_rt5.use_dt46`）にも対応します。 | [fdb_vrf.md](fdb_vrf.md)、[srv6_bgp.md](srv6_bgp.md) | - |
| `End.DX2` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.9 | デカプセル化し、内側 Ethernet フレームを指定した出力インターフェース（`oif`）へ直接 cross-connect します。 | [fdb_vrf.md](fdb_vrf.md)、[api_sequence.md](api_sequence.md) | - |
| `End.DX2V` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.10 | デカプセル化し、table ごとの VLAN cross-connect 検索（`dx2v_map`）で内側 Ethernet フレームを転送します。 | [fdb_vrf.md](fdb_vrf.md)、[api_sequence.md](api_sequence.md) | [end-dx2v](../../../examples/end-dx2v/README.ja.md) |
| `End.DT2U`（`END_DT2`） | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.11 | Ethernet フレームをデカプセル化し、Bridge Domain ごとの FDB 検索とリモート MAC 学習を行って、学習済みポートまたは bridge へユニキャスト転送します。 | [fdb_vrf.md](fdb_vrf.md)、[bridge_domain.md](bridge_domain.md) | [end-dt2](../../../examples/end-dt2/README.ja.md)、[end-dt2-p2mp](../../../examples/end-dt2-p2mp/README.ja.md) |
| `End.DT2M` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.12 | BUM Ethernet フレームをデカプセル化し、TC または XDP の BUM モードで Local Bias split-horizon と DF フィルタを適用して Bridge Domain へフラッディングします。 | [fdb_vrf.md](fdb_vrf.md)、[bum_mode.md](bum_mode.md) | [end-dt2m-multihomed](../../../examples/end-dt2m-multihomed/README.ja.md)、[evpn-bum-scale](../../../examples/evpn-bum-scale/README.ja.md) |
| `End.B6.Insert` / `End.B6.Insert.Red`（`END_B6`） | `Supported` | [draft-filsfils-spring-srv6-net-pgm-insertion](https://datatracker.ietf.org/doc/draft-filsfils-spring-srv6-net-pgm-insertion/) | SRH 挿入または短縮 SRH 挿入（1〜9 segment）を伴う SRv6 policy に紐付けた endpoint です。 | [forwarding_model.md](forwarding_model.md)、[api_sequence.md](api_sequence.md) | - |
| `End.B6.Encaps` / `End.B6.Encaps.Red` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.13、4.14 | `H_ENCAPS` または `H_ENCAPS_RED`（1〜10 segment）を伴う SRv6 policy に紐付けた endpoint です。 | [forwarding_model.md](forwarding_model.md)、[usid.md](usid.md) | - |

### endpoint flavor

| flavor | 状況 | 仕様 | 実装範囲 | 設計ドキュメント | 実例 |
|---|---|---|---|---|---|
| `PSP` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.16.1 | classic endpoint および REPLACE-C-SID（RFC 9800 Sec. 4.2.8）における Penultimate Segment Pop です。 | [forwarding_model.md](forwarding_model.md)、[usid.md](usid.md) | - |
| `USP` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.16.2 | `SL == 0` で SRH を取り除き、上位プロトコルパケットを Linux カーネルスタックへ渡す Ultimate Segment Pop です。 | [forwarding_model.md](forwarding_model.md)、[usid.md](usid.md) | - |
| `USD` | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.16.3 | `SL == 0` および SRH なしの単一 container NEXT-C-SID / REPLACE-C-SID 終端で外側をデカプセル化する Ultimate Segment Decapsulation です。`End.X`、`uA`、`End.X(REP)` ではデカプセル化後の内側パケットを指定 adjacency へ転送します。 | [forwarding_model.md](forwarding_model.md)、[usid.md](usid.md) | [end-un-usd](../../../examples/end-un-usd/README.ja.md) |

各 SID に指定できる flavor は単一値（`SRV6_LOCAL_FLAVOR_PSP`、`USP`、`USD` のいずれか）のみです。`PSP+USP` や `PSP+USD` のような複数 flavor の併用には対応していません。

## 圧縮 SID（RFC 9800）

| 機能 | 状況 | 仕様 | 実装範囲 | 設計ドキュメント | 実例 |
|---|---|---|---|---|---|
| NEXT-C-SID `uN`（`END_UN`） | `Supported` | [RFC 9800](https://www.rfc-editor.org/rfc/rfc9800.html) Sec. 4.1.1 | 16 bit（`F3216`、`F4816`）および 32 bit（`F3232`）の node C-SID を shift します。自ノード内の連続 uSID 消費、`NO_NEIGH` のカーネル引き継ぎ、traceroute の Time Exceeded 応答、単一 flavor の `PSP`/`USP`/`USD` に対応します。 | [usid.md](usid.md)、[lab_usid.md](lab_usid.md) | [end-un](../../../examples/end-un/README.ja.md)、[end-un-usd](../../../examples/end-un-usd/README.ja.md) |
| NEXT-C-SID `uA`（`END_UA`） | `Supported` | [RFC 9800](https://www.rfc-editor.org/rfc/rfc9800.html) Sec. 4.1.2 | node と function の幅（`LNL + FL`、`F3216` は `/64`、`F4816` は `/80`、`F3232` は `/96`）を shift し、指定 IPv6 adjacency へ転送します。隣接未解決と link-local next hop は TC へ引き継ぎます。 | [usid.md](usid.md) | [end-ua](../../../examples/end-ua/README.ja.md) |
| NEXT-C-SID `uT`（`END_UT`） | `Supported` | [RFC 9800](https://www.rfc-editor.org/rfc/rfc9800.html) Sec. 4.1.3 | node C-SID を shift し、SID に紐付けた VRF table（`vrf_name`）で shift 後の DA を検索します。 | [usid.md](usid.md) | [end-ut](../../../examples/end-ut/README.ja.md) |
| NEXT-C-SID `uB6`（`END_B6_ENCAPS_NEXT`） | `Supported` | [RFC 9800](https://www.rfc-editor.org/rfc/rfc9800.html) Sec. 4.1.4、4.1.5 | 圧縮 container を node + function 幅だけ進め、紐付けた SRv6 policy（`H_ENCAPS` または `H_ENCAPS_RED`）でカプセル化します。 | [usid.md](usid.md) | - |
| NEXT-C-SID 終端 `/128`（`uDT*` / `uDX*`） | `Supported` | [RFC 9800](https://www.rfc-editor.org/rfc/rfc9800.html) Sec. 4.1 | 既存の `End.DT4`、`End.DT6`、`End.DT46`、`End.DX4`、`End.DX6`、`End.DT2U`、`End.DT2M` をゼロ埋め `/128` へ登録することで、`/48` や `/64` の container trigger に LPM で勝つ終端 uSID として動作します。 | [usid.md](usid.md) | [end-udt4](../../../examples/end-udt4/README.ja.md) |
| NEXT-C-SID 形式、packing、BGP 統合 | `Partial` | [RFC 9800](https://www.rfc-editor.org/rfc/rfc9800.html) Sec. 4.1、5、6.2、[RFC 9252](https://www.rfc-editor.org/rfc/rfc9252.html) | `F3216`、`F4816`、`F3232` の locator、既定 LIB 自動割り当て帯（`0xE000`-`0xFDFF` / `0xE0000000`-`0xFDFFFFFF`）、SR Policy の C-SID packing と service SID 折り畳み、L3VPN および EVPN（RT2、RT3、RT5、IRB）の uSID service SID に対応します。上記 3 形式以外は未対応、flavor は単一値のみ、SRH の前に IPv6 拡張ヘッダーがある場合は対象外のため `Partial` です。 | [usid.md](usid.md)、[srv6_bgp.md](srv6_bgp.md) | [usid-l3vpn-2site](../../../examples/interop-clab/scenarios/usid-l3vpn-2site/README.ja.md)、[usid-te-3node](../../../examples/interop-clab/scenarios/usid-te-3node/README.ja.md)、[evpn-irb-usid-ha](../../../examples/interop-clab/scenarios/evpn-irb-usid-ha/README.ja.md) |
| REPLACE-C-SID（`End`、`End.X`、`End.T`、`End.B6.Encaps(.Red)`） | `Partial` | [RFC 9800](https://www.rfc-editor.org/rfc/rfc9800.html) Sec. 4.2、6.2、[RFC 9252](https://www.rfc-editor.org/rfc/rfc9252.html) | `END_REPLACE`、`END_X_REPLACE`、`END_T_REPLACE`、`END_B6_ENCAPS_REPLACE` を実装し、32 bit / 16 bit C-SID、byte 境界の任意長 locator block（`LBL + LNFL <= 120`）、単一 flavor（`PSP`/`USP`/`USD`）、`replace_csid` locator、SR Policy packing と service SID 折り畳み、VPNv4 / VPNv6 / EVPN / MUP DSD の `LBL+LNL+FL` service prefix 自動広告に対応します。単一 flavor 限定、`End.BM` 対象外、一部 `1+mK` 列で Vinbero 独自の `::` 終端を使うため `Partial` です。 | [usid.md](usid.md)、[srv6_bgp.md](srv6_bgp.md) | [end-replace](../../../examples/end-replace/README.ja.md)、[end-t-replace](../../../examples/end-t-replace/README.ja.md) |
| `End.LBS` / `End.XLBS` | `Supported` | [RFC 9800](https://www.rfc-editor.org/rfc/rfc9800.html) Sec. 7 | NEXT-C-SID（`END_LBS`、`END_XLBS`、Sec. 7.1.1 / 7.2.1）と REPLACE-C-SID（`END_LBS_REPLACE`、`END_XLBS_REPLACE`、Sec. 7.1.2 / 7.2.2）の両 flavor で byte 境界の target block への Locator-Block Swap を実装しています。 | [usid.md](usid.md) | [end-lbs](../../../examples/end-lbs/README.ja.md) |

## モバイルユーザープレーン（RFC 9433）と service programming

### モバイルユーザープレーン（RFC 9433）

GTP-U の入口 headend behavior（`H.M.GTP4.D`、`H.M.GTP4.D_TEID`、`H.M.GTP6.D`、`H.M.GTP6.D_TEID`）は上の SRv6 headend behavior の節に記載しています。

| behavior | 状況 | 仕様 | 実装範囲 | 設計ドキュメント | 実例 |
|---|---|---|---|---|---|
| `Args.Mob.Session` | `Supported` | [RFC 9433](https://www.rfc-editor.org/rfc/rfc9433.html) Sec. 6.1 | SRv6 SID の引数部で GTP-U セッション情報（TEID、QFI、RQI）を符号化および復号します。位置は SID Structure から導出するか `args_offset` で指定します。 | [srv6_bgp.md](srv6_bgp.md)、[api_sequence.md](api_sequence.md) | [gtp4-encap](../../../examples/gtp4-encap/README.ja.md)、[gtp6-encap](../../../examples/gtp6-encap/README.ja.md) |
| `End.M.GTP6.D` | `Supported` | [RFC 9433](https://www.rfc-editor.org/rfc/rfc9433.html) Sec. 6.3 | SRH あり（`SL >= 1`、SRH 最大 160 byte）と SRH なし（SID に紐付けた SR Policy の `segments` と `src_addr`）の双方で GTP-U/IPv6 を SRv6 へ変換します。 | [srv6_bgp.md](srv6_bgp.md)、[api_sequence.md](api_sequence.md) | [gtp6-encap](../../../examples/gtp6-encap/README.ja.md) |
| `End.M.GTP6.D.Di` | `Partial` | [RFC 9433](https://www.rfc-editor.org/rfc/rfc9433.html) Sec. 6.4 | Drop-In モードです。SRH（`SL >= 1`）を検証したのち、SL、DA、`nexthdr` を変更せず `XDP_PASS` で Linux カーネルへ渡します。SID はこの node のアドレスにするか、`seg6local` の経路を持たせる必要があります。そうでなければ、カーネルはパケットを転送するだけです。 | [api_sequence.md](api_sequence.md) | [gtp6-drop-in](../../../examples/gtp6-drop-in/README.ja.md) |
| `End.M.GTP6.E` | `Supported` | [RFC 9433](https://www.rfc-editor.org/rfc/rfc9433.html) Sec. 6.5 | SRv6 を GTP-U/IPv6 へ変換します。penultimate モード（`SL == 1`、`SRH[0]` から gNB を取得）と単一 SID / reduced モード（`SL == 0` または SRH なし、`dst_addr` を使用）に対応し、UDP チェックサムは 0（RFC 6935 / RFC 6936）を送出します。 | [srv6_bgp.md](srv6_bgp.md) | [gtp6-encap](../../../examples/gtp6-encap/README.ja.md) |
| `End.M.GTP4.E` | `Supported` | [RFC 9433](https://www.rfc-editor.org/rfc/rfc9433.html) Sec. 6.6 | SRv6（`SL == 0` または SRH なし reduced encap）を GTP-U/IPv4 へ変換します。DA から gNB IPv4 と `Args.Mob.Session` を読み取り、IPv4 送信元は外側 IPv6 からの抽出（`gtp_v4_src_position`）または静的 `gtp_v4_src_addr` を使います。 | [srv6_bgp.md](srv6_bgp.md) | [gtp4-encap](../../../examples/gtp4-encap/README.ja.md)、[mup-2site](../../../examples/interop-clab/scenarios/mup-2site/README.ja.md) |

### service programming

| behavior | 状況 | 仕様 | 実装範囲 | 設計ドキュメント | 実例 |
|---|---|---|---|---|---|
| `End.AN` | `Supported` | [draft-ietf-spring-srv6-service-programming](https://datatracker.ietf.org/doc/draft-ietf-spring-srv6-service-programming/) | 専用 slot 25 で動作する SR-aware なネイティブサービス endpoint です。`service_name` のカタログ属性と slot ごとの統計に対応します。 | [service_programming.md](service_programming.md) | [end-an](../../../examples/end-an/README.ja.md) |
| `End.AS` | `Supported` | [draft-ietf-spring-srv6-service-programming](https://datatracker.ietf.org/doc/draft-ietf-spring-srv6-service-programming/) | SR-unaware サービス向けの静的 proxy です（`IPv4`、`IPv6`、`Ethernet` の inner type、静的 MAC または FIB 配送、静的復路 CACHE と L3 外側 flow label 再導出）。 | [service_programming.md](service_programming.md) | [end-as](../../../examples/end-as/README.ja.md) |
| `End.AD` | `Supported` | [draft-ietf-spring-srv6-service-programming](https://datatracker.ietf.org/doc/draft-ietf-spring-srv6-service-programming/) | SR-unaware サービス向けの動的 proxy です（`IPv4`、`IPv6`、`Ethernet` の inner type、seqlock 付き `ad_cache_map` と update-skip、L3 外側 flow label 再導出）。 | [service_programming.md](service_programming.md) | [end-ad](../../../examples/end-ad/README.ja.md) |
| `End.AM` | `Supported` | [draft-ietf-spring-srv6-service-programming](https://datatracker.ietf.org/doc/draft-ietf-spring-srv6-service-programming/) | SR-unaware な L3 サービス向けの masquerading proxy です。往路で DA を `Segment List[0]` に偽装して静的 MAC で配送し、復路で `Segment List[SL]` を復元します。 | [service_programming.md](service_programming.md) | [end-am](../../../examples/end-am/README.ja.md) |

## BGP control plane と運用機能

### address family と SRv6 サービス

| 機能 | 状況 | 仕様 | 実装範囲 | 設計ドキュメント | 実例 |
|---|---|---|---|---|---|
| VPNv4 / VPNv6（SRv6 L3VPN） | `Supported` | [RFC 4364](https://www.rfc-editor.org/rfc/rfc4364.html)、[RFC 4659](https://www.rfc-editor.org/rfc/rfc4659.html)、[RFC 8950](https://www.rfc-editor.org/rfc/rfc8950.html)、[RFC 9252](https://www.rfc-editor.org/rfc/rfc9252.html) | 経路受信、SID transposition 復元、VRF import RT による取り込み、`H.Encaps` / `H.Encaps.Red` headend と ECMP path group（最大 8 経路）、ADD-PATH 受信（RFC 7911）を実装しています。明示広告・撤回（`BgpRouteService`）と VRF 自動広告（`connected`、`static`）に対応し、classic、uSID、REPLACE-C-SID、plugin の各 SID を扱えます。 | [srv6_bgp.md](srv6_bgp.md)、[route_walk.md](route_walk.md)、[ecmp.md](ecmp.md) | [l3vpn-2site](../../../examples/interop-clab/scenarios/l3vpn-2site/README.ja.md)、[l3vpn-2site-auto](../../../examples/interop-clab/scenarios/l3vpn-2site-auto/README.ja.md)、[ecmp-2site](../../../examples/interop-clab/scenarios/ecmp-2site/README.ja.md) |
| IPv6 unicast（underlay） | `Supported` | [RFC 4760](https://www.rfc-editor.org/rfc/rfc4760.html) | 受信した IPv6 unicast 経路を再帰的 next hop 解決付きで Linux main table（protocol `bgp`、metric 986）へ反映します。明示広告・撤回と `underlay_redistribute`（`connected`、`static`）の自動広告に対応します。 | [srv6_bgp.md](srv6_bgp.md)、[configuration.md](configuration.md) | [l3vpn-2site](../../../examples/interop-clab/scenarios/l3vpn-2site/README.ja.md) |
| IPv4 unicast | `Partial` | [RFC 4271](https://www.rfc-editor.org/rfc/rfc4271.html)、[RFC 8950](https://www.rfc-editor.org/rfc/rfc8950.html) | BGP session でのネゴシエーション（Extended Next Hop Encoding による IPv6 next hop を含む）、再帰的 next hop 解決付きのカーネル FIB 反映（protocol `bgp`、metric 986）、Graceful Restart / LLGR に対応します。経路生成（`BgpAdvertiseUnicast`、`underlay_redistribute`）および control-plane plugin での購読は IPv6 unicast のみです。 | [srv6_bgp.md](srv6_bgp.md)、[configuration.md](configuration.md)、[cplane-plugin.md](cplane-plugin.md) | - |
| EVPN（RT1〜RT5、IRB、DF 選出、uSID） | `Supported` | [RFC 7432](https://www.rfc-editor.org/rfc/rfc7432.html)、[RFC 8584](https://www.rfc-editor.org/rfc/rfc8584.html)、[RFC 9136](https://www.rfc-editor.org/rfc/rfc9136.html)、[RFC 9252](https://www.rfc-editor.org/rfc/rfc9252.html) | RT1 Ethernet A-D（aliasing と per-ES mass withdraw）、RT2 MAC/IP（FDB、MAC Mobility、重複検出）、RT3 IMET（TC / XDP の BUM 複製）、RT4 Ethernet Segment（Local Bias split-horizon、従来の最小 next hop DF 選出、および `--df-election rfc7432` による RFC 7432 Sec. 8.5 / RFC 8584 の BD ごとの modulo DF 選出）、RT5 IP Prefix、対称・非対称 IRB、classic / NEXT-C-SID（uSID）/ REPLACE-C-SID の service SID に対応します。自動広告は RT2、RT3、RT4、RT5 を対象とし、RT1 は運用者による明示広告です。 | [srv6_bgp.md](srv6_bgp.md)、[bridge_domain.md](bridge_domain.md)、[bum_mode.md](bum_mode.md) | [evpn-2site](../../../examples/interop-clab/scenarios/evpn-2site/README.ja.md)、[evpn-rt5-irb-2site](../../../examples/interop-clab/scenarios/evpn-rt5-irb-2site/README.ja.md)、[evpn-multihoming](../../../examples/interop-clab/scenarios/evpn-multihoming/README.ja.md)、[evpn-irb-usid-ha](../../../examples/interop-clab/scenarios/evpn-irb-usid-ha/README.ja.md) |
| SR Policy（SAFI 73） | `Supported` | [RFC 9256](https://www.rfc-editor.org/rfc/rfc9256.html)、[RFC 9830](https://www.rfc-editor.org/rfc/rfc9830.html)、[RFC 9012](https://www.rfc-editor.org/rfc/rfc9012.html)、[RFC 9800](https://www.rfc-editor.org/rfc/rfc9800.html) | color ベースの自動 steering（`{color, endpoint}`）、複数 origin の候補選択（`LOCAL`、`BGP`、`PCEP`、`PLUGIN` および `LLGR_STALE` の優先順位制御）、重み付き複数 segment list の負荷分散、Type B SRv6 SID の C-SID packing と service SID 折り畳み、Route Target / `NO_ADVERTISE` による宛先 headend 制御、ローカル policy の広告に対応します。Segment Type C〜K（RFC 9831）は使用しません。 | [srv6_bgp.md](srv6_bgp.md)、[ecmp.md](ecmp.md)、[usid.md](usid.md) | [sr-policy-2site](../../../examples/interop-clab/scenarios/sr-policy-2site/README.ja.md)、[sr-policy-bgp-2site](../../../examples/interop-clab/scenarios/sr-policy-bgp-2site/README.ja.md)、[usid-te-3node](../../../examples/interop-clab/scenarios/usid-te-3node/README.ja.md) |
| BGP MUP（SAFI 85） | `Supported` | [RFC 9433](https://www.rfc-editor.org/rfc/rfc9433.html)、[draft-mpmz-bess-mup-safi](https://datatracker.ietf.org/doc/draft-mpmz-bess-mup-safi/) | IPv4 / IPv6 MUP 経路（ISD、DSD、T1ST、T2ST）の交換と `MupService` / `BgpRouteService` による広告、RT 範囲内での T1ST → ISD および T2ST → DSD 解決、VRF ごとの下り `H.Encaps`（GTP4 外側送信元埋め込み付き）および上り F-TEID（`H.M.GTP4.D_TEID` / `H.M.GTP6.D_TEID`）設定、SID Structure 自動導出に対応します。 | [srv6_bgp.md](srv6_bgp.md)、[api_sequence.md](api_sequence.md) | [mup-2site](../../../examples/interop-clab/scenarios/mup-2site/README.ja.md)、[mup-2site-multivrf](../../../examples/interop-clab/scenarios/mup-2site-multivrf/README.ja.md) |
| BGP-LS（AFI 16388 / SAFI 71） | `Supported` | [RFC 9552](https://www.rfc-editor.org/rfc/rfc9552.html) | peer と peer group で `ls` をネゴシエーションし、受信したトポロジ経路を購読中の control-plane plugin（SR-PCE の最短経路計算など）へ配信します。組み込み applier 内にネイティブ IGP トポロジ DB は持ちません。 | [configuration.md](configuration.md)、[cplane-plugin.md](cplane-plugin.md)、[srv6_bgp.md](srv6_bgp.md) | [cplane-srpce](../../../sdk/examples/cplane-srpce/README.ja.md) |
| 独自の opaque MP-BGP family | `Supported` | [RFC 4760](https://www.rfc-editor.org/rfc/rfc4760.html) | plugin 定義の AFI/SAFI family（`bgp.global.opaque_families`）を固定長または長さ前置 NLRI と任意の RD offset で登録でき、peer ネゴシエーション、route policy、Graceful Restart、control-plane plugin での受信・広告に対応します。 | [configuration.md](configuration.md)、[cplane-plugin.md](cplane-plugin.md) | [custom-bgp-opaque](../../../examples/custom-bgp-opaque/README.ja.md) |

### BGP session、policy、高可用性

| 機能 | 状況 | 仕様 | 実装範囲 | 設計ドキュメント | 実例 |
|---|---|---|---|---|---|
| Graceful Restart と LLGR | `Supported` | [RFC 4724](https://www.rfc-editor.org/rfc/rfc4724.html)、[RFC 9494](https://www.rfc-editor.org/rfc/rfc9494.html) | 組み込み転送 family と opaque family（`ls` は明示指定）における再起動側と helper 側の双方、pin した BPF map と XDP/TC link の保持（`settings.pin_maps.enabled: true`）、End-of-RIB による掃除、`LLGR_STALE` 優先順位、および `NO_LLGR` 処理に対応します。 | [srv6_bgp.md](srv6_bgp.md)、[persistence.md](persistence.md)、[configuration.md](configuration.md) | [graceful-restart](../../../examples/graceful-restart/README.ja.md)、[l3vpn-2site-gr](../../../examples/interop-clab/scenarios/l3vpn-2site-gr/README.ja.md)、[evpn-irb-usid-ha](../../../examples/interop-clab/scenarios/evpn-irb-usid-ha/README.ja.md) |
| BFD | `Supported` | [RFC 5880](https://www.rfc-editor.org/rfc/rfc5880.html)、[RFC 5883](https://www.rfc-editor.org/rfc/rfc5883.html) | BGP peer または peer group ごとのシングルホップおよびマルチホップ BFD 監視（`min_tx_ms`、`min_rx_ms`、`multiplier`、`multihop`）に対応し、状態を `vinbero` と `/metrics` で公開します。 | [configuration.md](configuration.md) | - |
| TCP-MD5 と TCP-AO | `Supported` | [RFC 2385](https://www.rfc-editor.org/rfc/rfc2385.html)、[RFC 5925](https://www.rfc-editor.org/rfc/rfc5925.html) | 外部参照鍵（`file:` または `env:`）による peer / peer group 認証、TCP-AO keychain（`hmac-sha-1-96`、`aes-128-cmac-96`、`hmac-sha-256-96`、`hmac-sha-256-128`）、無停止鍵ローテーション（カーネルの `CONFIG_TCP_AO` が必要）に対応します。 | [configuration.md](configuration.md) | - |
| Dynamic peer と Unnumbered peer | `Supported` | [RFC 8950](https://www.rfc-editor.org/rfc/rfc8950.html) | prefix 範囲で着信を受け入れる passive dynamic neighbor（`bgp.dynamic_neighbors`、import policy 保護付き）、および IPv6 link-local の unnumbered peer（`neighbor_interface`、pending リトライと `bgp.peer_groups` 継承付き）に対応します。 | [configuration.md](configuration.md) | - |
| 宣言的 route policy | `Supported` | [RFC 4271](https://www.rfc-editor.org/rfc/rfc4271.html)、[RFC 8092](https://www.rfc-editor.org/rfc/rfc8092.html) | 名前付き defined set（`prefix`、`neighbor`、`as_path`、`community`、`ext_community`、`large_community`）、条件と action（`accept`/`reject`、`local_pref`、`med`、`as_prepend`、community 操作、`next_hop`）の順序付き statement、global / peer group / peer ごとの import / export 割り当てを YAML と Connect RPC で設定できます。 | [configuration.md](configuration.md)、[srv6_bgp.md](srv6_bgp.md) | - |
| SRv6 locator 管理と ECMP 死活 prober | `Supported` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html)、[RFC 9800](https://www.rfc-editor.org/rfc/rfc9800.html) | `classic`、`usid`、`replace_csid` の locator pool と削除後 SID 保留（`sid_hold_time_sec`）を管理します。ユーザー空間の ICMPv6 self-prober が `ecmp_live_map` を更新し、ECMP の高速切り替えを行います。 | [usid.md](usid.md)、[ecmp.md](ecmp.md)、[configuration.md](configuration.md) | [headend-ecmp](../../../examples/headend-ecmp/README.ja.md)、[ecmp-2site](../../../examples/interop-clab/scenarios/ecmp-2site/README.ja.md) |

## 拡張性、Kubernetes、可観測性

| 機能 | 状況 | インターフェース / 仕様 | 実装範囲 | 設計ドキュメント | 実例 |
|---|---|---|---|---|---|
| C 言語 XDP plugin | `Supported` | Vinbero Plugin SDK | BTF と読み取り専用 map 分割による ELF 契約検証のうえ、`vinberod` を再起動せずに予約 tail-call slot（`endpoint` 32〜63、`headend_v4` / `headend_v6` / `headend_l2` 16〜31）へ C 言語の XDP プログラムを読み込みます。JSON から BTF への SID ごとの aux 変換と `<vinbero/csid.h>` の NEXT-C-SID helper を備えます。 | [plugin-sdk.md](plugin-sdk.md)、[plugin_walk.md](plugin_walk.md)、[SDK リファレンス](../../../sdk/README.ja.md) | [plugin-counter](../../../sdk/examples/plugin-counter/README.ja.md)、[plugin-custom-behavior](../../../sdk/examples/plugin-custom-behavior/README.ja.md)、[plugin-l4lb](../../../sdk/examples/plugin-l4lb/README.ja.md) |
| WASM と native の control-plane plugin | `Supported` | Vinbero Control-Plane Plugin ABI（`wazero` / native Go） | `vinberod` の再ビルドや再起動なしに WebAssembly モジュールを動的ロードするか、静的リンクした native Go controller を登録できます。capability / scope の grant（`headend`、`advertise`、`local_sid`、`map`、`sr_policy`、`mup`、`evpn`、`publish`）、ホスト観測（`link`、`route`、`peer`、`map`、`plugin`）、独自 behavior codepoint の専有（`0x8000`〜`0xFFFE`）、登録の永続化に対応します。 | [cplane-plugin.md](cplane-plugin.md)、[Context route API](../../../sdk/cplane-route-api.ja.md)、[Go SDK](../../../sdk/go/cplane/README.ja.md) | [cplane-custom-behavior](../../../sdk/examples/cplane-custom-behavior/README.ja.md)、[cplane-srpce](../../../sdk/examples/cplane-srpce/README.ja.md)、[cplane-plugin-2site](../../../examples/interop-clab/scenarios/cplane-plugin-2site/README.ja.md) |
| Multus 向け CNI plugin（`vinbero-cni`、L3 / L2 モード） | `Supported` | CNI Spec 1.0（0.3.1 / 0.4.0 も受理） | IPv4 IPAM 委譲付きで Multus の追加 pod インターフェースを接続します。L3 モード（`mode: l3`）は pod を VRF に接続して `End.DT4` 経由の `/32` VPNv4 経路を自動広告し、L2 モード（`mode: l2`）は pod を EVPN Bridge Domain に接続して `End.DT2U` / `End.DT2M` で延伸します。 | [cni.md](cni.md)、[cni_walk.md](cni_walk.md) | [cni-l3](../../../examples/cni-l3/README.ja.md)、[cni-l2](../../../examples/cni-l2/README.ja.md) |
| Connect RPC、gRPC、`vinbero` CLI | `Supported` | HTTP/1.1 および HTTP/2（h2c）上の Connect / gRPC | データプレーン、VRF、device の実行時 attach、locator、BGP、SR Policy、MUP、plugin、統計の全操作を Protobuf サービスとして提供し、`vinbero` CLI（`--json`、シェル補完）と `GET /health` を備えます。 | [configuration.md](configuration.md)、[api_sequence.md](api_sequence.md)、[device_attach.md](device_attach.md) | [device-attach](../../../examples/device-attach/README.ja.md) |
| Prometheus `/metrics` と統計カウンタ | `Supported` | Prometheus 公開形式（`GET /metrics`） | 全体および slot ごとの XDP パケット・バイト統計（`settings.enable_stats` で有効化）、BPF map のエントリ数と容量、BGP peer / BFD / GR / LLGR / EVPN / 広告のメトリクス、prober の経路状態と RTT、control-plane plugin の稼働状態、Go ランタイム指標を公開します。 | [configuration.md](configuration.md)、[troubleshooting.md](troubleshooting.md) | [graceful-restart](../../../examples/graceful-restart/README.ja.md) |

## 未対応および対象外の仕様

| 仕様 / behavior | 状況 | 参照 | 理由と代替手段 |
|---|---|---|---|
| `End.BM`（classic および C-SID） | `Not planned` | [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) Sec. 4.15、[RFC 9800](https://www.rfc-editor.org/rfc/rfc9800.html) | SR-MPLS policy に紐付く endpoint です。Vinbero は MPLS データプレーンを持たないため対象外です。 |
| `End.Replicate` | `Not planned` | [RFC 9524](https://www.rfc-editor.org/rfc/rfc9524.html) | SRv6 マルチキャスト複製 segment です。L2VPN の BUM 複製は EVPN の `End.DT2M` と Bridge Domain の flood list で処理します。 |
| `End.NSH` | `Not planned` | [RFC 9491](https://www.rfc-editor.org/rfc/rfc9491.html) | SFC 向けの Network Service Header（NSH）統合です。サービスチェイニングは SRv6 Service Programming（`End.AS`、`End.AD`、`End.AM`、`End.AN`）で提供します。 |
| `End.MAP` | `Not planned` | [RFC 9433](https://www.rfc-editor.org/rfc/rfc9433.html) Sec. 6.2 | モバイルユーザープレーンの SID 引数マッピングです。Vinbero のモバイル構成では `End.M.GTP4.E`、`End.M.GTP6.E`、`End.M.GTP6.D`、`H.M.GTP4.D`、`H.M.GTP6.D` を使います。 |
| `End.Limit` | `Not planned` | [RFC 9433](https://www.rfc-editor.org/rfc/rfc9433.html) Sec. 6.8 | モバイルユーザープレーンのレート制限 behavior です。SID ごとの独自帯域制限や計測は XDP endpoint plugin で実装できます。 |
| `Arg.FE2` による ESI フィルタ引数 | `Not planned` | [RFC 9252](https://www.rfc-editor.org/rfc/rfc9252.html) Sec. 6.2.1、[RFC 9800](https://www.rfc-editor.org/rfc/rfc9800.html) Sec. 4.2.7 | Vinbero の EVPN split-horizon は引数に ESI を埋め込む方式ではなく、対向 PE の外側 IPv6 送信元アドレスを鍵とする Local Bias 方式で実装しています。 |
| SR Policy Segment Type C〜K | `Not planned` | [RFC 9831](https://www.rfc-editor.org/rfc/rfc9831.html) | 組み込み applier は Type B の SRv6 SID 列のみを受け付け、他種別を含む list は全体を採用しません。BGP-LS に基づく独自経路計算は control-plane plugin から Type B 列として宣言できます。 |

## RFC および Internet-Draft 一覧

| 仕様 | タイトル | Vinbero での対象範囲 |
|---|---|---|
| [RFC 2385](https://www.rfc-editor.org/rfc/rfc2385.html) | Protection of BGP Sessions via the TCP MD5 Signature Option | BGP peer および peer group の MD5 認証 |
| [RFC 4271](https://www.rfc-editor.org/rfc/rfc4271.html) | A Border Gateway Protocol 4 (BGP-4) | 組み込み GoBGP v4 speaker、peer session、route policy |
| [RFC 4364](https://www.rfc-editor.org/rfc/rfc4364.html) | BGP/MPLS IP Virtual Private Networks (VPNs) | VPNv4 の RD/RT 分離と VRF 取り込み・広告 |
| [RFC 4659](https://www.rfc-editor.org/rfc/rfc4659.html) | BGP-MPLS IP Virtual Private Network (VPN) Extension for IPv6 VPN | VPNv6 の RD/RT 分離と VRF 取り込み・広告 |
| [RFC 4724](https://www.rfc-editor.org/rfc/rfc4724.html) | Graceful Restart Mechanism for BGP | 再起動側と helper 側、End-of-RIB による掃除 |
| [RFC 4760](https://www.rfc-editor.org/rfc/rfc4760.html) | Multiprotocol Extensions for BGP-4 | マルチプロトコル AFI/SAFI、IPv6 unicast、独自の opaque family |
| [RFC 5880](https://www.rfc-editor.org/rfc/rfc5880.html) | Bidirectional Forwarding Detection (BFD) | BGP peer 向けのシングルホップ BFD 監視 |
| [RFC 5883](https://www.rfc-editor.org/rfc/rfc5883.html) | Bidirectional Forwarding Detection (BFD) for Multihop Paths | BGP peer 向けのマルチホップ BFD 監視 |
| [RFC 5925](https://www.rfc-editor.org/rfc/rfc5925.html) | The TCP Authentication Option (TCP-AO) | BGP の TCP-AO keychain と無停止鍵ローテーション |
| [RFC 6437](https://www.rfc-editor.org/rfc/rfc6437.html) | IPv6 Flow Label Specification | headend と `End.AS` / `End.AD` 復路における外側 IPv6 flow label エントロピー |
| [RFC 7432](https://www.rfc-editor.org/rfc/rfc7432.html) | BGP MPLS-Based Ethernet VPN | EVPN RT1〜RT4、MAC Mobility、重複検出、Sec. 8.5 DF 選出 |
| [RFC 7911](https://www.rfc-editor.org/rfc/rfc7911.html) | Advertisement of Multiple Paths in BGP | VPN、EVPN、SR Policy の複数経路に対する ADD-PATH 受信 |
| [RFC 8092](https://www.rfc-editor.org/rfc/rfc8092.html) | BGP Large Communities Attribute | 宣言的 route policy と plugin での Large Community 一致・操作 |
| [RFC 8584](https://www.rfc-editor.org/rfc/rfc8584.html) | Framework for Ethernet VPN Designated Forwarder Election Extensibility | `rfc7432` モードにおけるアルゴリズム 0 の modulo DF 選出 |
| [RFC 8754](https://www.rfc-editor.org/rfc/rfc8754.html) | IPv6 Segment Routing Header (SRH) | XDP での SRH 解析、挿入、カプセル化、更新処理 |
| [RFC 8950](https://www.rfc-editor.org/rfc/rfc8950.html) | Advertising IPv4 NLRI with an IPv6 Next Hop | VPNv4、IPv4 unicast、unnumbered peer の Extended Next Hop Encoding |
| [RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html) | Segment Routing over IPv6 (SRv6) Network Programming | classic headend / endpoint behavior、flavor（`PSP`、`USP`、`USD`）、locator |
| [RFC 9012](https://www.rfc-editor.org/rfc/rfc9012.html) | The BGP Tunnel Encapsulation Attribute | Color extended community と SR Policy のトンネル属性 |
| [RFC 9136](https://www.rfc-editor.org/rfc/rfc9136.html) | IP Prefix Advertisement in Ethernet VPN (EVPN) | EVPN RT5 IP Prefix 経路と対称・非対称 IRB |
| [RFC 9252](https://www.rfc-editor.org/rfc/rfc9252.html) | BGP Overlay Services Based on Segment Routing over IPv6 (SRv6) | L3VPN / EVPN の SRv6 service SID、transposition 復元、Local Bias、steering |
| [RFC 9256](https://www.rfc-editor.org/rfc/rfc9256.html) | Segment Routing Policy Architecture | SR Policy の候補経路選択と color 自動 steering |
| [RFC 9433](https://www.rfc-editor.org/rfc/rfc9433.html) | Segment Routing over IPv6 for the Mobile User Plane | GTP-U / SRv6 behavior（`H.M.GTP*`、`End.M.GTP*`、`Args.Mob.Session`） |
| [RFC 9491](https://www.rfc-editor.org/rfc/rfc9491.html) | Integration of the NSH and SRv6 | 対象外（`End.NSH`） |
| [RFC 9494](https://www.rfc-editor.org/rfc/rfc9494.html) | Long-Lived Graceful Restart for BGP | LLGR ネゴシエーション、`LLGR_STALE` 優先順位、`NO_LLGR` 撤回 |
| [RFC 9524](https://www.rfc-editor.org/rfc/rfc9524.html) | Segment Routing Replication for Enhancing Multicast Scalability | 対象外（`End.Replicate`） |
| [RFC 9552](https://www.rfc-editor.org/rfc/rfc9552.html) | Distribution of Link-State and Traffic Engineering Information Using BGP | BGP-LS（`ls`）の peer ネゴシエーションと control-plane plugin への配信 |
| [RFC 9800](https://www.rfc-editor.org/rfc/rfc9800.html) | Compressed SRv6 Segment List Encoding | NEXT-C-SID（`uN`/`uA`/`uT`/`uB6`）、REPLACE-C-SID、`End.LBS`/`End.XLBS`、packing |
| [RFC 9830](https://www.rfc-editor.org/rfc/rfc9830.html) | Advertising Segment Routing Policies in BGP | SAFI 73 NLRI、Type B SRv6 segment、Route Target、`NO_ADVERTISE` |
| [RFC 9831](https://www.rfc-editor.org/rfc/rfc9831.html) | Segment Routing Policy Segment Types Extensions | 組み込み applier では Segment Type C〜K は未使用 |
| [draft-filsfils-spring-srv6-net-pgm-insertion](https://datatracker.ietf.org/doc/draft-filsfils-spring-srv6-net-pgm-insertion/) | SRv6 Network Programming Insertion | `H.Insert`、`H.Insert.Red`、`End.B6.Insert`、`End.B6.Insert.Red` |
| [draft-ietf-spring-srv6-service-programming](https://datatracker.ietf.org/doc/draft-ietf-spring-srv6-service-programming/) | Service Programming with Segment Routing | `End.AN`、`End.AS`、`End.AD`、`End.AM` |
| [draft-mpmz-bess-mup-safi](https://datatracker.ietf.org/doc/draft-mpmz-bess-mup-safi/) | BGP Extensions for the Mobile User Plane (SAFI 85) | MUP の ISD、DSD、T1ST、T2ST シグナリングと F-TEID 上り統合 |
