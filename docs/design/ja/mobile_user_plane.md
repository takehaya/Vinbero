# Mobile User Plane（RFC 9433 GTP-U と BGP MUP SAFI 85）

## 概要とエンドツーエンドのデータフロー

このドキュメントは、Vinbero における SRv6 Mobile User Plane（RFC 9433）のデータプレーン実装と、BGP MUP SAFI 85（`draft-mpmz-bess-mup-safi` / `draft-ietf-bess-mup-safi-01`、Architecture Type 1: 3GPP-5G）のコントロールプレーンおよび運用手順をまとめた設計ガイドです。

5G ネットワークのアクセス区間（N3）では、gNB と UPF の間を GTP-U over UDP/IP で運びます。Vinbero はアクセス側の境界で GTP-U トンネルと SRv6 を相互変換し、コア網を純粋な IPv6/SRv6 fabric に保ったまま、中間ノードから per-UE のトンネル状態を排除します。データプレーンはすべて eBPF XDP（未解決 neighbour の配送のみ TC へ引き継ぎ）で実行し、セッション経路の配布と SID 解決はインプロセス GoBGP v4 または制御プレーン plugin（`mupcontroller`）が担います。

### アーキテクチャ上の役割

SRv6 MUP の構成は 3 つのノード役割に分かれます。

| ノード役割 | 責務 | 広告する BGP MUP 経路 | 消費する BGP MUP 経路 |
|---|---|---|---|
| MUP Controller（MUP-C） | モバイル制御プレーンから得た UE セッション状態を BGP SAFI 85 で配布（データ転送なし） | `T1ST`、`T2ST`（通常は SID なし） | なし |
| MUP Gateway（MUP-GW） | gNB と N3 GTP-U で接続し、downlink の `End.M.GTP4.E` / `End.M.GTP6.E` と uplink の `H.M.GTP4.D_TEID` / `H.M.GTP6.D_TEID` を実行 | `ISD`（interwork SID 付き） | `T2ST`、`DSD` |
| MUP Provider Edge（MUP-PE） | DN（N6）と接続し、uplink の `End.DT4` / `End.DT6` / `End.DT46` と downlink の `H.Encaps` を実行 | `DSD`（direct SID 付き） | `T1ST`、`ISD`（GTP4 送信元埋め込み時は `T2ST` も取り込み） |

MUP-C がセッション状態だけを送り、MUP-GW と MUP-PE が互いに discovery 経路（`ISD` と `DSD`）から SRv6 SID を解決するため、MUP-C は各エッジノードの SRv6 locator を知る必要がありません。

### Uplink と Downlink のパケットフロー

次の図は、GTP-U/IPv4 環境における uplink と downlink のパケット経路と、BGP MUP SAFI 85 の制御経路を示します。

```mermaid
flowchart LR
    GNB["gNB<br/>N3 GTP-U/IPv4"]
    GW["MUP-GW<br/>上り: H.M.GTP4.D / H.M.GTP4.D_TEID<br/>下り: End.M.GTP4.E"]
    PE["MUP-PE<br/>上り: End.DT4<br/>下り: H.Encaps"]
    DN["DN<br/>N6 IPv4/IPv6"]
    MC["MUP-C<br/>iBGP SAFI 85"]

    GNB -->|"上り: GTP-U/IPv4 (TEID, QFI)"| GW
    GW -->|"上り: SRv6 (direct SID または Args.Mob.Session)"| PE
    PE -->|"上り: 内側 IP"| DN

    DN -->|"下り: UE 宛て IP"| PE
    PE -->|"下り: SRv6 (interwork SID + Args.Mob.Session)"| GW
    GW -->|"下り: GTP-U/IPv4 (gNB, TEID, QFI)"| GNB

    MC -.->|"T2ST"| GW
    MC -.->|"T1ST / T2ST"| PE
    GW -.->|"ISD"| PE
    PE -.->|"DSD"| GW
```

それぞれの方向で、パケットは次の順に書き換わります。

1. Uplink（`gNB -> MUP-GW -> MUP-PE -> DN`）: gNB が N3 endpoint 宛てに GTP-U/IPv4（UDP 2152）を送ります。MUP-GW は静的 prefix 方式なら `H.M.GTP4.D` で `Args.Mob.Session` を最終 SID に埋め込み、BGP MUP 方式なら `H.M.GTP4.D_TEID` の gate を経て `mup_uplink_v4_map` から per-session の direct SID（`End.DT4`）を引きます。外側 IPv4・UDP・GTP-U ヘッダを剥がして SRv6 へ encapsulation し、MUP-PE の `End.DT4` が SRv6 を剥がして DN の VRF へ配送します。
2. Downlink（`DN -> MUP-PE -> MUP-GW -> gNB`）: DN から UE prefix 宛てに届いたパケットを、MUP-PE が `T1ST` と `ISD` から合成した interwork SID（`Args.Mob.Session` 埋め込み済み）へ向けて `H.Encaps` します。MUP-GW の `End.M.GTP4.E` は外側 IPv6 宛先アドレス（DA）から gNB IPv4、QFI、RQI、TEID を読み出し、外側 SRv6 ヘッダを剥がして IPv4・UDP・GTP-U ヘッダを組み立て、gNB へ送出します。

## Args.Mob.Session のワイヤ形式と GTP-U ヘッダ処理

RFC 9433 Section 6 の `Args.Mob.Session` と 3GPP GTP-U ヘッダの相互変換は、C 実装の `src/core/srv6_gtp.h` と Go 制御プレーンの `pkg/bpf/gtp_args.go` で同一のバイト配列・ビット配置を共有しています。

### GTP4 の 9 byte 形式と GTP6 の 5 byte 形式

SRv6 SID は `LOC:FUNCT:[IPv4 DA]:Args.Mob.Session` の構成をとり、引数領域は SID 先頭から `args_offset` byte 目に配置します。

| 方式 | 引数長 | ワイヤ配置（`args_offset` からの相対位置） | BPF 上限 | 作成時の API 検証規則 |
|---|---|---|---|---|
| GTP4（`H.M.GTP4.D` / `End.M.GTP4.E`） | 9 byte（72 bit） | `[0..3]` IPv4 DA（4 B）、`[4]` `QFI(6)\|R(1)\|U(1)`（1 B）、`[5..8]` TEID（4 B、big-endian） | `0..7`（`> 7` は `STATS_GTP_DROP`） | 書き手 `H.M.GTP4.D` は `1..7` 必須。読み手 `End.M.GTP4.E` は `0..7` かつ `trigger_prefix` 長が `args_offset * 8` bit 以下 |
| GTP6（`H.M.GTP6.D` / `End.M.GTP6.D` / `End.M.GTP6.E`） | 5 byte（40 bit） | `[0]` `QFI(6)\|R(1)\|U(1)`（1 B）、`[1..4]` TEID（4 B、big-endian）。gNB IPv6 アドレスは含まない | `0..11`（`> 11` は `STATS_GTP_DROP`） | 書き手 `H.M.GTP6.D`・`End.M.GTP6.D` は `1..11` 必須。読み手 `End.M.GTP6.E` は `0..11` かつ `trigger_prefix` 長が `args_offset * 8` bit 以下。`End.M.GTP6.D.Di` は `0..11`（未参照のため `0` 可） |

BPF データプレーンは `args_offset > 7`（GTP4）または `args_offset > 11`（GTP6）をマスクして折り返すことはせず、明示的にパケットを破棄して `STATS_GTP_DROP` に計上します。一方、制御プレーンの `requireGtpArgsOffset`（`pkg/server/sid_function.go`）は、送信先 SID に引数を書き込む `H.M.GTP4.D`、`H.M.GTP6.D`、`End.M.GTP6.D` に対して `args_offset == 0` を拒否します。offset 0 に書き込むと送信先 SID の locator を上書きしてしまうためです。また、`End.M.GTP4.E` と `End.M.GTP6.E` では `gtpArgsOffset` が `trigger_prefix` のビット長を `args_offset * 8` 以下に制限し、引数バイトが LPM マッチに含まれないようにします（たとえば `args_offset = 7` の GTP4 では `/56` 以下、`args_offset = 8` の GTP6 では `/64` 以下）。

代表的な GTP4 配置（48 bit locator + 8 bit function、`args_offset = 7`、`/56`）と GTP6 配置（64 bit locator:function、`args_offset = 8`、`/64`）のバイト境界は次のとおりです。

| SID バイト位置 | GTP4（`args_offset = 7`） | GTP6（`args_offset = 8`） |
|---|---|---|
| byte `0..6` | `LOC:FUNCT`（56 bit） | `LOC:FUNCT` の前半 56 bit |
| byte `7` | gNB IPv4 DA byte 0 | `LOC:FUNCT` の末尾 8 bit |
| byte `8` | gNB IPv4 DA byte 1 | `QFI(6)\|R(1)\|U(1)`（1 B） |
| byte `9..10` | gNB IPv4 DA byte 2..3 | TEID 上位 2 B |
| byte `11` | `QFI(6)\|R(1)\|U(1)`（1 B） | TEID byte 2 |
| byte `12` | TEID byte 0 | TEID 最下位 byte 3 |
| byte `13..15` | TEID byte 1..3 | 未使用（0 埋め） |

複数の segment を持つ SRH に対して `H.M.GTP4.D`、`H.M.GTP6.D`、`End.M.GTP6.D` が引数を書き込む位置は、常に最終 SID である `SRH[0]` です。外側 IPv6 DA へも書き込むのは、DA 自身が最終 SID と一致する場合（headend で `num_segments == 1`、`End.M.GTP6.D` で `new_sl == 0`）に限ります。中継 segment（transit SID）の値は書き換えません。また、F-TEID 方式（`H.M.GTP4.D_TEID`、`H.M.GTP6.D_TEID`）では、`mup_uplink_v4_map` / `mup_uplink_v6_map` のエントリが `args_offset == MUP_ARGS_OFFSET_NONE`（`0xFF`）を持つ場合に引数書き込みを省略し、通常の `End.DT4` / `End.DT6` SID をそのまま転送します。

### 3GPP TS 38.415 PSC と RFC 9433 Args.Mob.Session の QFI byte 比較

GTP-U の PDU Session Container（PSC）拡張ヘッダ内の QFI バイトと、SRv6 SID 内の `Args.Mob.Session` の QFI バイトは、ビット配置が異なります。両者を同じエンコーディングで共有すると他実装と相互接続できないため、`src/core/srv6_gtp.h` は独立したマクロで変換します。

| 対象仕様と構造体 | bit 7（MSB） | bit 6 | bit 5..2 | bit 1 | bit 0（LSB） | C マクロ / 計算式 |
|---|---|---|---|---|---|---|
| 3GPP TS 38.415 PSC（`struct pdu_session_container.qfi_flags`） | `PPP`（0） | `RQI`（1 bit） | `QFI` 上位 4 bit | `QFI` bit 1 | `QFI` bit 0 | `ENCODE_PSC_QFI_RQI(qfi, rqi)` = `((qfi) & 0x3F) \| (((rqi) & 0x01) << 6)` |
| RFC 9433 Section 6.1 `Args.Mob.Session`（SID 内の 1 B） | `QFI` bit 5 | `QFI` bit 4 | `QFI` bit 3..0 | `R` / `RQI`（1 bit） | `U`（常に 0） | `ENCODE_QFI_RQI(qfi, rqi)` = `(((qfi) & 0x3F) << 2) \| (((rqi) & 0x01) << 1)` |

受信時の `gtpu_parse` は 3GPP PSC バイトから `qfi = psc->qfi_flags & 0x3F`、`rqi = (psc->qfi_flags >> 6) & 0x01` を取り出し、SRv6 側へ書き込む際に `ENCODE_QFI_RQI(qfi, rqi)` で上位 6 bit へシフトします。逆に `End.M.GTP4.E` と `End.M.GTP6.E` は SID の DA から `DECODE_QFI(flags) = ((flags) >> 2) & 0x3F` と `DECODE_RQI(flags) = ((flags) >> 1) & 0x01` で復号し、GTP-U ヘッダを再構築するときに `ENCODE_PSC_QFI_RQI(qfi, rqi)` で下位 6 bit 配置に戻します。Go 側の `ComposeGTP4ArgsSID` と `ComposeGTP6ArgsSID`（`pkg/bpf/gtp_args.go`）も同じ `((qfi & 0x3F) << 2) | ((rqi & 0x01) << 1)` を用いています。

### GTP-U ヘッダの解析と再構築

`gtpu_parse`（`src/core/srv6_gtp.h`）は次の条件で GTP-U ヘッダを解析します。

1. UDP 宛先ポートが `2152`（`GTPU_PORT`）であること。
2. 必須 GTP-U ヘッダ（`struct gtpu_hdr`、8 byte）で `flags & 0xF0 == 0x30`（Version=1、PT=1）かつ `type == 0xFF`（G-PDU）であること。
3. `flags` に `E`（`0x04`）、`S`（`0x02`）、`PN`（`0x01`）のいずれかが立っていれば、4 byte の任意ヘッダ（`struct gtpu_opt_hdr`）を読み、`hdr_total_len` に 4 を加算します。
4. `E` が立っている場合、先頭の拡張ヘッダを 1 つだけ処理します。`opt->next_ext == 0x85`（`GTPU_EXT_PDU_SESSION`）なら `struct pdu_session_container`（最小 4 byte、実長は `psc->length * 4` byte、`length == 0` はエラー）から QFI と RQI を抽出します。`0x85` 以外の非ゼロ拡張ヘッダ型は先頭 1 byte の長さ `ext_len * 4` byte 分を読み飛ばし、QFI と RQI は 0 とします。
5. 解析後のペイロード先頭 4 bit を `detect_inner_proto` で検査し、`4` なら `IPPROTO_IPIP`、`6` なら `IPPROTO_IPV6` と判定します。それ以外は `STATS_GTP_DROP` で破棄します。

`End.M.GTP4.E` と `End.M.GTP6.E` が GTP-U ヘッダを再構築する `gtpu_build_headers` は、QFI と RQI の有無に応じて 2 通りのヘッダ長を切り替えます。

| 条件 | GTP-U ヘッダ長 | `gtph->flags` | `gtph->length` | 拡張ヘッダ内容 | IPv4 外側オーバーヘッド | IPv6 外側オーバーヘッド |
|---|---|---|---|---|---|---|
| `QFI == 0 && RQI == 0`（4G/LTE や QoS 指定なし） | 8 byte（`GTPU_ENCAP_HDR_NO_PSC`） | `0x30`（`E=0`） | `payload_len` | なし | 36 byte（IPv4 20 + UDP 8 + GTP-U 8） | 56 byte（IPv6 40 + UDP 8 + GTP-U 8） |
| `QFI > 0 \|\| RQI > 0`（5G PDU Session） | 16 byte（`GTPU_ENCAP_HDR_WITH_PSC`） | `0x34`（`E=1`） | `8 + payload_len` | 任意ヘッダ 4 B（`seq_num=0`、`npdu_num=0`、`next_ext=0x85`）+ PSC 4 B（`length=1`、`pdu_type_flags=0x00`、`qfi_flags=ENCODE_PSC_QFI_RQI(qfi, rqi)`、`next_ext_type=0x00`） | 44 byte（`GTP4E_OVERHEAD_WITH_PSC`） | 64 byte（`GTP6E_OVERHEAD_MAX`） |

再構築する UDP ヘッダは送信元・宛先ポートとも `2152`、チェックサムは `0` とします。`End.M.GTP4.E` の外側 IPv4 ヘッダはオプションなし 20 byte、`DF` bit（`0x4000`）をセット、`ttl = 64`、`protocol = IPPROTO_UDP` で、ヘッダチェックサムをインライン計算します。`End.M.GTP6.E` の外側 IPv6 ヘッダは `hop_limit = 64`、`nexthdr = IPPROTO_UDP` で、内側パケット全体にわたる UDP チェックサム計算を省くためチェックサム `0` を送出します。RFC 6935 と RFC 6936 は IPv6 トンネルでの UDP チェックサム `0` を認めていますが、Linux の通常 UDP socket は `UDP_NO_CHECK6_RX` を有効にしないと破棄するため、受信側の gNB や UPF でチェックサム `0` を受理する設定が必要です。

### ECMP 分散のための TEID による外側 IPv6 flow label 生成

N3 の GTP-U トラフィックでは UDP ポートが送信元・宛先とも `2152` に固定されることが多く、同一の gNB と UPF の組に属する全 UE セッションが同一の外側 5-tuple になります。そのまま外側 IPv6 の flow label を生成すると、underlay の ECMP 経路が単一リンクへ偏ります。

Vinbero の GTP headend 経路（`gtp4_d_build_srv6`、`gtp6_d_build_srv6_policy`）と SRH なしの `End.M.GTP6.D`（`process_end_m_gtp6_d_nosrh`）は、次の手順で TEID を外側 flow label に混ぜ込みます（`src/core/srv6_ecmp.h`）。

1. headend dispatcher が受信パケットの外側ヘッダから `ecmp_flow_hash_v4` または `ecmp_flow_hash_v6`（Jenkins hash、固定シード `ECMP_JHASH_SEED = 0x76696e62`）を計算し、`tailcall_ctx.flow_hash` に格納します。`process_end_m_gtp6_d_nosrh` は endpoint dispatch がハッシュを計算しないため、自前で `ecmp_flow_hash_v6` を呼んで格納します。
2. `headend_ctx_flow_label(teid)` は `hash` と `teid` がともに非ゼロのとき `ecmp_jhash_3words(hash, teid, 0, ECMP_JHASH_SEED)` で 32 bit TEID を混合します。
3. `ecmp_flow_label(hash)` が `(hash ^ (hash >> 20)) & 0xFFFFF` で RFC 6437 の 20 bit flow label へ畳み込みます（非ゼロ hash が 0 に畳み込まれた場合は 1 に丸めます）。

これにより、同一 gNB・UPF 間の複数 UE セッションでも TEID ごとに異なる外側 flow label が付き、コア網の ECMP で分散できます。

## データプレーンの behavior と BPF map

### behavior 一覧マトリクス

Vinbero が実装する 8 種類の GTP-U / SRv6 behavior は次のとおりです。slot 番号は `src/core/srv6.h` の列挙値に一致します。

| behavior | tail call 配列 / slot | 参照 map | 入力形式 | 出力形式 | `Args.Mob.Session` 処理 | SRH なし（reduced / 素の GTP） |
|---|---|---|---|---|---|---|
| `H.M.GTP4.D` | `headend_v4_progs` / 4 | `headend_v4_map` | 非断片化 GTP-U/IPv4 | SRv6（IPv6 + SRH + 内側 IP） | 9 B を `SRH[0]`（単一 SID 時は DA も）へ書き込み | 素の GTP-U/IPv4 を変換 |
| `H.M.GTP4.D_TEID` | `headend_v4_progs` / 8 | `headend_v4_map`（gate）+ `mup_uplink_v4_map` | 非断片化 GTP-U/IPv4 | SRv6（IPv6 + SRH + 内側 IP） | `args_offset != 0xFF` のときのみ 9 B 書き込み。T2ST direct SID は `0xFF` で省略 | 素の GTP-U/IPv4 を変換 |
| `H.M.GTP6.D` | `headend_v6_progs` / 9 | `headend_v6_map` | 素の GTP-U/IPv6（`nexthdr=UDP`） | SRv6（IPv6 + SRH + 内側 IP） | 5 B を `SRH[0]`（単一 SID 時は DA も）へ書き込み | 素の GTP-U/IPv6 を変換 |
| `H.M.GTP6.D_TEID` | `headend_v6_progs` / 10 | `headend_v6_map`（gate）+ `mup_uplink_v6_map` | 素の GTP-U/IPv6（`nexthdr=UDP`） | SRv6（IPv6 + SRH + 内側 IP） | `args_offset != 0xFF` のときのみ 5 B 書き込み。T2ST direct SID は `0xFF` で省略 | 素の GTP-U/IPv6 を変換 |
| `End.M.GTP6.D` | `sid_endpoint_progs` / 18 | `sid_function_map` + `sid_aux_map.gtp6d` + `scratch_map` | SRv6 内 GTP-U/IPv6（`SL > 0`）または SID 宛て素の GTP-U/IPv6 | SRv6（SRH 進行 + GTP 除去、または SR Policy B へ encap） | 5 B を `SRH[0]`（最終 SID 時は DA も）へ書き込み | `--segments` と `--src-addr` 指定時のみ SR Policy B へ変換（RFC 9433 §6.3） |
| `End.M.GTP6.D.Di` | `sid_endpoint_progs` / 19 | `sid_function_map` | SRv6 内 GTP-U/IPv6（`SL > 0`） | 変更せず `XDP_PASS`（カーネル SRv6 スタックへ引き渡し） | 読み書きなし | 非対応（`endpoint_not_decapsulated`） |
| `End.M.GTP4.E` | `sid_endpoint_progs` / 21 | `sid_function_map` + `sid_aux_map.gtp4e` | SRv6（`SL == 0` または SRH なし） | GTP-U/IPv4 | DA から 9 B を復号。IPv4 SA は静的設定または外側 IPv6 SA から抽出 | 対応（RFC 8986 §4.1.1 reduced encap） |
| `End.M.GTP6.E` | `sid_endpoint_progs` / 20 | `sid_function_map` + `sid_aux_map.gtp6e` | SRv6（`SL == 1`、`SL == 0`、または SRH なし） | GTP-U/IPv6（UDP checksum 0） | DA から 5 B を復号。gNB 宛先は `SL == 1` で `SRH[0]`、`SL == 0` / SRH なしで `aux.dst_addr` | 対応（RFC 8986 §4.1.1 reduced encap） |

### Headend behavior（H.M.GTP4.D、H.M.GTP4.D_TEID、H.M.GTP6.D、H.M.GTP6.D_TEID）

4 つの GTP headend behavior（`src/headend/srv6_gtp_headend.h`、`src/headend/srv6_gtp6_headend.h`、`src/headend/tailcall_headend.c`）は共通して次の性質を持ちます。

- 単一 `bpf_xdp_adjust_head` によるヘッダ置換: 剥がす長さ（外側 IP + UDP + GTP-U）に VLAN tag 長（`l3_offset - ETH_HLEN`）を足し、新しく付ける長さ（外側 IPv6 + SRH）を引いた差分 1 回でヘッド位置を調整します。入口の VLAN tag は `H.Encaps` と同様にここで取り除かれます。
- 内側パケットの TTL / Hop Limit の保持: `tailcall_headend.c` で `H.Encaps` や `H.Insert` が経由する `DEFINE_HEADEND_SPENDING` を通らず、GTP-U 変換は内側パケットの TTL / Hop Limit を減算しません。
- フラグメントの安全な迂回: `gtp4_d_parse` は `iph->frag_off & bpf_htons(0x3FFF)`（More Fragments または非ゼロ Fragment Offset）を検出すると即座に `XDP_PASS` を返します。後続フラグメントの先頭は UE が任意のバイトを置ける内側ペイロードであり、UDP/GTP-U として解釈すると TEID を偽装される恐れがあるためです。IPv6 フラグメントは `nexthdr` が Fragment header（44）となり `ip6h->nexthdr != IPPROTO_UDP` で自然に通過します。
- `local_prefix_v{4,6}_map` との優先関係: BGP が取り込んだ通常の L3VPN / T1ST downlink エントリには `HEADEND_FLAG_YIELDS_LOCAL` が付くため自ノードのローカルアドレス（`local_prefix_v{4,6}_map`）に譲りますが、`H.M.GTP4.D_TEID` / `H.M.GTP6.D_TEID` の gate エントリにはこのフラグが付きません。したがって、MUP-GW 自身の N3 インターフェースアドレス（例: `172.16.0.254/32`）と同じ長さの gate でも、gate がローカル配送より優先して GTP-U を捕捉します。UDP/2152 G-PDU 以外のパケット（ICMP、BGP、SSH など）は `gtp4_d_parse` / `gtp6_d_parse` が `XDP_PASS` を返すため、通常どおりカーネルへ届きます。
- F-TEID 2 段 lookup: `do_h_m_gtp4_d_teid` は `headend_v4_map` の gate で起動した後、96 bit キー `{prefixlen=96, instance=htonl(vrf_id), endpoint=iph->daddr, teid=htonl(gtp_info.teid)}` で `mup_uplink_v4_map` を LPM 検索します（IPv6 は 192 bit キーで `mup_uplink_v6_map`）。未一致なら `XDP_PASS` でカーネルへ渡します。一致時は `session->args_offset != MUP_ARGS_OFFSET_NONE`（`0xFF`）を `patch_args` として変換を実行します。

### Endpoint behavior（End.M.GTP6.D、End.M.GTP6.D.Di、End.M.GTP4.E、End.M.GTP6.E）

endpoint 側の 4 つの behavior（`src/endpoint/srv6_gtp_encap.h`、`src/endpoint/srv6_gtp_endpoint.h`、`src/endpoint/tailcall_endpoint.c`）は次のように動作します。

- `End.M.GTP6.D`（SRH あり経路）: SRv6 パケットのペイロードとして運ばれる GTP-U/IPv6（`srh->nexthdr == IPPROTO_UDP`、`SL > 0`）から、パケット途中の UDP + GTP-U だけを抜き取ります。`SL > 0` で変換しないパケット（ほかのペイロード、G-PDU 以外の GTP-U、長すぎる SRH）は、送り返されるだけと判断できる場合に限り `STATS_SEGMENTS_LEFT_DROP` として破棄します（`srv6_fib_bounce_verdict`）。フレームに VLAN tag がなく、ポートでの `bpf_fib_lookup` の結果が同じポートで、フレームの 2 つの MAC アドレスを入れ替えたものになる場合です。それ以外は `XDP_PASS` を返します。ポートでの検索では、パケットの行き先を判断できないためです。ポートの上の VLAN デバイスやブリッジが属する VRF でカーネルが SID を持つ場合や、次ホップが SID を持つノードである場合があります。そのため、tag 付きパケットのループや別のインターフェースを通るループは、Hop Limit が尽きるまで続きます。`SL == 0` では `endpoint_not_decapsulated` が、同じ条件で IPv4、IPv6、Ethernet のペイロードを破棄し（`STATS_DECAP_PROTO_DROP`）、残りは `XDP_PASS` を返します。BPF スタック上限（512 byte）を避けるため、per-CPU の `scratch_map`（`SCRATCH_BUF_SIZE = 224` byte）へ Ethernet + 最大 2 段の VLAN tag（`GTP6D_HEAD_LEN = 22` byte）と IPv6 + SRH を 8 byte 単位のチャンク（最大 25 チャンク = 200 byte）で退避します。IPv6 ヘッダ 40 byte を除いた SRH の上限は 160 byte（9 segment + 最大 8 byte の TLV）であり、これを超える SRH（10 segment フル構成など）は変換しません。退避先で `SL` と `hop_limit` を 1 減算し、`srh->nexthdr` を内側プロトコルへ書き換え、DA を `SRH[new_sl]` へ更新したあと、`bpf_xdp_adjust_head(ctx, gtp_strip)` で先頭を詰めてヘッダを書き戻し、`SRH[0]`（`new_sl == 0` なら DA も）へ 5 byte の `Args.Mob.Session` を書き込みます。次 segment が自ノードのローカル SID（例: `[End.M.GTP6.D, End.DT4]`）であれば `endpoint_local_redispatch` で同一パス内に引き継ぎます。外部へ FIB 転送できずカーネルへ渡す場合だけは、カーネル側で再度減算されるため `hop_limit` を 1 戻します。
- `End.M.GTP6.D`（SRH なしレガシー gNB 経路、RFC 9433 §6.3）: `vinbero sid create --action END_M_GTP6_D` に `--segments` と `--src-addr` を与えると `sid_aux_map.gtp6d` に SR Policy B が紐付きます。`process_srv6_decap_nosrh` 内の `nosrh_gtp6_d_bound` が `nexthdr == IPPROTO_UDP`、宛先ポート `2152`、`aux->gtp6d.num_segments != 0` を満たすパケットを `process_end_m_gtp6_d_nosrh` へ振り分け、`H.M.GTP6.D` と共通の `gtp6_d_build_srv6_policy` で SR Policy B へ encapsulation し、5 byte の `Args.Mob.Session` を `SRH[0]` に書き込みます。
- `End.M.GTP6.D.Di`（Drop-In モード）: `gtp6d_srh_fits_packet` で検証し（不正時は `STATS_SRH_INVALID_DROP`）、`SL > 0` のパケットを、GTP-U ヘッダを調べず 1 byte も書き換えずに `XDP_PASS` でカーネルの SRv6 スタックへ渡します。GTP-U バイト列を残したまま `srh->nexthdr` だけを変更すると不整合なパケットになるためです。カーネルが SRH を処理するのは、SID が `seg6_enabled` を有効にしたこのノードのアドレスであるか、SID に `seg6local` の経路がある場合だけです。それ以外では通常の IPv6 として転送します。UDP 以外のペイロードは、送り返される場合に `End.M.GTP6.D` と同じく `STATS_SEGMENTS_LEFT_DROP` として破棄します。UDP は経路を検索せずに渡します。`SL == 0` では `endpoint_not_decapsulated` が扱います。`all` と受信インターフェースの両方で `seg6_enabled` が有効なら、Linux はこのノードの SID 宛てに届いた `SL == 0` の SRH の後ろから IPv4 や IPv6 のパケットも取り出し、受信インターフェースの table で経路を引きます。動作の確認には `vinbero stats slot show --type endpoint` の呼び出しカウンタを使います。
- `End.M.GTP4.E`: SRH あり（`SL == 0` 必須、非ゼロは `STATS_SRH_INVALID_DROP`）と SRH なし reduced encap（RFC 8986 §4.1.1）の両方を受理します。`gtp4e_parse_args` が外側 IPv6 DA の `aux->gtp4e.args_offset`（`0..7`）から 9 byte を一度スタックへコピーして `gtp4_dst`、`qfi`、`rqi`、`teid` を復号します。GTP-U の外側 IPv4 送信元は 2 方式から排他選択します。`--gtp-v4-src-addr` 指定時は固定値 `aux->gtp4e.gtp_v4_src_addr` を使い、`--gtp-v4-src-position`（`0..96` bit）指定時は `aux->gtp4e.v4src_from_outer == 1` となり、外側 IPv6 送信元アドレスをスタック配列（verifier の境界検証用に末尾 1 byte のガードを含む 17 byte）へコピーして `v4src_position` bit 目から 32 bit を取り出します（RFC 9433 §6.6）。外側 IPv6（+ SRH）を剥がした後、IPv4 + UDP + GTP-U ヘッダを前置して `srv6_fib_lookup_v4_params` で FIB 検索し、`gtp_e_fib_action` で送出します。
- `End.M.GTP6.E`: SRH ありと SRH なし reduced encap の両方を受理し、DA の `aux->gtp6e.args_offset`（`0..11`）から 5 byte を復号します。RFC 9433 §6.5 の最後から 2 番目の SID として `SL == 1` のパケットを受け取ると、`gtp6e_dst_from_srh` が `SRH[0]` から gNB の IPv6 アドレスを読み取るため（通常 SRH・reduced SRH のどちらでも動作）、1 つの SID で複数台の gNB を収容できます。また、Vinbero 独自の拡張として `SL == 0` または SRH なしパケットも受理し、この場合は `aux->gtp6e.dst_addr`（`--dst-addr`）を gNB 宛先に使います（Vinbero の T1ST downlink は単一 SID の `H.Encaps` でこの形式を送ります）。`SL >= 2` は `STATS_SRH_INVALID_DROP` で破棄します。外側 IPv6 送信元は `aux->gtp6e.src_addr`（`--src-addr`）を用い、UDP チェックサム `0` で送出します。

### 未解決 gNB neighbour と TC の bpf_redirect_neigh 引き継ぎ

`End.M.GTP4.E` と `End.M.GTP6.E` が組み立てた GTP-U パケットの送出は `gtp_e_fib_action`（`src/endpoint/srv6_gtp_encap.h`）が担います。`bpf_fib_lookup` の戻り値ごとの動作は次のとおりです。

- `BPF_FIB_LKUP_RET_SUCCESS`: 解決済みの送信元・宛先 MAC を書き込んで `xdp_redirect_dev` で直接送出します。
- `BPF_FIB_LKUP_RET_BLACKHOLE` / `UNREACHABLE` / `PROHIBIT`: `XDP_DROP` で破棄します。
- `BPF_FIB_LKUP_RET_NO_NEIGH`: XDP は ARP / NDP の隣接探索を発行できません。さらに、新しく組み立てた GTP-U/IPv4 パケットの送信元 IPv4 は自ノードのアドレスであるため、そのまま `XDP_PASS` でカーネルの転送経路へ渡すと Linux が martian packet として破棄してしまいます。これを回避するため、XDP は `xdp_write_decap_meta(ctx, p, DECAP_META_KIND_DECAP, 0)` で 32 byte の `struct decap_meta`（`marker = 0x564E4448` `"VNDH"`、出力 `ifindex`、next hop `nh`、`kind = DECAP_META_KIND_DECAP`）を XDP metadata 領域に書き込み、`STATS_ENCAP_NO_NEIGH_PASS` を加算して `XDP_PASS` で同一ポートの TC ingress（`vinbero_tc_ingress`、`src/l2vpn/tc_prog.c`）へ引き継ぎます（NIC driver に XDP metadata の余白がなければ `STATS_GTP_DROP` で破棄します）。TC 側は `tc_read_decap_meta` で構造体を取り出し、再転送先の veth peer で誤処理されないよう `tc_clear_decap_meta` で marker を 0 クリアし、`tc_pop_neigh_vlan_tags` で残存 VLAN tag を最大 2 段除去し、`STATS_DECAP_TC_NEIGH` を加算したうえで `bpf_redirect_neigh(dm.ifindex, &dm.nh, sizeof(dm.nh), 0)` を呼びます。これによりカーネルが neighbour 解決（ARP / NDP）とパケットキューイングを行い、解決後に gNB へ送出します。
- その他の戻り値（経路なし、ローカル宛て、forwarding 無効など）: 受信時の MAC（`gtp_e_save_macs` で退避済み）を保ったまま `XDP_PASS` でカーネルへ渡します。

```mermaid
sequenceDiagram
    participant XDP as XDP (End.M.GTP4.E / End.M.GTP6.E)
    participant FIB as bpf_fib_lookup
    participant TC as TC (vinbero_tc_ingress)
    participant GNB as gNB

    XDP->>FIB: 外側 GTP-U IP の経路と neighbour を検索
    FIB-->>XDP: BPF_FIB_LKUP_RET_NO_NEIGH (ifindex, nh)
    XDP->>TC: 32 B decap_meta (marker=VNDH) + XDP_PASS
    TC->>TC: marker クリア、VLAN pop、STATS_DECAP_TC_NEIGH 加算
    TC->>GNB: bpf_redirect_neigh (ARP/NDP 解決後に送信)
```

### BPF map と統計カウンタ

GTP-U / MUP データプレーンが使用する主な BPF map（`src/core/xdp_map.h`、`pkg/bpf/bpf.go`）は次のとおりです。

| map 名 | 種別 | キー | 値 | 既定容量 | pin 対象 / 属性 |
|---|---|---|---|---|---|
| `headend_v4_map` | `LPM_TRIE` | `struct headend_v4_key`（`prefixlen` 32..64、`vrf_id` 4 B、IPv4 4 B） | `struct headend_entry`（208 B） | 1024 | pin、`BPF_F_RDONLY_PROG` |
| `headend_v6_map` | `LPM_TRIE` | `struct headend_v6_key`（`prefixlen` 32..160、`vrf_id` 4 B、IPv6 16 B） | `struct headend_entry`（208 B） | 1024 | pin、`BPF_F_RDONLY_PROG` |
| `mup_uplink_v4_map` | `LPM_TRIE` | `struct mup_uplink_v4_key`（`prefixlen` 64..96、`instance` 4 B、`endpoint` 4 B、`teid` 4 B） | `struct headend_entry`（208 B） | 4096 | pin、`BPF_F_RDONLY_PROG`（`mup_uplink_v4_owner_map` と対） |
| `mup_uplink_v6_map` | `LPM_TRIE` | `struct mup_uplink_v6_key`（`prefixlen` 160..192、`instance` 4 B、`endpoint` 16 B、`teid` 4 B） | `struct headend_entry`（208 B） | 4096 | pin、`BPF_F_RDONLY_PROG`（`mup_uplink_v6_owner_map` と対） |
| `sid_function_map` | `LPM_TRIE` | `struct lpm_key_v6`（`prefixlen` 0..128、IPv6 16 B） | `struct sid_function_entry`（4 B） | 1024 | pin、`BPF_F_RDONLY_PROG` |
| `sid_aux_map` | `ARRAY` | `u32`（`aux_index`） | `struct sid_aux_entry`（256 B、`gtp4e` / `gtp6d` / `gtp6e`） | 512 | pin、`BPF_F_RDONLY_PROG` |
| `ingress_vrf_map` | `HASH` | `struct ingress_ac_key`（`ifindex`、`vlan_id`） | `u32`（`vrf_id`） | 4096 | 非 pin、`BPF_F_RDONLY_PROG` |
| `scratch_map` | `PERCPU_ARRAY` | `u32`（0 固定） | `struct scratch_buf`（224 B） | 1 | 非 pin、`End.M.GTP6.D` 用 |

障害切り分けで参照する主な統計カウンタ（`src/core/xdp_stats.h`）は次のとおりです。

- `STATS_GTP_DROP`（index 40）: GTP-U / MUP の検証失敗（`args_offset` 範囲外、内側プロトコル不正、2 つ目の拡張ヘッダによる解析失敗、XDP metadata 書込失敗など）による破棄。
- `STATS_SRH_INVALID_DROP`（index 32）: `End.M.GTP4.E` で `SL != 0`、`End.M.GTP6.E` で `SL >= 2`、または `End.M.GTP6.D` / `End.M.GTP6.D.Di` の SRH 長不正による破棄。
- `STATS_SEGMENTS_LEFT_DROP`（index 50）: `SL > 0` で `End.M.GTP6.D` / `End.M.GTP6.D.Di` が変換せず、カーネルが送信元へ送り返すパケットの破棄。
- `STATS_HOP_LIMIT_DROP`（index 33）: `End.M.GTP6.D` の SRH あり経路で外側 IPv6 Hop Limit が 1 以下だった場合の破棄。
- `STATS_ENCAP_NO_NEIGH_PASS`（index 35）と `STATS_DECAP_TC_NEIGH`（index 24）: `End.M.GTP4.E` / `End.M.GTP6.E` の未解決 gNB neighbour を XDP から TC の `bpf_redirect_neigh` へ引き継いだ件数。
- slot 別統計（`slot_stats_endpoint`、`slot_stats_headend_v4`、`slot_stats_headend_v6`）: 各 behavior の実行回数。特にパケットを変更しない `End.M.GTP6.D.Di`（endpoint slot 19）の動作確認に有効です。

## BGP MUP（SAFI 85）コントロールプレーン

BGP MUP の詳細なプロトコル処理（multi-path 選択、競合 RD の待機順、Graceful Restart / LLGR との連携など）は [srv6_bgp.md](srv6_bgp.md) にも記載しています。ここでは MUP 固有の経路構成、CLI / RPC 操作、マルチ VRF 分離、および `mupcontroller` の設計を説明します。

### route type と segment discovery による SID 解決

Vinbero は AFI 1 / SAFI 85（`mup_ipv4`）および AFI 2 / SAFI 85（`mup_ipv6`）、Architecture Type 1（3GPP-5G）の 4 種類の MUP 経路を送受信します（`pkg/bgp/mup.go`、`pkg/bgp/gobgp/advertise_mup.go`、`pkg/bgp/gobgp/decode_mup.go`）。

| route type | 番号 | 方向・用途 | NLRI キー | Prefix-SID の endpoint behavior | MUP Extended Community（Direct Segment ID） | 消費ノード |
|---|---|---|---|---|---|---|
| `isd`（Interwork Segment Discovery） | 1 | Downlink の interwork segment 到達性 | `{RD, prefix}` | `End.M.GTP4.E`（`0x0048`）または `End.M.GTP6.E`（`0x0047`） | なし | MUP-PE |
| `dsd`（Direct Segment Discovery） | 2 | Uplink の direct segment 到達性 | `{RD, address}` | カバーする SID 関数の `End.DT4` / `End.DT6` / `End.DT46`（REPLACE-C-SID locator ではその flavor） | あり（2-octet AS `0x00`、IPv4 `0x01`、4-octet AS `0x02` を受信対応。広告は 2-octet AS） | MUP-GW |
| `t1st`（Type-1 Session Transformed） | 3 | per-UE の downlink セッション（UE prefix、exact TEID、QFI、gNB endpoint、任意 Source） | `{RD, prefix}`（TEID はキー外） | 通常省略（fallback 用 SID 付与時は gNB family に応じ `End.M.GTP4.E` / `End.M.GTP6.E`） | なし | MUP-PE |
| `t2st`（Type-2 Session Transformed） | 4 | 集約 uplink セッション（endpoint + 可変長 TEID prefix、`teid_len` 0..32） | `{RD, endpoint, masked TEID, teid_len}` | 通常省略（fallback 用 SID 付与可） | あり（DSD と sub-type + 6 octet を完全一致照合） | MUP-GW |

組み込みの BGP MUP applier（`pkg/bgp/apply/mup.go`）は次の規則で SID を解決してデータプレーンへ反映します。

- ペア解決と RT スコープ: `T1ST` は自身の gNB endpoint を包含する最長一致の `ISD` から interwork SID を解決し、`T2ST` は自身の Direct Segment Identifier（sub-type と 6 octet）に一致する `DSD` から direct SID を解決します。どちらも送信者ごとの `RD` をまたいで動作し、RT リストが 1 つ以上交差する同一 VPN の経路同士だけを候補とします。到着順には依存せず、discovery 経路が後から届くと保留（deferred）だったセッションを自動インストールし、撤回されると依存セッションを撤去します。discovery が見つからない場合はセッション経路自身の Prefix-SID に fallback します。
- 異常経路と優先順位: `TEID == 0` の `T1ST` は不正経路として、同一 path から受けていた同 `{RD, prefix}` の撤回として扱います。同一 NLRI は最大 32 本の path を保持し、`LLGR_STALE` のない fresh path を優先し、同条件では peer アドレス・ADD-PATH path ID 順で決定的に選びます。テーブル上限は discovery 経路が種類ごとに 1024 件（`maxMUPDiscoveryRoutes`）、セッション経路が種類ごとに 4096 件（`maxMUPSessions`）です。
- 経路の種類ごとの上限は IPv4 と IPv6 の合計に適用します。満杯で経路を取り込めなかった表に空きができると、Vinbero は取り込めなかった経路の family ごとに loc-rib を読み直します。最初は 10 秒間の再試行をまとめます。読み直しても同じ表に収まらない経路があるたびに、待ち時間を 2 倍に延ばします。最長で 5 分です。すべて収まると 10 秒に戻します。同じ NLRI の path が 32 本に達しても、この再試行は行いません。
- Downlink の `args_offset` 導出と SID Structure 自動追従: MUP-GW が `ISD` を広告する際、`isdSIDStructure`（`pkg/server/mup_isd_structure.go`）は SID をカバーする `End.M.GTP4.E` または `End.M.GTP6.E` の `args_offset` から Function 長（`args_offset * 8 - (LBL + LNL)`）と Argument 長（GTP4 は 72 bit、GTP6 は 40 bit）を自動計算して SID Structure Sub-Sub-TLV を付与します（例: `32/16/16/64` の locator と `args_offset = 7` の `End.M.GTP4.E` なら `32/16/8/72`）。SID 関数や locator を変更すると `FollowSidFunctions` が該当 `ISD` / `DSD` を自動再広告します。受信側の MUP-PE は `mupDownlinkArgsLayout`（`sdk/go/cplane/mup/offset.go` の `mup.ArgsOffset` と共通規則）で `(LBL + LNL + FL) / 8` から `args_offset` を導きます。SID Structure が無い場合だけ既定値 `7` を使い、transposition 指定、locator 長 0、function 長 0、byte 非整列、上限超過（GTP4 で 7、GTP6 で 11）、引数長不足（非ゼロかつ必要ビット未満）、endpoint behavior 不一致（`0` と Opaque `0xFFFF` 以外で対象 behavior でない場合）はいずれも拒否します。

### vinbero mup と vrf-bgp による経路管理

ローカルの MUP 経路を広告・管理するには、`MupService`（`proto/vinbero/v1/mup.proto`、`vinbero mup create|update|delete|list`）を使用します。`--bgp-enabled` で起動した `vinberod` が必要です。

- 永続化とサービス分離: `vinbero mup` で作成した経路はランタイム state file に保存され、再起動時に自動復元されます。`--next-hop` を省略すると `bgp.global.next_hop` が使われ、保持件数は `bgp.global.mup_max_routes`（0 = 無制限）で制限できます。明示広告用の `vinbero bgp advertise-mup` / `withdraw-mup`（`BgpRouteService`、`--next-hop` 必須）も同じ `BgpMupRoute` 形式を扱いますが、両サービスは互いが所有するキーの更新・削除を拒否します。
- キーとフィールドの注意点: `T1ST` のキーは `{RD, prefix}` のみのため、同一 prefix に別 TEID で `mup create` / `mup update` すると既存経路を置き換え、`mup delete` でも TEID は参照されません。`--rqi` はローカル状態に保存され `mup list` に表示されますが、T1ST NLRI に RQI フィールドがないため BGP には送出されず受信側 PE は 0 として扱います。`T2ST` の TEID は `--teid-len`（0..32、既定 32）より下位のビットが 0 にマスクされます。`mup delete` で該当キーが見つからない場合、同一 RD・endpoint でマスク前 TEID が別の `teid_len` の登録経路と一致していればエラーで実際の長さを通知します。
- Route Target の自動追従: `vinbero mup create` で `--route-targets` を省略すると、その経路の `RD` に一致する唯一の VRF binding の該当 family（`mup_ipv4` / `mup_ipv6`）の export RT を自動適用し、binding の変更に合わせて自動再広告します（`mup list` では `route_targets_derived` が付きます）。
- RFC 9433 §6.6 の GTP4 downlink 送信元埋め込み（`--mup-gtp4-source-prefix`）: MUP-PE の `vinbero vrf-bgp bind` でセッション RD と同じ `--rd` を持つ VRF binding に `--mup-gtp4-source-prefix`（`/96` 以下の IPv6 prefix）を指定すると、PE は downlink の外側 IPv6 送信元の prefix 直後に UPF IPv4 anchor（32 bit）を埋め込みます。anchor の優先順位は、(1) `T1ST` 自身の IPv4 global unicast `Source` アドレス、(2) 同じ RD で IPv4 endpoint を持ち downlink TEID を包含する最長一致 `T2ST`（`mupRDIndex` 二分 prefix 木で検索、同長では fresh 優先、次に最小 IPv4）、(3) 該当なしなら `bgp.global.source_locator` 由来の送信元、の順です。同じ RD を持つ binding が 0 件または 2 件以上ある場合、埋め込みは警告なしで無効になります。対向の MUP-GW では `End.M.GTP4.E` に `--gtp-v4-src-position <prefix 長>`（0..96）を指定して同じビット位置から IPv4 送信元を抽出します（固定値にする場合は排他の `--gtp-v4-src-addr` を指定します）。

次のコマンド列は、GTP4 双方向構成（`mup-gw`、`mup-pe`、`mup-c`）を `vinbero` CLI で構築する例です。

```bash
# MUP-GW: locator、End.M.GTP4.E (RFC 9433 §6.6 位置 64)、ISD を登録
vinbero locator create --name LOC1 --prefix fd00:a::/48 \
  --block-len 32 --node-len 16 --function-len 16 --argument-len 64 --behavior classic
vinbero sid create --trigger-prefix fd00:a:0:100::/56 --action END_M_GTP4_E \
  --gtp-v4-src-position 64 --args-offset 7
vinbero mup create --route-type isd --rd 65100:11 --prefix 172.16.0.0/24 \
  --route-targets 100:2000 --sid fd00:a:0:100:: --next-hop 2001:db8:ff::a

# MUP-PE: End.DT4、DN 側 AC、VRF BGP binding (送信元埋め込み)、DSD を登録
vinbero locator create --name LOC1 --prefix fd00:d::/48 \
  --block-len 32 --node-len 16 --function-len 16 --argument-len 64 --behavior classic
vinbero sid create --trigger-prefix fd00:d:0:1::/128 --action END_DT4 --vrf-name vrf-cust
vinbero vrf ac-add --vrf vrf-cust --interface eth2
vinbero vrf-bgp bind --vrf vrf-cust --rd 65100:1 \
  --rt mup_ipv4:100:2000:import --rt mup_ipv4:100:6000:import \
  --mup-gtp4-source-prefix fd00:d::/64
vinbero mup create --route-type dsd --rd 65100:12 --address 10.0.0.2 \
  --segment-id2 1 --segment-id4 2 --route-targets 100:6000 \
  --sid fd00:d:0:1:: --next-hop 2001:db8:ff::d

# MUP-C: SID なしの T1ST (downlink) と T2ST (uplink) を広告
vinbero mup create --route-type t1st --rd 65100:1 --prefix 10.1.0.1/32 \
  --teid 256 --qfi 9 --endpoint 172.16.0.1 \
  --route-targets 100:2000 --next-hop 2001:db8:ff::a
vinbero mup create --route-type t2st --rd 65100:1 --endpoint 172.16.0.254 \
  --teid 256 --teid-len 32 --segment-id2 1 --segment-id4 2 \
  --route-targets 100:6000 --next-hop 2001:db8:ff::d
```

### マルチ VRF における uplink F-TEID 分離

複数のモバイルテナントやネットワークスライスが 1 台の MUP-GW を共有するとき、各テナントの N3 endpoint アドレス（例: `172.16.0.254`）や TEID（例: `256`）が重複することがあります。Vinbero は入口の access circuit（AC）による VRF 分類と F-TEID map の `instance` キーを組み合わせ、カーネル VRF デバイスを MUP-GW に作らずに完全に分離します。

1. `vinbero vrf ac-add` でアクセス側の `{interface, VLAN}` をテナント VRF へ割り当てます。最初の AC 追加時に `vrf.Manager` が `vrf_id`（`1..N`、`0` は global VRF）を採番し、`ingress_vrf_map` と `ingress_policy_map`（front door）を有効化します。
2. パケット受信時、XDP front door が `ingress_vrf_map` を `{ifindex, vlan_id}` で検索し、得た `vrf_id` を `tailcall_ctx.vrf_id` に設定します。
3. 同じ VRF 名に `vinbero vrf-bgp bind` で `mup_ipv4` または `mup_ipv6` の import RT を設定すると、その RT に一致した `T2ST` は `{vrf_id, endpoint, TEID-prefix}` キーで `mup_uplink_v4_map`（`prefixlen = 64 + teid_len`）または `mup_uplink_v6_map`（`prefixlen = 160 + teid_len`）へ書き込まれます。
4. `H.M.GTP4.D_TEID` / `H.M.GTP6.D_TEID` の gate も `headend_v4_map` / `headend_v6_map` に `{vrf_id, endpoint/32 または /128}` で登録され、`{vrf_id, endpoint}` 単位で参照カウントされます。入口の VRF に gate または F-TEID が存在しない場合、他 VRF は参照せず `XDP_PASS` で通過させます。
5. `T1ST` の downlink headend も同様に、import RT が一致した VRF の `{vrf_id, UE prefix}` に書き込まれます。

いずれかの VRF binding が `mup_ipv4`（または `mup_ipv6`）の import RT・export RT を 1 つでも宣言すると、その family のセッション経路（`T1ST` / `T2ST`）に対して import フィルタが有効になり、どの binding の import RT にも一致しないセッション経路は拒否されます（`bgp.global.mup_default_allow: true` を指定した場合は global VRF 0 へ取り込みます）。`ISD` と `DSD` は cross-VRF の SID 解決に使われるため、このフィルタを迂回します。

次の例では、1 台の MUP-GW 上で同じ N3 アドレスと TEID を使う 2 つの VPN（`vpn-a`、`vpn-b`）を入口インターフェース `eth1` と `eth2` で分離します。

```bash
# MUP-GW: 2 つのテナント VRF にそれぞれ入口 AC と mup_ipv4 import RT を設定
vinbero vrf ac-add --vrf vpn-a --interface eth1
vinbero vrf ac-add --vrf vpn-b --interface eth2
vinbero vrf-bgp bind --vrf vpn-a --rd 65100:1 --rt mup_ipv4:100:6001:import
vinbero vrf-bgp bind --vrf vpn-b --rd 65100:2 --rt mup_ipv4:100:6002:import
```

### mupcontroller による経路合成モード（native と WASM）

組み込みの MUP applier に代えて、あるいは特定の context（VRF や RT 範囲）だけを委譲する形で、共有 Go パッケージ `sdk/go/cplane/mupcontroller` による経路合成モードを実行できます。同じソースコードを WASI WASM（`plugin.wasm` / 書き込み用は `-tags composition_write` でビルドした `plugin-write.wasm`）と、デーモンに静的リンクされた native 実装の両方へコンパイルでき、同一のイベントエンコーディングと出力トランザクションで動作します。

- 実行バックエンド: native が既定（実装 ID `mup-composition`、観測専用は `mup-composition-observer`、バージョン `1`）で、`settings.cplane_plugins.native_enabled: false` とすると WASM のみに制限できます。native 実行ではデーモン起動時にソース・依存・Go toolchain から導いた identity を検証します。
- 選択と合成ルール: `routes.View` と `resolve.Engine` の上で、BGP replay 完了後に全経路を突き合わせ、`ST1 + ISD`（gNB endpoint に対する最長 prefix 一致かつ一意）と `ST2 + DSD`（Direct Segment community の一致かつ一意）を 1 つの完全な目標集合（`cplane.Composition`）としてホストへ提出します。BGP best-path 選択は行わず、競合するキー（複数経路が異なる値を作る場合や、uplink の endpoint `/32` gate と downlink の UE prefix が衝突する場合）は優先順位を付けず全候補を除外して警告を出します。
- スコープ事前フィルタと拒否時剪定: ホストは権限外のエントリを 1 つでも含む composition 全体を拒否するため、書き込みビルドの `mupcontroller` は `guest.Grants()` と configure envelope の MUP 出力スコープ（委譲 route type、`endpoint_prefixes`、`teid_prefixes`）に照らして権限外エントリを事前除外します。さらに `PruneMUPOnRefusal: true` を設定しており、全体置換がホストに拒否されても `pruneMUPOmissionsLocked`（`pkg/cplane/composition_mup.go`）が次回集合から落ちた撤回済みセッションだけを取り除き、置換自体は `--tick-ms` の周期で再試行します。
- ライブイベントのバッチ化: `--input-policy` に `max_batch_events`（2..16）を設定すると、キューに溜まったライブイベントを遅延なしでまとめて 1 回の reconcile に渡せます。

組み込み MUP applier と `mupcontroller` の主な違いは次のとおりです。

| 項目 | 組み込み MUP applier（`pkg/bgp/apply/mup.go`） | `mupcontroller`（native / WASM） |
|---|---|---|
| 対応プロトコル | GTP4・GTP6 の `T1ST+ISD` および `T2ST+DSD` | 第 1 プロファイルは GTP4 の `ST1+ISD` と `ST2+DSD`（GTP6・`ST2+ISD` は非対応） |
| 外側送信元と `args_offset` | `bgp.global.source_locator` または `--mup-gtp4-source-prefix`（RFC 9433 §6.6 埋め込み）。`args_offset` は ISD の SID Structure から自動導出（未通知時は 7） | JSON 設定の `source` と `args_offset`（`0..7`）を明示指定し、ISD の SID Structure と `mup.ArgsOffset` で整合検査（RFC 9433 §6.6 埋め込みなし） |
| VRF の決定 | `T1ST`・`T2ST` とも import RT が一致した VRF | uplink は入力ポリシーの `mup_vrf`、downlink は JSON 設定の `downlink_vrf`（省略時は global VRF） |
| 競合・曖昧な経路の扱い | 決定的なタイブレーク（`LLGR_STALE`、SID 辞書順、RD 8 byte 順）で 1 つを選択 | 一意でない組やキー衝突は全候補を省略して診断ログへ出力 |
| 観測専用モード | なし（受信時に即座に反映） | 既定は `"observe_only": true`（`mup-composition-observer` または非書き込み WASM） |

native の書き込みモード（および同じ設定で WASM に切り替える場合）の登録コマンド例は次のとおりです。

```bash
# native バックエンドで mup-composition を書き込み登録
vinbero plugin cplane register \
  --name mup-composition --native mup-composition --native-version 1 \
  --family mup_ipv4 --family mup_ipv6 \
  --input-policy policy-write.json --config config-write.json \
  --capability mup --capability headend \
  --headend-prefix 10.0.0.0/24 --headend-prefix 192.0.2.0/24 \
  --tick-ms 1000

# WASM バックエンドを使う場合は --native / --native-version の代わりに --wasm を指定
vinbero plugin cplane register \
  --name mup-composition --wasm plugin-write.wasm \
  --family mup_ipv4 --family mup_ipv6 \
  --input-policy policy-write.json --config config-write.json \
  --capability mup --capability headend \
  --headend-prefix 10.0.0.0/24 --headend-prefix 192.0.2.0/24 \
  --tick-ms 1000
```

## 運用、制約事項、検証

### フラグメンテーション、MTU、データプレーンの制約

運用設計では、次の 5 点に注意してください。

- N3 区間の MTU 確保: `H.M.GTP4.D` と `H.M.GTP4.D_TEID` は断片化された IPv4 パケットを変換せず `XDP_PASS` でカーネルへ渡します。IPv6 フラグメントも `H.M.GTP6.D` / `H.M.GTP6.D_TEID` は変換しません。gNB が GTP-U を分割しないよう、N3 リンクの MTU には内側 MTU に 36 byte（PSC なし）または 44 byte 以上（PSC あり、任意フィールドがある場合はさらに加算）を足した値を確保してください。
- `H.M.GTP4.D` と `gtp_v4_src_position` の組み合わせ: `H.M.GTP4.D` は受信 GTP-U パケットの IPv4 送信元（gNB アドレス）を外側 IPv6 送信元へ埋め込まず、`headend_entry.src_addr` をそのまま使います。そのため `H.M.GTP4.D` からのパケットを受ける `End.M.GTP4.E` には `--gtp-v4-src-position` ではなく固定の `--gtp-v4-src-addr` を指定してください。
- GTP-U 拡張ヘッダの上限: `gtpu_parse` が解析するのは先頭の拡張ヘッダ 1 つだけです。PDU Session Container の後ろに 2 つ目の拡張ヘッダ（handover forwarding の PDCP PDU number など）が続くパケットは内側 IP 判定に失敗し、`STATS_GTP_DROP` で破棄されます。
- Ethernet padding と T-PDU 長: `End.M.GTP4.E` と `End.M.GTP6.E` は decap 後のフレーム長から `inner_len` を計算するため、最小フレーム長を満たすための Ethernet padding が外側 IP 長・UDP 長・GTP-U 長に含まれます。
- `End.M.GTP6.D` の SRH サイズ上限: SRH あり経路の `scratch_map`（224 byte）に収まる SRH は最大 160 byte（9 segment + 最大 8 byte の TLV）です。10 segment すべてを含む SRH など、これより長い SRH のパケットは変換しません。変更せず `XDP_PASS` でカーネルへ渡し、送り返される場合は `STATS_SEGMENTS_LEFT_DROP` として破棄します。

再起動をまたいで F-TEID や headend / SID の転送を維持する Graceful Restart 構成では、`vinbero.yml` で map の pin と MUP 上限を次のように設定します。

```yaml
settings:
  pin_maps:
    enabled: true
  graceful_restart:
    enabled: true
    families:
      - mup_ipv4
      - mup_ipv6
bgp:
  global:
    mup_max_routes: 4096
    mup_default_allow: false
```

### 状態確認コマンドと統計カウンタ

稼働中の MUP-GW、MUP-PE、MUP-C で設定状態とデータプレーンの動作を確認するコマンドは次のとおりです。

```bash
# 自ノードが広告しているローカル MUP 経路を確認
vinbero mup list

# SID 関数 (End.M.GTP4.E / End.DT4 など) と全 VRF の headend (T1ST downlink・T2ST gate) を確認
vinbero sid list
vinbero hv4 list --all-vrfs
vinbero hv6 list --all-vrfs

# VRF の AC 割り当てと BGP binding (import RT・mup_gtp4_source_prefix) を確認
vinbero vrf show
vinbero vrf-bgp list

# グローバル統計カウンタと behavior 別 slot 呼び出し回数を確認
vinbero stats show
vinbero stats slot show --type endpoint
vinbero stats slot show --type headend_v4
vinbero stats slot show --type headend_v6
```

### 関連ドキュメント、実験ラボ、実例

- ブラウザで `Args.Mob.Session` のエンコードと GTP-U ヘッダ変換を試す: [lab_gtp.md](lab_gtp.md)
- BGP MUP の multi-path 選択、競合 RD の待機順、Graceful Restart / LLGR の詳細: [srv6_bgp.md](srv6_bgp.md)
- XDP パイプラインにおける VRF 分類・local prefix 優先順位・headend / endpoint 検索順: [forwarding_model.md](forwarding_model.md)
- VRF オブジェクトと AC・BGP policy の関係: [vrf.md](vrf.md)
- `vinbero` CLI リファレンス: [cli.md](cli.md)
- control plane plugin とコンテキスト委譲の設計: [cplane-plugin.md](cplane-plugin.md)
- GTP-U/IPv4 ⇄ SRv6 の netns 実例（`H.M.GTP4.D` / `End.M.GTP4.E`）: [examples/gtp4-encap/README.ja.md](../../../examples/gtp4-encap/README.ja.md)
- GTP-U/IPv6 ⇄ SRv6 の netns 実例（`H.M.GTP6.D` / `End.M.GTP6.E`）: [examples/gtp6-encap/README.ja.md](../../../examples/gtp6-encap/README.ja.md)
- GTP-U Drop-In モードの netns 実例（`End.M.GTP6.D.Di`）: [examples/gtp6-drop-in/README.ja.md](../../../examples/gtp6-drop-in/README.ja.md)
- 2 拠点 BGP MUP 双方向ラボ（containerlab、`mup-2site`）: [examples/interop-clab/scenarios/mup-2site/README.ja.md](../../../examples/interop-clab/scenarios/mup-2site/README.ja.md)
- 1 台の MUP-GW で 2 つの VRF が F-TEID を重複利用するラボ（containerlab、`mup-2site-multivrf`）: [examples/interop-clab/scenarios/mup-2site-multivrf/README.ja.md](../../../examples/interop-clab/scenarios/mup-2site-multivrf/README.ja.md)
- `mupcontroller`（native / WASM 経路合成）のサンプルとビルド手順: [sdk/examples/cplane-route-composition/README.ja.md](../../../sdk/examples/cplane-route-composition/README.ja.md)
