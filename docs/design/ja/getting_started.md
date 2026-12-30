# Getting Started

## 前提条件

- Linux kernel 6.6 以上 (XDP と、TC の program を attach する TCX を使います)。修正 "bpf: Handle in-place update for full LPM trie correctly" の無い kernel (6.6.66 より前の 6.6、6.7〜6.11、6.12.5 より前の 6.12) は、満杯の LPM trie の entry の書き換えを拒みます。その kernel で `sid_function_map`、headend の map、MUP の uplink の map が満杯のときは、entry を消してから書き直すので、その間その prefix への packet は、それを覆う entry に一致するか、どれにも一致しません。headend entry が local prefix を覆うことを示す flag はこの方法では書かず、local prefix のほうを待たせます ([vrf.md](vrf.md#connected-prefix-と自分のアドレス))
- `git` と `make`
- Go 1.25.5 以上。`make install-dev-pkg` が [`mise`](https://mise.jdx.dev/) で指定の toolchain を入れます。先に `mise` を導入し、使う shell で有効にしておきます (`eval "$(mise activate bash)"`)。有効にしないと、続く手順が `go: command not found` で止まります
- Docker (`src/` を変更して commit 済みの BPF object を `make bpf-gen` で生成し直すときのみ)
- root 権限 (eBPF 操作に必要)
- kernel の `vrf` module。kernel device を持つ VRF (`vinbero vrf create`、L3VPN の例で使います) に必要です。Ubuntu の cloud image には入っていないので、`linux-modules-extra-$(uname -r)` を入れます。無いと VRF の作成が `operation not supported` で失敗します

## インストール

```bash
git clone https://github.com/takehaya/Vinbero.git
cd Vinbero
make install-dev-pkg
make install-build-tools
# make bpf-gen            # src/ を変更したときのみ
make build
```

ビルドすると `out/bin/` に `vinberod` (daemon)、`vinbero` (CLI)、`vinbero-cni` (CNI plugin)、`vinbero-ecmpdemo` (ECMP デモ用ツール) の 4 つが生成されます。`vinbero-cni` は `/opt/cni/bin/vinbero` として配置します ([cni.md](cni.md))。

## 最小限の設定ファイル

`vinbero.yml` にはデバイスとサーバーバインドの設定のみ記述します。VRF / Bridge 等のリソースは起動後に API / CLI 経由で設定します。全フィールドの一覧は [configuration.md](configuration.md)、再起動時に何が残る / 消えるかは [persistence.md](persistence.md) を参照してください。

```yaml
internal:
  devices:
    - eth0
    - eth1
  bpf:
    device_mode: generic
  server:
    bind: "127.0.0.1:8080"
  logger:
    level: info

settings:
  enable_stats: true        # vinbero stats / stats slot を使う場合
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

## CLI の使い方

`vinbero` CLI はサーバ URL を `--server` (短縮 `-s`) または `VINBERO_SERVER` 環境変数で指定します。以降の例は `http://localhost:8080` を前提とします。

同じ flag の短縮形と長い名前はどちらか一方を使ってください。たとえば `-s` と `--server` を両方指定すると、Tab を押しても CLI は補完候補を返さず、実行時に指定の誤りを知らせます。

別の端末でリポジトリのルートを開き、ビルドした CLI をこの端末で使えるようにします。

```bash
export PATH="$PWD/out/bin:$PATH"
export VINBERO_SERVER=http://localhost:8080
# あるいは vinbero -s http://localhost:8080 ... と毎回指定
```

主なコマンド:

| コマンド | 役割 |
|---|---|
| `sid` (`sid-function`) | SRv6 endpoint function 管理 (End / End.DT4 / End.DT2 / [END_B6_ENCAPS_NEXT / END_B6_ENCAPS_REPLACE](usid.md) / ...) |
| `hv4` / `hv6` (`headend-v4/-v6`) | IPv4/IPv6 trigger の Headend (encap) 管理 |
| `hl2` (`headend-l2`) | L2 フレームの Headend (H.Encaps.L2) 管理 |
| `peer` (`bd-peer`) | Bridge Domain のリモート PE (BUM flood 先) 管理 |
| `vrf` | VRF 管理 (kernel VRF device / L2 bridge facet / ingress AC) |
| `device` | interface の data plane への実行時 attach / detach |
| `locator` (`loc`) | SRv6 locator 管理 |
| `vrf-bgp` (`vbgp`) | VRF や bridge domain と BGP route target の紐付け |
| `bgp` | BGP peer、policy、認証、BFD、ローカル経路の管理 |
| `fdb` | FDB エントリ管理 (L2VPN の MAC テーブル) |
| `vt` (`vlan-table`) | VLAN cross-connect (End.DX2V) テーブル |
| `stats` | XDP 統計表示 (global + per-slot) |
| `plugin` | BPF plugin の validate / register / unregister と `plugin cplane` による control plane plugin 管理 |

残りのコマンド (`es`、`sr-policy`、`mup`、`headend-group`、`prober`、`completion`) は `vinbero --help` で確認できます。
`sid list` などの対応するコマンドでは、グローバルフラグ `--json` で JSON 出力に切り替えられます。
`plugin list` と `plugin cplane list` は配列を返します。
`plugin cplane stats` は登録と復元失敗を別々の配列で返します。
[稼働状態の演習](plugin_status.md)では、JSON から停止中の登録を見つける方法を説明します。

## L2VPN (P2MP) のセットアップ例

2 拠点間の L2VPN (Bridge Domain + BUM flooding) を CLI で構築します。host は router1 の `eth0` と router3 の `eth1` に VLAN 100 で送ります。router2 は両者の間の SRv6 の中継 node です。各 router には、ほかの router の SID への underlay 経路が必要です。network namespace で試すときは、router 同士を veth で直結せず、bridge を挟んでつなぎます。直結すると ARP など flood されるフレームが届きません ([configuration.md](configuration.md#internalbpf))。

### 1. Bridge 作成 (両端)

VRF オブジェクトの L2 facet として attach します ([vrf.md](vrf.md) 参照)。

```bash
# router1
vinbero vrf bridge-attach \
  --vrf evi-100 --name br100 --bd-id 100 --members eth0

# router3
vinbero vrf bridge-attach \
  --vrf evi-100 --name br100 --bd-id 100 --members eth1
```

### 2. SID 登録 (両端の End.DT2 と router2 の End)

```bash
# router1: return path の decap
vinbero sid create \
  --trigger-prefix fc00:1::2/128 \
  --action END_DT2 \
  --bd-id 100 \
  --bridge-name br100

# router2: 中継。方向ごとに SID を 1 つ
vinbero sid create --trigger-prefix fc00:2::1/128 --action END
vinbero sid create --trigger-prefix fc00:2::2/128 --action END

# router3: forward path の decap
vinbero sid create \
  --trigger-prefix fc00:3::3/128 \
  --action END_DT2 \
  --bd-id 100 \
  --bridge-name br100
```

### 3. Headend L2 設定 (両端)

```bash
# router1: forward path
vinbero hl2 create \
  --interface eth0 \
  --vlan-id 100 \
  --src-addr fc00:1::1 \
  --segments fc00:2::1,fc00:3::3 \
  --bd-id 100

# router3: return path
vinbero hl2 create \
  --interface eth1 \
  --vlan-id 100 \
  --src-addr fc00:3::3 \
  --segments fc00:2::2,fc00:1::2 \
  --bd-id 100
```

### 4. リモート PE 登録 (両端 / BUM flood 先)

```bash
# router1 → router3 へ flood
vinbero peer create \
  --bd-id 100 \
  --src-addr fc00:1::1 \
  --remote-src-addr fc00:3::3 \
  --segments fc00:2::1,fc00:3::3

# router3 → router1 へ flood
vinbero peer create \
  --bd-id 100 \
  --src-addr fc00:3::3 \
  --remote-src-addr fc00:1::1 \
  --segments fc00:2::2,fc00:1::2
```

## L3VPN のセットアップ例

```bash
# VRF 作成 (kernel device + vrf_id を持つ一級 VRF オブジェクトになる)。
# table 100 には unreachable default が入り、table に無い宛先は main table へ
# 進まない (--no-unreachable-default で省略)
vinbero vrf create \
  --name vrf100 \
  --table-id 100 \
  --members eth0 \
  --enable-l3mdev-rule

# End.DT4 SID (VRF 名で指定)
vinbero sid create \
  --trigger-prefix fc00:3::3/128 \
  --action END_DT4 \
  --vrf-name vrf100

# 確認 (kernel facet と ingress facet を 1 つの表で表示)
vinbero vrf show

# 削除は参照が残っている間は拒否される (SID / ingress AC / vrf-bgp binding)
vinbero vrf delete --name vrf100   # → refused: referenced by SID fc00:3::3/128
vinbero sid delete --trigger-prefix fc00:3::3/128
vinbero vrf delete --name vrf100   # → OK (device と identity が消える)
```

VRF オブジェクトの設計 (facet、lifecycle、default-deny) は [vrf.md](vrf.md) を参照してください。

## BGP による L3VPN / EVPN のセットアップ例

`vinberod` は `--bgp-enabled` を付けて起動するとプロセス内で GoBGP を動かします。このフラグを省くと、起動時に `bgp.*` の検証だけを行い BGP speaker は動きません。`bgp.global.listen_port` の既定値は `-1` で着信 TCP を待たないため、相手から接続を受ける構成では `listen_port: 179` を設定します。起動前に IPv4 / IPv6 の forwarding (`sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1`) を有効にします。対向 PE の loopback (`next_hop`) への経路は送信元を自分の loopback にするため `src` 付きで入れます。対向 locator prefix への underlay 経路も入れておきます。network namespace で試すときは、PE 同士を veth で直結せず、bridge を挟んでつなぎます。直結すると L3VPN は通りますが、EVPN の flood は届きません ([configuration.md](configuration.md#internalbpf))。

PE 1 の設定例です。PE 2 では `router_id`、`next_hop`、locator の `prefix`、`peers[].neighbor` をその PE の値に変えます。

```yaml
internal:
  devices: [eth0, eth1, eth2] # eth0: underlay、eth1: L3 顧客側、eth2: L2 顧客側
  bpf:
    device_mode: generic
  server:
    bind: "127.0.0.1:8080"
bgp:
  global:
    local_asn: 65000
    router_id: "10.0.0.1"
    listen_port: 179          # 既定の -1 は TCP で listen しない
    source_locator: LOC1
    auto_advertise: true      # VRF の経路を VPNv4/VPNv6 で広告する
    evpn_auto_advertise: true # bridge の FDB と flood 用 SID を EVPN RT2/RT3 で広告する
    next_hop: "2001:db8::1"   # この PE の loopback IPv6
  locators:
    - name: LOC1
      prefix: fd00:1::/48
      block_len: 32
      node_len: 16
      function_len: 16
      argument_len: 64
  peers:
    - neighbor: "2001:db8::2"
      peer_asn: 65000
      families: [vpnv4, evpn]
```

`--bgp-enabled` を付けて `vinberod` を起動し、L3 VRF (`vrf100`) と L2 の bridge domain (`evi-100`、`bd_id 100`) に BGP の route target を紐付けます。

```bash
sudo ./out/bin/vinberod --bgp-enabled -c vinbero.yml

# L3VPN: vrf100 を作り、eth1 を AC に登録して VPNv4 の RT を紐付け、static 経路を入れる
vinbero vrf create --name vrf100 --table-id 100 --members eth1 --enable-l3mdev-rule
vinbero vrf ac-add --vrf vrf100 --interface eth1
vinbero vrf-bgp bind \
  --vrf vrf100 \
  --rd 65000:1 \
  --default-locator LOC1 \
  --redistribute static \
  --rt vpnv4:65000:100:both
sudo ip route replace 192.0.2.0/24 dev eth1 table 100 proto static

# EVPN: bridge br100 (BD 100) を付け、eth2 のフレームを BD 100 に入れて EVPN の RT を紐付ける
vinbero vrf bridge-attach --vrf evi-100 --name br100 --bd-id 100 --members eth2
vinbero hl2 create --interface eth2 --vlan-id 0 --src-addr fd00:1::1 --bd-id 100
vinbero vrf-bgp bind \
  --vrf evi-100 \
  --rd 65000:101 \
  --default-locator LOC1 \
  --rt evpn:65000:101:both

# BGP セッション、binding、自動採番された service SID、取り込んだ転送エントリを確認する
vinbero bgp peer list
vinbero vrf-bgp list
vinbero sid list
vinbero hv4 list --vrf vrf100
vinbero peer list --bd-id 100
vinbero fdb list
```

`auto_advertise` と `evpn_auto_advertise` を有効にすると、`vinberod` は `LOC1` から End.DT4 / End.DT6 と End.DT2 / End.DT2M の service SID を採番します。そのうえで `vrf100` の `proto static` 経路と `br100` で学習した MAC を広告します (`redistribute static` の対象は `proto static` 付き経路のみ)。対向 PE から受け取った VPNv4 経路や EVPN RT2/RT3 も、RT の一致する VRF と bridge domain に入ります。VRF と `bgp.vrf_bindings` は `vinbero.yml` に直接書くこともできます。詳細は [srv6_bgp.md](srv6_bgp.md) と [cni.md](cni.md#vinberod-側に必要な設定) を参照してください。

## plugin: カスタム XDP 機能の追加

[ブラウザで登録と差し替えを試す](plugin_start.md)と、パケットを 3 個送ったときに slot の統計が 3、plugin のカウンタが 30 になる理由を確認できます。
ここでは同じ [カウンタ](../../../sdk/examples/plugin-counter/README.ja.md) をビルドし、実験用の `vinberod` に登録してから取り外します。

### 手元でビルドして検査する

リポジトリのルートで、CLI をビルドした一般ユーザーとして実行します。
Clang 18 と BPF の開発用ヘッダーを使います。

```bash
make -C sdk/examples/plugin-counter BPF_CLANG=clang-18 plugin.o
vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-counter/plugin.o --program plugin_counter
```

`passes plugin contract` と出れば静的検査は成功です。
ここまでは `vinberod` が停止していても試せます。
カーネルの verifier がプログラムを検査するのは、次の登録時です。

### slot を選んで SID に結び付ける

実験用の VM で `vinberod` を起動し、登録済みのプログラムと SID を確認します。

```bash
vinbero plugin list --type endpoint
vinbero sid list
```

同じ slot に登録すると既存のプログラムが置き換わります。
`endpoint` の slot 32 と `fc00:2::32/128` が空いていて、ほかの SID も slot 32 を参照していない場合にだけ進みます。
[plugin に割り当てられる slot](plugin-sdk.md) は `sid_endpoint_progs` が 32〜63、`headend_v4_progs`、`headend_v6_progs`、`headend_l2_progs` が 16〜31 です。

```bash
vinbero plugin register --type endpoint --index 32 \
  --prog sdk/examples/plugin-counter/plugin.o --program plugin_counter &&
vinbero sid create --trigger-prefix fc00:2::32/128 \
  --action 32 --plugin-aux-json '{"increment": 10}'

vinbero plugin list --type endpoint
vinbero sid list
```

`plugin list` に `endpoint`、`32`、`plugin_counter` が並び、`sid list` に `fc00:2::32/128` が出ることを確認します。
`--action 32` がこの SID を slot 32 に結び付け、`increment` がパケット 1 個あたりの加算量を 10 に設定します。
サーバーは plugin の BTF を使って JSON を aux のバイト列に変換します。

### 登録を解除する

`plugin unregister` だけでは SID が残ります。
この例で作成した SID を先に削除し、成功したら slot を空けます。
登録だけが成功し、SID を作成できなかったときは、自分が登録したプログラムだけを `vinbero plugin unregister --type endpoint --index 32` で外します。

```bash
vinbero sid delete --trigger-prefix fc00:2::32/128 &&
  vinbero plugin unregister --type endpoint --index 32

vinbero sid list
vinbero plugin list --type endpoint
```

両方の一覧から今回の項目が消えたことを確認します。
次は [C の実習](plugin_xdp_lab.md) で 3 台のルーターにパケットを通し、加算量の上限を変えてカウンタを読み比べます。

## 動作確認

```bash
# 管理リソース一覧 (VRF device / bridge facet / AC を 1 テーブルで表示)
vinbero vrf show

# SID / Headend 一覧
vinbero sid list
vinbero hv4 list
vinbero hv6 list
vinbero hl2 list

# FDB エントリ確認
vinbero fdb list

# BD peer
vinbero peer list --bd-id 100

# 統計
vinbero stats show                            # RX / PASS / DROP / REDIRECT / ABORTED
vinbero stats slot show --type endpoint       # builtin + plugin の slot 毎
vinbero stats slot show --plugin-only --top 10 # 人気の plugin slot
```

`hv4` / `hv6` の各 subcommand は `--vrf` を省略すると global VRF を扱います。`list` と `flush` に `--all-vrfs` を付けると全 VRF です。一覧の 2 列目が VRF です (global VRF は `global`)。headend の entry を global VRF 以外に作るには、既存の VRF を `--vrf` で指定します。存在しない VRF は拒否します。data plane はパケットを、入ってきた AC の VRF の entry で引きます。AC の無い口から入るパケットは global VRF の entry を使います ([vrf.md](vrf.md#headend-entry-の-vrf))。

```bash
vinbero hv4 create --trigger-prefix 10.0.0.0/24 --src-addr fc00::1 --segments fc00::100 --vrf tenant-a
vinbero hv4 list --vrf tenant-a
vinbero hv4 list --all-vrfs
vinbero hv4 delete --trigger-prefix 10.0.0.0/24 --vrf tenant-a
```

JSON で取りたいときは `--json` を足します (スクリプト向き):

```bash
vinbero --json sid list | jq '.[] | {prefix: .trigger_prefix, action}'
```

値が `false`、`0`、空文字列の項目も省かずに出し、空の一覧は `[]` になります。たとえば落ちている path は `vinbero --json prober status | jq '.paths[] | select(.up == false)'` で選べます。項目名は `.proto` の field 名で、enum と 64 ビット整数は数値です。出力に無い項目は、daemon が値を設定していない message か `optional` の field です (エージングしない FDB エントリの `age_ns` など)。

## 一括削除 (flush)

`flush` サブコマンドは、次の 7 つのコマンドにだけあり、エントリをまとめて削除します。`vrf` など、ほかのコマンドにはありません。`hl2` と `vt` 以外の flush は、BGP や plugin が書いたエントリを残します (`hl2` と `vt` のエントリには owner の記録がありません)。誤操作防止のため **`--yes` 必須**。`--yes=false` を渡した場合は何も削除せず、エラーで終了します。

```bash
vinbero sid flush --yes              # SID function
vinbero hv4 flush --yes              # Headend v4 (global VRF。--vrf X でその VRF、--all-vrfs で全 VRF)
vinbero hv6 flush --yes
vinbero hl2 flush --yes
vinbero peer flush --yes [--bd-id N] # BD peer (BD 単位も可)
vinbero fdb flush --yes [--bd-id N] [--keep-static]
vinbero vt flush --yes [--table-id N]
```

`--bd-id 0` と `--table-id 0` は拒否します。要求の上で 0 は「全部」を表し、ID 0 だけを選べないためです。全部を消すときはフラグを省き、ID 0 のエントリは `delete` で消します。

フラグ以外の余分な語があると、flush は何も削除せずエラーで終了します。余分な語より後ろのフラグは読まれないため、そのまま実行すると `peer flush --yes false --bd-id 100` が全 BD の peer を消してしまうからです。真偽値のフラグの値は `--yes=false` のように `=` でつなぎます。位置引数を取る `headend-group get <group-id>` と `sid hold release PREFIX...` を除き、ほかのコマンドも同じように拒否します (`help`、`--help`、`--version` は表示だけで終わり、コマンドを実行しません)。

`settings.pin_maps.enabled: true` との併用で安全な使い方:
- デモ / test 環境の reset: `sid flush --yes && hv4 flush --yes --all-vrfs && ...` で pin 済 map のエントリを消してから再投入
- FDB の再学習: `fdb flush --yes --keep-static` で動的学習エントリだけ消す
- BD 単位のマルテナント撤退: `peer flush --yes --bd-id 100 && fdb flush --yes --bd-id 100`
