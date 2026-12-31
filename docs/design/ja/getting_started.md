# クイックスタート

## 前提条件

- Linux カーネル 6.6 以上が必要です。Vinbero は XDP と、TC プログラムを取り付ける TCX を使います。なお、満杯の LPM trie の上書き修正が入っていない古いカーネル（6.6 系の 6.6.66 未満、6.7〜6.11、6.12 系の 6.12.5 未満）では、満杯の trie で既存 key の更新が `ENOSPC` になると、その key を削除して入れ直します。詳しくは [vrf.md](vrf.md#connected-prefix-と自分のアドレス) を参照してください。
- ソースからビルドするには `git`、`make`、Go 1.26.0 以上が必要です。
  以下の手順では [`mise`](https://mise.jdx.dev/) で指定のバージョンの Go を導入します。
  ビルドに使うシェルで `go` コマンドを実行できるように、先に `mise` を導入して有効にします（Bash では `eval "$(mise activate bash)"`）。
- `src/` の eBPF C コードを変更して BPF オブジェクトを `make bpf-gen` で再生成する場合のみ Docker が必要です。
- `vinberod` の実行には eBPF 操作のための root 権限が必要です。
- L3VPN の例で使う `vinbero vrf create` には、VRF device を作成できる kernel が必要です。
  Ubuntu の cloud image に `vrf` kernel module が入っていない場合は、`linux-modules-extra-$(uname -r)` を導入します。
  kernel が VRF をサポートしていないと、コマンドは `operation not supported` で失敗します。

## インストール

Linux（`amd64`）環境では、GitHub Releases のビルド済みバイナリを導入スクリプトで `/usr/local/bin` に直接配置できます。
最新リリースを入れるには `curl -fsSL https://raw.githubusercontent.com/takehaya/Vinbero/main/scripts/install_vinbero.sh | sudo bash` を実行します。
このスクリプトには `curl`、`jq`、`install` が必要です。
SDK のヘッダーも一緒に入れる場合は、`tar` を用意し、末尾の `sudo bash` を `sudo bash -s -- --with-sdk` に変更します。
CNI プラグインのバイナリ（`vinbero-cni`）は v0.2.0 以降のリリース資産から取得し、`/opt/cni/bin/vinbero` として配置します。

ソースからビルドする場合は、リポジトリを取得して次のコマンドを実行します。

```bash
git clone https://github.com/takehaya/Vinbero.git
cd Vinbero
make install-dev-pkg
make install-build-tools
# make bpf-gen            # src/ を変更したときのみ
make build
```

ビルドが完了すると `out/bin/` に、デーモンの `vinberod`、管理 CLI の `vinbero`、CNI プラグインの `vinbero-cni`、ECMP デモ用ツールの `vinbero-ecmpdemo` の4つのバイナリが生成されます。
`vinbero-cni` の配置と設定方法は [cni.md](cni.md) を参照してください。

## 最小限の設定ファイル

`vinbero.yml` には、起動時に XDP を取り付けるインターフェース、API サーバーの待受アドレス、BPF マップ容量など、起動時に固定する項目を記述します。
VRF や Bridge、SID などのリソースは起動後に API や CLI から設定することも、`vinbero.yml` に宣言しておくこともできます。
全フィールドの仕様は [configuration.md](configuration.md)、再起動時の状態の扱いは [persistence.md](persistence.md) を参照してください。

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

1 台の host で複数のルーターを動かす場合は、network namespace を分けていても、[state file、pin した map、plugin の保存先](persistence.md#1-つの-host-で複数の-vinberod) を `vinberod` ごとに分けます。
各ルーターの設定ファイルを指定して `vinberod` を起動します。

```bash
sudo ./out/bin/vinberod -c vinbero.yml
```

## CLI の使い方

`vinbero` CLI は接続先のサーバー URL を `--server`（短縮形 `-s`）または環境変数 `VINBERO_SERVER` で指定します。
以降の例では `http://localhost:8080` へ接続する前提で進めます。

別の端末でリポジトリのルートを開き、ビルドした CLI にパスを通します。

```bash
export PATH="$PWD/out/bin:$PATH"
export VINBERO_SERVER=http://localhost:8080
# あるいは vinbero -s http://localhost:8080 ... と毎回指定
```

主なサブコマンドは次のとおりです。

| コマンド | 役割 |
|---|---|
| `sid`（`sid-function`） | SRv6 endpoint 機能（`End`、`End.DT4`、`End.DT2`、[uSID / REPLACE-C-SID](usid.md) など）と SID 保留の管理 |
| `hv4` / `hv6`（`headend-v4/-v6`） | IPv4 / IPv6 トラフィックをカプセル化する Headend の管理 |
| `hl2`（`headend-l2`） | L2 フレームをカプセル化する Headend（`H.Encaps.L2`）の管理 |
| `peer`（`bd-peer`） | Bridge Domain の対向 PE（BUM 複製先）の管理 |
| `vrf` | VRF オブジェクト（Linux VRF デバイス、L2 Bridge、IRB、入力アクセス回線）の管理 |
| `device` | 稼働中のデータプレーンに対するインターフェースの実行時 attach と detach |
| `locator`（`loc`） | SRv6 locator プールと SID 割り当ての管理 |
| `vrf-bgp`（`vbgp`） | VRF や Bridge Domain と BGP Route Target の紐付け |
| `bgp` | BGP ピア、ピアグループ、経路ポリシー、認証、BFD、ローカル経路広告の管理 |
| `es`（`ethernet-segment`） | EVPN マルチホーム用の Ethernet Segment（ESI）と DF 選出の管理 |
| `sr-policy`（`srp`） | Color ベースの SR Policy の管理 |
| `mup` | モバイルユーザープレーン（BGP MUP、SAFI 85）経路の管理 |
| `fdb` | L2VPN の MAC アドレステーブル（FDB）エントリの管理 |
| `vt`（`vlan-table`） | VLAN ごとの L2 クロスコネクト（`End.DX2V`）テーブルの管理 |
| `headend-group`（`hgroup`） | Headend が参照する ECMP path group の確認 |
| `prober` | ECMP 経路の死活監視（SRv6 liveness prober）の状態確認 |
| `stats` | 全体および tail-call slot ごとの XDP 統計表示 |
| `plugin` | XDP プラグインの検証・登録・解除、および `plugin cplane` による制御プレーンプラグイン管理 |
| `completion` | bash / zsh 向けシェル補完スクリプトの出力 |

各サブコマンドの詳細なオプションは `vinbero <コマンド> --help` で確認できます。
一覧系コマンドではグローバルフラグ `--json` を付けると JSON 形式で出力します。
`vinbero --json plugin aux list` は `index` と `owner` を持つ項目の配列を出力します。
制御プレーンプラグインの稼働状態の読み方は [plugin の稼働状態を読む](plugin_status.md) を参照してください。

## L2VPN (P2MP) のセットアップ例

ここでは、2拠点のルーター（router1 と router3）が中継ルーター router2 を経由して IPv6 アンダーレイで結ばれている構成を想定します。
router2 は往路の中継に SID `fc00:2::1`、復路の中継に `fc00:2::2` を使います。
CLI で Bridge Domain 100 のマルチポイント L2VPN を組みます。
router1 は顧客ポート `eth0`、router3 は顧客ポート `eth1` で VLAN 100 のフレームを収容します。
3 台すべてで `sysctl -w net.ipv6.conf.all.forwarding=1` を実行して IPv6 転送を有効にし、ほかのルーターの SID へのアンダーレイ経路を設定します。

network namespace で generic XDP を使う場合は、ルーター間の各アンダーレイ回線に bridge を挟みます。
veth で直結すると、[ARP 要求などのフレームが flood されても届かないことがあります](configuration.md#internalbpf)。
XDP が VLAN 100 の tag を読み取れるように、各顧客 host で親の veth の TX VLAN offload を無効にします。
たとえば `eth0.100` から送信する場合は、その host の namespace で `ethtool -K eth0 txvlan off` を実行します。
実際に network namespace で動かして疎通まで試す場合は [examples/end-dt2-p2mp](../../../examples/end-dt2-p2mp/README.ja.md) を利用できます。

### 1. Bridge 作成（両端）

router1 と router3 で、VRF オブジェクト `evi-100` の L2 facet として Bridge `br100` を作成し、顧客ポートを組み込みます。
VRF オブジェクトと Bridge の関係は [vrf.md](vrf.md) を参照してください。

```bash
# router1
vinbero vrf bridge-attach \
  --vrf evi-100 --name br100 --bd-id 100 --members eth0

# router3
vinbero vrf bridge-attach \
  --vrf evi-100 --name br100 --bd-id 100 --members eth1
```

### 2. SID 登録（両端の End.DT2 と router2 の End）

router1 と router3 に、SRv6 パケットをデカプセル化して BD 100 と `br100` へ渡す `End.DT2` SID を登録します。
router2 には、中継用の SID を 2 つ登録します。

```bash
# router1: 復路の decap
vinbero sid create \
  --trigger-prefix fc00:1::2/128 \
  --action END_DT2 \
  --bd-id 100 \
  --bridge-name br100

# router2: 中継。方向ごとに SID を 1 つ
vinbero sid create --trigger-prefix fc00:2::1/128 --action END
vinbero sid create --trigger-prefix fc00:2::2/128 --action END

# router3: 往路の decap
vinbero sid create \
  --trigger-prefix fc00:3::3/128 \
  --action END_DT2 \
  --bd-id 100 \
  --bridge-name br100
```

### 3. Headend L2 設定 (両端)

両端のルーターで、顧客ポートの VLAN 100 を BD 100 に関連付けます。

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

ブロードキャストや未学習ユニキャスト（BUM）を複製して届けるため、両端で互いの対向 PE を登録します。
`--remote-src-addr` に対向 PE の外側送信元アドレスを指定すると、`End.DT2` が受信フレームから対向側の MAC アドレスを学習できます。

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

L3VPN の出口ルーター（router3）でテナント用 VRF `vrf100` を作成し、`End.DT4` SID を紐付ける例です。
`vrf create` で作成したテーブルには既定で `unreachable default` が入り、テーブルに無い宛先が誤って main テーブルへ抜けるのを防ぎます。
実際に network namespace で疎通まで試す場合は [examples/end-dt4](../../../examples/end-dt4/README.ja.md) を利用できます。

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

VRF オブジェクトの設計や参照保護の仕組みは [vrf.md](vrf.md) を参照してください。

## BGP による L3VPN / EVPN のセットアップ例

`vinberod` は `--bgp-enabled` を付けて起動するとプロセス内で GoBGP を動かします。
このフラグを省いた場合は起動時に `bgp` セクションの構文検査だけを行い、BGP speaker は起動しません。
`bgp.global.listen_port` の既定値は `-1`（着信待ちなし）なので、相手から TCP 179 の接続を受ける構成では `listen_port: 179` を設定します。

起動前に、ホスト側で次の準備を行ってください。

- `sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1` を実行し、IPv4 と IPv6 のフォワーディングを有効にします。
- 対向 PE のループバック（`next_hop`）への経路を、送信元が自ノードのループバックになるよう `src` 付きで設定します。
- 対向 PE の locator プレフィックスへのアンダーレイ経路を設定します。
- network namespace で generic XDP を使って EVPN を試すときは、PE 間に bridge を挟みます。
  veth で直結すると、L3VPN は通っても [EVPN の flood が届かないことがあります](configuration.md#internalbpf)。

次は PE 1 の設定例です。
PE 2 では `router_id`、`next_hop`、locator の `prefix`、`peers[].neighbor` を PE 2 側の値に置き換えます。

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

`--bgp-enabled` を付けて `vinberod` を起動し、L3 の VRF（`vrf100`）と L2 の Bridge Domain（`evi-100`、BD 100）に BGP の Route Target を紐付けます。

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

`auto_advertise` と `evpn_auto_advertise` を有効にすると、`vinberod` は `LOC1` から `End.DT4`、`End.DT6`、`End.DT2`、`End.DT2M` のサービス SID を自動で割り当てます。
そのうえで `vrf100` の `proto static` 経路と、`br100` で学習した MAC アドレスを対向 PE へ広告します。
なお、`redistribute static` の対象になるのは `proto static` が付いた経路だけです。
対向 PE から受信した VPNv4 経路や EVPN RT2 / RT3 も、Route Target が一致する VRF と Bridge Domain へ自動で反映されます。
VRF と `bgp.vrf_bindings` は `vinbero.yml` に直接宣言しておくこともできます。
詳細は [srv6_bgp.md](srv6_bgp.md) と [cni.md](cni.md#vinberod-側に必要な設定) を参照してください。

## カスタム XDP プラグインの追加

Vinbero では、稼働中の XDP データプレーンにカスタム eBPF プログラムをプラグインとして登録できます。
[ブラウザで登録と差し替えを試す](plugin_start.md)と、パケットを3個送ったときに slot 統計が3、プラグイン固有カウンタが30になる仕組みを確認できます。
ここでは同梱の [パケットカウンタ](../../../sdk/examples/plugin-counter/README.ja.md) をビルドし、実験用の `vinberod` に登録してから取り外す流れを示します。

### 手元でビルドして検査する

リポジトリのルートで、CLI をビルドした一般ユーザーとして実行します。
Clang 18 と BPF の開発用ヘッダーが必要です。

```bash
make -C sdk/examples/plugin-counter BPF_CLANG=clang-18 plugin.o
vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-counter/plugin.o --program plugin_counter
```

`passes plugin contract` と表示されれば、静的検査は成功です。
この検査は `vinberod` が停止していても手元で実行できます。
カーネルの BPF verifier による検証は、次の登録時に行われます。

### slot を選んで SID に結び付ける

実験用の環境で `vinberod` を起動し、現在登録されているプラグインと SID の一覧を確認します。

```bash
vinbero plugin list --type endpoint
vinbero sid list
```

使用中の slot に登録すると既存のプログラムが置き換わります。
`endpoint` の slot 32 と `fc00:2::32/128` が空いており、ほかの SID も slot 32 を参照していないことを確認してから進めます。
[プラグインに使える slot の範囲](plugin-sdk.md) は `sid_endpoint_progs` が 32〜63、`headend_v4_progs`、`headend_v6_progs`、`headend_l2_progs` が 16〜31 です。

```bash
vinbero plugin register --type endpoint --index 32 \
  --prog sdk/examples/plugin-counter/plugin.o --program plugin_counter &&
vinbero sid create --trigger-prefix fc00:2::32/128 \
  --action 32 --plugin-aux-json '{"increment": 10}'

vinbero plugin list --type endpoint
vinbero sid list
```

`plugin list` に `endpoint`、`32`、`plugin_counter` が表示され、`sid list` に `fc00:2::32/128` が追加されたことを確認します。
`--action 32` がこの SID を slot 32 に結び付け、`increment` がパケット1個あたりの加算量を 10 に設定します。
サーバーはプラグインの BTF 型情報を使って JSON をバイナリの aux データへ変換します。

### 登録を解除する

`plugin unregister` だけでは SID 側の参照が残るため、先に SID を削除し、成功してから slot を空けます。
もし `plugin register` だけが成功して SID 作成に失敗した場合は、`vinbero plugin unregister --type endpoint --index 32` で登録したプログラムだけを取り外します。

```bash
vinbero sid delete --trigger-prefix fc00:2::32/128 &&
  vinbero plugin unregister --type endpoint --index 32

vinbero sid list
vinbero plugin list --type endpoint
```

両方の一覧から今回の項目が消えたことを確認します。
実際に3台のルーターへパケットを流して加算量を変更する手順は [C で XDP plugin を作る](plugin_xdp_lab.md) にまとめています。

## 動作確認

稼働中の `vinberod` の状態は、次のコマンド群で確認できます。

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

`hv4` と `hv6` の各サブコマンドは、`--vrf` を省略すると `global` VRF を対象にします。
`list` と `flush` に `--all-vrfs` を付けるとすべての VRF を対象にします。
`global` 以外の VRF に Headend エントリを作る場合は、作成済みの VRF 名を `--vrf` で指定します。
データプレーンは、パケットが入ってきたアクセス回線（AC）の VRF でテーブルを検索し、AC の無いインターフェースから入ったパケットは `global` VRF を使います。詳細は [vrf.md](vrf.md#headend-entry-の-vrf) を参照してください。

```bash
vinbero hv4 create --trigger-prefix 10.0.0.0/24 --src-addr fc00::1 --segments fc00::100 --vrf tenant-a
vinbero hv4 list --vrf tenant-a
vinbero hv4 list --all-vrfs
vinbero hv4 delete --trigger-prefix 10.0.0.0/24 --vrf tenant-a
```

スクリプトで結果を処理したい場合は、グローバルフラグ `--json` を付けて JSON 出力に切り替えられます。

```bash
vinbero --json sid list | jq '.[] | {prefix: .trigger_prefix, action}'
```

JSON の項目名は `.proto` のフィールド名と一致し、一覧が空の場合は通常 `[]` が返ります。`vinbero --json device list` の場合は `{"devices": []}` です。
配列だけを出力するには `vinbero device list --json-array` を使います。
たとえば障害中のパスを抽出する場合は、`vinbero --json prober status | jq '.paths[] | select(.up == false)'` のように絞り込めます。

## 一括削除 (flush)

`flush` サブコマンドは、次の7つのコマンドで利用でき、エントリをまとめて削除します。
`vrf` など、ほかのリソースコマンドにはありません。
`hl2`、`vt`、`fdb`、`peer` 以外の `flush` は運用者が登録したエントリだけを削除します。
`peer flush` は運用者が登録した peer と、その peer の先に動的に学習した remote MAC を削除します。
`fdb flush` は BGP や plugin が所有するエントリを残し、動的に学習した MAC を削除します。`--keep-static` を省くと静的なエントリも削除します。
誤操作を防ぐため `--yes` の指定が必須です。真偽値フラグに値を明示する場合は、`--yes=false` のように等号でつないで指定します。

```bash
vinbero sid flush --yes              # SID function
vinbero hv4 flush --yes              # Headend v4 (global VRF。--vrf X でその VRF、--all-vrfs で全 VRF)
vinbero hv6 flush --yes
vinbero hl2 flush --yes
vinbero peer flush --yes [--bd-id N] # BD peer (BD 単位も可)
vinbero fdb flush --yes [--bd-id N] [--keep-static]
vinbero vt flush --yes [--table-id N]
```

`--bd-id` や `--table-id` を省略すると全 ID が対象になります。ID 0 だけを削除したい場合は `flush` ではなく個別の `delete` を使ってください。
また、フラグの後ろに余分な位置引数が混ざった場合、CLI は安全のため何も削除せずエラーで終了します。

`settings.pin_maps.enabled: true` と組み合わせると、次のように安全に状態を初期化できます。

- デモ環境やテスト環境のリセットでは、`sid flush --yes && hv4 flush --yes --all-vrfs` のように pin 済みマップの中身だけを消して再投入できます。
- FDB の再学習を行いたいときは、`fdb flush --yes --keep-static` で動的学習エントリだけを削除できます。
- 特定の Bridge Domain を撤去するときは、`peer flush --yes --bd-id 100 && fdb flush --yes --bd-id 100` で対象 BD だけを片付けられます。
