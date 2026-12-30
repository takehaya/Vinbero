# Cplane と Dplane の独自 behavior

サービスを BGP で広告します。
その Dplane の endpoint は、設定した外側 IPv6 の source prefix から来たパケットを受け付けてから、VRF へ decap します。
Cplane の controller は、native で実行するときも WASM で実行するときも同じ Go の実装を使います。
Dplane はどちらの場合も eBPF program です。

```text
host1                 PE1                     PE2                  host2
10.1.0.10 ---- Cplane receiver ===== Cplane advertiser ---- 10.2.0.10
                H.Encaps             source-prefix filter
                                     -> End.DT4 -> vrf-cust
```

PE2 は service SID を割り当て、`10.2.0.0/24` を endpoint behavior `0x8001` 付きで広告します。
PE1 はその経路を受信し、その SID を指す headend の entry を `vrf-cust` に設置します。
PE1 の `eth2` は `vrf-cust` の access circuit なので、CE からのパケットはその VRF で引かれます。
そのために `pe1.json` は `routing.headend_vrf` を設定し、登録では `--vrf vrf-cust` を grant します。
PE2 の endpoint は外側 IPv6 の source が `fd00:100::/128` のパケットを許可し、そのあと host の VRF grant を使って End.DT4 を呼び出します。
この source は `LOC1` から導いた PE1 の headend の source で、`headend-v4 list --vrf vrf-cust` に表示されます。
BGP の next hop `2001:db8:ff::1` とは異なります。
顧客の経路は `vrf-cust` にしかないので、ping が成功すれば decap と配送も検証できたことになります。
戻り方向は通常の VPN 経路と built-in の End.DT4 を使います。
source prefix の policy は PE2 の中だけで使うものです。
BGP では広告されず、暗号による認証でもありません。

## ビルドして検査を実行する

この checkout から、互いに対応する daemon、Cplane の WASM module、Dplane の ELF をビルドします。

ほかの Vinbero が動いていない専用の Linux VM を使ってください。

```sh
mise install
make build cplane-custom-cdplane-behavior
make -C sdk/examples/plugin-custom-cdplane-behavior BPF_CLANG=clang-18
cd examples/custom-cdplane-behavior
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

host には root 権限が必要です。
Linux が対応している必要のある機能は、network namespace、veth、VRF、generic XDP です。
Debian/Ubuntu では `iproute2`、`iputils-ping`、`jq`、`clang-18`、`libbpf-dev`、`libelf-dev` と、`bpftool` を提供するパッケージを入れます。
Ubuntu 24.04 では `linux-tools-generic` を入れます。
`bpftool` は仮想パッケージです。
システムの wrapper に実行中のカーネル用の tools がないときは、テストはバージョン番号の付いたバイナリを使えます。
別の実行ファイルを選ぶには `sudo BPFTOOL_BIN=/absolute/path/to/bpftool ./test.sh` を実行します。
カーネルが VRF を直接提供していない場合は `vrf` モジュールをロードします。

テストは 4 つの namespace と、実際に動く 2 つの daemon を使います。
native → WASM → native の切り替えと、backend ごとの policy の許可 → 拒否 → 復元を検証します。
定常状態のトラフィックとカウンタ、登録解除の後の withdraw も検証します。
policy を変えても service SID と Dplane の program は変えず、拒否している間も headend と SID が残っていることを確認します。
backend を切り替えた前後で、daemon のプロセスと BGP の socket が同じものであることも確認します。
更新中のパケットロスは測りません。

## 対話的に変更を試す

同じラボを起動し、その daemon を動かしたままにします。

```sh
sudo ./setup.sh
sudo ./test.sh --interactive
```

その端末は開いたままにします。
このコマンドは、ログ、使用中の JSON ファイル、用意済みの拒否用の policy を収めたディレクトリを表示します。
別の端末で、この example のディレクトリに移動します。
付属の [PE1 の設定](pe1.json) と [PE2 の設定](pe2.json) を、編集できる policy ファイルとして使います。

```sh
# 既定は native です。wrapper は各 PE の明示的な grant を保ちます。
sudo ./apply.sh pe1 pe1.json
sudo ./apply.sh pe2 pe2.json
sudo ip netns exec cpdp-host1 ping -c 3 -W 1 10.2.0.10
```

応答が 3 つ返るはずです。
新しい daemon には native の実装 `custom-cdplane-behavior` が含まれている必要があります。
古い daemon では、その実装は使えないと報告されます。
PE1 の behavior と受信する prefix は登録時に指定します。
[pe1.json](pe1.json) の `routing.headend_vrf` で、受信した経路の headend エントリを置く VRF に `vrf-cust` を指定します。
PE2 の policy では、広告する prefix と next hop に加え、decap 先の VRF と endpoint policy だけを指定します。
locator、VRF、slot は登録から決まります。

PE1 からのトラフィックを拒否するには、変更した policy を保存して PE2 に適用します。

```sh
jq '.endpoint.allowed_underlay_prefix = "fd00:100::bad/128"' pe2.json > /tmp/pe2-deny.json
sudo ./apply.sh pe2 /tmp/pe2-deny.json
sudo ip netns exec cpdp-host1 ping -c 2 -W 1 10.2.0.10
```

設定が収束した後は、応答が返らず、ping の終了ステータスが 1 になるはずです。
これで変わるのは許可対象となる外側トンネルの送信元であり、Host1 の内側 IPv4 送信元ではありません。
同じ操作で、正しく動くと分かっている policy に戻します。

```sh
sudo ./apply.sh pe2 pe2.json
sudo ip netns exec cpdp-host1 ping -c 3 -W 1 10.2.0.10
```

WASM を使うには、登録名、権限、JSON ファイルはそのままにして、もう一方の backend を選びます。

```sh
sudo ./apply.sh pe1 pe1.json wasm
sudo ./apply.sh pe2 pe2.json wasm
sudo ip netns exec cpdp-host1 ping -c 3 -W 1 10.2.0.10
# まったく同じ policy ファイルを使って native に戻します。
sudo ./apply.sh pe1 pe1.json native
sudo ./apply.sh pe2 pe2.json native
```

`apply.sh` がするのは、このラボ用の完全な CLI の登録要求を渡すことだけです。
policy の JSON を解釈することも、権限を推測することも、失敗した更新を自動で元に戻すこともしません。
登録が成功したことは、設定が受理されたことを意味します。
転送は収束を待ってから確認します。
JSON の設定が不正なら、実行中の controller を置き換える前に拒否されます。
それ以外の実行時の失敗や資源の失敗では、再試行や、一部だけ適用された状態が残ることがあります。
daemon のログを調べ、必要なら正しく動く policy に戻します。
endpoint の policy を変えると、SID の aux はその場で書き換わります。SID は address と経路を保ちます。
`routing.decap_vrf` を変えると SID は新しい address に引き継がれ、store が無効なら拒否されます。`routing.locator` を変えると新しい address に移ります。
更新中のパケット損失は計測しておらず、無損失での切り替えは保証対象外です。
古い aux の index は 1 秒後に解放されます。backend を切り替えると controller の instance が変わります。

## 動いているものを確認する

対話的なラボを開いている間に、この example のディレクトリから次のコマンドを実行します。

```sh
sudo ip netns exec cpdp-pe2 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  plugin cplane stats --name custom-cdplane-behavior
sudo ip netns exec cpdp-pe2 ../../out/bin/vinbero -s http://127.0.0.1:8082 sid list
sudo ip netns exec cpdp-pe1 ../../out/bin/vinbero -s http://127.0.0.1:8082 headend-v4 list --vrf vrf-cust
```

stats は、backend、実行状態、保留中の宣言、所有する SID と広告の数を報告します。
収束後、PE2 は SID を 1 つ、広告を 1 つ所有しているはずです。
PE1 の `vrf-cust` の headend の entry には、その SID を指す `10.2.0.0/24` があるはずです。
これらの観測で分かるのは準備が整ったことです。
設定した behavior のとおりに動くことは、パケットを送って確かめます。
登録に失敗したら、まずエラーが示す field と、native または WASM の artifact のバージョンを確認します。
登録は成功してもトラフィックが通らないときは、SID や headend の状態と BGP セッションを確認してください。あわせて underlay の送信元と、ラボが表示した daemon ログも確認します。

instance が 1 つだけのこのラボでは、任意で policy のカウンタを次のように確認できます。
システムの wrapper が動かない場合は、下の `bpftool` を、対話的なテストが表示した実行ファイルに置き換えます。

```sh
sudo bpftool -j map dump name cdplane_policy |
  jq '[.[] | (.formatted // .) | {decision: .key, packets: ([.values[].value] | add)}]'
```

decision 0 は policy が許可した数を、decision 1 は拒否した数を数えます。
許可は、prefix の検査を通ったことを意味します。
パケットが届くかどうかは、そのあとも End.DT4 と host の VRF grant で決まります。
同じ plugin を複数ロードしている場合は、名前で引かずに、正しい map の ID を特定します。

## 既存の環境に登録する

ラボの wrapper は、普通の CLI コマンドに展開されます。
PE1 と PE2 でそれぞれ、リポジトリのルートから次のコマンドを実行します。
daemon、BGP の session、locator、VRF は設定済みとします。
トポロジに合わせて変えるときは、policy だけでなく明示的な grant も変えます。
policy の field は権限を与えません。

PE1 では次のように登録します。

```sh
vinbero plugin cplane register --name custom-cdplane-behavior \
  --config examples/custom-cdplane-behavior/pe1.json --behavior 0x8001 --family vpnv4 --tick-ms 1000 \
  --capability headend --headend-prefix 10.2.0.0/24 --vrf vrf-cust
```

PE2 では、Dplane の ELF をロードしてから登録します。

```sh
vinbero plugin register --type endpoint --index 32 \
  --prog sdk/examples/plugin-custom-cdplane-behavior/plugin.o \
  --program plugin_custom_cdplane_behavior
vinbero plugin cplane register --name custom-cdplane-behavior \
  --config examples/custom-cdplane-behavior/pe2.json --behavior 0x8001 --family vpnv4 --tick-ms 1000 \
  --capability advertise --capability local_sid \
  --vrf vrf-cust --locator LOC2 --endpoint-slot 32
```

既定では native が選ばれ、実装の ID は `--name` から取ります。
WASM を使うときは、Cplane の登録コマンドに `--wasm out/cplane-custom-cdplane-behavior.wasm` を加え、ほかの grant はすべてそのままにします。
policy を変更するときや backend を切り替えるときは、登録コマンドを省略せずに完全な形でもう一度実行してください。
省いた権限は、前の登録から引き継がれません。
JSON の field は [Cplane の SDK example](../../sdk/examples/cplane-custom-cdplane-behavior/README.ja.md) で説明しています。
内部の aux の layout と SID の手動設定は [Dplane の example](../../sdk/examples/plugin-custom-cdplane-behavior/README.ja.md) で説明しています。

## plugin を削除する

既存の環境では、まず広告する側の Cplane を登録解除し、その経路と SID が消えるのを待ってから、Dplane の program を外します。

```sh
# PE2
vinbero plugin cplane unregister --name custom-cdplane-behavior
vinbero sid list
# PE1: service の headend が消えたことを確かめてから、受信側を外します。
vinbero headend-v4 list --vrf vrf-cust
vinbero plugin cplane unregister --name custom-cdplane-behavior
# PE2: withdraw を確かめた後で実行します。
vinbero plugin unregister --type endpoint --index 32
```

対話的なラボでは、Ctrl-C でそのラボが起動した daemon が止まります。
そのあと `sudo ./teardown.sh` を実行して namespace を削除します。
自動テストは、daemon を止める前に plugin の withdraw を確認します。

この example は `cpdp-*` という namespace の名前を予約し、既存の namespace の置き換えは拒否します。
ラボが止めるのは自分で起動した daemon のプロセスだけで、ラボごとに一意な `/tmp/vinbero_cpdp.*` のログと資源の状態は残します。
制御プレーンの plugin の永続化と BPF map の pin は無効です。
XDP plugin の登録は別に、状態ファイルと同じディレクトリにある `xdp-plugins/` に記録されます。
対話モードを Ctrl+C で終えた後も記録は残りますが、次の実行では新しい作業ディレクトリを使います。
teardown は、プロセスが残っている間は namespace の削除を拒否します。
