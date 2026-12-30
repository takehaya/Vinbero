# Vinbero Plugin SDK

Vinbero の plugin SDK を使うと、vinbero を変更せずに vinbero を拡張できます。
SDK は data plane と control plane の 2 つに分かれており、plugin はその片方だけを使っても両方を使ってもかまいません。

data plane plugin は、予約された PROG_ARRAY の slot で動く eBPF object です。
独自の tail call 先を加えて、XDP の data plane を拡張します。
この文書の大半は data plane plugin の説明です。

control plane plugin は、BGP の経路を観測し、転送状態、local SID、広告を宣言することで、経路制御のロジックを拡張します。
WebAssembly module をアップロードすれば、daemon を再ビルドせずに、`vinberod` の稼働中にそのロジックを追加、upgrade できます。
共有の Go controller を daemon に静的リンクし、native backend から登録することもできます。
WASM の手順と backend の選び方は、後述の [Control plane plugin](#control-plane-plugin) から読んでください。
[context route API](cplane-route-api.ja.md) は、許可された View、型付きの経路の join、所有者を持つ composition の出力を加えます。

plugin の登録と登録解除は、Connect RPC の `PluginService` API か `vinbero plugin` CLI で行います。
新しい eBPF と WASM のコードは artifact として渡します。
native の登録では、daemon にコンパイル済みの実装を選びます。

FDB を読む data plane plugin は、これらの header でビルドし直してください。
一貫した 1 つの転送の snapshot を得るには `fdb_read_forward()` を使い、peer を引くときは lookup key の BD ID を使います。
field を別々に load すると、同時に起きた MAC 学習の更新が混ざることがあります。
local の entry（`is_remote` が 0）は、remote の entry が `peer_index` を置く場所に回線の VLAN（`vlan_id`）を持つので、peer の index として読む前に `is_remote` を確かめます。
FDB の map の layout は 32 byte のままなので、pin 済みの既存の map を移行する必要はありません。

`headend_v4_map` と `headend_v6_map` の key は `struct headend_v4_key` と `struct headend_v6_key` で、形は `{prefixlen, instance, addr}` です。
`instance` は big-endian の vrf_id で、`prefixlen` はアドレスの prefix の前にあるその 32 bit も含めて数えます。
data plane はパケットを入口の VRF で引き、別の VRF で引き直すことはありません。
入口の VRF は `tailcall_ctx.vrf_id` で、access circuit の無い port では 0 です。
このため、パケットの宛先で引くときは、`instance` にその vrf_id を入れ、`prefixlen` を 64 (IPv4) か 160 (IPv6) にします。
`<vinbero/maps.h>` はすべての共有 map を宣言するので、data plane plugin はこれらの header (`VINBERO_SDK_VERSION` 8) でビルドしてください。
登録は、headend map の key の型か大きさが違う ELF を拒否します。
kernel は、`fdb_map`、`headend_l2_ext_map`、`tailcall_ctx_map` を除く read-only の共有 map への store をすべて拒否します。
例外の 3 本のうち、`fdb_map` と `tailcall_ctx_map` への store は、`ro_enforce` の設定によらず登録時の validator が拒否します。
`headend_l2_ext_map` への store は、`plugin validate` と `enforce` モードでは拒否されます。`warn` モードでは log に記録したうえで load を試みますが、kernel が拒否する場合もあります。
詳しくは plugin SDK の設計資料を参照してください。
lookup の例と raw の key の layout は [plugin-sdk.md](../docs/design/ja/plugin-sdk.md#headend-map-の-key) を参照してください。

## slot の範囲

plugin の範囲より下の index には、built-in の behavior (enum の値と同じ index) と今後のための空きがあります。
そこには plugin を登録できません。

| map                  | `--type`     | built-in と予約       | plugin    |
|----------------------|--------------|-----------------------|-----------|
| `sid_endpoint_progs` | `endpoint`   | 0-31                  | 32-63     |
| `headend_v4_progs`   | `headend_v4` | 0-15                  | 16-31     |
| `headend_v6_progs`   | `headend_v6` | 0-15                  | 16-31     |
| `headend_l2_progs`   | `headend_l2` | 0-15                  | 16-31     |

L2 headend の dispatcher が扱うのは、mode が H.Encaps.L2 か H.Encaps.L2.Red の circuit のフレームだけです。
この判定は `src/headend/srv6_headend.h` の `headend_should_encaps_l2_any` にあります。
tail call の index には、`src/dispatch/l2_headend.c` で encap 先に選んだ entry の mode を使います。
このため dispatcher が `headend_l2` の slot に登録した plugin を呼ぶのは、mode にその slot の番号を指定した BD peer を経由するときだけです。
宛先 MAC の FDB entry がその peer を指す unicast のフレームで呼ばれます。headend の plugin が tail call で渡すこともできます。

## 戻りの契約

plugin の終了方法は 2 通りです。`tailcall_epilogue(ctx, action)` を通って return する leaf として終えるか、登録された種類の vinbero の PROG_ARRAY へ `bpf_tail_call` する handoff として終えます。
tail call 先は、endpoint の slot からは `sid_endpoint_progs`、headend の slot からは `headend_v4_progs`、`headend_v6_progs`、`headend_l2_progs` のどれかで、`service_return_progs` にはどこからも tail call しません。
server の validator は、どちらも満たさない ELF を拒否します。
validator はさらに、entry 関数の各 exit の手前 64 命令以内に `tailcall_epilogue` の呼び出しか `bpf_tail_call` があることを求め、entry 関数そのものの中の呼び出しだけを見ます。
`__noinline` の関数を通してパケットを渡し、epilogue を呼ばずに return する entry は拒否されます。
例外は、別の経路の epilogue の呼び出しか tail call が、たまたまその 64 命令以内にある場合です。
検査は経路ではなく、object file の中の距離で判断するためです。
そのような関数は `__always_inline` にするか、`bpf_tail_call` を entry に置いたままにしてください。
詳しくは `docs/design/ja/plugin-sdk.md` を参照してください。

`endpoint` の plugin が `sid_endpoint_progs` の組み込み slot にパケットを渡すとき、組み込み側は plugin の SID の `sid_aux_entry` を読みません。各組み込み behavior の動作は次のとおりです。

- 固有の aux を必要とする behavior（`End.X` / `End.DX2` / `End.DX2V` / `End.DT2` / `End.DT2M` / `End.M.GTP4.E` / `End.M.GTP6.E` / service proxy / uSID / `REPLACE-CSID`）は、aux が `NULL` になるため drop します。
- `End.B6` と `End.B6.Encaps` は SRH があるときだけ drop し、SRH が無ければ kernel に渡します。
- 組み込みの L3 decapsulation（`End.DT4` / `End.DT6` / `End.DT46` / `End.DX4` / `End.DX6`）は、decapsulation 先の VRF を `plugin_endt_vrf_map` だけから読みます。この grant を設定できるのは `decap_vrf` 付きで local SID を確保した control plane plugin だけです。grant が無ければ、`vinbero sid create` で作った plugin の SID も含めて drop します。
- 組み込みの `End`、`End.AN`、`End.T` は、SRH が正しく、`Segments Left > 0` で Hop Limit が 2 以上なら segment list を進めます。
- `USD` flavor で segment list の終端に達したときの挙動は、SRH の有無で分かれます。SRH 無し（reduced encap）では、IPv4 / IPv6 の payload に同じ VRF grant が必要で、無ければ drop します。Ethernet の payload はそのまま通します。SRH あり（`Segments Left == 0`）では、VRF grant 無しに入口 interface の table で IPv4 / IPv6 の payload を decapsulate します。なお、`USD` flavor と grant を同時に設定する API はありません。`vinbero sid create` は flavor だけを、control plane plugin の local SID は grant だけを設定できます。

plugin は `VINBERO_PLUGIN(name)` マクロで書くことを推奨します。
このマクロは、必ず `tailcall_epilogue` を通って return する `SEC("xdp")` のラッパーを生成します。

```c
#include <vinbero/plugin.h>
#include <vinbero/maps.h>

VINBERO_PLUGIN(my_plugin)
{
    if (tctx->l3_offset > 22)
        return XDP_DROP;
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
```

## インストール

方法は 2 つあります。

### release tarball から入れる (plugin 作者に推奨)

```bash
curl -L https://github.com/takehaya/Vinbero/releases/download/vX.Y.Z/vinbero-sdk-vX.Y.Z.tar.gz \
  | sudo tar xz -C /usr/local/
```

次のものがインストールされます。

- `/usr/local/include/vinbero/*.h` は公開 ABI の header です。
- `/usr/local/include/core/*.h` は、公開 header が参照する内部の header です。
- `/usr/local/include/vinbero/Makefile.plugin` は、plugin の project 用のビルドのテンプレートです。
- `/usr/local/share/vinbero-sdk/{README.md,LICENSE}` は、SDK の概要とライセンスです。
- `/usr/local/share/vinbero-sdk/proto/vinbero/v1/cplane_plugin.proto` は、control plane の wire の契約です。

例と Go package は repository にあり、tarball ではインストールされません。
同梱の README は、SDK をビルドした source の commit における repository の文書にリンクします。
Git の metadata 無しでビルドしたときは `main` にリンクします。

### ソースツリーから入れる (vinbero 開発者向け)

```bash
git clone https://github.com/takehaya/Vinbero
cd Vinbero
sudo make install-sdk
```

この target は、working tree から C の header とビルドのテンプレートをインストールします。
文書、例、Go package は、この checkout のものを使ってください。

## ビルド

ビルドには `clang` と libbpf の header が必要です (Ubuntu では `clang` と `libbpf-dev`)。

1. SDK のテンプレートを include する 1 行の Makefile を作ります。
   ```
   echo 'include /usr/local/include/vinbero/Makefile.plugin' > Makefile
   make
   ```
   テンプレートは、ディレクトリ内のすべての `*.c` から `*.o` をビルドします。
   ソースツリーの中での書き方は `sdk/examples/*/Makefile` を参照してください。
   その Makefile は、ローカルでビルドするために `VINBERO_SDK_ROOT` と `VINBERO_CORE_ROOT` を上書きしています。
2. アップロードする前にローカルで検証します。
   ```
   vinbero plugin validate --prog plugin.o --program my_plugin --type endpoint
   ```
3. 稼働中の vinbero に登録します。
   ```
   vinbero -s http://localhost:8080 plugin register \
       --type endpoint --index 32 --prog plugin.o --program my_plugin
   ```
   daemon は登録を state file の隣に記録し、plugin が登録解除されるまで、起動のたびに同じ ELF を同じ slot に load し直します。
   plugin 自身が所有する map は、再起動の後は ELF の初期値から始まります。

## plugin aux で SID ごとの設定を渡す

plugin は、SID ごとの設定を `sid_aux_entry.plugin_raw` (256 byte) から読めます。
plugin のソースに対応する struct を宣言し、clang がその型を BTF に残すように anchor します。

```c
#include <vinbero/plugin.h>
#include <vinbero/types.h>

struct my_plugin_aux {
    __u32            limit;
    vinbero_mac_t    match_mac;
    struct vinbero_ipv6_prefix_t source;
};
VINBERO_PLUGIN_AUX_TYPE(my_plugin, my_plugin_aux);
```

plugin の本体では、`TAILCALL_AUX_LOOKUP` で aux を取得し、`VINBERO_PLUGIN_AUX_CAST` で cast します。

```c
TAILCALL_AUX_LOOKUP(tctx, aux);
if (aux) {
    struct my_plugin_aux *cfg =
        VINBERO_PLUGIN_AUX_CAST(struct my_plugin_aux, aux);
    ...
}
```

CLI から SID に aux のデータを付ける方法は次の 3 つで、1 つの SID にはどれか 1 つしか使えません。

```
# A) inline JSON。server が plugin の BTF で encode し、aux は SID と一緒に持つ
vinbero sid create --trigger-prefix fc00::100/128 --action 32 \
  --plugin-aux-json '{"limit": 100,
                      "match_mac": "aa:bb:cc:dd:ee:ff",
                      "source": "fc00:1::/64"}'

# B) hex の byte 列。BTF を通さず、呼び出し側があらかじめ encode する
vinbero sid create --trigger-prefix fc00::101/128 --action 32 --plugin-aux-hex <hex>

# C) 別に確保した独立 aux を参照する
IDX=$(vinbero plugin aux alloc --map-type endpoint --slot 32 \
        --json '{"limit":200}' | cut -d= -f2)
vinbero sid create --trigger-prefix fc00::200/128 --action 32 --plugin-aux-index "$IDX"
```

SDK の well-known な typedef である `vinbero_mac_t`、`vinbero_ipv4_t`、`vinbero_ipv6_t`、`vinbero_ipv4_prefix_t`、`vinbero_ipv6_prefix_t` は、それぞれの自然な文字列の形から parse されます。
素の配列と整数は、hex か 10 進の文字列、または JSON の数値を受け付けます。

### 独立 aux のライフサイクル

`vinbero plugin aux` の subcommand は、SID の作成とは別に aux の entry を管理します。
各 entry は owner tag (`plugin:v1:<map_type>:<slot>`) を持ち、その entry を確保した slot だけが操作できます。

```
vinbero plugin aux alloc  --map-type endpoint --slot 32 --json '{...}'
vinbero plugin aux update --map-type endpoint --slot 32 --index 1 --json '{...}'
vinbero plugin aux get    --map-type endpoint --slot 32 --index 1
vinbero plugin aux list   --map-type endpoint --slot 32 --match-slot
vinbero plugin aux free   --map-type endpoint --slot 32 --index 1
vinbero plugin aux purge  --map-type endpoint --slot 32
```

`PluginUnregister` は slot が持つ aux の index を解放しません。`purge` は plugin が登録されていない slot にだけ使え、登録中は `FailedPrecondition` を返すので、`vinbero plugin unregister` の後に実行するか、先に個別の index を `free` してください。SID が参照している index は残して報告され、解放または `purge` されるまでは、その slot に次に登録した plugin が引き継ぎます。

独立 aux の entry は、`settings.pin_maps.enabled` が true でない限り、daemon の再起動を跨いで保存されません。
詳しくは [`docs/design/ja/persistence.md`](../docs/design/ja/persistence.md) を参照してください。

### Go の client ラッパー

Go の controller 向けに、`sdk/go/plugin` に小さな型付きのラッパーがあります。

```go
import "github.com/takehaya/vinbero/sdk/go/plugin"

aux := plugin.NewPluginAux[MyAuxStruct](client, "endpoint", 32)
idx, _ := aux.Alloc(ctx, MyAuxStruct{Limit: 100})
v, _   := aux.Get(ctx, idx)
_       = aux.Free(ctx, idx)
```

`MyAuxStruct` は、固定サイズで host byte order の、C の struct と互換な layout でなければなりません。
wire 上の raw bytes から `encoding/binary` で decode されるためです。
`encoding/binary` は field を詰めて読むため、C の struct で member の前にある padding は `_` field として宣言します。packed の C struct に対応する型では、代わりに `_ plugin.Packed` field を宣言します。
member の前に padding がある型には、`Get` がエラーを返します。

## ディレクトリ

- `c/include/vinbero/` は公開の C header です。
  vinbero の内部 header を再 export したもので、安定した API の面として扱ってください。
- `c/Makefile.plugin` は、plugin の ELF 用のビルドのテンプレートです。
- `examples/plugin-counter/` は、aux で増分を決めるパケットカウンタで、3 台のルータによる E2E のデモです。
- `examples/plugin-acl-prefix/` は、aux (`vinbero_ipv6_prefix_t`) で動く source prefix の ACL で、3 台のルータによる E2E のデモです。
- `examples/simple-acl/` は、hash map による IPv6 の source の ACL で、`CALL_WITH_CONST_L3` helper のデモです。
  `pkg/bpf/plugin_slot_forward_test.go` が実行して確かめます。
- `examples/plugin-end/` は、SRv6 End を endpoint の plugin として書き、パケットの書き換えを subprogram で行う例です。
  `pkg/bpf/plugin_slot_bench_test.go` が built-in の End と比べます。
- `examples/plugin-h-encaps/` は、IPv4 の SRv6 H.Encaps を headend_v4 の plugin として書いた例です。
  同じテストが組み込みの H.Encaps と比べます。
- `examples/plugin-counter-l2/` は、`headend_l2` の slot で BD ごとにフレームを数え、組み込みの H.Encaps.L2 に渡す例です。
- `examples/plugin-custom-sh/` は、`<vinbero/headend_l2_helpers.h>` を使って `headend_l2` の slot で送信側の EVPN split horizon を行う例です。
- `examples/plugin-custom-behavior/` は、`examples/cplane-custom-behavior/` と対になる独自 endpoint behavior の data plane 側で、VRF grant を通じて組み込みの End.DT4 に渡します。
- `examples/plugin-custom-cdplane-behavior/` は、`examples/cplane-custom-cdplane-behavior/` と対になり、BTF aux の外側 IPv6 送信元 prefix の条件を通ったパケットを組み込みの End.DT4 に渡す例です。
- `examples/plugin-opaque-session/` は、`examples/cplane-opaque-session/` と対になり、raw aux の session 引数と一致する 32 bit の SID 引数を持つパケットを組み込みの End.DT4 に渡す例です。
- `examples/plugin-counter-evil/` と `examples/plugin-slot-evil/` は、`make sdk-test-negative` が検証する負の例です。

## 観測

- 登録済みの plugin の program 名、aux の型、map の分類を表示します。
  ```
  vinbero plugin list                  # MAP_TYPE / SLOT / PROGRAM / AUX_TYPE / REGISTERED
  vinbero plugin list --type endpoint  # PROG_ARRAY で絞り込む
  vinbero plugin list -v               # owned / shared RO / shared RW の map を展開する
  ```
- 全体の XDP / TC カウンタ (入口で 1 回数える RX、action ごとの合計 PASS / DROP / REDIRECT / ABORTED、split horizon、BUM、decap、hand-over、drop 理由ごとのカウンタ) を表示します。事象を数えるカウンタは、同じパケットを複数に計上します。
  ```
  vinbero stats show
  ```
- slot ごとの呼び出しカウンタを、built-in と plugin について関数名のラベル付きで表示します。
  ```
  vinbero stats slot show                  # 全 slot、packets>0
  vinbero stats slot show --type endpoint  # 1 つの PROG_ARRAY だけ
  vinbero stats slot show --plugin-only    # plugin の slot だけ
  vinbero stats slot show --top 10         # 多く呼ばれた slot から順に
  ```
  `vinbero.yml` に `enable_stats: true` が必要です。
  plugin の slot には、登録内容に基づいて `plugin:<program_name>` のラベルが付きます。

パケットのキャプチャや詳しい調査には、外部の `bpf-ninja` ツールを使ってください。
そのために SDK が BPF 側の計装を求めることはありません。


## Control plane plugin

control plane plugin は BGP の event を受け取り、install、広告、確保してほしい状態を宣言します。
その WASM artifact は動的な拡張点です。
operator は、daemon を再ビルドも再起動もせずに、API から新しい経路制御のロジックをロードできます。
host は、許可された宣言を既存の転送と BGP の仕組みに適用します。
WASM は daemon の wazero runtime の中で動き、plugin が kernel でパケットを処理することはありません。

### WASM の observer をロードする

control plane SDK を含む checkout と、その `go.mod` が対応する version の Go を使います。
開発用の toolchain は `mise.toml` に記録してあります。
`vinbero` を `PATH` に置き、CLI の server address で稼働中の daemon に接続できる状態で、repository root から次のコマンドを実行します。

```sh
make cplane-bgp-observer
vinbero plugin cplane register --name route-audit \
  --wasm out/cplane-bgp-observer.wasm --family evpn
vinbero plugin cplane stats --name route-audit
```

この module は経路の event を log に出し、書き込みの capability を要求しません。
このため、転送状態の install も経路の originate もできません。
BGP の peer と、選んだ address family は別に設定します。
登録は受信した event を購読しますが、session は確立しません。
コードは `--wasm` が渡すので、登録名の `route-audit` が native の実装を指している必要はありません。
入力の要件と log の形式は [observer の例](examples/cplane-bgp-observer/README.ja.md) を参照してください。

upgrade するには、新しい module をビルドし、同じ名前と、必要な設定と grant で登録し直します。
この observer を取り除くには次のようにします。

```sh
vinbero plugin cplane unregister --name route-audit
```

書き込みを行う plugin では、置換とクリーンアップの扱いが、入力の権限、設定、所有する出力によって変わります。
同じ名前での置換は互換性のある転送状態を保持できますが、無条件に無損失の引き継ぎを保証するものではありません。
その条件は [lifecycle の説明](../docs/design/ja/cplane-plugin.md#lifecycle) に定めてあります。

### backend を選ぶ

| | WASM | Native |
| --- | --- | --- |
| 登録時に渡すコード | `--wasm` で渡す `.wasm` ファイル | daemon の実装 catalog にすでにある ID |
| controller のコードの追加と更新 | module をビルドし直し、稼働中の daemon に登録する | daemon をビルドし直して deploy する |
| 実行の境界 | guest の linear memory の上限と call timeout | プロセス内での実行と協調的な中断 |
| Go の controller のソース | 共有の controller package を guest の adapter から呼ぶ | 同じ package を native の adapter から呼ぶ |

CLI は `--wasm` を省略すると native を選びます。
リンク済みの observer は `--name route-audit --native bgp-observer --family evpn` で登録します。
これは上で使ったものと同じ共有 controller を選びます。
`--native` を省くと、実装 ID は登録名になります。
`--native-version` で catalog の version を固定できます。
native の実行は既定で有効で、`settings.cplane_plugins.native_enabled: false` にすると daemon は WASM の登録だけを受け付けます。
この設定は、新しい WASM plugin の native 版を追加するものではありません。
native に対応するには、明示的な adapter と daemon のビルドが必要です。
不正な WASM module は、native に切り替えずに拒否されます。
native の実装は信頼された daemon のコードとして扱ってください。
instance ごとの heap の上限も、呼び出しの強制終了もありません。

### 経路の policy

この仕組みが想定する用途は、独自の SRv6 endpoint behavior です。
behavior は SID TLV の中の 16 bit の codepoint です。
そのため plugin は codepoint を 1 つ claim し、それを指定した経路を広告し、それを載せた経路に応じて動作できます。
新しい BGP family も、先に標準化しておくものも要りません。
Vinbero 自身の applier は、claim された経路を見ることがありません。
applier は service SID を behavior を確かめずに読むので、誤った意味で install してしまうためです。

### 契約

境界を渡るものはすべて protobuf で、`vinbero/v1/cplane_plugin.proto` に定義されています。
この file は tarball の `share/vinbero-sdk/proto/` に入っています。
plugin を書く言語で、ここから binding を生成してください。

module は小さな ABI を export します。
`alloc`、`free`、`handle_events`、`vinbero_abi_version` と、省略できる `vinbero_guest_features`、`configure`、`on_tick`、reactor initializer の `_initialize` です。
host function は `vinbero` module から import します。
`vinbero_abi_version` の無い module は登録時に拒否されます。
この関数により、非対応の ABI でビルドされた plugin を、signature が変わった関数の呼び出しで trap させる前に拒否できます。
headend の entry は `PluginHeadendEntry.vrf` で自分の VRF を指定できます。
entry をその VRF に置く daemon は、`input_features` で `FeatureHeadendVRF` の bit (4) を報告します。
この bit の無い daemon は field を無視して entry を global VRF に書くので、Go SDK はそうした daemon に VRF を送りません。
wire を自分で組み立てる plugin は、先に bit を確認します。

commit 後にどの経路が待っているかを知るには、`init` で `guest.Handlers.Observe` を指定するか、native controller に `Observe([]cplane.Event)` を実装します。
Go の plugin をビルドし直しても、`Observe` を設定するまでは届く event は変わりません。
観測の event とその replay の印は `Observe` だけに届きます。

WASM では、host は `_initialize` の後で任意の export `vinbero_guest_features() -> i64` を呼びます。
Go の guest SDK は `Observe` を設定したときだけ bit 1024 (`OBSERVATION`) を立てて返します。
topic ごとの `START_OF_REPLAY` と `END_OF_REPLAY` には `observation.topic` と `replay_source` の両方に topic 名が入ります。
入力の replay の印には `observation` がありません。
host は `input_features` で対応を知らせ、両者が対応しているときだけ `self` の `PluginObservation` を送ります。
grant や import の追加は不要です。
古い host はこの export を無視するので、self の replay が届かなくても BGP の処理は進めてください。
key と理由は [適用が済んでいない宣言を調べる](../docs/design/ja/cplane-plugin.md#適用が済んでいない宣言を調べる) にあります。

`edge` が公開した値を読むには、`vinbero plugin cplane publications --name edge` を実行します。
別の plugin の `Observe` で更新を受け取るには、その plugin を `--observe plugin:edge` 付きで登録します。
`--capability publish` が必要なのは公開する側だけです。
[値をまとめて公開する](go/cplane/README.ja.md#値をまとめて公開する) に、公開する側と受け取る側の例があります。

`configure` は、operator の設定の bytes をそのまま受け取ります。
plugin は、読み取り専用の `grants` host function で、登録で与えられた内容も読めます。
内容は capability、family、claim した behavior と scope です。
そのため、設定には plugin 自身の選択だけを書けば足ります。
grants は plugin のための情報です。
host は grants とは関係なく、すべての宣言を登録内容と照らして検査します。
設定形式は plugin ごとに決まります。
[送信元を照合する例](examples/cplane-custom-cdplane-behavior/README.ja.md) は `schema_version` 付きの JSON、[service chain](examples/cplane-service-chain/README.ja.md) はバージョン指定のない JSON を読みます。
[Anycast](examples/cplane-anycast/README.ja.md) では次の転送先の IPv6 アドレスだけをテキストで渡します。
[BGP observer](examples/cplane-bgp-observer/README.ja.md) には設定ファイルが要りません。
[Go guest SDK](go/cplane/README.ja.md#設定と-grant) を参照してください。

どの host function を link するかは、plugin に与えた capability で決まります。
これは 2 段の検査のうち粗い方です。
書き込む capability を何も与えられていない plugin は、apply 関数にまったく到達できません。
apply 関数は、呼ぶと失敗するのではなく、import できない関数になります。
apply 関数は宣言の種類をまたいで共有なので、plugin がどの種類を宣言できるかは、代わりに transaction を開くところで検査します。
`advertise` だけを与えられた plugin は、headend の transaction を開こうとすると拒否されます。
ABI、event の配送、認可、lifecycle の全体は [設計資料](../docs/design/ja/cplane-plugin.md) に書いてあります。

### plugin を書く

[Go guest SDK](go/cplane/README.ja.md) は、Go の WASM の入口と、型付きの event と desired set の宣言を提供します。
BGP の replay の境界を扱う prefix 経路の view も提供します。
plugin は、経路の選択と、自分が求める転送状態を受け持ちます。
それでも、host による所有権と scope の検査はすべての宣言に適用されます。

既定のビルドは標準 Go の WASI reactor です。
TinyGo は、より小さい artifact を作る選択肢として残っています。
実装する policy に合わせて、次の例から選んでください。

| 例 | 目的 |
| --- | --- |
| [BGP observer](examples/cplane-bgp-observer/README.ja.md) | 書き込みの capability なしで、受信した GoBGP の path を読む |
| [Anycast](examples/cplane-anycast/README.ja.md) | link または kernel の経路を見て、locator の外の IPv6 /128 を広告するかどうかを決める |
| [独自 behavior](examples/cplane-custom-behavior/README.ja.md) | behavior を claim し、local SID を確保し、経路を広告し、headend の状態を宣言する |
| [Color steering](examples/cplane-color-steer/README.ja.md) | IPv6 の locator 経路から SR Policy の candidate を選ぶ |
| [JSON で設定する Cplane と Dplane](examples/cplane-custom-cdplane-behavior/README.ja.md) | 外側の source prefix の policy を設定し、その service SID を広告し、同じ JSON で native か WASM を使う |
| [MUP の composition](examples/cplane-route-composition/README.ja.md) | 許可された MUP の経路を join し、転送の出力を組み立てる |
| [IMET を条件とする EVPN](examples/cplane-evpn-imet/README.ja.md) | 省略できる静的 MAC の policy のために RT2 と RT3 を join する |

独自 behavior の例は、`cplane-plugin-2site` の interop ラボで動かしています。
各例は、その grant、ビルドの option、対応する profile を説明しています。

許可された view と汎用の join rule、MUP・EVPN 向けの composition 出力は [context route API](cplane-route-api.ja.md) にまとめています。

guest SDK は、この repository の module にある Go package です。
header と proto の tarball は Go package をインストールしません。
checkout を使うか、SDK を含む Vinbero の revision に固定した Go module の依存を使ってください。

Rust はこの ABI によく合います。
`no_std + alloc` の profile で `prost` を使う `wasm32-unknown-unknown` で、境界に必要なものはすべて揃います。
それでも、Rust の shim はまだ同梱していません。
daemon に対してビルドとテストをしたものが無いためです。
ABI は小さく、すべて文書化されているので、shim を書くのにこの SDK が伏せているものは何も要りません。

### plugin をテストする

`sdk/go/cplaneharness` は、daemon 無しで実際の runtime の上で plugin を動かします。
RIB の replay や restart、拒否される commit といった重要な流れを順に再現し、plugin の宣言結果を通常の Go の値として返します。
restart の前の状態に暗黙に依存している plugin は、ほかのテストをすべて通っても、ここで失敗します。
