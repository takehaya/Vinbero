# JSON 設定の Cplane と Dplane の独自 behavior

この例では、operator が定義した service SID を広告します。
あわせて、eBPF の endpoint に外側 IPv6 の送信元 prefix フィルタを設定します。
native の実装 `custom-cdplane-behavior` も、この WASM の入口も、[`cdplanecontroller`](../../go/cplane/cdplanecontroller) を呼びます。
この adapter は例の JSON を検証し、経路の設定と opaque な endpoint の bytes を既存の [`customcontroller`](../../go/cplane/customcontroller) に渡します。
経路の選択、replay の処理、SID の確保の通知、広告、再試行は共通です。

実際に動かせる 2 PE トポロジでの構築手順については、[Cplane と Dplane を組み合わせた例](../../../examples/custom-cdplane-behavior/README.ja.md) を参照してください。
policy の変更、backend の切り替え、および削除の手順もそちらにまとまっています。
Cplane の backend が変わっても、Dplane は eBPF のままです。

## 設定

JSON は `vinbero plugin cplane register --config PATH` でそのまま渡します。
host はこの schema を解釈せずに bytes を渡します。
`routing` object は、[`customcontroller`](../../go/cplane/customcontroller) が `custom-behavior` のために読むものと同じで、既定値も同じです。
この例はこれに `endpoint` を加えます。
登録ですでに決まる値は省けます。
具体的には、claim した behavior や headend scope がこれに該当します。
locator、VRF、endpoint スロットのうち登録で 1 つだけ指定したものも同様です。
plugin は起動時にこれらを登録から読みます。
登録と食い違う値を設定すると、両方の値を挙げた error で登録が失敗します。
設定の値は何も grant しません。
host はすべての宣言を登録と照らして検査します。
この controller は input policy に対応していないので、`--input-policy` を付けずに登録します。

受信側は `--behavior 0x8001 --headend-prefix 10.2.0.0/24 --vrf vrf-cust` で登録し、その顧客の port は `vrf-cust` の access circuit です。
受信側の設定は次のとおりです。

```json
{
  "schema_version": 1,
  "routing": {
    "headend_vrf": "vrf-cust"
  }
}
```

広告側とローカルの endpoint は `--behavior 0x8001 --locator LOC2 --vrf vrf-cust --endpoint-slot 32` で登録します。host は登録が claim した behavior しか広告しないので、広告側には `--behavior` が要ります。
その設定は次のとおりです。

```json
{
  "schema_version": 1,
  "routing": {
    "prefix": "10.2.0.0/24",
    "next_hop": "2001:db8:ff::2",
    "decap_vrf": "vrf-cust"
  },
  "endpoint": {
    "allowed_underlay_prefix": "fd00:100::/128"
  }
}
```

| field | 意味 |
| --- | --- |
| `schema_version` | 必須で、現在は `1` です |
| `routing` | 経路の parameter を収める必須の object です |
| `routing.behavior` | Endpoint behavior で、1 から 65535 です。claim した behavior がちょうど 1 つならその behavior、1 つも claim しなければ `32769` (`0x8001`) が既定で、複数を claim したときは指定が必要です。広告する behavior は、End.DT4 でなければ登録が claim している必要があります |
| `routing.headend_prefixes` | 受け付ける経路を絞る IPv4 の prefix です。既定は headend scope の IPv4 の prefix で、scope に IPv6 の prefix しか無いときは経路を一切受け付けません |
| `routing.locator`, `routing.slot` | SID の locator と endpoint slot (32 から 63) です。どちらも、scope にただ 1 つある値が既定です |
| `routing.decap_vrf` | SID を確保するときに必須で、指定すると SID の確保を要求します。host が認可した VRF の grant を選び、endpoint の aux bytes とは別です |
| `routing.prefix`, `routing.next_hop` | IPv4 の VPN prefix を広告するには両方が必要です。next hop は使用できる native な IPv6 address でなければなりません |
| `routing.vrf` | 広告先の VRF です。既定は scope にただ 1 つある VRF です |
| `routing.headend_vrf` | 受信した経路の headend の entry を置く VRF で、省くと global VRF です。behavior の claim が built-in の applier を受信した prefix から外すのは、その経路を import する VRF の中だけなので、そのいずれかを指定します |
| `endpoint.allowed_underlay_prefix` | SID を確保するときに必須です。許可する外側 IPv6 の source prefix で、すべての source を許す `::/0` も含みます |

prefix は network address に mask されます。
IPv6 の endpoint policy や next hop には、通常の IPv6 アドレスのみ指定できます。
IPv4-mapped IPv6 アドレスや zone 付きアドレスは受け付けません。
未知のキー、大文字と小文字が異なるキー、重複キー、および `null` 値は拒否されます。
未対応の schema version や複数の JSON 文書も受け付けません。
書かれている key は書いたとおりに検証します。
登録の値を取るのは、書かれていない key だけです。
adapter が経路の controller を呼ぶ前に、設定をこれらの制約と登録に照らして検証します。
locator と VRF が存在するかは、宣言を適用するときに引き続き host が検査します。
error は直すべき field を示します。

endpoint は、`decap_vrf` と `endpoint` を与えて広告の field を与えなければ、SID を広告せずに確保できます。
受信側の設定は SID を確保せず、endpoint policy と `decap_vrf` を省かなければなりません。
組み合わせた例では、受信側には headend の書き込みだけを、広告側には local SID と広告の書き込みだけを grant します。

フィルタが照合するのは、カプセル化された IPv6 パケットの送信元アドレスです。
顧客の元の送信元アドレスとは別であり、BGP の next hop と一致するとも限りません。
組み合わせた例のトポロジでは、PE1 の headend の source は locator から導いた `fd00:100::` です。
PE1 で `headend-v4 list --vrf vrf-cust` を実行し、`10.2.0.0/24` の `SRC ADDR` を確認します。
`--vrf` を省くと global VRF のみが表示されます。

## ビルドと backend の選択

repository の root で次を実行します。

```sh
make cplane-custom-cdplane-behavior
```

これは、root の `go.mod` が固定する標準 Go の artifact 用 toolchain で `out/cplane-custom-cdplane-behavior.wasm` をビルドします。
native で使うには、同じ checkout から daemon をビルドします。
既定の native の実装には `--name custom-cdplane-behavior` を使います。
WASM にするには `--wasm out/cplane-custom-cdplane-behavior.wasm` を加えます。
別の instance 名を使う場合は、`--native custom-cdplane-behavior` で native を明示的に選びます。
置き換えるときは capability と scope の flag をすべて指定し直します。
これらは引き継がれません。

[`custom-behavior`](../cplane-custom-behavior/README.ja.md) の実装は同じ経路の controller を共有し、endpoint policy は持ちません。

## endpoint のデータと lifecycle

adapter は、[Dplane の layout](../plugin-custom-cdplane-behavior/README.ja.md) に従って version 付きの 32 byte の policy を encode します。
その bytes を `LocalSID.AuxRaw` で宣言し、decap の VRF は別に指定します。
SID、aux、VRF の grant の確保とクリーンアップは host が担います。
Cplane が生成した aux を `plugin aux update` で更新しないでください。
その独立した slot の所有は、host が管理する確保と一致しません。
代わりに JSON を変えて、同じ名前で Cplane を登録し直します。

不正な設定は、既存の controller を置き換える前に拒否します。
設定の変更が成功すると転送の entry を消して作り直すことがあり、実行時の失敗では再試行が必要になることがあります。
native と WASM の切り替えや policy の更新時には、無停止での転送は保証されません。
Dplane の endpoint を削除する前に、Cplane の登録を解除して withdraw を確認します。
