# オプションの IMET 条件付き EVPN static MAC policy

この例では、native の daemon と WASM の guest が、1 つの共有の [`evpncontroller`](../../go/cplane/evpncontroller) 実装を使います。
RT2 から得たリモートの static MAC が有効になるのは、条件を満たす間だけです。
具体的には、host が認可した同じ context 内に、一致する RT3 の IMET projection がただ 1 つ存在する必要があります。
これは application の policy であり、EVPN として必須の依存関係でも、リモートの PE に到達できることの証明でもありません。

RT2 と RT3 は、IPv6 の MP_REACH の next hop と Ethernet Tag で突き合わせます。
RD は RT2 と RT3 で異なっていてもかまいません。
RT3 の originator address は MP_REACH の next hop ではありません。
reflect された同等の path は 1 つにまとまります。
異なる IMET の候補は曖昧なまま残り、MAC を出力しません。
1 つの MAC について RT2 の出力が衝突すると、そのすべてを省きます。
1 つのリモート PE に対する RT2 の出力で SID が複数に分かれることがあります。
その場合、controller は直前に作成した集合 (適用済み、または `observe_only` の preview) でその PE が持っていた SID の出力だけを残します。
それ以外の出力は、SID がそろうまで除外します。
そのため、PE が新しい End.DT2U の SID で RT2 を 1 つずつ送り直す間、未更新の MAC は古い SID の entry を維持します。
すでに送り直された MAC には一時的に entry がなくなり、最後の RT2 が届いた時点ですべて新しい SID へ切り替わります。
SID が異なる出力のなかに適用済みの SID がないリモートの PE には、MAC を出力しません。
適用済みの SID は controller の instance が覚えているもので、再起動や reload の後の新しい instance は何も覚えていません。

既存の builder の制約により、この例は ESI が 0 で Ethernet Tag が 0 の場合に限られます。
SID も、RT2 では End.DT2U、RT3 では End.DT2M に限られます。
RT3 の service は、BUM の flood peer を install せずに検証します。
MAC mobility、multihoming、BGP の best path の選択、local SID の用意は、この例の対象外です。
bridge domain、interface、受信側の SRv6 behavior は別途用意します。

## ビルドと登録

repository の root で、Go 1.26.0 以降を使って次を実行します。

```sh
make cplane-parity-wasm
VINBERO_CPLANE_PARITY=1 go test -race -timeout 35m \
  ./sdk/go/cplane/evpncontroller ./pkg/cplane/native
```

native の実装 ID は `evpn-imet`、version は `1` です。
例えば、この例の directory で次のように登録します。

```sh
vinbero plugin cplane register --name evpn-imet \
  --family evpn --capability evpn --input-policy policy.json \
  --config config.json --tick-ms 1000
```

WASM を選ぶには、このコマンドに `--wasm ../../../out/cplane-evpn-imet.wasm` を加えます。
別の登録名を使う場合は、`--native evpn-imet` でこの native の実装を明示的に選びます。
daemon が信頼された native の実行を許可していなければなりません。
native には instance ごとの heap の上限も、呼び出しの強制終了もありません。
どちらの adapter も、encode された同じ入力、status、composition の transaction を使います。
native の identity には、既存の source fingerprint を通じて、この controller のソースが含まれます。

この example の policy は context `l2` に RT `65000:7` だけを grant し、その EVPN の書き込みを bridge domain 100 に委譲します。
RT と bridge domain は、実際の配備に合わせて選びます。
capability、context の委譲、所有権、quota、出力の検証は、引き続き host が担います。
委譲は、選んだ built-in の処理を置き換えます。
controller が省く未対応の経路も、その対象に含まれます。
built-in の転送を残したまま観測を加えるものではありません。
policy を変えるには、既存の登録解除とクリーンアップの手順が必要です。

`config.json` は書き込みを明示的に有効にしています。
`observe_only` を省くか true にすると、出力の呼び出しをせずに preview を作ります。
ただしこの artifact は書き込みの import を含むので、登録時には書き込みの capability が引き続き必要です。
import を制限した observer の artifact ではありません。

## 取り下げと再試行

controller は BGP の replay が完了するのを待ち、準備のできた revision ごとに desired set の全体を出します。
一致する IMET や認可が失われた場合、または置き換え先が曖昧になった場合は、その MAC を集合から外します。
入力が不完全な間は、replay で view が回復するまで reconcile を止めます。
fail-closed のクリーンアップは host が行います。
失敗した apply は、次の event か tick で、準備のできた最新の view から再試行します。
空のまま完了した replay は、すべての出力を取り下げます。

テストでは、独立に求めた MAC と SID の期待値に加え、不一致や曖昧な経路、認可の解除を検証します。
あわせて、replay や再試行の動作、およびエンコード結果に関する native と WASM の parity も確認します。
Manager の fixture は、FDB と peer の値全体と、owner のクリーンアップを検証します。
任意で実行できる特権テストでは、匿名の BPF map をロードして同じ代表的なライフサイクルを検証します。
なお、このテストでは XDP プログラムの attach やパケットの相互運用性の確認は行いません。
次のように実行します。

```sh
go test -exec "sudo env PATH=$PATH VINBERO_CPLANE_PARITY=1 VINBERO_CPLANE_EVPN_BPF=1" \
  -race -timeout 35m \
  -run '^TestEVPNControllerOwnedBPFMaps$' ./pkg/cplane
```

パケットの lifecycle のテストは、同じ Manager と匿名の BPF collection を使います。
native、WASM、同名での backend の置き換えの両方向で試します。
ESI が 0、tag が 0 の MAC 1 件を対象に、登録後の収束とクリーンアップを確認します。
途中の IMET の withdraw と再広告の動作も含めて検証します。
repository の root で、BPF と network namespace の権限を持って次のように実行します。

```sh
make cplane-evpn-imet
go test -exec "sudo env PATH=$PATH VINBERO_CPLANE_EVPN_PACKET=1 VINBERO_CPLANE_EVPN_WIRE=1 VINBERO_CPLANE_EVPN_WASM=$PWD/out/cplane-evpn-imet.wasm" \
  -v -race -count 1 -timeout 35m \
  -run '^TestEVPNController(Packet|Wire)Lifecycle$' ./pkg/cplane
```

`PacketLifecycle` は `BPF_PROG_TEST_RUN` を使って、encapsulation と、withdraw の後に Ethernet の bytes が変わらないことを調べます。
既知の BUM の metadata は別に検査します。
`WireLifecycle` は自前の veth pair に generic XDP を attach し、各状態で識別できるパケットを 1 つ、1 秒の capture の窓で確認します。
陽性の capture には、期待する IPv6 と SRH のヘッダと、元の Ethernet frame の全体が含まれていなければなりません。
陰性の capture では、その観測時間内に識別できるカプセル化パケットが 1 つも含まれないことを確認します。
経路、neighbour、転送の設定、interface は、テストの namespace の中に閉じています。
このテストは置き換えの間にトラフィックを送らず、BGP の session も確立しません。
リモートでの decapsulation、EVPN 全般の相互運用性、および無停止での切り替えについては検証対象外です。
kernel 6.1 の CI job は、test-run の版を既存の BPF のロード検査とは別に実行します。

## 後片付け

```sh
vinbero plugin cplane unregister --name evpn-imet
```
