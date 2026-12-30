# オプションの IMET 条件付き EVPN static MAC policy

この例では、native の daemon と WASM の guest が、1 つの共有の [`evpncontroller`](../../go/cplane/evpncontroller) 実装を使います。
RT2 から得たリモートの static MAC を許すのは、host が認可した同じ context に、一致する RT3 の IMET の projection がただ 1 つある間だけです。
これは application の policy であり、EVPN として必須の依存関係でも、リモートの PE に到達できることの証明でもありません。

RT2 と RT3 は、IPv6 の MP_REACH の next hop と Ethernet Tag で突き合わせます。
RD は RT2 と RT3 で異なっていてもかまいません。
RT3 の originator address は MP_REACH の next hop ではありません。
reflect された同等の path は 1 つにまとまります。
異なる IMET の候補は曖昧なまま残り、MAC を出力しません。
1 つの MAC について RT2 の出力が衝突すると、そのすべてを省きます。
1 つのリモートの PE の RT2 の出力で SID が異なるときは、controller が最後に作った集合 (適用したもの、または `observe_only` の preview) でその PE が持っていた SID の出力を残し、ほかの出力は SID がそろうまで省きます。
そのため、PE が新しい End.DT2U の SID で RT2 を 1 つずつ送り直す間、まだ送り直していない MAC は古い SID の entry を保ち、送り直した MAC は entry を持たず、最後の RT2 ですべてが新しい SID に移ります。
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
一致する IMET が無くなるか、認可が無くなるか、置き換えが曖昧になると、その MAC を集合から外します。
入力が不完全な間は、replay で view が回復するまで reconcile を止めます。
fail-closed のクリーンアップは host が行います。
失敗した apply は、次の event か tick で、準備のできた最新の view から再試行します。
空のまま完了した replay は、すべての出力を取り下げます。

テストは、独立に求めた MAC と SID の期待値、不一致と曖昧さ、認可の除去、replay、再試行、encode した結果の native と WASM の parity を扱います。
Manager の fixture は、FDB と peer の値全体と、owner のクリーンアップを検証します。
任意で実行する特権テストは匿名の BPF map をロードし、XDP program を attach せず、パケットの相互運用性も主張せずに、同じ代表的な lifecycle を検証します。
次のように実行します。

```sh
go test -exec "sudo env PATH=$PATH VINBERO_CPLANE_PARITY=1 VINBERO_CPLANE_EVPN_BPF=1" \
  -race -timeout 35m \
  -run '^TestEVPNControllerOwnedBPFMaps$' ./pkg/cplane
```

パケットの lifecycle のテストは、同じ Manager と匿名の BPF collection を使います。
native、WASM、同名での backend の置き換えの両方向で試します。
ESI が 0 で tag が 0 の MAC 1 つについて、登録後の収束、IMET の withdraw、再広告、クリーンアップを確認します。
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
陰性の capture では、その窓の中に識別できる encapsulation が 1 つも無いことを求めます。
経路、neighbour、転送の設定、interface は、テストの namespace の中に閉じています。
このテストは置き換えの間にトラフィックを送らず、BGP の session も確立しません。
リモートでの decapsulation、EVPN 全般の相互運用性、損失の無い切り替えも検証しません。
kernel 6.1 の CI job は、test-run の版を既存の BPF のロード検査とは別に実行します。

## 後片付け

```sh
vinbero plugin cplane unregister --name evpn-imet
```
