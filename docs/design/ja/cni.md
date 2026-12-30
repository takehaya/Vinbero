# CNI plugin

`vinbero` CNI plugin は pod を Vinbero のテナントに接続します。Multus の secondary network として使う前提です。cluster の primary CNI は ClusterIP、DNS、NetworkPolicy をそのまま担い、Vinbero はテナントごとの追加 interface (`net1` など) だけを受け持ちます。

mode が 2 つあります。

- **L3 mode** (既定、`mode: l3`)。pod を Vinbero の VRF に接続し、pod のアドレスを /32 の VPNv4 経路として広告します。別 node の pod へは SRv6 L3VPN (End.DT4) で届きます。
- **L2 mode** (`mode: l2`)。pod を EVPN の bridge domain に接続します。1 つの network の pod は、別 node でも同じ Ethernet segment を共有します (同じ subnet、node をまたぐ ARP/ND、MAC 経路を BGP で配布)。別 node の pod へは SRv6 L2VPN (End.DT2U/DT2M) で届きます。[L2 mode](#l2-mode) を参照してください。

以下は L3 mode を既定として説明します。L2 mode の差分は [L2 mode](#l2-mode) にまとめます。

## 構成

- binary は `cmd/vinbero-cni`、実装は `pkg/cni` です。CNI 1.0 (0.3.1 / 0.4.0 も可) の ADD / DEL / CHECK を実装します
- node 上の作業は binary 自身が netlink で行い、data plane と BGP の操作は同じ node の vinberod に Connect RPC で頼みます。経路は `vinbero` と同じです。CNI 用の常駐 daemon はありません
- IPAM は network configuration の `ipam` に書いた IPAM plugin (host-local、whereabouts など) に委譲します
- NetworkAttachmentDefinition (以下 NAD) 1 つが VRF 1 つに対応します

## 接続の形

pod ごとに veth を 1 組作ります。host 側の名前は `vb` + (container ID と interface 名の hash) で、DEL は記録が無くても同じ名前を求められます。

```
pod netns                              node (host netns)
  net1  10.100.1.2/32   <--- veth --->   vbXXXXXXXXXXX  master tenant-a, XDP generic
  10.100.0.0/16 via 169.254.1.1 onlink   10.100.1.2/32 dev vbX... table 100 proto static
  neigh 169.254.1.1 = host veth MAC      neigh 10.100.1.2 = pod MAC
  (neighbour は両側とも nud permanent)
```

- pod 側には IPAM のアドレスを /32 で付けます。IPAM が返した prefix (例: /16) と IPAM の `routes` は、どこにも付けない gateway `169.254.1.1` 経由の経路にします (`onlink`)。gateway の neighbour は host veth の MAC で permanent に置くので、pod は ARP を出しません。host veth には作成時にランダムな locally-administered unicast MAC (`IFLA_ADDRESS`、`NET_ADDR_SET`) を明示して付け、systemd-udev の既定の `MACAddressPolicy=persistent` が作成後に MAC を書き換えないようにします。primary network の default route には触れません。IPAM が `0.0.0.0/0` を返すと ADD は失敗し、primary の経路と同じ宛先の経路も置き換えずに失敗させます
- host 側の veth は VRF device に enslave します。同じ node の pod 間は kernel の VRF table で折り返します。VRF は vinberod が `VrfCreate` か config の `vrfs.entries[]` で作るので、config の `vrfs.entries[]` が `no_unreachable_default` を指定せず、`internal.bpf.fib_lookup_tbid` が `off` でなく、kernel が `BPF_FIB_LOOKUP_TBID` に対応していれば、table は IPv4 / IPv6 の unreachable default で終わります ([vrf.md](vrf.md#kernel-device-facet)、[テナントの分離](#テナントの分離))。この unreachable default がある間、pod が net1 に送った宛先が VRF table にも headend の表にも無ければ、node の kernel が止めて ICMP unreachable を返し、main table には進みません
- host 側に pod の /32 を `proto static` で VRF table に入れます。vinberod の route watcher は redistribute `static` が RTPROT_STATIC だけを拾うので、これが VPNv4 広告の起点になります。pod の permanent neighbour も入れ、End.DT4 の decap 後の `bpf_fib_lookup` が NO_NEIGH に落ちないようにします。binding の `endpoint_behavior` に control plane plugin の codepoint を書くと、同じ /32 を End.DT4 の SID ではなく plugin の SID で広告します ([srv6_bgp.md](srv6_bgp.md#広報と取り消し))。CNI plugin の動作は変わりません
- host veth は `DeviceAttach` で XDP / TC に載せ、`VrfAcAdd` で VRF の ingress AC にします
- MTU は既定で 1436 です。1500 の underlay から外側 IPv6 header (40) と SID 1 つの SRH (8 + 16) を引いた値です

pod から別 node の pod への packet は host veth の XDP で、pod の VRF の headend entry (`headend_v4_map`、BGP で学んだ /32) に当たり、SRv6 で encap されて underlay へ redirect されます。host veth は VRF の AC なので、外側の IPv6 ヘッダの経路は VRF table ではなく main table で引きます。相手の node では End.DT4 が decap し、VRF table の /32 と permanent neighbour で host veth へ redirect します。

## network configuration

```json
{
  "cniVersion": "1.0.0",
  "name": "tenant-a",
  "type": "vinbero",
  "server": "127.0.0.1:8080",
  "vrf": "tenant-a",
  "tableId": 100,
  "rd": "65000:100",
  "rts": [{"family": "vpnv4", "rt": "65000:100", "direction": "both"}],
  "locator": "LOC1",
  "ipam": {"type": "whereabouts", "range": "10.100.0.0/16"}
}
```

| field | 既定値 | 意味 |
|---|---|---|
| `server` | `127.0.0.1:8080` | vinberod の RPC address (`internal.server.bind`)。`host:port` か URL |
| `mode` | `l3` | `l3` または `l2` ([L2 mode](#l2-mode)) |
| `vrf` / `tableId` | 必須 | VRF 名と kernel の table。無ければ作り、あれば同じ table か検証します。vinberod の別の VRF の device がすでに使う table を書くと、ADD は失敗します (2 つの tenant の経路が 1 つの table に混ざるためです)。vinberod の外で作った VRF との重なりは調べません。`global` と table 0 / 253-255 は使えません。`tableId` は L2 mode では使いません |
| `rd` / `rts` / `locator` | 省略可 | BGP binding。3 つそろえて書きます。`rts[].family` は `vpnv4` / `vpnv6`、`direction` は `import` / `export` / `both` (省略時 `both`) |
| `maxPrefixes` | 0 (無制限) | binding を作るときの広告数の上限 |
| `deviceMode` | `generic` | host veth の XDP attach mode。`generic` / `driver` |
| `mtu` | 1436 | veth 両端の MTU (1280..65535、0 は既定値)。1280 未満の interface には kernel が IPv6 の状態を作らず、host veth を入口にした外側 IPv6 の経路の lookup が失敗するので、ADD は拒否します |
| `txChecksumOffload` | `false` | `true` にすると pod 側 interface の TX checksum offload を残します。既定では ADD が切ります ([pod の TX checksum offload](#pod-の-tx-checksum-offload)) |
| `dataDir` | `/var/lib/vinbero/cni` | attachment の記録を置く directory。記録は container ID と interface 名ごとの file で、DEL と CHECK が読みます。ADD の network configuration と `CNI_ARGS` も記録し、DEL の来ない pod の片付けに使います ([pod が DEL なしに消えたとき](#pod-が-del-なしに消えたとき)) |
| `opLog` | 無し | ADD / DEL / CHECK の 1 回ごとに JSON を 1 行追記する file の絶対 path ([操作の記録](#操作の記録)) |
| `ipam` | 必須 | 委譲先の IPAM plugin の設定 |

binding の扱いは次のとおりです。

- `rd` / `rts` / `locator` を書くと、ADD は VRF に binding が無ければ `redistribute: [static]` 付きで作ります
- binding が既にあれば書き換えません。RD、locator、NAD に書いた family の route target、(指定があれば) `maxPrefixes` が一致し、`static` を redistribute していることを確かめ、違えば ADD を失敗させます。binding の持ち主は vinberod の config か別の NAD かもしれないためです
- RD と RT の書き方は [srv6_bgp.md](srv6_bgp.md#rd-と-rt-の書き方) のとおりです。65535 を超える AS 番号を使うときは、plugin と vinberod を同じ版にそろえます。前の版の plugin は、点で区切った `1.4464:100` と vinberod が返す `70000:100` を別の値とみなして ADD を失敗させます
- 書かなければ binding には触れません。vinberod の config で VRF と binding を宣言する使い方です
- plugin の `endpoint_behavior` を指定した binding (`default_locator` は省略できます) を vinberod の側で定義して使うときは、NAD に `rd` / `rts` / `locator` を書かず、binding を vinberod に任せます。NAD に書くと、上の一致の確認で vinberod の binding と同じ `default_locator` の名前が要ります
- vpnv4 / vpnv6 の RT を持つ binding が 1 つも無い間、その family の VPN 経路はすべて受け入れられます。binding の作成や削除でその family の import 判定が変わると、vinberod はその family の受信済み経路を評価し直します。最初の binding の時点でこの全受け入れは終わるので、どの VRF も import しない経路は data plane から消えます。評価は ADD の RPC とは別に非同期で行い、失敗すれば log に残して再試行します ([srv6_bgp.md](srv6_bgp.md#binding-と-locator-の変更による再評価))

## ADD / DEL / CHECK

ADD は次の順に進みます。

1. attachment を、アドレス無しで `dataDir` に記録します。network configuration と `CNI_ARGS` を含むので、次の手順の途中で plugin や node が止まっても、DEL と掃除はこの記録で lease を解放できます。CNI の結果を保存していない sandbox に DEL を送らない runtime (containerd) でも、掃除が片付けます。IPAM ADD が失敗したときは、lease を書いた後に失敗したのかもしれないので、IPAM DEL を行い、記録を消してエラーを返します (IPAM plugin が無く、起動できなかったときは IPAM DEL を行いません)。IPAM plugin が応答の前に止まったとき (2 分の期限切れや signal)、結果を読めず IPAM DEL も失敗したとき、IPAM DEL が「後でやり直せ」(CNI の error code 11) を返したときは、lease が残っているかもしれないので記録を残し、DEL か掃除が lease を解放します。ADD と IPAM DEL の両方がそれ以外のエラーを返したときは、記録を残しません。IPAM plugin が拒否する設定では後の IPAM DEL も失敗し続け、pod の再試行のたびに記録が増えるためです
2. IPAM ADD で IPv4 アドレスを得て、記録に書き足します。以降で失敗したときは DEL と同じ手順で巻き戻します
3. veth を作り、pod 側の TX checksum offload を切ってから (`txChecksumOffload: true` なら切りません)、pod 側を設定します。作った直後の確認で失敗したときは、作った veth を消し、IPAM の lease と記録だけを戻します。消す前に veth が消えていても、消えたものとして扱います
4. VRF が無ければ `VrfCreate` を呼び、必要なら `VrfBgpBind` を呼びます。この ADD が VRF を作り、その後の bind を vinberod が拒否したときは、作った VRF を消します。誤った `tableId` の VRF が残ると、直した設定の ADD が失敗し続けるためです。前の ADD が VRF を作り、bind の応答を得なかった場合 (timeout した場合や、`VrfCreate` の後、bind の前に plugin が止められた場合) も同じです。plugin は、自分が作った VRF に bind の前に印 (`dataDir` の `.unbound-vrf-<vrf>`) を付けるので、後の ADD は、bind を vinberod に拒否されたとき、印の付いた VRF を消します。印は device の ifindex と kernel の boot ID を持ち、VRF に binding ができたとき (設定どおりのものでも別のものでも)、VRF の device か table が plugin の作ったものでなくなったとき (VRF が作り直されたとき)、その後 node が再起動したときに消えます。これらの VRF は消しません。VRF と違う `tableId` の ADD は、bind の前の table の確認で止まり、何も消しません。元の設定の ADD が bind を拒否される前に設定を直した場合は、`vinbero vrf delete` で VRF を消してください。ADD の前から kernel にあった VRF (`VrfCreate` は同じ名前の device を引き取ります) と、ほかの interface が入っている VRF は消しません。vinberod は VRF の有無を自分の記録で答えるので、ADD は bind の前に device を確かめます。device が Vinbero の外で消された、別の table で作り直された、同じ table で作り直された (ifindex が記録と違う) のどれかなら、その旨のエラーを返します。直すには vinberod を再起動します。再起動は、消えた device を作り直し、広告用の SID も割り当て直します。手で入れた SID は、その VRF を指していれば作り直してください ([vrf.md](vrf.md))。同じ名前の device が VRF でないか別の table にある場合は、先にその device を消してください。残っていると vinberod は起動しません
5. VRF の device が `tableId` の table を持つ VRF として host にあることを確かめ、host veth を enslave し、`VrfAcAdd`、`DeviceAttach` を呼びます。AC には、veth が消えたら vinberod が外す印 (`remove_with_interface`) を付けます
6. 最後に VRF table へ /32 と neighbour を入れます。veth が data plane に載ってから広告が出ます

DEL は記録を読み、逆順に /32 と neighbour の削除 (withdraw)、`DeviceDetach`、`VrfAcRemove`、veth の削除、IPAM DEL を行います。どの手順も「既に無い」を成功として扱います。pod の netns を消すと、kernel は veth の対を少し遅れて消します。そのため、DEL が見つけた host veth が、その直後に消えることもあります。この場合も、veth と一緒に消える /32 と neighbour、veth 自身は消えたものとして扱います。記録が無い場合 (ADD が途中で止まった、DEL の再実行) も、veth の名前は導出できるので data plane 側は片付きます。途中の手順が失敗すると記録を残してエラーを返します。`VrfAcRemove` が失敗した場合は veth の削除と IPAM DEL を行いません。veth を消せなかった場合は IPAM DEL を行いません (pod がまだそのアドレスを使えるためです。L2 mode と、vinberod に届かないときも同じです)。vinberod に届かない場合は [vinberod に届かないとき](#vinberod-に届かないとき) のとおりです。

記録も導出した名前の host veth も無い場合 (ADD が自分で片付けた、DEL の再実行) と、veth を作る前に止まった ADD の記録 (veth の MAC を持たない記録) で host veth が無い場合は、node に残るものは lease だけです。この場合は IPAM DEL を行い、veth の attach と AC を外すよう vinberod に 1 度だけ頼み (RPC の timeout 1 回分か、停止の締切まで)、応答が無くても、エラーが返っても、成功を返します。vinberod は消えた veth の AC、attach、L2 回線を自分で外すからです。L2 mode でも同じです。IPAM DEL が失敗した場合はエラーを返し、runtime の再実行を待ちます。記録の無い DEL (記録が decode できない場合を含みます) が失敗したときは、導出した内容と command の network configuration、`CNI_ARGS` を、DEL が書いた印を付けて記録します。runtime が DEL を再実行しなくても、veth が消えた後に掃除がその記録を片付けます。次の DEL か ADD は、この記録でなく自分の network configuration を使います。1 回目の DEL の設定が誤っていても、直した設定でやり直せば lease を解放できます。

IPAM DEL は、記録に残した ADD の network configuration と `CNI_ARGS` で行います。lease は ADD の `ipam` の節が指す pool と保存先にあるので、その後に `ipam` の節を書き換えた設定で DEL が来ても、元の lease を解放します。ADD が前の attachment を片付けるときも同じです。記録が無い場合と、記録に network configuration が無い場合 (前の版の plugin の記録) は、command の network configuration と `CNI_ARGS` を使います。

DEL は network configuration に ADD と同じ検証をかけません。ADD が検証で拒否した設定や、ADD の後に無効になった設定 (書き換えや、検証の厳しくなった plugin への更新) でも片付けられるようにするためです。型の違う field (`tableId` を文字列で書いた場合など) は warning を出して使いません。ただし `dataDir` の型が違えば、記録の場所が分からないので失敗します。片付けに要る `ipam.type` が記録にも command の設定にも無ければ、何も片付けずに失敗します。絶対 path でない `opLog` は warning を出して使いません。掃除も、記録した network configuration を同じ扱いで読みます。

記録の file が decode できない場合 (前の版の plugin が書き込み中に node が止まり、空の file が残った場合など) は、stderr に warning を出し、記録が無い場合と同じ手順で片付けて、その file を消します。ADD が前の attachment の記録を decode できない場合も、同じ手順で片付けてから pod を接続します。記録は、file を disk に書き出してから rename し、rename も disk に書き出してから次へ進みます。

vinberod がエラーを返した DEL が片付くかどうかは runtime によります。DEL を再実行する runtime なら、次の DEL で残りを片付けます。Multus の thick plugin は delegate の DEL の失敗を runtime に返さないので、再実行は来ません。この場合も、pod の netns が消えて veth が無くなった後の掃除 ([pod が DEL なしに消えたとき](#pod-が-del-なしに消えたとき)) が、記録、IPAM の lease、AC を片付けます。

VRF と binding は最後の pod が消えても残します。

CHECK は記録、IPAM CHECK (whereabouts のように CHECK を実装しない IPAM plugin の "not implemented" は無視します)、pod 側のアドレス、host 側の VRF 所属と /32、`DeviceList` の attach を確かめます。`txChecksumOffload` が `false` なら、pod 側の TX checksum offload が off であることも確かめます。pod 側の gateway neighbour (`169.254.1.1`) と host veth の MAC の一致は確かめません。この変更より前に `MACAddressPolicy=persistent` の host で作った pod には、作り直すまで古い MAC の neighbour が残っている場合があります。該当する pod は、pod 内の `ip -n <pod-netns> neigh show 169.254.1.1 dev <ifname>` と host 側の `ip link show dev <host-veth>` の MAC を比べて確認できます。

### vinberod に届かないとき

vinberod に接続できない、または時間内に応答が無い (停止中や再起動中) L3 mode の DEL は、次の順で片付けて成功を返します (L2 mode は [L2 mode の ADD / DEL / CHECK](#add--del--check-1) を参照してください)。Multus の thick plugin は DEL の失敗を runtime に返さず、runtime も DEL を再実行しないので、DEL を失敗させると残ったものを片付ける機会がありません。

1. /32 と neighbour を消します (vinberod は要りません)
2. `DeviceDetach` と `VrfAcRemove` が届かなければ、すぐに veth を消し (pod の interface もここで消えます)、IPAM DEL を行います
3. vinberod の応答を待って `DeviceDetach` と `VrfAcRemove` をやり直します。待つのは、その停止で plugin が最初に vinberod に届かなかった時刻から 10 秒までです。vinberod が戻れば、普通の DEL と同じく終わります
4. 応答が無いまま締切を過ぎても、記録を消して成功を返します。stderr に warning を出し、op log の `daemonUnreachable` を立てます

停止は `dataDir` ごとに数えます。L3 mode の記録の片付け (DEL、ADD の巻き戻しや前の attachment の片付け、掃除。L2 mode の command の掃除も含みます) が vinberod に届かないまま上の順で進むと、`dataDir` の `.daemon-unreachable` に停止の始まりと、最後に届かなかった時刻を書きます。成功した ADD と、vinberod から応答を得た L3 mode の片付けと L3 mode の CHECK はこの file を消します。ただし、応答を得た呼び出しを始めた後に、別の command が vinberod に届かなかったと書いていれば、そちらが新しいので消しません。CHECK は書かず、L2 mode の片付けと CHECK は書きも消しもしません。最後に届かなかった時刻から 2 秒以内に attachment の lock ([lock](#lock)) を取った command は同じ停止の中にあります。2 秒より後に lock を取った command が vinberod に届かなければ、新しい停止を数えます。同じ停止の中の command は、ADD の配線 (netlink の手順を含みます。L2 mode も同じです。bind を拒否された後の VRF の削除だけは、RPC の timeout まで待ちます) と、L3 mode の片付けの最初の試みを締切で切ります。締切まで 1 秒も無いときは 1 秒で切ります。L2 mode の片付けと、どちらの mode の CHECK も RPC を切りません。

このため、止まっている (接続を拒む) vinberod では、同時に動く L3 mode の DEL も続けて来る DEL も同じ締切まで待ち、1 つずつ 10 秒待つことはありません。待つ間も、別の pod の command は進みます。同じ停止の中で締切の後に lock を取った DEL は待ちません。DEL の間が 2 秒より空けば、次の DEL は新しい停止としてまた 10 秒まで待ちます。vinberod が一度戻ってまた止まった場合は、その間に command が来なくても別の停止になります (1 つの command の実行中に戻ってまた止まった場合は同じ停止です)。lock を取ってから vinberod に届かないと分かるまでの時間 (遅い IPAM ADD など) では停止は区切れません。接続はできるのに応答しない vinberod では、各 RPC が timeout (10 秒) まで待ちます。停止の最初の L3 mode の DEL は `DeviceDetach` と `VrfAcRemove` で 20 秒かかり、その後に並んだ L3 mode の DEL は締切か 1 秒で切ります。L2 mode の DEL は 3 つの RPC で 30 秒かかります (`VrfAcRemove` が届かなければ、bridge member の削除は頼みません)。L2 mode の片付けと CHECK は停止を書かないので、それらが 2 秒より長く待った後の command は、新しい停止として数えます。L2 mode の network だけが使う `dataDir` では停止を数えないので、どの command も RPC ごとの timeout まで待ちます。

vinberod に残る AC と attach は vinberod が自分で消します。AC は `remove_with_interface` 付きなので、vinberod は veth の消えた AC を、起動時の reconcile か、次の AC の RPC (同じ node の次の ADD や DEL) の reconcile で外します ([vrf.md](vrf.md#ingress-facet))。veth を、待つ前に消すのは、待つ間に vinberod が起動しても、起動時の reconcile が AC を外せるようにするためです。attach は、vinberod が link の削除を見て忘れ、再起動時にも interface の無い記録を捨てます ([device_attach.md](device_attach.md#消えた-interface-の後始末))。停止中に消した /32 は、vinberod が起動時に VRF table を読み直すので広告されません。

vinberod が `VrfAcAdd` の応答で印を返さなかった場合 (印を知らない vinberod) と、記録に network configuration が無い場合 (前の版の plugin の記録。veth を作る前に止まった ADD の記録は除きます) は、vinberod は AC を消しません。このときは上の順を取らず、`VrfAcRemove` が届くまで veth と IPAM の lease と記録を残してエラーを返します。

L3 mode の ADD の途中で vinberod に届かなかった場合も、veth、IPAM の lease、記録を待たずに片付けてから ADD のエラーを返します。AC は、`VrfAcAdd` より前なら足していないか、足していれば印付きです。L2 mode の ADD は、L2 mode の DEL と同じ順で巻き戻すので、vinberod に届かなければ記録を残してエラーを返します。

### pod が DEL なしに消えたとき

runtime の crash や node の再起動では、DEL が一度も来ないまま pod の netns が消えることがあります。veth の対は netns と一緒に消えるので、host veth の無い記録の pod はもう interface を持ちません。ADD と DEL は、前の掃除から 10 秒以上経っていれば、自分の処理の後に `dataDir` の記録を調べ、host veth が無いものを DEL と同じ手順で片付けます。IPAM DEL は、記録に残した ADD の network configuration と `CNI_ARGS` で、その pod の container ID と interface 名に対して実行します。vinberod には待たずに 1 回だけ、記録の `server` ではなく command の `server` で頼みます。node の vinberod は 1 つで、記録を書いた後に operator がその address を変えていれば、古い address からは応答が来ないためです。L3 mode の記録は、届かなくても lease と記録を片付けます (AC は上と同じく vinberod が外します)。L2 mode の記録と、vinberod が印を返さなかった L3 mode の記録は、DEL と同じく vinberod に届くまで lease と記録を残し、次の掃除でやり直します。veth の MAC を持たない記録 (veth を作る前に止まった ADD の記録) は、mode によらず lease を解放して記録を消します ([ADD / DEL / CHECK](#add--del--check))。片付けた数は op log の `swept` に出ます。前の掃除の時刻は `dataDir` の `.swept` の mtime です。

掃除は 1 回につき 5 秒で打ち切り、残りは次の掃除に回します。掃除は command の結果を返す前に走るので、node の再起動後に記録が多く残っていても、pod の ADD が runtime の期限を超えないようにするためです。期限は IPAM DEL と vinberod の RPC にも効き、期限が来ると IPAM plugin の process も止めて記録を残します。vinberod には記録 1 つにつき 2 秒まで頼みます。応答が無ければ、その回の掃除では以後 vinberod に頼まず、応答の要る記録 (L2 mode の記録と、vinberod が印を返さなかった L3 mode の記録) を次の掃除に回し、応答の要らない記録だけを片付けます。片付ける順は毎回変えるので、いつも期限まで終わらない記録があっても、ほかの記録の片付けは進みます。

pod の netns と一緒に kernel が消した /32 は、vinberod が link の削除を見て VRF table を読み直し、広告を取り下げます ([srv6_bgp.md](srv6_bgp.md#広報と取り消し))。DEL が netns より後に来た場合も同じです。

掃除は、片付ける attachment の lock を待たずに取れたときだけ、記録がまだあり host veth がまだ無いことを確かめ直してから片付けます。その attachment の command が動いている間 (記録を書いてから veth を作るまでの ADD を含みます) は飛ばし、次の掃除でやり直します。network configuration を持たない記録 (前の版の plugin の記録) は対象外です。読めない file、decode できない file、名前と中身の合わない file も対象外で、掃除はその path を stderr の warning に出します。

掃除は同じ `dataDir` を使う ADD と DEL の中で走ります。DEL の来ない pod が消えた後、その node で CNI の command が 1 つも来なければ、記録と lease は次の command まで残ります (AC は vinberod の次の起動か次の AC の RPC で外れます)。

CNI 1.1 の GC (`cni.dev/valid-attachments`) には対応しません。containerd の CRI は GC を呼ばず、Multus は GC を cluster network にだけ渡すので、secondary network の plugin には届かないためです。

### lock

ADD / DEL / CHECK は、その attachment (container ID と interface 名) の lock を、始めから終わりまで持ちます。lock は `dataDir/locks/` の attachment ごとの file の flock で、同じ attachment の command は 1 つずつ進み、記録、veth、アドレス、vinberod の状態が混ざりません。IPAM plugin の process もこの lock を引き継ぎます。runtime が期限切れで plugin だけを kill すると、kernel が IPAM の process も止め (`PR_SET_PDEATHSIG`)、lock はその process が終わった後に外れます。そのため、次の DEL が終わった後に、残った IPAM の process が lease を書くことはありません。別の attachment の command は、IPAM と vinberod の RPC を含めて並行に進みます。IPAM plugin はもともと並行する command に耐え (runtime は別の pod の CNI を同時に呼びます)、vinberod は RPC を自分で 1 つずつ処理します。

複数の attachment が共有するものは、`dataDir` の 2 つの lock で守ります。

- `.node.lock` は、VRF と binding の作成 (`VrfCreate` と `VrfBgpBind`) を 1 つずつ行うための lock で、作ってまだ bind していない VRF の印 (`.unbound-vrf-<vrf>`) も守ります。そうした VRF が bind 済みだと分かった ADD は、この lock を待たずに取れたときだけ印を消し、取れなければ印を後の ADD に任せます。ADD は先に lock を取らずに `VrfShow` と `VrfBgpList` で確かめ、足りないものがあるときだけ lock を取り、確かめ直してから作ります。同じ VRF の最初の pod が同時に来ても、bind するのは 1 つで、残りは既存の binding を確かめます (`VrfBgpBind` は既存の binding を置き換えるためです)。確認は lock の外なので、応答しない vinberod に同時に来た ADD は、それぞれの timeout だけ待ち、1 つずつ順に待つことはありません。`VrfShow` には `skip_member_check` を付け、vinberod に host の interface をすべて読ませません ([vrf.md](vrf.md))
- `.marker.lock` は、停止の印 (`.daemon-unreachable`) と掃除の印 (`.swept`) を読み書きするための lock です。持つのは file を読み書きする間だけで、RPC をまたぎません。そのため、attachment を片付ける command が、別の command の RPC を待つことはありません

L2 mode の bridge domain の確認と bridge の hardening は lock を取りません。hardening は決まった値を書くだけなので、同時に行っても結果は同じです。

attachment の lock を持ったまま `dataDir` の lock を取ることはありますが、逆はありません。`dataDir` の 2 つの lock を同時に持つこともありません。掃除は別の attachment の lock を待たずに取るので、lock どうしが待ち合うことはありません。lock を待つ時間には上限があります。attachment の lock と `.node.lock` は 1 分までで (ADD の `VrfCreate` の前の `.node.lock` は、停止中なら配線の締切まで)、取れなければ、command は待った lock の path を含むエラーで失敗します。`.marker.lock` は 1 秒までで、取れなければ warning を出し、印を読み書きせずに進みます。attachment の記録が無くなった command は、lock を離す前に lock の file を消します。同じ file で待っていた command は、lock を取った後に file が消えていれば開き直すので、1 つの attachment の lock を 2 つの command が同時に持つことはありません。

前の版の plugin は、command の全体で `dataDir/.lock` を排他で持ちます。この版の command は `.lock` を共有で全体に持つので、この版どうしは並行に進み、upgrade の途中で前の版の command と同時に動くことはありません。

### 操作の記録

`opLog` を書くと、plugin は ADD / DEL / CHECK を 1 回実行するごとに、その file に JSON を 1 行追記します (JSON Lines)。attachment の記録は DEL が成功すると消えますが、この file には DEL も残ります。Multus の thick plugin のように DEL の失敗を runtime に返さない環境では、どの pod の DEL がなぜ失敗したかをこの file で確かめられます。

```json
{"command":"ADD","containerId":"7f3c...","ifName":"net1","network":"tenant-a","podNamespace":"default","podName":"web-1","address":"10.100.1.2","start":{"wall":"2026-01-01T00:00:00.100000000Z","monoNs":81234567890},"locked":{"wall":"2026-01-01T00:00:00.101000000Z","monoNs":81235567890},"end":{"wall":"2026-01-01T00:00:00.180000000Z","monoNs":81314567890}}
```

| field | 意味 |
|---|---|
| `command` | `ADD`、`DEL`、`CHECK` |
| `containerId` / `ifName` | runtime が渡した container ID と interface 名 |
| `network` | network configuration の `name` |
| `podNamespace` / `podName` | `CNI_ARGS` の `K8S_POD_NAMESPACE` / `K8S_POD_NAME`。無ければ省きます |
| `address` | 成功した ADD が返した pod のアドレス |
| `start` | plugin が command を受け取った時刻 |
| `locked` | その attachment の lock ([lock](#lock)) を取った時刻。`start` との差が、同じ attachment の別の command を待った時間です。lock を取る前に失敗した場合は省きます |
| `end` | plugin の処理を終えた時刻。ADD の結果を stdout に書き出すのはこの後です |
| `error` | 失敗したときのエラー |
| `daemonUnreachable` | vinberod に届かないまま attachment を片付けたとき `true` ([vinberod に届かないとき](#vinberod-に届かないとき)) |
| `swept` | この command が片付けた、DEL なしに消えた pod の attachment の数 ([pod が DEL なしに消えたとき](#pod-が-del-なしに消えたとき)) |

時刻は wall clock (UTC) と `CLOCK_MONOTONIC` の ns (`monoNs`) の 2 つです。`monoNs` は wall clock を合わせ直しても戻ったり飛んだりせず、同じ kernel の上の process どうし (time namespace を分けていない container を含む) で引き算できます。

network configuration が読めない command (JSON の誤り。ADD と CHECK では必須 field の欠落も含みます) は、file の path が分からないので記録しません。file に書けなくても command の結果は変わらず、plugin は stderr に warning を出すだけです。path は通常の file でなければなりません。symlink は辿らず、FIFO などには書きません。plugin は追記するだけで file を回転しないので、大きくなったら運用側で切り詰めます。書き込みは `O_APPEND` で、1 行を 1 回の write で書きます。並行する command の行は混ざらず、切り詰めた後の行は file の先頭から続きます。

## vinberod 側に必要な設定

```yaml
internal:
  devices: [eth0]            # underlay
  server:
    bind: "127.0.0.1:8080"   # network configuration の server
bgp:
  global:
    local_asn: 65000
    router_id: "10.0.0.1"
    listen_port: 179         # 既定の -1 は listen しない
    source_locator: LOC1
    auto_advertise: true     # VRF table の static 経路を VPNv4 で広告する
    next_hop: "2001:db8::1"  # この node の loopback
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
      families: [vpnv4]
```

vinberod は `--bgp-enabled` を付けて起動します。付けないと `bgp` の設定があっても BGP は動きません。`listen_port` の既定値 `-1` では TCP の listen をしないので、node どうしの iBGP には例のように `179` を指定します。`router_id`、`next_hop`、locator の `prefix` は node ごとに変えます。

network configuration から作った binding は state file に保存され、daemon の再起動後も同じ内容で戻ります ([persistence.md](persistence.md#vrf-の-bgp-binding))。config で宣言した binding も再起動後に残り、どちらでも VRF table に残っている /32 は再び広告されます。host veth の attach と、plugin が足した AC も state file から戻ります。vinberod が止まっている間に veth が消えた分は、戻さずに外します。network configuration の `locator` は config の `bgp.locators` で宣言するか、`vinbero locator create` で登録します。API で登録した locator も state file に保存され、再起動では binding より前に戻るので、それを使う binding は再起動の後もそのまま広告されます ([persistence.md](persistence.md#locator))。VRF と binding と locator を config で宣言しておくと、node の設定が config だけで分かります。

```yaml
vrfs:
  entries:
    - name: tenant-a
      table_id: 100
bgp:
  vrf_bindings:
    - vrf_name: tenant-a
      rd: "65000:100"
      default_locator: LOC1
      redistribute: [static]
      families:
        vpnv4:
          route_targets:
            - rt: "65000:100"
              direction: both
```

`vrfs.default_deny: true` にすると、どの VRF の AC でもない interface の packet をすべて drop します。underlay の interface も対象なので、`global` VRF の AC にしてください。そうしないと SRv6 も BGP も止まります ([vrf.md](vrf.md))。

```yaml
vrfs:
  default_deny: true
  entries:
    - name: global
      acs:
        - interface: eth0    # underlay
```

## node の準備

各 node に、vinberod の起動より前に次を設定します。node の再起動で消えるので、起動のたびに必要です。

- BGP の peer と `next_hop` に使う loopback の IPv6 アドレス (/128)
- ほかの node の loopback への経路。BGP の TCP の source を loopback にするため `src` を指定します
- ほかの node の locator への経路
- IPv4 と IPv6 の forwarding の sysctl

node 1 の例です。underlay は eth0 で、node 2 の eth0 のアドレスを `2001:db8:12::2` とします。

```bash
ip -6 addr add 2001:db8::1/128 dev lo
ip -6 route add 2001:db8::2/128 via 2001:db8:12::2 dev eth0 src 2001:db8::1
ip -6 route add fd00:2::/48 via 2001:db8:12::2 dev eth0
sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
```

`bpf_fib_lookup` は forwarding が無効な interface では失敗するので、この 2 つは必須です。SRv6 は XDP が処理するので `seg6_enabled` は要りません。ただし、ほかのノードの prober が SID が 2 個以上の SR Policy を通して probe するノードでは要ります ([ecmp.md](ecmp.md#prober))。

kindnet の kind-masq-agent のように、primary CNI が cluster CIDR 外への通信を masquerade する場合は、node の起動のたびに、次の除外規則を `MASQUERADE` の規則より前に挿入します。
dual-stack の cluster では `iptables` と `ip6tables` の両方に設定します。

まず、kernel が host veth を通して同じ node の pod に転送する packet を対象から外します。
host veth には IPv4 アドレスがないため、masquerade しようとすると packet が捨てられ、`dmesg` に `vbXXXXXXXXXXX ate my IP address` と出ます。

```bash
iptables -t nat -I POSTROUTING 1 -o vb+ -j RETURN
ip6tables -t nat -I POSTROUTING 1 -o vb+ -j RETURN
```

L2 モードで `br_netfilter` が bridge 経由の packet を netfilter に通すと、`POSTROUTING` での出力先は bridge になります。
この場合、`-o vb+` だけでは除外できず、同じ node の pod 同士が通信できなくなることがあります。
L2 の bridge ごとに、network 設定の `bridge` の名前 (後の例では `br-l2`) を指定して規則を追加します。

```bash
iptables -t nat -I POSTROUTING 1 -o br-l2 -j RETURN
ip6tables -t nat -I POSTROUTING 1 -o br-l2 -j RETURN
```

CNI が node 自身からの IPv6 通信も masquerade する場合は、各 node の BGP 用 loopback に割り当てた prefix (ここでは `2001:db8::/64`) を送信元とする packet も対象から外します。
この規則がないと、経路に `src` を指定しても、接続先からは送信元が `eth0` のアドレスに見え、設定した BGP neighbor と一致しません。

```bash
ip6tables -t nat -I POSTROUTING 1 -s 2001:db8::/64 -j RETURN
```

## 導入

1. 各 node を [上記](#node-の準備) のとおり準備します
2. `make build` で生成される `out/bin/vinbero-cni` を、各 node に `/opt/cni/bin/vinbero` として置きます (`type` の値が binary 名)。v0.2.0 からの release では `vinbero-cni_<version>_linux_amd64` としても配布します。`scripts/install_vinbero.sh` が入れるのは `vinberod` と `vinbero` だけで、この binary は DaemonSet の initContainer で配る形を想定しています
3. vinberod を host network で `--bgp-enabled` を付けて動かし、上の設定を入れます
4. NAD を作ります

```yaml
apiVersion: k8s.cni.cncf.io/v1
kind: NetworkAttachmentDefinition
metadata:
  name: tenant-a
spec:
  config: |
    {
      "cniVersion": "1.0.0",
      "name": "tenant-a",
      "type": "vinbero",
      "vrf": "tenant-a",
      "tableId": 100,
      "ipam": {"type": "whereabouts", "range": "10.100.0.0/16"}
    }
```

pod は `k8s.v1.cni.cncf.io/networks: tenant-a` の annotation で接続します。whereabouts は cluster 全体でアドレスを払い出すので、node をまたいで同じ range を使えます。host-local は node ごとに重ならない range を書きます (`routes` に cluster 全体の range を足すと、pod は別 node の pod にも net1 で届きます)。

## テナントの分離

NAD ごとに VRF が分かれ、pod の通信は次のように VRF の中に閉じます。

- pod の /32 は NAD の `tableId` の VRF table に入り、permanent neighbour は pod ごとの host veth に付きます
- host veth はその VRF の AC なので、pod が net1 に送った packet は、その VRF の headend entry だけで引かれます。一致しなければ、global VRF も別の VRF も引かずに kernel へ渡し、kernel はその VRF table を引きます。table に無い宛先は unreachable default で止まります。config の `vrfs.entries[]` がその VRF に `no_unreachable_default` を指定した場合、kernel が `BPF_FIB_LOOKUP_TBID` を受け付けない場合、`internal.bpf.fib_lookup_tbid: "off"` の場合は unreachable default が入らず、table に無い宛先は main table へ進みます ([vrf.md](vrf.md#encap-の外側の経路))
- 別の node の pod の /32 は、受信した経路の RT がその VRF の import RT に一致したときだけ、その VRF の headend entry になります

そのため pod が net1 で届くのは、同じ VRF の pod (同じ node なら VRF table で、別の node なら SRv6 で) と、その VRF が import した経路の宛先です。VRF table が unreachable default で終わらない上の場合は、main table の宛先にも届きます。NET_ADMIN を持つ pod が net1 経由の経路を足しても、別の VRF の pod へは encap されません。tenant の AC から来た packet は node の local SID も使えないので、別の VRF の End.DT4 の SID を宛先にしても decap されません ([vrf.md](vrf.md#local-sid-と-ac))。

### 同じ subnet を別の NAD で使う

VRF が違えば、NAD どうしで subnet が重なっていても、同じアドレスが 2 つの tenant にあっても構いません。同じ node でも別の node でも、それぞれの pod は自分の VRF の pod にだけ届きます。2 つ目の NAD では次を 1 つ目と変えます。

- `vrf` と `tableId`
- RD。pod の /32 は VRF ごとに、その VRF の RD で広告されます。2 つの VRF が同じ RD で同じ /32 を広告すると、BGP では 1 つの経路になり、片方が届かなくなります
- route target。import RT が相手の VRF の export RT と重なると、相手の経路も取り込みます
- IPAM の pool。whereabouts は range ごとに 1 つの pool で払い出すので、`ipam` に NAD ごとの `network_name` を書いて pool を分けます。host-local は network の `name` ごとに lease を持つので、`name` が違えば別々に払い出します

```json
"ipam": {"type": "whereabouts", "range": "10.100.0.0/16", "network_name": "tenant-b"}
```

同じ VRF の中でアドレスが重ならないようにするのは IPAM の役目で、plugin は検査しません。同じ VRF を指す NAD を複数作る場合は、range が重ならないようにします。

## L2 mode

L2 mode (`mode: l2`) は pod を EVPN の bridge domain に接続します。host 側 veth を bridge の port にし、pod には IPAM のアドレスを on-link で付けます。同じ network の pod は、別 node でも 1 つの Ethernet segment を共有します。別 node の pod へは SRv6 L2VPN (End.DT2U/DT2M) で届き、MAC 経路は EVPN RT2、BUM の宛先は RT3 で配ります ([fdb_vrf.md](fdb_vrf.md)、[bridge_domain.md](bridge_domain.md))。

### bridge domain の所有

bridge domain (bridge device と `bd_id`) は node の vinberod config で事前に宣言します (`vrfs.entries[].bridge`)。plugin は bridge domain を作りも壊しもせず、最後の pod が消えても残します。そのため、1 つの network に参加する node の数は、pod の有無ではなく「その bridge domain を宣言した node の数」で数えます。bridge domain を宣言した各 node は、ほかの node の flood slot を 1 つずつ使います (1 つの bridge domain に remote PE 32 台、計 33 node。[bum_mode.md](bum_mode.md))。参加しない node では宣言しないでください。

### network configuration

```json
{
  "cniVersion": "1.0.0",
  "name": "tenant-l2",
  "type": "vinbero",
  "mode": "l2",
  "vrf": "tenant-l2",
  "bridge": "br-l2",
  "bdId": 100,
  "rd": "65100:1001",
  "rts": [{"family": "evpn", "rt": "65000:100", "direction": "both"}],
  "locator": "LOC1",
  "mtu": 1422,
  "ipam": {"type": "whereabouts", "range": "10.200.0.0/16"}
}
```

| field | 既定値 | 意味 |
|---|---|---|
| `mode` | — | `l2` |
| `vrf` | 必須 | bridge domain を持つ VRF の名前。config で bridge facet を宣言した VRF と一致させます。`tableId` は使えません |
| `bridge` / `bdId` | 必須 | config で宣言した bridge device 名と `bd_id` (1..65535)。plugin は VRF がこの bridge facet を持つことを確認し、無ければ ADD を失敗させます |
| `rd` / `rts` / `locator` | 省略可 | EVPN binding。3 つそろえて書きます。`rts[].family` は `evpn` だけです。書けば、binding が無い VRF に `redistribute` なしで binding を作ります。書かなければ config の binding を使います |
| `mtu` | 1422 | 範囲は L3 と同じ 1280..65535 です (bridge の MTU は最小の port に合わせて下がり、1280 未満では hardening に使う bridge の IPv6 の設定も消えます)。既定値は underlay 1500 から外側 IPv6 (40)、SID 1 つの SRH (24)、内側 Ethernet (14) を引いた値です |
| `deviceMode` / `dataDir` / `opLog` / `server` / `maxPrefixes` / `txChecksumOffload` | L3 と同じ | |
| `ipam` | 必須 | IPv4 のみ。委譲先の IPAM。1 つの bridge domain は node 間で重ならない払い出しが要ります (whereabouts、または host-local を node ごとに range 分け) |

RD は node ごと、RT は tenant ごとにそろえます。推奨は、config で node 固有の binding と locator を宣言し、NAD には共通の bridge/`bdId`/VRF と IPAM を書く形です。

### 接続の形

```
pod netns                               node (host netns)
  net1  10.200.1.5/16 (on-link)  <-veth->  vbXXXXXXXXXXX  master br-l2, XDP generic
  (gateway なし。同じ subnet は ARP で)              br-l2  bd_id 100  (L3 role なし)
```

- pod 側には IPAM の prefix をそのまま on-link で付けます。疑似 gateway も permanent neighbour も使いません。IPAM が外部経路や default route を返すと ADD は失敗します (L2 は直結 subnet だけを運びます)。IPv6 IPAM は範囲外です (IPAM が IPv6 を返すと失敗します)。Ethernet としての IPv6/ND は運べます
- host 側 veth は bridge の member にし (`VrfBridgeMemberAdd`)、tenant の AC (`{veth, VLAN 0}`) にし (`VrfAcAdd`)、`bd_id` 付きの `headend_l2` 回線にし (`HeadendL2Create`)、`DeviceAttach` で XDP に載せます
- tc BUM mode では、ADD で pod の MAC を bridge の static FDB に登録します。pod がまだ 1 フレームも送っていなくても RT2 を広告でき、無言の pod にも別 node から届きます
- この static FDB は sticky にします。別の port がこの MAC を送信元にしてフレームを送っても、kernel は entry をその port に移しません。移ると、DEL は pod の port に entry を見つけられず、entry と RT2 の広告が残ります

pod が net1 に送ったフレームは host veth の XDP で処理します。宛先 MAC が bridge domain で既知 (RT2 で学習済み) なら End.DT2U で SRv6 encap して相手 node へ送り、未知 unicast と broadcast/multicast は BUM として RT3 の相手へ flood します。相手 node では End.DT2U/DT2M が decap し、bridge domain の FDB で local の pod へ届けます。

### bridge に L3 の役割を持たせない (host stack の分離)

bridge domain の bridge は L2 専用です。IP アドレスも gateway も持ちません。ただし bridge device には host の IP 入力経路があり、pod が bridge の MAC 宛にフレームを送ると host stack に届きます。forwarding は underlay のために有効なので、それを塞がないと、pod が別 PE の SID 宛に送ったフレームが underlay へ出て別 tenant に decap されたり、IPv4/GTP-U が node のサービスや別 PE の headend に届いたりします。plugin は、pod の port を bridge に入れる前に (pod 側を down に保ったまま) bridge device でこの経路を両 family とも塞ぎ、port を up にする前に port の設定も入れ、CHECK でどちらも検証します。

| 設定 | 値 | 塞ぐもの |
|---|---|---|
| bridge の tc ingress の filter `vinbero_cni_drop` | すべて drop | bridge が host stack に渡すフレームすべて (IPv4、IPv6、ARP、VLAN tag 付きを含みます)。下の sysctl で止まらない、送信元 0.0.0.0 の broadcast と link-local multicast もここで止まります |
| pod の port の `group_fwd_mask` | 0xfffd | 予約 group address (`01:80:c2:00:00:0X`) 宛のフレーム。既定では bridge が転送せず、port の上で host stack に渡すので、bridge の設定が効きません。この設定で bridge はほかの multicast と同じく転送し、host stack に渡す分は上の filter で止まります |
| `net.ipv6.conf.<bridge>.disable_ipv6` | 1 | bridge の IPv6 stack 全体 (link-local、ND 応答、IPv6 forwarding)。別 BD の SID 宛の SRv6 もここで止まります |
| `net.ipv4.conf.<bridge>.forwarding` | 0 | bridge で受けた IPv4 の forwarding |
| `net.ipv4.conf.<bridge>.rp_filter` | 1 | strict RPF。bridge は pod source への戻り経路を持たないので、pod のアドレスを送信元にしたパケットは source 検証で落ちます。kernel は送信元 0.0.0.0 から 255.255.255.255 や link-local multicast (224.0.0.0/24) 宛のパケットを検証しません。また、実効値は `conf/all` との大きい方なので、`net.ipv4.conf.all.rp_filter=2` の node では loose になり、pod のアドレスからのパケットも通ることがあります。どちらも上の filter で止まります |
| `net.ipv4.conf.<bridge>.arp_ignore` | 8 | local address 宛の ARP 応答 |
| `net.ipv4.conf.<bridge>.{accept_local,route_localnet,proxy_arp}` | 0 | local source の受信、127/8 の route、proxy ARP |
| `net.mpls.conf.<bridge>.input` | 0 | MPLS (kernel が対応する場合) |

これらはどれも L2 の転送を壊しません。host veth の XDP は host stack より前に動き、decap の bridge への redirect は L2 送信 (bridge の ingress を通らない) で、FDB 学習も L2 だからです。bridge の filter と sysctl は bridge device の属性で、daemon の再起動では消えません (bridge を作り直すか node を再起動すると消え、次の ADD が入れ直します)。`group_fwd_mask` は port が bridge にいる間だけ残ります。この設定を入れない版の plugin で作った pod の port と、bridge が消えて vinberod が作り直したときに残っていた pod の port には、pod を作り直すまで入りません。CHECK はその pod を失敗として報告します。filter は cls_bpf と clsact qdisc を使い、priority 1、handle 1 に入ります。kernel がこれらを持たないときと、別の filter がすでに同じ場所にあるとき、ADD は失敗します。bridge の ingress のほかの tc filter は、priority が 2 以上ならこの filter が先にすべて drop するので動きません。priority 1 はこの filter 専用にしてください。同じ priority に後から足した filter は、この filter より先に動き、判定を返すとこの filter は動きません。bridge device に TCX の ingress program は付けないでください。TCX は tc filter より先に動き、判定を返すと、この filter は動きません。`br_netfilter` を有効にした node では、bridge を通る IP パケットはこの filter より前に netfilter の規則を通ります。

filter を port でなく bridge に置くのは、vinberod が host veth の ingress に TCX の program を載せていて、その判定が後ろの tc filter を飛ばすからです。予約 group address 宛のフレーム (LLDP、LACP、802.1X など) は、同じ bridge domain のほかの pod にも届くようになります。別 node には、これまでも BUM として届いていました。bridge の STP を有効にしても、pod の port から来た BPDU は bridge が処理せずに転送します。bridge の上に VLAN interface を作っても、pod からのフレームは届きません。**operator は bridge に IP アドレスや gateway を付けないでください。** 付けると分離が崩れます。

同じ理由で、EVPN IRB の gateway (`vinbero vrf irb-attach`) を持つ bridge domain には L2 network を置けません。IRB は bridge に anycast MAC と anycast address を付け、bridge を通る ARP、ND、経路づけする packet を node の stack で受けます。hardening は bridge の IPv6 を無効にして anycast IPv6 address を消し、ARP に答えなくし、bridge が stack に渡すものを filter で捨てるので、その node の host は gateway を失います。そこで ADD と CHECK は、`VrfShow` が VRF に IRB を返す bridge domain を、IRB を detach するか別の bridge domain を使うよう示す error で拒否します。vinberod の側も、`vinbero_cni_drop` の filter を持つ bridge への IRB の attach を拒否します。二つの確認は一つの transaction ではないので、IRB の attach と最初の pod の ADD が同時に走ると両方とも成功することがあります。そのときは pod の CHECK と vinberod の次の起動が bridge を示します。hardening は最後の pod が消えた後も bridge に残ります。IRB に使うには、bridge facet を detach して attach し直し、bridge を作り直します ([vrf.md](vrf.md#bridge-facet))。

vinberod を通さず operator が `headend-l2` などで bridge domain を組む場合も、bridge を VRF device に enslave しない限り同じ露出があります。これは「VRF device に enslave されていない AC」の一例です ([vrf.md](vrf.md#local-sid-と-ac))。bridge に同じ sysctl と、ingress をすべて drop する tc filter を、各 port に同じ `group_fwd_mask` を設定してください。

### ADD / DEL / CHECK

ADD は次の順です。VRF 0 への露出を避けるため、pod 側は最後まで down に保ちます。

1. attachment をアドレス無しで記録してから IPAM ADD で IPv4 アドレスを得て、記録に書き足します (L3 mode と同じです)
2. config の bridge facet を確認します
3. bridge を hardening します。vinberod は bridge の有無を自分の記録で答えるので、その名前の device が bridge でないとき、および Vinbero の外で作り直された bridge で ifindex が vinberod の記録と違うときは、何も変えずに (binding も作らずに) ADD を失敗させます。vinberod の FDB の監視と End.DT2U/DT2M の SID は古い bridge を指したままなので、tc BUM では pod の MAC が広告されず、ほかの node からのフレームも pod に届かないことがあるためです。直すには vinberod を再起動します。再起動した vinberod は新しい bridge を引き取ります。CHECK も同じことを確かめます
4. binding を書いていれば、binding を確認し、無ければ作ります
5. veth を作り、pod 側の TX checksum offload を切ります (pod 側は down。`txChecksumOffload: true` なら切りません)
6. host veth を bridge の member にし、予約 group address のフレームを bridge が転送するように port を設定してから (`group_fwd_mask`)、up にします
7. `VrfAcAdd`、`HeadendL2Create` (`bd_id`)、`DeviceAttach` で front door を用意します
8. tc BUM では pod MAC を bridge の static FDB に登録します
9. 最後に pod 側に on-link アドレスを付けて up にします

`headend_l2_map`、`dx2v_map`、`esi_map` の各 entry は API で最後に書き込んだ人のもので、CNI が扱うのは自分で作った host veth の VLAN 0 の回線だけです。

DEL は記録の mode に従い、host veth の名前と ifindex を照合します。ifindex の記録がなければ MAC で照合します。どちらもなければ veth かどうかだけで判断するため、記録が消えた後に DEL を再実行すると同名の別の veth を削除することがあります。

DEL は一致すれば以下の手順で削除し、host veth がなければ回線と veth の削除を省き、別の interface が同じ名前を使っていれば lease の解放と記録の削除だけを行います。

通常は最初に host veth を down にしてから、逆順に static FDB、`HeadendL2Delete`、`DeviceDetach`、`VrfAcRemove`、bridge member の削除、veth の削除、IPAM DEL を行います。down にするのは、pod を動かしたまま net1 だけを外すときに、XDP と bridge から外れた host veth を通って pod が node の IP stack に届くのを防ぐためです。転送を先に止めてから AC と member を外し、AC と member が消えるまで veth と lease を解放しません。host veth を down にできないときは、何も外さずにエラーを返します。`VrfAcRemove` が失敗したときは、bridge からも外しません。`not_found` はその対象の成功として扱います。bridge の port になる前に ADD が失敗した host veth では、static FDB の削除に kernel が `EOPNOTSUPP` を返しますが、消す entry が無いので成功として扱います。netns 消失、veth 消失 (DEL の途中で消えた場合を含みます)、DEL の再実行に対応します。bridge domain と binding は最後の pod が消えても残します。host veth が無く、記録が無いか veth の MAC を持たない DEL は、L3 mode と同じく lease を解放して成功を返します ([ADD / DEL / CHECK](#add--del--check))。それ以外は、vinberod に届かない間も、L3 mode と違ってこの順を保ち ([vinberod に届かないとき](#vinberod-に届かないとき) の順は取りません)、記録を残してエラーを返します。pod の netns が消えて veth が無くなった後は、掃除 ([pod が DEL なしに消えたとき](#pod-が-del-なしに消えたとき)) が vinberod に届いたときに残りを片付けます。

CHECK は記録、IPAM CHECK、pod の on-link アドレス (`txChecksumOffload` が `false` なら pod 側の TX checksum offload が off であることも)、bridge の hardening、host veth の member 所属と up、`bd_id` の回線、device attach を確かめます。`mode` の無い旧記録は L3 として読むので、古い plugin が作った attachment の DEL と CHECK はそのまま動きます。

### restart と上限

daemon を再起動しても、bridge facet と member、binding、VRF の vrf_id、実行時 AC、L2 回線は state file から戻り、BGP から RT2/RT3/FDB/peer を受け直します。再起動した daemon は、CNI を呼び直さずに既存の L2 pod を転送します ([persistence.md](persistence.md))。

ADD の成功は、すべての remote PE がこの node の経路をすでに入れたことを意味しません。remote node の bridge domain で peer の範囲に空き index が無い場合 (flood slot 32 個がすべて埋まっているときなど)、その経路はすぐには入らず、daemon の log に `EVPN route not installed: the bridge domain has no free peer index` と出ます。同じ範囲の index が空いた時点で経路が入ります。operator は `vinbero bd-peer list --bd-id N` と daemon の log で、参加 node 数と peer を確認します。

## pod の TX checksum offload

veth は TX checksum offload を持ちます。そのため、設定を変えなければ、pod の stack は UDP / TCP / SCTP の checksum を device に任せて送ります (`CHECKSUM_PARTIAL`)。host veth の headend はこの packet を XDP で encapsulate して redirect しますが、その先に内側の checksum を仕上げる処理はありません。

- generic XDP の redirect は skb を driver に直接渡し、kernel の software fallback (`validate_xmit_skb`) を経由しません
- native XDP では packet が checksum の状態を持たない frame になります
- underlay の NIC は外側の packet の L4 checksum として仕上げようとしますが、SRv6 の header の後ろにある内側の transport header を見つけません。たとえば mlx5 は header を自分で解析し、`csum_start` を使いません

受け取った pod は、checksum の誤りとして packet を捨てます。ここまでの説明は kernel 6.6.163 と 7.0.14 の source を読んで確かめたもので、NIC での挙動は試験していません。veth の underlay では受け取る側が skb の checksum の状態を信用するので、この誤りは表に出ません。`pkg/cni` の kernel test は underlay 上の bytes を読みます。offload が on なら内側の checksum が仕上がっておらず、既定の設定なら仕上がっていることを確かめます。

そこで ADD は、pod 側の interface (`net1`) の TX checksum offload を切ります。pod の stack が checksum を仕上げてから送ります。そのため、内側の checksum は underlay の NIC によらず正しくなります。attach mode が generic でも driver でも同じです。この設定には次の費用と制約があります。

- pod の CPU が、送る packet の checksum を software で計算します
- TSO は checksum offload を前提にするので、`net1` の TSO も off になります。GSO は残るので、分割は pod 側の veth で software が行います
- offload は ADD のときに設定します。TX checksum offload を切らない plugin で作った pod は、作り直すまで offload が on のままです。CHECK はその pod を失敗として報告します
- `NET_ADMIN` を持つ pod は offload を on に戻せます。戻すと、その pod の UDP と TCP は届かなくなることがあります

`txChecksumOffload: true` は、checksum を `csum_start` の位置で仕上げる device だけを underlay に使う network のための設定です。たとえば virtio-net は `csum_start` と `csum_offset` を host に渡し、host がその位置で仕上げます。`pkg/cni` の kernel test は、これを tap の virtio-net header で確かめます。この設定では TSO も on のままです。generic XDP では MTU を超える大きさの TSO の packet が redirect で捨てられ、TCP は再送で回復するまで遅れます。kernel test では、64 KiB の送信で pod が再送しました。捨てる箇所 (`xdp_ok_fwd_dev` の MTU 判定) は source を読んで確かめたものです。

同じことは、local の stack が送る veth や tap に headend を付けるとき全般に当てはまります。物理 NIC の受信側に付けた headend は、外部の機器から受け取る packet の checksum が仕上がっているので影響を受けません。

## 制約

- IPv4 だけです。IPAM が IPv6 を返すと ADD は失敗します (L2 mode も同じ。Ethernet としての IPv6/ND は運べます)
- 1 つの pod に、同じ subnet (または同じ `routes` の宛先) を持つ 2 つの NAD は付けられません。pod の経路表は 1 つなので、2 つ目の ADD は失敗します。L3 mode では同じ宛先の経路を足せずに失敗し、L2 mode ではアドレスを付ける前に pod の経路を調べ、同じ subnet の経路が別の interface にあれば失敗します。subnet が重なるだけで同じでなければ ADD は通りますが、重なる範囲の宛先には prefix の長い方の network が使われます
- vinberod を再起動しても、network configuration から作った binding、plugin が足した AC、VRF の vrf_id は state file から戻るので、pod は再起動後も同じ VRF に分類され、同じ RD と RT で広告されます。config が同じ VRF を bind していれば config の binding が使われます
- node を再起動すると、Multus が CNI の設定を書き直す前に kubelet が pod の sandbox を作り直すことがあります。その pod は primary network だけで Running になり、net1 がありません。`k8s.v1.cni.cncf.io/network-status` annotation は古い値のままなので、再起動後は pod の中で net1 を確認し、無ければ pod を作り直してください
- いずれかの bridge domain が xdp モードで動いている node (`settings.l2.bum_mode: xdp` または `settings.l2.bridge_domains[]` の上書きがあり、host が xdp モードに対応している場合) では、host veth の attach mode は `internal.bpf.device_mode` と一致させる必要があります。`device_mode: driver` の node では `deviceMode: driver` を指定しないと ADD が失敗します
- `deviceMode: driver` (veth の native XDP) では、host veth へ redirect した frame を pod 側 veth が受け取るために、pod 側 veth にも XDP program か GRO が要ります。plugin はそれを設定しないので、既定の `generic` を使ってください
- MTU は SID 1 つの SRH を前提にしています。SR Policy で transport SID を足す場合や underlay の MTU が違う場合は `mtu` で指定してください。L2 mode は内側 Ethernet のぶん 14 byte 小さい 1422 が既定です
- L2 mode の BUM は TC が既定 (`settings.l2.bum_mode: tc`)、attach mode は generic です。XDP BUM と native attach での L2 pod は、MAC の即時撤回と pod 側 veth の受信条件を別に扱うため、今は TC/generic を使ってください
- L2 mode の bridge domain 内では pod どうしが 1 つの L2 に属し、分離はありません。NetworkPolicy は primary network のもので、net1 には効きません

## 関連ドキュメント

- [device_attach.md](device_attach.md): `DeviceService` と実行時 attach
- [vrf.md](vrf.md): VRF オブジェクトと AC
- [srv6_bgp.md](srv6_bgp.md): VPNv4 の auto-advertise
- [fdb_vrf.md](fdb_vrf.md): End.DT2 / bridge domain のデータプレーン (L2 mode)
- [bridge_domain.md](bridge_domain.md): bridge domain と MAC 学習
- [bum_mode.md](bum_mode.md): BUM の複製と flood slot
- [persistence.md](persistence.md): 再起動で残るもの
- [examples/cni-l3](../../../examples/cni-l3/): L3 mode の 2 PE E2E
- [examples/cni-l2](../../../examples/cni-l2/): L2 mode の 2 PE E2E
