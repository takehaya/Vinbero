# Kubernetes の Pod を Vinbero でつなぐ

別々のノードにいる `pod1` と `pod2` に、テナント専用の通信経路を追加します。
Kubernetes では Multus を使って、通常のクラスタ通信用のインターフェースに加え、Vinbero 用の `net1` を Pod に持たせます。
Vinbero の CNI plugin が設定するのはこの追加接続です。

## IP で届けるか、同じ LAN に置くか

別ノードの Pod に IP アドレスで届けばよい場合は L3 を選べます。
ノードをまたいで ARP のブロードキャストも届ける必要があれば、L2 で同じ LAN に接続します。

| 判断する点 | L3（既定） | L2 |
|---|---|---|
| CNI 設定の `mode` | `l3` | `l2` |
| ホスト側の接続先 | テナントの経路表（VRF） | 事前に宣言したブリッジドメイン（BD） |
| Pod の IPv4 アドレス | 1 台分の `/32` | サブネットの長さを維持 |
| 別ノードへの広告 | VPNv4 で Pod の `/32` | EVPN で Pod の MAC アドレス |
| veth の既定 MTU | 1436 バイト | 1422 バイト |

既定の MTU は、ノード間の MTU が 1500 バイトで、通常の SRH に SID が 1 個ある場合の値です。
L2 では内側の Ethernet ヘッダーも運ぶため、さらに 14 バイトを引きます。
既定値の計算は [SRH と経路 MTU](lab_mtu.md) で SID 数を 1 にして確認できます。

## Pod を作るときの役割分担

管理者は追加ネットワークの定義（NetworkAttachmentDefinition）に接続先とモードを書きます。
たとえば、Pod の annotation に `k8s.v1.cni.cncf.io/networks: tenant-a` を指定すると、Multus がその定義に従って Vinbero の CNI plugin を呼びます。

```mermaid
flowchart TD
    M["Multus"] -->|"ADD"| C["Vinbero CNI plugin"]
    C -->|"IPv4 アドレスの割り当てを依頼"| I["IPAM plugin"]
    C -->|"仮想ケーブルを作成"| V["Pod の net1 とホストを結ぶ veth"]
    C -->|"RPC で接続を依頼"| D["同じノードの vinberod"]
    D -->|"BGP で経路を広告"| P["対向ノード"]
```

この図ではノード間の IPv6 経路と BGP を設定済みとします。
両モードとも IPAM から受け取るのは IPv4 アドレス 1 個です。
L2 で IPv6 フレームを運ぶことはできますが、IPAM が IPv6 アドレスを返すと接続に失敗します。

## L3 で同じ宛先を使う 2 社を区別する

[同梱の L3 実験](../../../examples/cni-l3/README.ja.md)は、2 台のルーター（PE1 と PE2）と Pod を Linux の network namespace で再現します。
PE2 の `pod2` と `pod2x` は同じ IPv4 アドレスを持ちますが、所属先はそれぞれ `tenant-a` と `tenant-b` です。

[接続処理](../../../pkg/cni/wiring.go)はホスト側の veth を VRF に入れ、転送処理を有効にしてから Pod 宛ての `/32` を静的経路として追加します。
[PE2 の設定](../../../examples/cni-l3/vinbero_pe2.yaml)では、この経路を VRF ごとに異なる SID とともに広告します。

PE1 の `pod1` が `net1` に送ると、XDP は入口の veth から `tenant-a` を選び、その VRF の `/32` に対応する SID を外側の IPv6 宛先にします。
PE2 の End.DT4 は内側の IPv4 パケットを取り出し、`tenant-a` の経路表を引いて `pod2` に届けます。
[実験のテスト](../../../examples/cni-l3/test.sh)では、応答が返ることに加え、`pod2x` が要求を受け取っていないことも調べます。

## L2 でまだ送信していない Pod に届ける

[同梱の L2 実験](../../../examples/cni-l2/README.ja.md)では、両ノードで `10.200.0.0/16` を共有し、アドレスの払い出し範囲をノードごとに分けます。
[PE1 の設定](../../../examples/cni-l2/vinbero_pe1.yaml)には `br-l2` と BD 100 を宣言してあります。

[L2 の接続処理](../../../pkg/cni/wiring_l2.go)は、Pod 側を有効にする前に Pod の MAC アドレスをブリッジの転送表（FDB）に静的登録します。
この設定では `vinberod` がその情報を EVPN のタイプ 2 経路として広告します。
そのため PE2 は、PE1 の Pod が最初のフレームを送る前から、その MAC アドレス宛ての転送先を知ることができます。
[MAC 学習の実験](lab_mac.md)と比べると、宛先を知るタイミングが違います。

同じ BD 内の Pod は LAN を共有し、通常のクラスタ通信向けの NetworkPolicy は `net1` には適用されません。
ノードの準備とテナントごとの設定は [CNI plugin の設計と導入](cni.md)を参照してください。
