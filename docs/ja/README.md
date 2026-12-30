<div class="docs-home">
<div class="docs-hero">

<img src="../../design/prime.png" width="240" height="240" alt="">

# Vinbero <span>ドキュメント</span>

Vinbero は、Linux 上で動く高速な SRv6 ルーター兼 VPN スタックです。
eBPF（XDP / TC）のデータプレーンに、プロセス内 GoBGP v4 と Connect RPC API を統合しています。
L3VPN や EVPN L2VPN に加え、uSID、SR Policy、GTP-U / MUP、XDP / WASM プラグイン、Kubernetes 向け CNI プラグインに対応します。

[クイックスタート](../design/ja/getting_started.md)
[実験例](../../examples/README.ja.md)
[用語集](../design/ja/glossary.md)

</div>
<figure class="route-plate">
<div class="route-figure">
<img src="../../design/packet-path.svg" alt="host1 から host2 までの経路。router1 から router3 までの区間で IPv6 と SRH を使います。" width="900" height="190">

- [host1<small>IPv4</small>](../design/ja/packet_walk.md#host1)
- [router1<small>H.Encaps</small>](../design/ja/packet_walk.md#router1)
- [router2<small>End</small>](../design/ja/packet_walk.md#router2)
- [router3<small>End.DX4</small>](../design/ja/packet_walk.md#router3)
- [host2<small>IPv4</small>](../design/ja/packet_walk.md#host2)

</div>
<figcaption>host1 から host2 へ送る ping の経路です。機器を選ぶと、その地点のヘッダーが表示されます。</figcaption>
</figure>

## 使い方と仕組み

<div class="guide-index">

- [Vinbero の仕組み](../design/ja/overview.md) <span>制御プレーンとデータプレーンの役割</span>
- [パケットの流れ](../design/ja/packet_walk.md) <span>3 台のルーターで宛先とヘッダーの変化を追う</span>
- [BGP と L3VPN](../design/ja/route_walk.md) <span>東京と大阪の拠点を Vinbero と FRR でつなぐ</span>
- [plugin の開発](../design/ja/plugin_walk.md) <span>C でパケットを数え、Go で経路を記録する</span>
- [疎通の確認](../design/ja/diagnose_walk.md) <span>ping の応答が戻らないとき、どこを調べるか</span>

</div>

## ブラウザで試す

<div class="lab-directory">

- [VRF と最長一致](../design/ja/lab_vrf.md)
- [L2VPN の MAC 学習](../design/ja/lab_mac.md)
- [ECMP の経路選択](../design/ja/lab_ecmp.md)
- [SRH と経路 MTU](../design/ja/lab_mtu.md)
- [uSID の書き換え](../design/ja/lab_usid.md)
- [XDP plugin の登録と差し替え](../design/ja/plugin_start.md)
- [XDP と制御プレーンを組み合わせる](../design/ja/plugin_pair.md)
- [制御プレーン plugin の状態を読む](../design/ja/plugin_status.md)

</div>

## リファレンス

### 運用

- [設定ファイル（vinbero.yml）](../design/ja/configuration.md)
- [トラブルシューティングと統計カウンタ](../design/ja/troubleshooting.md)
- [永続化と再起動時の挙動](../design/ja/persistence.md)
- [Device の実行時 attach](../design/ja/device_attach.md)
- [API 利用シーケンス](../design/ja/api_sequence.md)
- [実例: Graceful restart](../../examples/graceful-restart/README.ja.md)
- [実例: Device の実行時 attach](../../examples/device-attach/README.ja.md)

### BGP と VPN

- [SRv6 over BGP](../design/ja/srv6_bgp.md)
- [VRF オブジェクト](../design/ja/vrf.md)
- [L2VPN / L3VPN のデータプレーン](../design/ja/fdb_vrf.md)
- [ECMP path group と fast reroute](../design/ja/ecmp.md)

### 拡張

- [C で XDP plugin を作る](../design/ja/plugin_xdp_lab.md)
- [Go で WASM plugin を作る](../design/ja/plugin_wasm_lab.md)
- [plugin の登録を診断する](../design/ja/plugin_debug.md)
- [目的別のサンプル集](../design/ja/plugin_examples.md)
- [Plugin SDK](../../sdk/README.ja.md)
- [control plane plugin](../design/ja/cplane-plugin.md)
- [Go の control plane plugin SDK](../../sdk/go/cplane/README.ja.md)
- [Context route API](../../sdk/cplane-route-api.ja.md)

### Kubernetes と相互接続

- [Pod の接続とモード選択](../design/ja/cni_walk.md)
- [CNI plugin](../design/ja/cni.md)
- [CNI plugin の L3 mode](../../examples/cni-l3/README.ja.md)
- [CNI plugin の L2 mode](../../examples/cni-l2/README.ja.md)
- [相互接続ラボの使い方](../../examples/interop-clab/README.ja.md)
- [2 拠点の SRv6 L3VPN（Vinbero ⇄ FRR）](../../examples/interop-clab/scenarios/l3vpn-2site/README.ja.md)

</div>
