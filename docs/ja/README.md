<div class="docs-home">
<div class="docs-hero">

<img src="../../design/prime.png" width="240" alt="">

# Vinbero <span>ドキュメント</span>

Vinbero は SRv6 の実装です。パケットはカーネル内の eBPF（XDP と TC）で転送し、GoBGP v4 を組み込んだ `vinberod` が BGP で VPNv4/VPNv6、EVPN、MUP、SR Policy の経路を扱います。
XDP plugin と WASM の control plane plugin を使うと、`vinberod` を再ビルドせずに処理を追加できます。

[Getting Started](../design/ja/getting_started.md)
[設定ファイル](../design/ja/configuration.md)

</div>

## 最初に読むページを選ぶ

<div class="guide-grid">

- <i class="fa fa-rocket" aria-hidden="true"></i> [動かしてみる](../design/ja/getting_started.md)\
  ビルドして `vinberod` を起動し、SID と headend を登録します。
- <i class="fa fa-sitemap" aria-hidden="true"></i> [転送の仕組みを知る](../design/ja/forwarding_model.md)\
  パケットがどのテーブルをどの順に引くかを説明します。
- <i class="fa fa-puzzle-piece" aria-hidden="true"></i> [機能を追加する](../design/ja/plugin-sdk.md)\
  XDP plugin と control plane plugin で処理を追加します。
- <i class="fa fa-flask" aria-hidden="true"></i> [実例を動かす](../../examples/README.ja.md)\
  network namespace と containerlab で各機能を試します。

</div>

## 実例とリファレンス

### 運用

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

- [Plugin SDK](../../sdk/README.ja.md)
- [control plane plugin](../design/ja/cplane-plugin.md)
- [Go の control plane plugin SDK](../../sdk/go/cplane/README.ja.md)
- [Context route API](../../sdk/cplane-route-api.ja.md)

### Kubernetes と相互接続

- [CNI plugin](../design/ja/cni.md)
- [CNI plugin の L3 mode](../../examples/cni-l3/README.ja.md)
- [CNI plugin の L2 mode](../../examples/cni-l2/README.ja.md)
- [相互接続ラボの使い方](../../examples/interop-clab/README.ja.md)
- [2 拠点の SRv6 L3VPN（Vinbero ⇄ FRR）](../../examples/interop-clab/scenarios/l3vpn-2site/README.ja.md)

</div>
