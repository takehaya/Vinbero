# SRv6 GTP-U/IPv6 Drop-In (End.M.GTP6.D.Di)

*(English: [README.md](./README.md))*

RFC 9433 の Drop-In モードを用いて、既存の GTP-U インフラに最小限の変更で SRv6 を導入するデモ環境です。

## 概要

Vinbero の `End.M.GTP6.D.Di` は、SRv6 パケットに載った GTP-U のための SID-triggered endpoint です。Drop-In モードでは次のように動作します。

- SL の減算も DA の更新も行いません。
- パケットを一切書き換えず、`XDP_PASS` でカーネルの SRv6 スタックに委譲します。

GTP-U のバイトが残ったまま nexthdr だけ書き換えると不整合なパケットになるため、Vinbero は意図的に無改変で渡します。これにより既存の GTP-U 転送インフラをほぼそのまま維持しつつ SRv6 ドメインと統合できます。

## トポロジー

```mermaid
graph LR
    gNB[gNB<br/>GTP-U/IPv6] -->|SRv6+GTP-U| router1[router1 / Vinbero XDP<br/>fc00:1::1<br/>End.M.GTP6.D.Di]
    router1 -->|SRv6 via kernel| router2[router2<br/>fc00:2::1<br/>End]
```

## クイックスタート

```bash
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

## 動作

1. `[IPv6][SRH(nexthdr=UDP)][UDP:2152][GTP-U][Inner IP]` の形式でパケットを受信します。
2. Vinbero XDP が、SRH がパケットに収まり、SL が 1 以上であることを検証します。
3. SL、DA、`nexthdr` を変更せずに、`XDP_PASS` でカーネルへ委譲します。
4. カーネルの SRv6 スタックがそのまま後続処理を行います。`fc00:1::1` が router1 のアドレスで、`seg6_enabled` が有効になっているためです。カーネルがパケットを別のノードへ転送する構成では、同じ宛先のまま戻ってくるため、Vinbero が `SEGMENTS_LEFT_DROP` として破棄します。

変換を行わないため、`test.sh` は per-slot 呼び出しカウンタ (`vinbero stats slot show`) を見て、Di プログラムが対象パケットに対して実行されたことを確認します。netns example のクライアントバイナリは `vinbero` です。`out/bin/vbctl` は存在せず、`vbctl` は interop-clab の Docker イメージ内にあるシンボリックリンクです。
