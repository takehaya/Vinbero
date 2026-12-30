# end-t-replace (REPLACE-CSID の End.T)

*(English: [README.md](./README.md))*

REPLACE-CSID flavor の End.T (RFC 9800 Sec.4.2) を検証します。[`end-replace`](../end-replace/) と同じ packed container の walk ですが、router2 の 2 つの C-SID には `vrf100` に束縛した `END_T_REPLACE` を使います。advance のたびに、次の C-SID を VRF の table で解決します。

VRF 束縛は構造的に証明します。router2 の main table は locator block 全体を blackhole にし、router3 への経路は table 100 だけに置きます。そのため、default FIB に落ちる End(REP) ではパケットが落ちます。Linux oracle phase はありません。seg6local が実装するのは NEXT-C-SID flavor だけのためです。テストでは到達性に加えて、`sid list` の往復を検証します。具体的には、格納された `END_REPLACE` entry が `END_T_REPLACE` と VRF として報告されることを確認します。さらに、echo あたり 2 回の r2 → r3 通過を固定する TX counter も検証します。

設計は [`docs/design/ja/usid.md`](../../docs/design/ja/usid.md) を参照してください。

## トポロジ

```mermaid
graph LR
    host1 --- router1
    router1 --- router2
    router2 --- router3
    router3 --- host2
```

C-SID の割り当ては 48 bit block `fd00:aabb:ccdd`、32 bit C-SID、`K=4` の構成で次のとおりです。

- router2 (Vinbero) は C-SID `b2b2:1` と `b2b2:2` に `/80` の End.T(REP) を持ちます。両方とも `vrf100` (table 100) に束縛し、main table では block を blackhole にします。
- router3 (Vinbero) は C-SID `b3b3:1` に `/80` の End(REP) を持ちます。
- router3 (Linux) は C-SID `b3b3:d` を terminal の End.DX4 として終端します。REPLACE 列の最終 C-SID は任意の behavior でよく、DA の argument bit が変動するため block と C-SID を合わせた `/80` で match させます。

列 `[b2b2:1 (DA), b3b3:1, b2b2:2, b3b3:d]` は 1 つの container (`0:0:b3b3:d:b2b2:2:b3b3:1`) に収まります。パケットは r2 → r3 → r2 → r3 と渡ります。その過程で、router2 での container 跨ぎ (Index 0 → K-1) と 2 回の container 内置換を通ります。

## 必要条件

- seg6 encap をサポートする iproute2 が必要です。headend から見ると、container は通常の segment list entry です。

## 使い方

```bash
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

## 検証内容

1. `sid list` が aux からの逆引きによって、エントリを `END_T_REPLACE` と `vrf100` として報告します。
2. forward の ping が到達します。main table は block を blackhole にしているため、r2 の 2 回の advance が両方 `vrf100` で解決したときにだけ成り立ちます。加えて r2 → r3 の TX counter が echo あたり 2 回分増え、4 つの walk step を固定します。
3. 返り方向が native の baseline として動作します。
