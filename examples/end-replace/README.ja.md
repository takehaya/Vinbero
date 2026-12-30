# end-replace (REPLACE-CSID の End)

*(English: [README.md](./README.md))*

REPLACE-CSID flavor の End (RFC 9800 Sec.4.2) を検証します。packed な C-SID container は SRH の segment list に配置されます。DA の Argument 下位 bit が container 内の index を運びます。各 endpoint は container をたどりながら、DA の C-SID 部分だけを書き換えます。

Linux oracle phase はありません。seg6local が実装するのは NEXT-C-SID flavor だけのためです。代わりに C-SID 列を 2 台の Vinbero ノード間で往復させ、ping の到達と r2 → r3 link の TX packet counter の両方を検証します。到達だけでは index の壊れ方によって中間 hop を飛ばしても成功し得るため、counter によって echo あたり 2 回の通過を固定します。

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

- router2 (Vinbero) は C-SID `b2b2:1` と `b2b2:2` に `/80` の End(REP) を持ちます。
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

1. forward の ping が到達し、かつ r2 → r3 の TX counter が echo あたり 2 回分増加します。両者を合わせて 4 つの walk step を固定します。`b2b2:2` を飛ばす index の壊れ方では到達しても通過が 1 回になります。
2. 返り方向が native の baseline として動作します。
