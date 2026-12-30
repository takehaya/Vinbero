# SRv6 GTP-U/IPv6 (H.M.GTP6.D + End.M.GTP6.E)

*(English: [README.md](./README.md))*

RFC 9433 に基づく GTP-U/IPv6 と SRv6 の変換デモ環境であり、`gtp4-encap` の IPv6 対称版です。`router1` は、outer IPv6 宛先アドレスで素の GTP-U/IPv6 トンネルを捕捉して SRv6 化する headend (`H.M.GTP6.D`) として動作します。

## トポロジー

```mermaid
graph LR
    gNB[gNB/host1<br/>GTP-U/IPv6] -->|GTP-U/IPv6 to 2001:db8:caf::/64| router1[router1 / Vinbero XDP<br/>H.M.GTP6.D]
    router1 -->|SRv6| router2[router2<br/>IPv6 transit]
    router2 -->|SRv6| router3[router3 / Vinbero XDP<br/>fc00:3::/56<br/>End.M.GTP6.E]
    router3 -->|GTP-U/IPv6| UPF[UPF/host2<br/>GTP-U/IPv6]
```

パケットの流れは次のとおりです。

1. gNB が素の GTP-U/IPv6 パケットを N3/UPF アドレス (`2001:db8:caf::/64`) 宛に送信し、`router1` 経由でルーティングされます。
2. `router1` (`H.M.GTP6.D`) が outer IPv6 宛先アドレスで GTP-U トンネルを捕捉します。外側の IPv6、UDP、GTP-U を剥離したうえで、TEID と QFI を SID の `Args.Mob.Session` (`args_offset` 8) にエンコードし、`End.M.GTP6.E` SID 向けに SRv6 カプセル化します。
3. `router2` が SRv6 パケットを localsid なしの素の IPv6 として中継します。
4. `router3` (`End.M.GTP6.E`) が SRv6 を剥離し、SID から TEID と QFI をデコードして GTP-U/IPv6 で再カプセル化します。

`End.M.GTP6.E` が送出する GTP-U/IPv6 の UDP チェックサムは 0 です。RFC 6935 と RFC 6936 がトンネルに認めている値であり、受信側の gNB や UPF はこれを受け付ける必要があります。Linux の通常の UDP ソケットは、`UDP_NO_CHECK6_RX` ソケットオプションを設定しない限り、このパケットを破棄します。

`args_offset` を 8 に設定すると、`Args.Mob.Session` の 5 バイトが `/64` locator の外側 (byte 8 から 12) に収まります。これにより、SID は経路可能な状態を保てます。

## クイックスタート

```bash
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

`test.sh` は `router1` に `hv6 create --mode H_M_GTP6_D --args-offset 8` で `H.M.GTP6.D` を登録します。続いて `host1` から素の GTP-U/IPv6 パケットを送信し、`router1` から `router2` へのリンクで変換後の SRv6 パケットを捕捉して動作を検証します。
