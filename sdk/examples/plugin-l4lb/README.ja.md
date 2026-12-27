# IPv4 の転送先から client に直接応答する

[L4 controller](../cplane-l4lb/README.ja.md) と一緒に使います。
XDP program は dispatcher の flow hash で 257 要素の配列を引き、6 byte の宛先 MAC address を読みます。
値が 0 なら packet を破棄します。
それ以外は IP address を変えずに受信した link に frame を送り返します。
この directory はこの例のビルドと登録試験が不要になるまで残してください。
