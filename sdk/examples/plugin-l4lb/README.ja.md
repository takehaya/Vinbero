# IPv4 の転送先から client に直接応答する

[L4 controller](../cplane-l4lb/README.ja.md) と一緒に使います。
XDP program は dispatcher の flow hash で 257 個の bucket から一つを選びます。
各 bucket には 6 byte の宛先 MAC address、2 byte の padding、64 bit の packet 数を並べます。
program が送信のたびに packet 数を増やすため、controller に `maglev` を割り当てるときに警告が出ます。
同じ宣言を繰り返しても packet 数は残ります。転送先を変えた bucket の packet 数は 0 に戻ります。
daemon の再起動後や書き込みの失敗後に map を読み直したときも、0 に戻ることがあります。

[XDP の実装](plugin.c) は宛先 MAC アドレスの先頭 1 バイトが 0 ならパケットを破棄します。
同梱の controller は転送先に `02` で始まるアドレスを使います。
`00:11:22:33:44:55` のように先頭だけが 0 のアドレスも破棄の対象です。
それ以外は IP address を変えずに受信した link に frame を送り返します。
<!-- この directory はこの例のビルドと登録試験が不要になるまで残してください。 -->
