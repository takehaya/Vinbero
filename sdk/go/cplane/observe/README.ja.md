# 宣言の状態を読む

Go の control-plane plugin は `observe.View` で適用が済んでいない宣言を追跡できます。
`Observe` で batch ごとに `view.Update(events)` を呼び、`Replaying` が false になってから `Items` を使います。
custom behavior の controller は `Decode` で待機中の経路を読み、ログに記録します。
SDK が `self` に対応している間、またはこの package を import する controller がある間は、この package を残してください。
