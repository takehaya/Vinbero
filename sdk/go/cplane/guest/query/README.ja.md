# 任意の query import

host の状態を読む WASM controller では、`cplane.Client` の host として `query.Host{}` を使います。
`cplane-l4lb` のように `vinbero.query` を import する controller をビルドする間は、この package を残してください。
