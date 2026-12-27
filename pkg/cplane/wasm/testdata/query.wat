(module
  (import "vinbero" "query" (func $query (param i32 i32 i32 i32) (result i64)))
  (memory (export "memory") 1)
  (func (export "alloc") (param i32) (result i32) (i32.const 1024))
  (func (export "free") (param i32 i32))
  (func (export "handle_events") (param i32 i32) (result i64)
    (loop $forever
      (drop (call $query (local.get 0) (local.get 1) (i32.const 0) (i32.const 0)))
      (br $forever))
    (i64.const 0))
  (func (export "vinbero_abi_version") (result i32) (i32.const 1))
)
