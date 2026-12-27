;; Handles BGP replay, traps on the self marker's four-byte source.
(module
  (memory (export "memory") 1)
  (func (export "vinbero_abi_version") (result i32) (i32.const 1))
  (func (export "vinbero_guest_features") (result i64) (i64.const 1024))
  (func (export "alloc") (param i32) (result i32) (i32.const 1024))
  (func (export "free") (param i32 i32))
  (func (export "handle_events") (param $ptr i32) (param $len i32) (result i64)
    (if (i32.eq (i32.load (i32.sub (i32.add (local.get $ptr) (local.get $len)) (i32.const 4)))
                (i32.const 0x666c6573)) (then unreachable))
    (i64.const 0))
)
