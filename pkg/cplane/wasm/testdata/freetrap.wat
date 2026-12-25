;; A plugin whose free fails.
;;
;; handle_events succeeds; the free the host calls afterwards for the input
;; buffer traps, or, after a two-byte batch, loops until the call budget
;; closes the module. The host reports either as a warning.
(module
  (memory (export "memory") 1)
  (global $bump (mut i32) (i32.const 1024))
  (global $spin (mut i32) (i32.const 0))

  (func (export "alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $bump))
    (global.set $bump (i32.add (global.get $bump) (local.get $size)))
    (local.get $ptr))

  (func (export "free") (param i32 i32)
    (if (global.get $spin) (then (loop $forever (br $forever))))
    unreachable)

  (func (export "handle_events") (param $ptr i32) (param $len i32) (result i64)
    (global.set $spin (i32.eq (local.get $len) (i32.const 2)))
    (i64.const 0))
  (func (export "vinbero_abi_version") (result i32) (i32.const 1))
)
