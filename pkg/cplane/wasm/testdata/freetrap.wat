;; A plugin whose free fails.
;;
;; free sleeps until the call budget ends for a one-byte buffer, loops
;; until the module closes for two bytes, and traps otherwise.
(module
  (import "wasi_snapshot_preview1" "poll_oneoff"
    (func $poll (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $bump (mut i32) (i32.const 1024))

  (func (export "alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $bump))
    (global.set $bump (i32.add (global.get $bump) (local.get $size)))
    (local.get $ptr))

  (func (export "free") (param i32) (param $len i32)
    (if (i32.eq (local.get $len) (i32.const 1)) (then
      ;; A relative monotonic clock subscription at 0. The other fields
      ;; (including the clock tag and relative flags) are zero.
      (i32.store (i32.const 16) (i32.const 1))
      (i64.store (i32.const 24) (i64.const 10000000000))
      (drop (call $poll (i32.const 0) (i32.const 64) (i32.const 1) (i32.const 128)))
      return))
    (if (i32.eq (local.get $len) (i32.const 2)) (then (loop $forever (br $forever))))
    unreachable)

  (func (export "handle_events") (param i32 i32) (result i64) (i64.const 0))
  (func (export "vinbero_abi_version") (result i32) (i32.const 1))
)
