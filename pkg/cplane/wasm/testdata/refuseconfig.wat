;; A plugin that refuses its configuration and says why.
;;
;; With a two-byte config only alloc warns. Otherwise configure logs its
;; reason after exhausting the log budget, then traps (one byte), loops
;; (three bytes) or refuses. A warning from free must not replace it.
(module
  (import "vinbero" "log" (func $log (param i32 i32 i32)))

  (memory (export "memory") 1)
  (global $bump (mut i32) (i32.const 1024))
  (data (i32.const 16) "noise")
  (data (i32.const 32) "unknown key \"colr\"")
  (data (i32.const 64) "alloc warning")
  (data (i32.const 80) "free warning")

  (func (export "alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (call $log (i32.const 2) (i32.const 64) (i32.const 13))
    (local.set $ptr (global.get $bump))
    (global.set $bump (i32.add (global.get $bump) (local.get $size)))
    (local.get $ptr))

  (func (export "free") (param i32) (param $len i32)
    (if (i32.ne (local.get $len) (i32.const 2))
      (then (call $log (i32.const 2) (i32.const 80) (i32.const 12)))))

  (func (export "configure") (param $ptr i32) (param $len i32) (result i32)
    (local $i i32)
    (if (i32.eq (local.get $len) (i32.const 2)) (then (return (i32.const 1))))
    (block $done
      (loop $noise
        (br_if $done (i32.ge_u (local.get $i) (i32.const 100)))
        (call $log (i32.const 1) (i32.const 16) (i32.const 5))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $noise)))
    (call $log (i32.const 2) (i32.const 32) (i32.const 18))
    (if (i32.eq (local.get $len) (i32.const 1)) (then unreachable))
    (if (i32.eq (local.get $len) (i32.const 3)) (then (loop $wait (br $wait))))
    (i32.const 1))

  (func (export "handle_events") (param i32 i32) (result i64) (i64.const 0))
  (func (export "vinbero_abi_version") (result i32) (i32.const 1))
)
