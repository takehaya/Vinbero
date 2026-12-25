;; A plugin that refuses its configuration and says why.
;;
;; configure writes more info lines than the log rate limit lets through,
;; then the reason as a warning. With a one-byte config it then traps;
;; otherwise it returns 1. The host must report that warning with the
;; refusal, whatever the rate limit dropped.
(module
  (import "vinbero" "log" (func $log (param i32 i32 i32)))

  (memory (export "memory") 1)
  (global $bump (mut i32) (i32.const 1024))
  (data (i32.const 16) "noise")
  (data (i32.const 32) "unknown key \"colr\"")

  (func (export "alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $bump))
    (global.set $bump (i32.add (global.get $bump) (local.get $size)))
    (local.get $ptr))

  (func (export "free") (param i32 i32))

  (func (export "configure") (param $ptr i32) (param $len i32) (result i32)
    (local $i i32)
    (block $done
      (loop $noise
        (br_if $done (i32.ge_u (local.get $i) (i32.const 100)))
        (call $log (i32.const 1) (i32.const 16) (i32.const 5))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $noise)))
    (call $log (i32.const 2) (i32.const 32) (i32.const 18))
    (if (i32.eq (local.get $len) (i32.const 1)) (then unreachable))
    (i32.const 1))

  (func (export "handle_events") (param i32 i32) (result i64) (i64.const 0))
  (func (export "vinbero_abi_version") (result i32) (i32.const 1))
)
