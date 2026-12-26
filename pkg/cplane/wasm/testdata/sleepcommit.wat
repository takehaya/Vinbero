;; Declares the batch it was handed, sleeps through WASI poll_oneoff for far
;; longer than any call budget and then commits, so a test can check that a
;; commit made after the budget ran out does not apply.
(module
  (import "wasi_snapshot_preview1" "poll_oneoff"
    (func $poll (param i32 i32 i32 i32) (result i32)))
  (import "vinbero" "apply_begin" (func $begin (param i32) (result i64)))
  (import "vinbero" "apply_put" (func $put (param i64 i32 i32) (result i32)))
  (import "vinbero" "apply_commit" (func $commit (param i64) (result i32)))
  (import "vinbero" "apply_abort" (func $abort (param i64)))

  (memory (export "memory") 1)
  (global $bump (mut i32) (i32.const 1024))

  (func (export "alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $bump))
    (global.set $bump (i32.add (global.get $bump) (local.get $size)))
    (local.get $ptr))
  (func (export "free") (param i32 i32))

  ;; One relative clock subscription of 10 s at offset 0 (48 bytes); its
  ;; event goes to 64 and the event count to 128.
  (func $sleep
    (i64.store (i32.const 0) (i64.const 0))     ;; userdata
    (i32.store8 (i32.const 8) (i32.const 0))    ;; tag: clock
    (i32.store (i32.const 16) (i32.const 1))    ;; clock id: monotonic
    (i64.store (i32.const 24) (i64.const 10000000000))
    (i64.store (i32.const 32) (i64.const 0))    ;; precision
    (i32.store16 (i32.const 40) (i32.const 0))  ;; flags: relative
    (drop (call $poll (i32.const 0) (i32.const 64) (i32.const 1) (i32.const 128))))

  (func (export "handle_events") (param $ptr i32) (param $len i32) (result i64)
    (local $gen i64)
    (local.set $gen (call $begin (i32.const 0)))
    (if (i64.eqz (local.get $gen)) (then (return (i64.const 0))))
    (if (i32.ne (call $put (local.get $gen) (local.get $ptr) (local.get $len)) (i32.const 0))
      (then
        (call $abort (local.get $gen))
        (return (i64.const 0))))
    (call $sleep)
    (drop (call $commit (local.get $gen)))
    (i64.const 0))

  (func (export "vinbero_abi_version") (result i32) (i32.const 1))
)
