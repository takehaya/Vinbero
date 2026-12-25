;; Traps in its first handle_events and its first on_tick, and succeeds in
;; every call after that. A trap does not roll back the global it set, which
;; is what lets a test tell a host that calls a failed guest again from one
;; that refuses to. free counts its calls in the exported global frees.
(module
  (memory (export "memory") 1)
  (global $events (mut i32) (i32.const 0))
  (global $ticks (mut i32) (i32.const 0))
  (global $frees (export "frees") (mut i32) (i32.const 0))
  (func (export "alloc") (param i32) (result i32) (i32.const 1024))
  (func (export "free") (param i32 i32)
    (global.set $frees (i32.add (global.get $frees) (i32.const 1))))
  (func (export "handle_events") (param i32 i32) (result i64)
    (if (i32.eqz (global.get $events))
      (then
        (global.set $events (i32.const 1))
        (unreachable)))
    (i64.const 0))
  (func (export "on_tick") (param i64)
    (if (i32.eqz (global.get $ticks))
      (then
        (global.set $ticks (i32.const 1))
        (unreachable))))
  ;; The ABI this module was built against; the host refuses a mismatch.
  (func (export "vinbero_abi_version") (result i32) (i32.const 1))
)
