;; Grows its memory on request, to exercise the host's memory accounting.
;;
;; handle_events reads one byte from the batch and grows linear memory by
;; that many pages. It traps when the growth is refused, as a language
;; runtime does when it cannot get the memory it asked for, so a test sees
;; the instance fail at the limit rather than carry on.
(module
  (memory (export "memory") 1)
  (global $bump (mut i32) (i32.const 1024))

  (func (export "alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $bump))
    (global.set $bump (i32.add (global.get $bump) (local.get $size)))
    (local.get $ptr))

  (func (export "free") (param i32 i32))

  (func (export "handle_events") (param $ptr i32) (param $len i32) (result i64)
    (if (i32.eqz (local.get $len)) (then (return (i64.const 0))))
    (if (i32.eq (memory.grow (i32.load8_u (local.get $ptr))) (i32.const -1))
      (then unreachable))
    (i64.const 0))

  ;; The ABI this module was built against; the host refuses a mismatch.
  (func (export "vinbero_abi_version") (result i32) (i32.const 1))
)
