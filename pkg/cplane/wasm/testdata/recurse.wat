;; Makes about 2^31 calls without a loop: $f calls itself twice per level,
;; 30 levels deep. wazero checks for a closed module only at the head of a
;; loop, so without the charges the host inserts at every function entry and
;; after every call the call budget would not stop this, and the daemon's
;; garbage collector would wait for it to finish with every other goroutine
;; stopped.
(module
  (memory (export "memory") 1)
  (func (export "alloc") (param i32) (result i32) (i32.const 1024))
  (func (export "free") (param i32 i32))
  (func $f (param $n i32)
    (if (local.get $n)
      (then
        (call $f (i32.sub (local.get $n) (i32.const 1)))
        (call $f (i32.sub (local.get $n) (i32.const 1))))))
  ;; Writes 1 at address 1 when it starts and at address 0 if the recursion
  ;; ran to its end.
  (func (export "handle_events") (param i32 i32) (result i64)
    (i32.store8 (i32.const 1) (i32.const 1))
    (call $f (i32.const 30))
    (i32.store8 (i32.const 0) (i32.const 1))
    (i64.const 0))
  (func (export "vinbero_abi_version") (result i32) (i32.const 1))
)
