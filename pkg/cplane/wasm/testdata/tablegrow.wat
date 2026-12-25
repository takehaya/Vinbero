;; A table with no maximum, grown by table.grow. The host gives the table a
;; maximum of MaxTableEntries, so a grow past it fails and returns -1 to the
;; guest instead of allocating on the daemon's Go heap.
(module
  (table $t 1 funcref)
  (memory (export "memory") 1)
  (func (export "alloc") (param i32) (result i32) (i32.const 1024))
  (func (export "free") (param i32 i32))
  (func (export "handle_events") (param i32 i32) (result i64) (i64.const 0))
  (func (export "vinbero_abi_version") (result i32) (i32.const 1))
  ;; Grows the table by delta entries and returns the old size, or -1.
  (func (export "grow") (param $delta i32) (result i32)
    (table.grow $t (ref.null func) (local.get $delta)))
)
