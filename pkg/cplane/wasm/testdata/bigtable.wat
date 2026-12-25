;; Declares a table one entry larger than MaxTableEntries. wazero would
;; allocate it on the daemon's Go heap at instantiation, outside the memory
;; limit, so the host refuses the module before compiling it.
(module
  (table 1048577 funcref)
  (memory (export "memory") 1)
  (func (export "alloc") (param i32) (result i32) (i32.const 1024))
  (func (export "free") (param i32 i32))
  (func (export "handle_events") (param i32 i32) (result i64) (i64.const 0))
  (func (export "vinbero_abi_version") (result i32) (i32.const 1))
)
