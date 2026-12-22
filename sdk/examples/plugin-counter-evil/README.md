# Read-Only Map Write Violation (Negative Example)

This directory is a negative example for the asm-level RO-write enforcer of the Vinbero Plugin SDK.
It exists only to compile plugins that deliberately break the contract and to confirm that `vinbero plugin validate` reliably rejects them.

## What each file violates

Each `.c` file is one violation.
Its `expect-reject:` line holds the string that the `validate` error is expected to contain.
`make sdk-test-negative` checks both that the file is rejected and that the reason is this string.

| File | Violation |
|---|---|
| `plugin.c` | Gets a value of the shared read-only map `sid_function_map` with `bpf_map_lookup_elem()` and rewrites its `action` field |
| `metadata.c` | Calls `bpf_xdp_adjust_meta()` from a `__noinline` function and writes the forwarding target that the tc ingress program reads into the XDP metadata |
| `helper_write.c` | Passes a `tailcall_ctx_map` value as the output buffer of `bpf_xdp_load_bytes()`, and so rewrites the SID's action and aux_index without a store instruction |
| `branch.c` | Depending on a condition, writes through a pointer to either its own map or `tailcall_ctx_map` |
| `relocated.c` | Keeps two pointers on the stack, reads one of them with an instruction whose offset the loader rewrites during CO-RE relocation, and writes to `tailcall_ctx_map` |
| `tailcall.c` | Depending on a condition, calls `bpf_tail_call` into `sid_endpoint_progs` or into the disallowed `service_return_progs` |
| `cross_kind.c` | Is built for an `endpoint` slot but calls `bpf_tail_call` into `headend_v6_progs`. Its `slot-type:` line passes `--type` |
| `detached.c` | A function whose address is only taken calls `bpf_tail_call` into a map it receives as an argument. The validator cannot tell which map that is, so it rejects the object. `pkg/bpf` loads the same object repeatedly and checks that it is rejected for the same reason each time |
| `tc_section.c` | Is a `SEC("tc")` program. The validator checks its type without rewriting it to XDP and rejects it. `pkg/bpf` reads this object and the `plugin-counter` object from ELF to verify the type check |

Plugins may only **read** the shared read-only maps.
If a plugin overwrites control plane state, it can break the behavior of vinbero as a whole.
The check is in `pkg/bpf/plugin_validate.go` and rejects the object before it is loaded.

## Build and validate

Build it the same way as the regular SDK examples.
Because clang does not run the kernel verifier, the `.o` file is still produced.

```bash
make -C sdk/examples/plugin-counter-evil
```

Then confirm that `vinbero plugin validate` rejects it.

```bash
./out/bin/vinbero plugin validate \
    --prog sdk/examples/plugin-counter-evil/plugin.o \
    --program plugin_counter_evil
# expected: exit code 1, with stderr containing
#   "plugin program ... has N disallowed map write(s); ..."
```

In CI, the root `make sdk-test-negative` target checks this rejection automatically.
`make sdk-test`, which covers the positive examples, does not include it.
Including it would make CI fail, since CI expects validate to pass there.

## Do not use this plugin

This is only a regression-test sample for the validator.
For a real plugin template, see `sdk/examples/plugin-counter/`.
