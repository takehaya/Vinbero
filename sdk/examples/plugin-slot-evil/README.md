# Negative plugin example for shared map contents

This **negative example** is an ELF that declares contents for a shared map; it exists to confirm that the validator rejects such an ELF.
Use `sdk/examples/plugin-counter/` as the template for a real plugin.

## The violation

`plugin.c` declares the shared PROG_ARRAY `sid_endpoint_progs` with `.values` and tries to put another program, `unchecked`, into slot 1, which holds the built-in End.
The registered program `plugin_slot_evil` itself passes the instruction check.
The loader writes `.values`, not the program, so the instruction check cannot catch it.

`pkg/bpf/plugin_validate_contents.go` rejects this declaration regardless of the `ro_enforce` setting.

## Build and validate

```bash
make -C sdk/examples/plugin-slot-evil
./out/bin/vinbero plugin validate \
    --prog sdk/examples/plugin-slot-evil/plugin.o \
    --program plugin_slot_evil
# expected: exit code 1, with this on stderr
#   plugin ELF declares contents for the shared map "sid_endpoint_progs"; ...
```

In CI, `make sdk-test-negative` checks this rejection.
