# Repository Guidelines for AI Coding Agents

This file is the single source of truth for AI coding assistants working in Vinbero (`CLAUDE.md` imports this file via `@AGENTS.md`).

## Repository Map

- `src/`: eBPF XDP / TC data plane in C (`xdp_main.c`, `dispatch/`, `endpoint/`, `headend/`, `l2vpn/`, `core/`)
- `pkg/bpf/`: Go BPF collection loader, map operations, plugin contract validator, neighbor/BUM managers
- `pkg/bgp/`, `pkg/headend/`, `pkg/cplane/`, `pkg/locator/`, `pkg/vrfbgp/`: in-process GoBGP v4 control plane, LPM/ECMP reconcilers, WASM (`wazero`) and native control-plane plugin runtime
- `pkg/server/`, `pkg/cli/`, `cmd/`: Connect RPC handlers, `vinbero` CLI, `vinberod`, `vinbero-cni`
- `sdk/`: C XDP plugin SDK (`sdk/c/`, `sdk/examples/plugin-*`) and Go WASM control-plane SDK (`sdk/go/cplane/`, `sdk/examples/cplane-*`)

## Complexity & Cognitive Load Gate (`cccc`) — Mandatory

Vinbero enforces cognitive and cyclomatic complexity limits using [`cccc`](https://github.com/moznion/cccc), configured in [`cccc.toml`](./cccc.toml) and checked in both `lefthook` (`pre-commit`) and GitHub Actions (`.github/workflows/lint.yaml` `complexity` job):

- **Thresholds**: `max-cognitive = 30`, `max-cyclomatic = 30`
- **Scope**: all production Go (`cmd/`, `pkg/`, `sdk/go/`, `identity.go`) and C/BPF (`src/`, `sdk/c/`, `sdk/examples/`). Excludes generated files (`api/**`, `**/*_bpfeb.go`, `**/*_bpfel.go`), tests (`**/*_test.go`), and `bench/**`.
- **Required checks**:
  - While iterating on edited files: `cccc --violations <edited_files>`
  - Before finishing a task: `make complexity` (`cccc --violations .`)
  - To inspect hotspots in a directory: `cccc --top-cognitive 10 <dir>`

### Design Rules for Keeping Cognitive Load Low

- Prefer guard clauses (early `return` / `continue`) over deeply nested `if`/`else` chains.
- Extract cohesive, single-responsibility helpers (flag/request validation, per-action aux builders, rollback/cleanup steps, state transitions) instead of growing large `switch` or loop bodies.
- Preserve runtime invariants when splitting functions:
  - Keep LIFO `defer` teardown ordering intact.
  - Never return a typed-nil concrete pointer inside an interface value.
  - Keep lock / critical-section boundaries explicit (`*Locked` suffix when caller holds a mutex).
- In BPF C (`src/`):
  - Extract `static __always_inline` helpers.
  - When returning across packet-mutating helpers (e.g. `bpf_xdp_adjust_head`), return compile-time constant `0`/`1` status codes and write the XDP action via an `int *out_action` pointer so the BPF verifier does not explore impossible scalar fallthrough paths.

## Code Generation & Committed Artifacts

CI checks for drift on generated artifacts; regenerate whenever their inputs change:

- Editing `src/**`: run `make bpf-gen` (updates `pkg/bpf/bpf_bpf{eb,el}.{go,o}`) and verify kernel loading with `sudo env PATH="$PATH" go test ./pkg/bpf -run '^TestBpfLoad$'`.
- Editing `sdk/go/cplane/**` or `sdk/examples/cplane-custom-behavior/**`: run `make cplane-example` (updates committed `sdk/examples/cplane-custom-behavior/plugin.wasm`). If `.wat` fixtures change, also run `make cplane-wasm-testdata`.
- Editing `proto/**`: run `make protobuf-gen` (updates `api/**`).

## Static & Runtime Invariants

- **BPF static invariants** (`pkg/bpf/tailcall_invariant_test.go`):
  - `bpf_tail_call(..., &headend_l2_progs, ...)` must appear at only one lexical site (`src/dispatch/l2_headend.c`).
  - Bare `bpf_redirect(...)` in XDP paths must go through the redirect helper (`tc_do_single_pe_encap_impl` in `src/l2vpn/tc_bum.h` is the sole TC exception).
- **WASM parity tests**: avoid combining `VINBERO_CPLANE_PARITY=1` with `-race` across the full `./pkg/cplane/...` or `./sdk/go/cplaneharness/` suites (`wazero`'s compiler is ~10x slower under `-race`). Match `.github/workflows/test.yaml`:
  - `VINBERO_CPLANE_PARITY=1 go test ./pkg/cplane/... ./sdk/go/cplaneharness/`

## Verification & Commit Checklist

Before committing or opening a PR:

1. `make complexity` (0 violations)
2. `golangci-lint run --timeout 5m ./cmd/... ./pkg/... ./sdk/go/...` (0 issues)
3. `make build && make test-runnable`
4. `make sdk-test && make sdk-test-negative` (when touching `src/` or `sdk/`)
5. Relevant `go test -race` and privileged `go test -exec "sudo env PATH=$PATH"` suites
6. **Commit messages**: Conventional Commits are enforced by `lefthook.yml`:
   `<type>(<scope>): <description>` (`feat|fix|docs|style|refactor|perf|test|chore|ci|hotfix`).
7. **Staging hygiene**: stage explicit file paths rather than `git add -A`. Never commit untracked local directories such as `.claude/`, `docs/plan`, or `docs/dev`.
