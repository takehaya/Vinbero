# Contributing to Vinbero

Thank you for your interest in contributing to Vinbero. This guide covers local setup, code quality gates, artifact generation, testing, and pull request conventions.

If you are using an AI coding assistant (Claude Code, Antigravity, Codex, Cursor, etc.), see [AGENTS.md](./AGENTS.md) (imported by [CLAUDE.md](./CLAUDE.md)) for concise agent-oriented guidelines.

## Prerequisites & Tool Setup

- **Go**: version specified in `go.mod`
- **Docker**: required for reproducible eBPF compilation via `make bpf-gen` (`Dockerfile.bpf`)
- **clang / LLVM**: required for building C XDP plugin examples (`make sdk-test`)
- **Linux with root / `CAP_BPF` privileges**: required for privileged BPF and netns tests

Install all lint and complexity tools (including `golangci-lint`, `buf`, `yamllint`, `taplo`, and `cccc`) and enable git hooks. `golangci-lint` is pinned to the v2 release set in `scripts/install_lint_tools.sh` and configured by `.golangci.yml` (linters plus a `gofmt` check); the script installs that release into `~/.local/bin` when the `golangci-lint` on `PATH` reports any other version:

```bash
make install-lint-tools
export PATH="${HOME}/.local/bin:${PATH}"
lefthook install
```

## Code Complexity Gate (`cccc`)

Vinbero uses [`cccc`](https://github.com/moznion/cccc) to keep cognitive load low across both Go and eBPF C code. Configuration lives in [`cccc.toml`](./cccc.toml) and is enforced in both `lefthook` (`pre-commit`) and GitHub Actions (`.github/workflows/lint.yaml`):

- **Max Cognitive Complexity**: `30`
- **Max Cyclomatic Complexity**: `30`
- **Scope**: production Go (`cmd/`, `pkg/`, `sdk/go/`, `identity.go`) and C/BPF (`src/`, `sdk/c/`, `sdk/examples/`). Generated files (`api/**`, `**/*_bpfeb.go`, `**/*_bpfel.go`), tests (`**/*_test.go`), and `bench/**` are excluded.

Common commands:

```bash
# Check the entire repository (same gate as CI)
make complexity

# Check only specific files while developing
cccc --violations pkg/server/sid_function.go src/xdp_main.c

# Inspect the most complex functions in a directory
cccc --top-cognitive 10 pkg/
```

Tips for keeping complexity under the threshold:

- Use guard clauses (early `return` / `continue`) to flatten nested conditionals.
- Split large handlers or loops into focused helpers (validation, encoding/decoding, rollback/cleanup).
- In BPF C (`src/`), use `static __always_inline` helpers and verify kernel loading with `TestBpfLoad` after refactoring.

## Code Generation & Committed Artifacts

Several generated artifacts are committed to the repository. The WASM artifacts are drift-checked on pull requests (`.github/workflows/test.yaml` `Control-plane Plugin Artifacts`). BPF objects are checked on every push that changes `src/`, `go.mod`, the generation recipe (`pkg/bpf/bpf.go`, `Dockerfile.bpf`, `Makefile`) or the objects (`bpf_generate.yaml`): the job fails when the committed objects differ from what `make bpf-gen` builds, and uploads the files that differ, as it built them, as the `bpf-objects` artifact, which you can commit as they are (`gh run download <run> -n bpf-objects -D pkg/bpf`). Protobuf outputs are not checked. PR tests run against the committed files directly, so always regenerate and commit them in the same PR when their inputs change:

| When you modify | Run | Committed outputs | PR CI drift check |
| --- | --- | --- | --- |
| `sdk/go/cplane/**` or `sdk/examples/cplane-custom-behavior/**` | `make cplane-example` | `sdk/examples/cplane-custom-behavior/plugin.wasm` | Yes (`test.yaml`) |
| `pkg/cplane/**/testdata/*.wat` | `make cplane-wasm-testdata` | `pkg/cplane/**/testdata/*.wasm` | Yes (`test.yaml`) |
| `src/**` | `make bpf-gen` | `pkg/bpf/bpf_bpfeb.{go,o}`, `pkg/bpf/bpf_bpfel.{go,o}` | Yes (`bpf_generate.yaml` on `push`; uploads the expected files) |
| `proto/**` | `make protobuf-gen` | `api/**` | No |

## Building, Linting, and Testing

```bash
# Build all binaries and smoke-test them
make build && make test-runnable

# Complexity and static analysis
make complexity
golangci-lint run --timeout 5m ./cmd/... ./pkg/... ./sdk/go/...

# C XDP plugin SDK contract tests (positive and negative)
make sdk-test && make sdk-test-negative

# Go unit tests (non-privileged packages)
go test -race ./cmd/... ./pkg/server/... ./pkg/headend/... ./pkg/bgp/apply/... ./pkg/cli/...

# Control-plane WASM parity tests (CI runs with -race and -timeout 35m;
# wazero compilation under -race exceeds Go's default 10m timeout; the
# parity tests fail on a missing wasm module, so build them all first)
make cplane-parity-wasm
VINBERO_CPLANE_PARITY=1 go test -race -timeout 35m ./pkg/cplane/...
go test -race -timeout 35m ./sdk/go/cplaneharness

# Privileged BPF and netns runtime tests
go test -exec "sudo env PATH=$PATH" -race ./pkg/vinbero/... ./pkg/bgp/gobgp/...
go test -exec "sudo env PATH=$PATH" ./pkg/bpf -run '^TestBpfLoad$'
```

## Preview and publish the documentation

With Python 3, Node.js and mdBook 0.4.43 on your path, run these commands from the repository root.

```bash
make site-check
MDBOOK_SITE_URL=/Vinbero/ make site-serve
```

Open [Japanese](http://127.0.0.1:8000/Vinbero/ja/) or [English](http://127.0.0.1:8000/Vinbero/en/).
Use `make site-check SITE_VERSIONS=1` in a checkout with tags to include the release books.

The [Documentation Pages workflow](.github/workflows/pages.yml) builds both languages together.

| Trigger | Books | Result |
| --- | --- | --- |
| Pull request that matches the workflow paths | PR merged with its base | Downloadable preview |
| **Run workflow** with **publish** unchecked | Selected ref and recent releases | Downloadable preview |
| Push to `main` or **Run workflow** on `main` with **publish** checked | Latest `main` and recent releases | [GitHub Pages](https://profile.takemio.net/Vinbero/) |

For a preview, copy the command from the **Documentation Pages** run summary.
Run it at the root of a trusted checkout with Python 3 and an authenticated GitHub CLI.
The command downloads the selected run and attempt into a temporary directory and serves both books
at the local links above. Press Ctrl+C to stop the server and remove the temporary copy.
Your local `build/site` stays intact. Add `--port 8001` if port 8000 is busy.

Without the GitHub CLI, download `docs-preview-<attempt>` from the summary within seven days.
Extract the ZIP into a fresh directory and run `python3 docs/website/serve.py --prefix /Vinbero/ PATH_TO_EXTRACTED_DIRECTORY`.

To republish the current remote `main`, run `make site-deploy` with an authenticated GitHub CLI
and permission to run workflows. Local edits stay on your machine. If `main` advances during the
build, check the newest run before retrying.

After deployment, the workflow checks the live version list, site root, 404 page and both books
against the deployed commit. Run `make site-verify` from that commit to repeat the check.
A failed check leaves the deployment live. If the content is wrong, revert the change through a
pull request to `main`. The merge triggers a new deployment.

## Commit Messages & Pull Requests

- **Conventional Commits**: enforced by the `lefthook` `commit-msg` hook:
  `<type>(<scope>): <description>` where `<type>` is one of `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `chore`, `ci`, or `hotfix`.
- **Pre-commit hooks**: run `lefthook run pre-commit` before pushing to ensure formatting, YAML/TOML linting, `golangci-lint`, and `cccc` all pass cleanly.
- **Pull Requests**: fill in `.github/PULL_REQUEST_TEMPLATE.md` (`# What`, `# Why`, `# How`, `# Merge criteria`) with clear verification evidence.
- **When CI runs**: the test, lint, BPF load, interop and convergence workflows run once per change. Pull request events and pushes to `main` always run. A push to any other branch runs only when that branch has no open pull request in this repository, or when its pull request has a merge conflict (GitHub starts no pull request run then). Otherwise its `gate` job (`.github/workflows/ci-gate.yaml`) skips the rest of the push run, because the pull request run tests the same head merged with its base. A newer push to a pull request or branch cancels the older run still in progress; runs on `main` and manual runs are never cancelled.
