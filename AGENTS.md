# Repository Guidelines for AI Coding Agents

This file is the single source of truth for AI coding assistants working in Vinbero (`CLAUDE.md` imports this file via `@AGENTS.md`).

## Repository Map

- `src/`: eBPF XDP / TC data plane in C (`xdp_main.c`, `dispatch/`, `endpoint/`, `headend/`, `l2vpn/`, `core/`)
- `pkg/bpf/`: Go BPF collection loader, map operations, plugin contract validator, neighbor/BUM managers
- `pkg/bgp/`, `pkg/headend/`, `pkg/cplane/`, `pkg/locator/`, `pkg/vrfbgp/`: in-process GoBGP v4 control plane, LPM/ECMP reconcilers, WASM (`wazero`) and native control-plane plugin runtime
- `pkg/server/`, `pkg/cli/`, `cmd/`: Connect RPC handlers, `vinbero` CLI, `vinberod`, `vinbero-cni`
- `sdk/`: C XDP plugin SDK (`sdk/c/`, `sdk/examples/plugin-*`) and Go WASM control-plane SDK (`sdk/go/cplane/`, `sdk/examples/cplane-*`)
- `docs/`: design documents in Japanese (`docs/design/ja/`) and English (`docs/design/en/`), the site outlines and home pages, and the mdBook site builder (`docs/website/`)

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

Regenerate and commit generated outputs locally whenever their inputs change:

- **WASM control-plane artifacts** (PR drift-checked by `.github/workflows/test.yaml` `Control-plane Plugin Artifacts`):
  - Editing `sdk/go/cplane/**` or `sdk/examples/cplane-custom-behavior/**`: run `make cplane-example` (updates committed `sdk/examples/cplane-custom-behavior/plugin.wasm`). If `.wat` fixtures change, also run `make cplane-wasm-testdata`.
- **BPF objects** (drift-checked on push by `.github/workflows/bpf_generate.yaml`, which fails when the committed objects differ from what `make bpf-gen` builds and uploads the files that differ, as built, as the `bpf-objects` artifact; it never pushes. PR CI loads the committed `.o` directly):
  - Editing `src/**`: run `make bpf-gen` locally (updates `pkg/bpf/bpf_bpf{eb,el}.{go,o}`) and commit the updated objects in the same PR so PR tests actually exercise the edited C, then verify kernel loading with `sudo env PATH="$PATH" go test ./pkg/bpf -run '^TestBpfLoad$'`. Without Docker, push the C change, then commit the `bpf-objects` artifact of the failing `bpf generate` run (`gh run download <run> -n bpf-objects -D pkg/bpf`); a local clang can differ from the container's by a few bytes of BTF.
- **Protobuf bindings** (**not** drift-checked by CI):
  - Editing `proto/**`: run `make protobuf-gen` locally (updates `api/**`) and commit the updated bindings in the same PR.

## Static & Runtime Invariants

- **BPF static invariants** (`pkg/bpf/tailcall_invariant_test.go`):
  - `bpf_tail_call(..., &headend_l2_progs, ...)` must appear at only one lexical site (`src/dispatch/l2_headend.c`).
  - `bpf_tail_call(..., &service_return_progs, ...)` must appear at only one lexical site (`src/dispatch/service_return.c`).
  - Bare `bpf_redirect(...)` in XDP paths must go through the redirect helper (`tc_do_single_pe_encap_impl` in `src/l2vpn/tc_bum.h` and `tc_send_handed_redirect` in `src/l2vpn/tc_prog.c`, which sends a redirect XDP handed to tc, are the only TC exceptions).
- **WASM parity tests (`-race`)**: CI (`.github/workflows/test.yaml`) runs `VINBERO_CPLANE_PARITY=1` **with `-race`** and `-timeout 35m` across `./pkg/cplane/...`, with the EVPN BPF map, packet and wire tests enabled (`VINBERO_CPLANE_EVPN_BPF`, `_PACKET`, `_WIRE`), split over the four `Unit Test (cplane N/4)` jobs, and runs `./sdk/go/cplaneharness` under `-race -timeout 35m` in its own parallel job (`Unit Test (cplane harness)`), because `wazero`'s compiler under `-race` makes one job for these packages approach even the 35m timeout. The `Unit Test` job runs every other package. `scripts/go_test_shards.py` lists the tests with the command that runs them, gives each to exactly one shard and checks that before running; `scripts/cplane_test_seconds.json` only balances the shards (refresh it with `go_test_shards.py record` from the jobs' `-v` output when they drift apart). Add a shard with a matrix entry. Keep `-race` enabled when verifying `pkg/cplane` or `sdk/go/cplaneharness`:
  - Fast iteration: `VINBERO_CPLANE_PARITY=1 go test -race -run '<TestPattern>' ./pkg/cplane/...`
  - Full package run (matching CI, after `make cplane-parity-wasm` (every wasm module the parity tests load) and `make -C sdk/examples/plugin-custom-cdplane-behavior`): `go test -exec "sudo env PATH=$PATH VINBERO_CPLANE_PARITY=1 VINBERO_CPLANE_EVPN_BPF=1 VINBERO_CPLANE_EVPN_PACKET=1 VINBERO_CPLANE_EVPN_WIRE=1 VINBERO_CPLANE_EVPN_WASM=$PWD/out/cplane-evpn-imet.wasm" -race -timeout 35m ./pkg/cplane/...` and `go test -race -timeout 35m ./sdk/go/cplaneharness`
- **CI runs once per change**: `test.yaml`, `lint.yaml`, `bpf_load_test.yaml`, `interop-clab.yaml` and `bench-convergence.yaml` trigger on both `push` and `pull_request`. Their `gate` job (`.github/workflows/ci-gate.yaml`) skips a push run when the pushed branch has an open pull request without a merge conflict, so only the pull request run does the work; pushes to `main`, branches without a pull request and branches whose pull request has a conflict run in full. The gate job is itself skipped on pull request and `main` runs, and a skipped job skips everything downstream that relies on the implicit `success()`. So every job without other `needs` must `needs: gate` with `if: ${{ !cancelled() && needs.gate.outputs.run != 'false' }}`, and every job that needs such a job must state its own condition, e.g. `if: ${{ !cancelled() && needs.build.result == 'success' }}`. Each of these workflows keeps the `concurrency` block that cancels superseded pull request and branch runs and never cancels a run on `main`, and lists `ci-gate.yaml` in its path filters. Apply the same to any new workflow that triggers on both events.
- **Path filters list what the workflow runs**: a workflow with `paths:` must list every script, Makefile and Go package its steps name (and those that the root Makefile targets they call and the scripts those call name), or a change of one merges unchecked. `scripts/tests/test_ci_workflows.py`, run by `lint.yaml` for every change, follows them and fails on a missing path; it also fails when the `Unit Test` job does not build an example object a test of its packages reads (such a test skips without it). A path left out on purpose goes in its `UNFILTERED` table with the reason. What a container build compiles (the interop labs copy the whole module) is not followed; those filters stay a deliberate choice.

## Documentation Site

`docs/website/build.py` builds the documentation site, https://profile.takemio.net/Vinbero/, with mdBook 0.4.43: a Japanese book from `docs/OUTLINE.md` and an English book from `docs/OUTLINE.en.md`. `.github/workflows/pages.yml` tests the builder and builds the site on pull requests, and on pushes to `main` also builds the books of the newest release tags (`--all-versions`) and deploys to GitHub Pages. It runs on push only for `main`, so it needs no `gate` job.

- **Both languages in the same PR**: a change to a page needs the same change to its other-language file. The n-th entry of one outline is the n-th entry of the other; add, move or remove an entry in both. Paths: `docs/design/ja/X.md` and `docs/design/en/X.md`; `D/README.ja.md` and `D/README.md`; `D/name.ja.md` and `D/name.md`. `scripts/tests/test_website_build.py` fails when an outline entry has no file.
- **Parity** (`docs/website/parity.py`, printed by every build): the same number of headings per level, and fenced code blocks that match line for line except the comment on a line with Japanese text. Mermaid blocks keep the same lines, node IDs, participants and arrows; only label text is translated. No Japanese in an English code block. Any difference fails the build (`--strict`, in CI and in `make site` / `make site-local`).
- **Links**: link to the same-language counterpart of another page. Relative links to code and configs become GitHub links. A broken relative link or anchor fails the build; anchors use mdBook's heading slugs.
- **Mermaid** is drawn in the browser by `docs/website/mermaid-init.js` with the vendored build in `docs/website/vendor/` (update steps in its `README.md`); no CDN.
- **Versions**: the site has full books only for `main` and the newest eight release tags whose tree has `docs/OUTLINE.md` (`MAX_VERSIONS`), so its size grows only per release. Any other commit is a GitHub link: a commit hash or an unlisted tag typed into the version selector opens the page's source file at that commit, and copy permalink on `main` gives the source file at the deployed commit with GitHub's id for the heading (on a release book, the page's URL on the site). GitHub derives heading ids like mdBook but lowercases every letter (mdBook only A-Z), drops numbers other than decimal digits such as ① (mdBook keeps them) and turns only ` ` into `-` (mdBook any white space), so the switcher computes GitHub's id from the heading text. The site's `404.html` (`docs/website/not-found.js`) sends the `commit/<sha>/<lang>/<page>.html` permalinks of earlier deployments to the page's source file at that commit (the tree for a page with no source file) and a release that is no longer built to the tree at its tag; any other path gets the books' 404 page.
- **Verify**: `python3 -m unittest scripts.tests.test_website_build`, then `make site-local` (or `make site` in Docker) and `make site-serve`, which serves `404.html` for missing paths as Pages does (set `MDBOOK_SITE_URL` to the same value for both).

### Terms in both books

Follow the words the code, CLI and proto use, and RFC 8986 / RFC 9252 / RFC 8402 for SRv6. Japanese pages write technical nouns in Latin script with a half-width space next to Japanese text: plugin, slot and map too (not プラグイン, スロット, マップ). The CLI is `vinbero`; write `vbctl` only for commands run inside the interop-clab image, where it is a symlink, or where an example defines a `vbctl` shell function. Neighbour: "neighbour" for the Linux neighbour table and its entries (ARP / NDP), "neighbor" for a BGP neighbor; protocol names keep the RFC spelling (Neighbor Discovery, Neighbor Solicitation).

| Japanese | English |
|---|---|
| 往路 / 復路 | forward path / return path |
| 回線 | circuit (an L2 headend circuit); AC for an attachment circuit |
| 掃除 | sweep (restart sweep, CNI sweep, `.swept`) |
| 台帳 | ledger |
| 記録 | record |
| 公開 | publish / publication |
| 述べていない状態 | unstated state |
| 委譲 / 引継ぎ | delegation / takeover (take over) |
| 取り込み | import (routes); take in (CSIDs into the allocator) |
| 撤去 | removal |
| 書き直し待ち | pending rewrite |
| 停止 (while vinberod is down) | outage |
| 数値 (verifier) | scalar |
| 組み立て / 組み立て直し | build / rebuild |
| 複製計画 | replication plan |
| 差し替え | replacement |
| 閉じた / 開いた table | closed / open table |
| 実体化 | materialize |
| 独立 aux | standalone aux |
| 隣接解決 | adjacency resolution; neighbour resolution where it is the kernel's ARP / NDP step (`bpf_redirect_neigh`) |
| 組み込み | built-in |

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
