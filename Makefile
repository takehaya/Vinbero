# cf. based https://gist.github.com/thomaspoignant/5b72d579bd5f311904d973652180c705
GOCMD=go
# Match CI when regenerating the committed standard-Go WASM artifact.
CPLANE_ARTIFACT_GO := $(shell awk '$$1 == "go" {print $$2; exit}' go.mod)
GOTEST=$(GOCMD) test
GOVET=$(GOCMD) vet
# Production BPF uses the compiler validated by the packet-path tests.
CLANG ?= clang-18
CFLAGS := -O2 -g -Wall -Werror $(CFLAGS)
DIFF_FROM_BRANCH_NAME ?= origin/main

ENTRY_POINT_DIR=cmd
TARGETS=$(notdir $(wildcard $(ENTRY_POINT_DIR)/*))

GREEN  := $(shell tput -Txterm setaf 2)
YELLOW := $(shell tput -Txterm setaf 3)
WHITE  := $(shell tput -Txterm setaf 7)
CYAN   := $(shell tput -Txterm setaf 6)
RESET  := $(shell tput -Txterm sgr0)

.PHONY: all
all: help

## Build:
.PHONY: build, make_outdir, clean
build: make_outdir build-targets ## Build your project and put the output binary in out/bin/
make_outdir:
	mkdir -p out/bin

.PHONY: $(TARGETS)
.PHONY: build-targets
build-targets: $(TARGETS) ## Build main targets
$(TARGETS):
	$(GOCMD) build -o out/bin/$@ ./cmd/$@/

.PHONY: goreleaser
goreleaser: ## build with goreleaser
	goreleaser release --snapshot --clean

clean: ## Remove build related file
	rm -fr ./out/bin

## Test:
.PHONY: test-cli-deps
test-cli-deps: ## Check that the CLI does not link the plugin runtime
	@deps="$$($(GOCMD) list -deps ./cmd/vinbero)" || exit 1; \
		printf '%s\n' "$$deps" | awk '/^github[.]com\/tetratelabs\/wazero(\/|$$)/ { print "vinbero links " $$0; exit 1 }'

.PHONY: test-runnable
test-runnable: test-cli-deps ## check no panic at init()
	@for file in $(TARGETS); do \
		echo [test] $$file; \
		./out/bin/$$file -v; \
		if [ $$? -ne 0 ]; then \
			echo "Failed to run $$file"; \
			exit 1; \
		fi; \
	done

.PHONY: test
# pkg/bpf reloads the BPF collection per test and runs well past go test's
# default 10m per-package timeout (about 14m on a fast machine, longer
# under -race). Without an explicit timeout the package is killed mid-run
# and reports failures that are only the clock.
test: ## Run the tests of the project
	# Keep mise compilers available to guest builds inside privileged tests.
	$(GOTEST) -v -exec "sudo env PATH=$(PATH)" -race -timeout 35m ./... $(OUTPUT_OPTIONS)

VIMTO_KERNEL ?= 6.6
.PHONY: test-bpf-load
test-bpf-load: ## Run BPF load test in QEMU VM (requires vimto + QEMU). Usage: make test-bpf-load [VIMTO_KERNEL=6.12]
	vimto -sudo -kernel :$(VIMTO_KERNEL) -- go test -v -count 1 -timeout 5m ./pkg/bpf/ -run TestBpfLoad

## Generate:
.PHONY: protobuf-gen
protobuf-gen: ## generate protobuf
	./scripts/generate-proto.sh

.PHONY: go-gen
go-gen: ## generate go code
	go generate ./...

.PHONY: bpf-gen
bpf-gen: export BPF_CLANG := $(CLANG)
bpf-gen: export BPF_CFLAGS := $(CFLAGS) $(CEXTRA_FLAGS)
bpf-gen: ## generate ebpf code and object files
	docker build --build-arg BPF_CLANG=${BPF_CLANG} --build-arg BPF_CFLAGS="${BPF_CFLAGS}" . --output ./pkg/bpf -f Dockerfile.bpf

## Lint:
.PHONY: install-lint-tools
install-lint-tools: ## install lint tools
	./scripts/install_lint_tools.sh

.PHONY: lint
lint: ## Run lefthook, fmt and lint for this project.
	lefthook run pre-commit --all-files

.PHONY: lint-ci
lint-ci: ## Run lefthook on the files changed since DIFF_FROM_BRANCH_NAME (used by CI)
	./scripts/lint_changed_files.sh "$(DIFF_FROM_BRANCH_NAME)"

.PHONY: complexity
complexity: ## Check cognitive and cyclomatic complexity with cccc
	cccc --violations .

.PHONY: nilaway
nilaway: ## Run nil check lint
	nilaway -fix -include-pkgs="$(PACKAGE)" \
		-test=false \
		-exclude-errors-in-files="mock_" \
		./...

## tools and pkg install:
.PHONY: install-dev-pkg
install-dev-pkg: ## install mise.toml
	mise install -y

.PHONY: install-build-tools
install-build-tools: ## install build tools
	./scripts/install_build_tools.sh

.PHONY: install-dev-tools
install-dev-tools: ## install development tools
	./scripts/install_dev_tools.sh

## SDK:
SDK_PREFIX ?= /usr/local
SDK_EXAMPLES := $(wildcard sdk/examples/*/Makefile)
SDK_ALL_DIRS := $(patsubst %/Makefile,%,$(SDK_EXAMPLES))
# Negative examples are plugins authored to violate the contract on
# purpose. They MUST be excluded from sdk-build / sdk-test (which assume
# every example passes `vbctl plugin validate`) and instead run through
# sdk-test-negative, which expects validate to fail.
SDK_NEGATIVE_DIRS := sdk/examples/plugin-counter-evil sdk/examples/plugin-slot-evil
SDK_EXAMPLE_DIRS := $(filter-out $(SDK_NEGATIVE_DIRS),$(SDK_ALL_DIRS))
# The C plugin examples that must pass validation; sdk-archive-verify builds
# each against the tarball's headers alone.
SDK_PLUGIN_DIRS := $(filter-out $(SDK_NEGATIVE_DIRS),$(patsubst %/plugin.c,%,$(wildcard sdk/examples/*/plugin.c)))

.PHONY: install-sdk sdk-build sdk-test sdk-test-negative sdk-clean
install-sdk: ## Install plugin SDK headers into $(SDK_PREFIX)/include/vinbero
	install -d $(SDK_PREFIX)/include/vinbero
	install -m 644 sdk/c/include/vinbero/*.h $(SDK_PREFIX)/include/vinbero/
	install -d $(SDK_PREFIX)/include/core
	install -m 644 src/core/*.h $(SDK_PREFIX)/include/core/
	install -m 644 sdk/c/Makefile.plugin $(SDK_PREFIX)/include/vinbero/Makefile.plugin

sdk-build: ## Build every sample plugin under sdk/examples/ (positive examples only)
	@for d in $(SDK_EXAMPLE_DIRS); do \
		echo "[sdk-build] $$d"; \
		$(MAKE) -C $$d || exit 1; \
	done

sdk-test: sdk-build build-targets ## Validate every built sample plugin via the CLI
	@for d in $(SDK_EXAMPLE_DIRS); do \
		obj="$$d/plugin.o"; \
		name=$$(basename $$d | tr '-' '_'); \
		if [ ! -f "$$obj" ]; then \
			echo "[sdk-test] skip $$d (no plugin.o)"; \
			continue; \
		fi; \
		echo "[sdk-test] $$obj"; \
		./out/bin/vinbero plugin validate --prog "$$obj" --program "$$name" || exit 1; \
	done

# Contract enforcement regression check: every plugin source under
# SDK_NEGATIVE_DIRS must be refused, for the reason its expect-reject: line
# names. See scripts/sdk_test_negative.sh.
sdk-test-negative: build-targets ## Confirm validator rejects intentionally-bad sample plugins
	@for d in $(SDK_NEGATIVE_DIRS); do $(MAKE) -C $$d || exit 1; done
	./scripts/sdk_test_negative.sh ./out/bin/vinbero $(SDK_NEGATIVE_DIRS)

sdk-clean: ## Clean every sample plugin under sdk/examples/ (positive + negative)
	@for d in $(SDK_ALL_DIRS); do \
		$(MAKE) -C $$d clean; \
	done

## SDK packaging:
# SDK_VERSION follows the host repo's git description so a local tarball
# built from a tagged commit lines up with the goreleaser-generated one.
# Falls back to "dev" when git metadata is unavailable (CI shallow clones).
SDK_VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
SDK_STAGE := out/sdk-stage
SDK_TARBALL := out/vinbero-sdk-$(SDK_VERSION).tar.gz

.PHONY: sdk-stage
sdk-stage: ## Stage SDK tree into $(SDK_STAGE) (shared with goreleaser)
	@./scripts/stage_sdk.sh $(SDK_STAGE)

.PHONY: sdk-archive
sdk-archive: sdk-stage ## Build SDK tarball into out/
	@cd $(SDK_STAGE) && tar czf ../vinbero-sdk-$(SDK_VERSION).tar.gz include share
	@echo "Created: $(SDK_TARBALL)"

.PHONY: sdk-archive-verify
sdk-archive-verify: sdk-archive build ## Verify tarball end-to-end
	./scripts/sdk_archive_verify.sh $(SDK_TARBALL) $(SDK_PLUGIN_DIRS)

## Docs:
# The documentation site has a Japanese book in build/site/ja/ and an English
# book in build/site/en/, built with mdBook from docs/OUTLINE.md and
# docs/OUTLINE.en.md. SITE_VERSIONS=1 adds the books of the newest releases.
# Both modes inspect HEAD. In Docker this mounts the git directory read-only,
# at its own path so that a linked worktree also finds it.
.PHONY: site site-image site-local site-serve site-check site-verify site-deploy
DOCKER ?= docker
SITE_IMAGE ?= vinbero-site:bookworm
SITE_VERSIONS ?=
SITE_BUILD_FLAGS = --strict $(if $(SITE_VERSIONS),--all-versions)
SITE_GIT_DIR = $(shell git rev-parse --path-format=absolute --git-common-dir 2>/dev/null)
SITE_PORT ?= 8000
SITE_URL ?= https://profile.takemio.net/Vinbero/
SITE_ATTEMPTS ?= 1

site-image: ## Build the Docker image for generating the mdBook documentation site
	"$(DOCKER)" build --platform linux/amd64 -f docs/website/Dockerfile -t "$(SITE_IMAGE)" docs/website

site: site-image ## Build the documentation site into build/site/ in Docker (SITE_VERSIONS=1 adds release books)
	@mkdir -p build
	"$(DOCKER)" run --rm --network none --user "$$(id -u):$$(id -g)" \
	  -e MDBOOK_SITE_URL \
	  -v "$(CURDIR):/work:ro" \
	  -v "$(CURDIR)/build:/work/build" \
	  $(if $(SITE_GIT_DIR),-v "$(SITE_GIT_DIR):$(SITE_GIT_DIR):ro") \
	  "$(SITE_IMAGE)" python3 docs/website/build.py $(SITE_BUILD_FLAGS)

site-local: ## Build the documentation site into build/site/ with a local mdbook 0.4.43 (SITE_VERSIONS=1 adds release books)
	python3 docs/website/build.py $(SITE_BUILD_FLAGS)

site-check: export MDBOOK_SITE_URL ?= /Vinbero/
site-check: ## Test, build and check both books under the Pages prefix
	python3 -m unittest scripts.tests.test_website_build scripts.tests.test_website_deploy
	$(MAKE) site-local
	python3 docs/website/check_site.py --commit "$$(git rev-parse HEAD)"

site-verify: ## Check the deployed site against the current commit
	python3 docs/website/check_site.py --url "$(SITE_URL)" --commit "$$(git rev-parse HEAD)" --attempts "$(SITE_ATTEMPTS)"

site-deploy: ## Ask GitHub Actions to republish the latest remote main
	gh workflow run pages.yml --ref main -f publish=true

site-serve: ## Serve build/site/ like GitHub Pages (404.html for missing paths) on localhost:$(SITE_PORT), under MDBOOK_SITE_URL
	python3 docs/website/serve.py --port $(SITE_PORT) --prefix "$${MDBOOK_SITE_URL:-/}" build/site

## Env:
.PHONY: remove-ebpfmap show-trace_pipe
remove-ebpfmap: ## remove all ebpf maps
	sudo rm -rf /sys/fs/bpf/*

show-trace_pipe: ## show trace_pipe
	sudo cat /sys/kernel/debug/tracing/trace_pipe

## Help:
.PHONY: show-buildtags
show-buildtags: ## Show build tags
	@grep -r 'go:build' ./ 2>/dev/null \
		| awk -e '/[\.]go:/' \
		| cut -d ' ' -f 2- \
		| sort -u

.PHONY: godoc
godoc: ## Start Go Document Sedrver
	@echo "Running godoc..."
	@echo "  - GODOC_HOST='$${GODOC_HOST:-localhost}'"
	@echo open http://$${GODOC_HOST:-localhost}:8080/pkg/
	@godoc -http $${GODOC_HOST:-localhost}:8080

.PHONY: help
help: ## Show this help.
	@echo ''
	@echo 'Usage:'
	@echo '  ${YELLOW}make${RESET} ${GREEN}<target>${RESET}'
	@echo ''
	@echo 'Targets:'
	@awk 'BEGIN {FS = ":.*?## "} { \
		if (/^[a-zA-Z_-]+:.*?##.*$$/) { \
			printf "    ${YELLOW}%-30s${GREEN}%s${RESET}\n", $$1, $$2 \
		} \
		else if (/^## .*$$/) {printf "  ${CYAN}%s${RESET}\n", substr($$1,4)} \
		}' $(MAKEFILE_LIST)

.PHONY: cplane-wasm-testdata
cplane-wasm-testdata: ## rebuild the control-plane plugin wasm test fixtures (requires wat2wasm)
	@for f in pkg/cplane/wasm/testdata/*.wat pkg/cplane/testdata/*.wat; do \
		echo "[wat2wasm] $$f"; \
		wat2wasm $$f -o $${f%.wat}.wasm || exit 1; \
	done

.PHONY: cplane-example cplane-example-tinygo

.PHONY: bench-rq1-build bench-rq1-test bench-rq1-bgp bench-rq1-suite bench-rq1-smoke bench-rq1-report
bench-rq1-build: ## Build the BGP convergence instrument and daemon (standard Go WASM example is committed)
	mkdir -p out/bench out/bin
	go build -buildvcs=false -tags bench -o out/bench/ ./bench/rq1/cmd/...
	go build -buildvcs=false -o out/bin/vinberod ./cmd/vinberod
	go build -buildvcs=false -o out/bin/vinbero ./cmd/vinbero

bench-rq1-test: ## Check the convergence instrument and measurement guards without changing the network
	go test -tags bench -race -count=1 ./bench/rq1/...
	python3 -m unittest discover -s bench/rq1 -p 'test_*.py'
	python3 -m unittest discover -s bench/rq1/topo -p 'test_*.py'
	bash -n bench/rq1/topo/run_bgp.sh bench/rq1/topo/setup.sh bench/rq1/topo/teardown.sh

bench-rq1-bgp: ## Measure BGP convergence; MODE=builtin|builtin-idle|cplane|cplane-native|relay|direct, TRIALS=n, RATE=pps
	sudo MODE=$(or $(MODE),builtin) RATE=$(or $(RATE),100000) ./bench/rq1/topo/run_bgp.sh $(or $(TRIALS),10)

bench-rq1-suite: ## Run balanced three-condition measurements; AFFINITY=path is required
	test -n "$(AFFINITY)"
	sudo python3 bench/rq1/suite.py --affinity "$(AFFINITY)" $(SUITE_ARGS)

bench-rq1-smoke: ## Exercise the three conditions in two blocks on shared CPUs
	sudo python3 bench/rq1/suite.py --smoke $(SUITE_ARGS)

bench-rq1-report: ## Validate WORK artifacts and regenerate CSV, JSON, Markdown and PNG/SVG (matplotlib required)
	test -n "$(WORK)"
	python3 bench/rq1/analysis.py "$(WORK)" --plot
# Strip source paths and VCS metadata so CI reproduces the committed artifact.
cplane-example: ## build the control-plane plugin example with standard Go
	cd sdk/examples/cplane-custom-behavior && \
		GOTOOLCHAIN=go$(CPLANE_ARTIFACT_GO) GOOS=wasip1 GOARCH=wasm $(GOCMD) build -buildmode=c-shared -trimpath \
			-buildvcs=false -ldflags="-s -w" -o plugin.wasm .

# Optional smaller artifact; keep the default Go artifact intact.
cplane-example-tinygo: ## build the control-plane plugin example with TinyGo 0.43.0
	cd sdk/examples/cplane-custom-behavior && \
		tinygo build -o plugin.tinygo.wasm -target=wasm-unknown \
			-scheduler=none -gc=conservative -panic=trap -no-debug .

.PHONY: cplane-bgp-observer
cplane-bgp-observer: ## build the read-only GoBGP packet model example
	mkdir -p out
	cd sdk/examples/cplane-bgp-observer && \
		GOOS=wasip1 GOARCH=wasm go build -mod=readonly -buildmode=c-shared -trimpath \
			-buildvcs=false -ldflags="-s -w" -o ../../../out/cplane-bgp-observer.wasm .

.PHONY: cplane-srpce
cplane-srpce: ## build the BGP-LS shortest-path and SR Policy example
	mkdir -p out
	cd sdk/examples/cplane-srpce && \
		GOOS=wasip1 GOARCH=wasm go build -mod=readonly -buildmode=c-shared -trimpath \
			-buildvcs=false -ldflags="-s -w" -o ../../../out/cplane-srpce.wasm .
	cd sdk/examples/cplane-srpce && \
		GOOS=wasip1 GOARCH=wasm go build -tags policies -mod=readonly -buildmode=c-shared -trimpath \
			-buildvcs=false -ldflags="-s -w" -o ../../../out/cplane-srpce-policies.wasm .

.PHONY: cplane-route-composition
cplane-route-composition: ## build the route composition example with write imports
	mkdir -p out
	cd sdk/examples/cplane-route-composition && \
		GOOS=wasip1 GOARCH=wasm go build -tags composition_write -mod=readonly -buildmode=c-shared -trimpath \
			-buildvcs=false -ldflags="-s -w" -o ../../../out/cplane-route-composition.wasm .

.PHONY: cplane-route-composition-observer
cplane-route-composition-observer: ## build the route composition example without write imports
	mkdir -p out
	cd sdk/examples/cplane-route-composition && \
		GOOS=wasip1 GOARCH=wasm go build -mod=readonly -buildmode=c-shared -trimpath \
			-buildvcs=false -ldflags="-s -w" -o ../../../out/cplane-route-composition-observer.wasm .

.PHONY: cplane-evpn-imet
cplane-evpn-imet: ## build the optional IMET-gated EVPN static MAC policy
	mkdir -p out
	cd sdk/examples/cplane-evpn-imet && \
		GOOS=wasip1 GOARCH=wasm go build -mod=readonly -buildmode=c-shared -trimpath \
			-buildvcs=false -ldflags="-s -w" -o ../../../out/cplane-evpn-imet.wasm .

.PHONY: cplane-custom-cdplane-behavior
cplane-custom-cdplane-behavior: ## Build the JSON-configured custom Cplane and Dplane controller
	mkdir -p out
	cd sdk/examples/cplane-custom-cdplane-behavior && \
		GOTOOLCHAIN=go$(CPLANE_ARTIFACT_GO) GOOS=wasip1 GOARCH=wasm $(GOCMD) build -mod=readonly -buildmode=c-shared -trimpath \
			-buildvcs=false -ldflags="-s -w" -o ../../../out/cplane-custom-cdplane-behavior.wasm .

.PHONY: cplane-service-chain
cplane-service-chain: ## Build the primary and backup service chain example
	mkdir -p out
	cd sdk/examples/cplane-service-chain && \
		GOOS=wasip1 GOARCH=wasm go build -mod=readonly -buildmode=c-shared -trimpath \
			-buildvcs=false -ldflags="-s -w" -o ../../../out/cplane-service-chain.wasm .

# Every wasm module the controller and native parity tests of pkg/cplane/...
# load; with VINBERO_CPLANE_PARITY=1 a missing one fails the test.
.PHONY: cplane-parity-wasm
cplane-parity-wasm: cplane-anycast cplane-example cplane-bgp-observer cplane-route-composition cplane-route-composition-observer cplane-evpn-imet cplane-custom-cdplane-behavior cplane-opaque-session cplane-color-steer cplane-service-chain cplane-srpce cplane-l4lb ## build every wasm module the cplane parity tests load

.PHONY: cplane-anycast
cplane-anycast: ## Build the anycast WASM controller
	mkdir -p out
	cd sdk/examples/cplane-anycast && \
		GOTOOLCHAIN=go$(CPLANE_ARTIFACT_GO) GOOS=wasip1 GOARCH=wasm $(GOCMD) build -mod=readonly -buildmode=c-shared -trimpath \
			-buildvcs=false -ldflags="-s -w" -o ../../../out/cplane-anycast.wasm .

.PHONY: cplane-l4lb l4lb
cplane-l4lb: ## Build the L4 load balancer controller
	mkdir -p out
	cd sdk/examples/cplane-l4lb && \
		GOTOOLCHAIN=go$(CPLANE_ARTIFACT_GO) GOOS=wasip1 GOARCH=wasm $(GOCMD) build -mod=readonly -buildmode=c-shared -trimpath \
			-buildvcs=false -ldflags="-s -w" -o ../../../out/cplane-l4lb.wasm .

l4lb: cplane-l4lb ## Register the L4 example with a running daemon
	$(MAKE) -C sdk/examples/plugin-l4lb
	vinbero plugin register --type headend_v4 --index 16 --prog sdk/examples/plugin-l4lb/plugin.o --program plugin_l4lb
	vinbero plugin cplane register --name l4lb --wasm out/cplane-l4lb.wasm --family ipv6_unicast --tick-ms 1000 --capability map --headend-v4-slot 16 --map headend_v4:16/maglev
	vinbero headend-v4 create --trigger-prefix 198.51.100.1/32 --mode 16 --src-addr 2001:db8::1

.PHONY: cplane-color-steer
cplane-color-steer: ## Build the locator-based SR Policy example
	mkdir -p out
	cd sdk/examples/cplane-color-steer && \
		GOTOOLCHAIN=go$(CPLANE_ARTIFACT_GO) GOOS=wasip1 GOARCH=wasm $(GOCMD) build -mod=readonly -buildmode=c-shared -trimpath \
			-buildvcs=false -ldflags="-s -w" -o ../../../out/cplane-color-steer.wasm .

.PHONY: cplane-opaque-session
cplane-opaque-session: ## Build the bidirectional custom opaque BGP session WASM controller
	mkdir -p out
	cd sdk/examples/cplane-opaque-session && \
		GOTOOLCHAIN=go$(CPLANE_ARTIFACT_GO) GOOS=wasip1 GOARCH=wasm $(GOCMD) build -mod=readonly -buildmode=c-shared -trimpath \
			-buildvcs=false -ldflags="-s -w" -o ../../../out/cplane-opaque-session.wasm .

.PHONY: bench-faulty
bench-faulty: ## Build the fault-injection plugin as WASM and a daemon that links its native controller
	mkdir -p out/bench
	GOOS=wasip1 GOARCH=wasm $(GOCMD) build -buildmode=c-shared -trimpath -buildvcs=false -ldflags="-s -w" \
		-o out/bench/faulty.wasm ./bench/rq1/plugins/faulty/wasm
	$(GOCMD) build -buildvcs=false -tags faultinject -o out/bench/vinberod-faultinject ./cmd/vinberod

.PHONY: bench-cplane-build
bench-cplane-build: cplane-route-composition cplane-route-composition-observer bench-rq1-build ## Build identical-controller native/WASM measurement artifacts
	go test -c -o out/bench/cplane-runtime.test ./pkg/cplane/native
