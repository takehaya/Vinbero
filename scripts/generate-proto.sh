#!/usr/bin/env bash
# A failing buf generate (a rate limit of the remote plugins) must fail the
# regeneration instead of leaving the old bindings in place.
set -euo pipefail

buf generate
find ./api/ -name '*.pb.go' \
    | xargs -I{} bash -c 'goimports {} > {}.tmp && mv {}.tmp {}'
