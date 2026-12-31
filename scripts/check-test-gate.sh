#!/usr/bin/env bash
# The kye2e build tag opens multi-tenant startup for the cross-app end-to-end harness
# (internal/config/gate_kye2e.go), and kyhosted for the private hosted build
# (gate_hosted.go). Neither may reach a public build, so:
#   - the tags are named only in the gate files, this check, check-release-image.sh, e2e/ and docs
#     (web/embed_*.go choose which web app a binary embeds: Ky untagged, Krotri only with kyhosted);
#   - no Dockerfile, Makefile, compose file or workflow passes -tags or GOFLAGS to a build;
#   - the gate opens in a tagged build and stays shut in an untagged one;
#   - the hosted build refuses every mode but multi and every issuer but its own, and does
#     not compile together with kye2e.
# `check-test-gate.sh postgres` runs only the hosted build's commands, on the PostgreSQL at
# KYIDENTITY_TEST_DATABASE_URL; without one the plain check skips that part.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
if [ "${1:-}" = postgres ]; then
	: "${KYIDENTITY_TEST_DATABASE_URL:?}"
	out=$(go test -count=1 -v -tags kyhosted -run '^TestHostedCommands' ./cmd/kyidentity) || { echo "$out"; exit 1; }
	grep -E '^ *--- ' <<<"$out"
	grep -q '^--- PASS: TestHostedCommandsResyncSystem' <<<"$out" || { echo "the hosted resync did not run"; exit 1; }
	exit
fi
fail=0

bad=$(git grep -il -e 'kye2e' -e 'kyhosted' -- . \
	':!internal/config/gate_*.go' ':!cmd/kyidentity/gate_*_test.go' ':!scripts/check-test-gate.sh' \
	':!scripts/check-release-image.sh' ':!e2e/' ':!*.md' ':!web/embed_*.go' || true)
if [ -n "$bad" ]; then
	echo "kye2e or kyhosted named outside the gate files and its checks:"; echo "$bad"; fail=1
fi

bad=$(git grep -nE -- '-tags|GOFLAGS' -- 'Dockerfile*' '*/Dockerfile*' 'Makefile' '*/Makefile' \
	'docker-compose*.yml' '.github/workflows/*.yml' '.github/workflows/*.yaml' || true)
if [ -n "$bad" ]; then
	echo "build tags or GOFLAGS in a build or workflow file:"; echo "$bad"; fail=1
fi
[ "$fail" = 0 ] || exit 1

go test -count=1 -run '^TestMultiTenantGate' ./internal/config
go test -count=1 -tags kye2e -run '^TestMultiTenantGate' ./internal/config
go vet -tags kyhosted ./...
go test -count=1 -run '^TestHostedCommands' ./cmd/kyidentity
go test -count=1 -tags kyhosted -run '^TestMultiTenantGate|^TestHostedCommands' ./internal/config ./cmd/kyidentity
# An untagged binary serves the Ky web app; only a kyhosted one serves Krotri.
go test -count=1 -run '^TestPublicBuildServesKy$' ./web
go test -count=1 -tags kyhosted -run '^TestHostedBuildServesKrotri$' ./web
if out=$(go build -tags kye2e,kyhosted ./internal/config 2>&1); then
	echo "kye2e and kyhosted together compiled; they must not"; exit 1
fi
grep -q 'undefined: multiTenantBuild' <<<"$out" || { echo "kye2e,kyhosted failed for another reason:"; echo "$out"; exit 1; }
echo "kye2e, kyhosted: source clean, gate shut untagged and open only when tagged"
