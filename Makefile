export GOTOOLCHAIN := auto
# The versions of core in go.mod, not a workspace's checkout.
export GOWORK := off

.PHONY: test race vet lint mutate build provider e2e

test:                       ## unit tests (the Cloudflare API is faked)
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./... && GOOS=linux go vet ./... && GOOS=linux go vet -tags e2e ./...

# core's pinned linter (the version core's make lint builds), built into ./bin (gitignored)
GOLANGCI := $(CURDIR)/bin/golangci-lint
$(GOLANGCI):
	GOBIN=$(CURDIR)/bin go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0

lint: $(GOLANGCI)           ## this OS, Linux, and the e2e tests
	$(GOLANGCI) run ./... && GOOS=linux $(GOLANGCI) run ./... && GOOS=linux $(GOLANGCI) run --build-tags e2e ./test/e2e/

mutate:                     ## break each guard in hack/mutate/mutations.json; a test must fail for every one
	go tool mutate -f hack/mutate/mutations.json -check && go tool mutate -f hack/mutate/mutations.json -j 4

ARCHES := amd64 arm64

build:                      ## the provider's binary for Linux, per CPU: bin/kevaso-provider-cloudflare-linux-ARCH
	@for a in $(ARCHES); do \
		echo "bin/kevaso-provider-cloudflare-linux-$$a"; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$a go build -trimpath -o bin/kevaso-provider-cloudflare-linux-$$a ./cmd/kevaso-provider-cloudflare || exit 1; \
	done

SHA256 := $(shell command -v sha256sum >/dev/null 2>&1 && echo sha256sum || echo shasum -a 256)

provider: build             ## bin/provider.yaml: provider.yaml filled in with BASE_URL (where bin/'s binaries are served) and their sha256s
	@test -n "$(BASE_URL)" || { echo "set BASE_URL to where the binaries are served: make provider BASE_URL=https://HOST/PATH"; exit 1; }
	sed -e 's|BASE_URL|$(patsubst %/,%,$(BASE_URL))|g' \
		-e "s|SHA256_AMD64|$$($(SHA256) bin/kevaso-provider-cloudflare-linux-amd64 | cut -c1-64)|g" \
		-e "s|SHA256_ARM64|$$($(SHA256) bin/kevaso-provider-cloudflare-linux-arm64 | cut -c1-64)|g" \
		provider.yaml > bin/provider.yaml
	@echo bin/provider.yaml

e2e:                        ## on a real Cloudflare zone: free; needs KEVASO_CLOUDFLARE_TOKEN_FILE and KEVASO_CLOUDFLARE_ZONE
	@test -n "$$KEVASO_CLOUDFLARE_TOKEN_FILE" || { echo "set KEVASO_CLOUDFLARE_TOKEN_FILE to a file holding a Cloudflare API token (Zone, DNS, Edit)"; exit 1; }
	@test -n "$$KEVASO_CLOUDFLARE_ZONE" || { echo "set KEVASO_CLOUDFLARE_ZONE to the zone it may write kvt- names in"; exit 1; }
	go test -tags e2e -count=1 -v -timeout 20m ./test/e2e/
