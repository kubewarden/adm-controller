CONTROLLER_TOOLS_VERSION := v0.18.0
ENVTEST_VERSION := release-0.19
ENVTEST_K8S_VERSION := 1.31.0
HELM_VALUES_SCHEMA_JSON_VERSION := v2.4.0

CONTROLLER_GEN ?= go run sigs.k8s.io/controller-tools/cmd/controller-gen@$(CONTROLLER_TOOLS_VERSION)
ENVTEST ?= go run sigs.k8s.io/controller-runtime/tools/setup-envtest@$(ENVTEST_VERSION)
HELM_SCHEMA ?= go run github.com/losisin/helm-values-schema-json/v2@$(HELM_VALUES_SCHEMA_JSON_VERSION)

GO_MOD_SRCS := go.mod go.sum
GO_BUILD_ENV := CGO_ENABLED=0 GOOS=linux GOARCH=amd64

ENVTEST_DIR ?= $(shell pwd)/.envtest

REGISTRY ?= ghcr.io
REPO ?= kubewarden/adm-controller
TAG ?= dev

# Detect architecture for Rust builds
ARCH ?= $(shell uname -m)
ifeq ($(ARCH),x86_64)
	RUST_TARGET := x86_64-unknown-linux-musl
else ifeq ($(ARCH),amd64)
	RUST_TARGET := x86_64-unknown-linux-musl
else ifeq ($(ARCH),aarch64)
	RUST_TARGET := aarch64-unknown-linux-musl
else ifeq ($(ARCH),arm64)
	RUST_TARGET := aarch64-unknown-linux-musl
else
	$(error Unsupported architecture: $(ARCH))
endif

.PHONY: all
all: controller audit-scanner policy-server kwctl

.PHONY: test
test: test-go test-rust

.PHONY: test-go
test-go: vet
	$(GO_BUILD_ENV) CGO_ENABLED=1 KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(ENVTEST_DIR) -p path)" go test $$(go list ./... | grep -v /e2e) -race -test.v -coverprofile coverage/cover.out -covermode=atomic

.PHONY: test-rust
test-rust:
	$(MAKE) -C crates test

.PHONY: helm-unittest
helm-unittest:
	helm unittest charts/admission-controller --file "tests/**/*_test.yaml"

.PHONY: test-e2e
test-e2e: controller-image audit-scanner-image policy-server-image
	$(MAKE) test-e2e-run

# Run the e2e tests against images that already exist in the local
# docker daemon (for example, images that CI built and loaded).
# -count=1 turns off the Go test cache. The cache keys a result on the Go
# packages that the test imports. It does not see the images, the chart or
# the code of the controller, so without the flag a change to them can get a
# cached PASS and no test runs.
# Each e2e package creates its own kind cluster. -p 1 runs the packages one
# after the other, so that only one cluster runs at a time.
.PHONY: test-e2e-run
test-e2e-run:
	$(GO_BUILD_ENV) go test ./e2e/... -v -timeout 45m -count=1 -p 1

.PHONY: test-all
test-all: test helm-unittest test-e2e

.PHONY: fmt-go
fmt-go:
	$(GO_BUILD_ENV) go fmt ./...

.PHONY: lint-go
lint-go: golangci-lint
	$(GO_BUILD_ENV) $(GOLANGCI_LINT) run --verbose

.PHONY: lint-go-fix
lint-go-fix: golangci-lint ## Run golangci-lint linter and perform fixes
	$(GO_BUILD_ENV) $(GOLANGCI_LINT) run --fix

.PHONY: vet
vet:
	$(GO_BUILD_ENV) go vet ./...

.PHONY: lint-rust
lint-rust:
	$(MAKE) -C crates lint

.PHONY: lint-rust-fix
lint-rust-fix:
	$(MAKE) -C crates lint-fix

.PHONY: fmt-rust
fmt-rust:
	$(MAKE) -C crates fmt

.PHONY: lint
lint: lint-go lint-rust

.PHONY: advisories-rust
advisories-rust:
	cargo deny check advisories

.PHONY: coverage-rust
coverage-rust:
	cargo llvm-cov --ignore-run-fail --html --output-dir coverage/rust/

CONTROLLER_SRC_DIRS := cmd/controller api internal/controller
CONTROLLER_GO_SRCS := $(shell find $(CONTROLLER_SRC_DIRS) -type f -name '*.go')
CONTROLLER_SRCS := $(GO_MOD_SRCS) $(CONTROLLER_GO_SRCS)
.PHONY: controller
controller: $(CONTROLLER_SRCS) vet
	$(GO_BUILD_ENV) go build -o ./bin/controller ./cmd/controller

.PHONY: controller-image
controller-image:
	docker build -f ./Dockerfile.controller \
		-t "$(REGISTRY)/$(REPO)/controller:$(TAG)" .
	@echo "Built $(REGISTRY)/$(REPO)/controller:$(TAG)"

AUDIT_SCANNER_SRC_DIRS := cmd/audit-scanner api internal/audit-scanner
AUDIT_SCANNER_GO_SRCS := $(shell find $(AUDIT_SCANNER_SRC_DIRS) -type f -name '*.go')
AUDIT_SCANNER_SRCS := $(GO_MOD_SRCS) $(AUDIT_SCANNER_GO_SRCS)
.PHONY: audit-scanner
audit-scanner: $(AUDIT_SCANNER_SRCS) vet
	$(GO_BUILD_ENV) go build -o ./bin/audit-scanner ./cmd/audit-scanner

.PHONY: audit-scanner-image
audit-scanner-image:
	docker build -f ./Dockerfile.audit-scanner \
		-t "$(REGISTRY)/$(REPO)/audit-scanner:$(TAG)" .
	@echo "Built $(REGISTRY)/$(REPO)/audit-scanner:$(TAG)"

POLICY_SERVER_SRC_DIRS := crates/policy-server crates/policy-evaluator crates/policy-fetcher crates/burrego
POLICY_SERVER_SRCS := $(shell find $(POLICY_SERVER_SRC_DIRS) -type f -name '*.rs') Cargo.toml Cargo.lock $(shell find crates -name 'Cargo.*')
.PHONY: policy-server
policy-server: $(POLICY_SERVER_SRCS) lint-rust
	cross build --locked --target $(RUST_TARGET) --release -p policy-server
	cp ./target/$(RUST_TARGET)/release/policy-server ./bin/policy-server

.PHONY: policy-server-image
policy-server-image:
	docker build -f ./Dockerfile.rust --target policy-server \
		-t "$(REGISTRY)/$(REPO)/policy-server:$(TAG)" .
	@echo "Built $(REGISTRY)/$(REPO)/policy-server:$(TAG)"

KWCTL_SRC_DIRS := crates/kwctl
KWCTL_SRCS := $(shell find $(KWCTL_SRC_DIRS) -type f -name '*.rs') Cargo.toml Cargo.lock $(shell find crates -name 'Cargo.*')
.PHONY: kwctl
kwctl: $(KWCTL_SRCS) lint-rust
	cross build --locked --target $(RUST_TARGET) --release -p kwctl
	cp ./target/$(RUST_TARGET)/release/kwctl ./bin/kwctl

.PHONY: generate
generate: generate-controller generate-chart generate-crd-docs generate-kwctl-cli-docs generate-policyserver-cli-docs

.PHONY: generate-controller
generate-controller: manifests  ## Generate code containing DeepCopy, DeepCopyInto, and DeepCopyObject method implementations.
	$(GO_BUILD_ENV) $(CONTROLLER_GEN) object paths="./api/policies/v1" paths="./api/policies/v1alpha2"
	
.PHONY: generate-crd-docs
generate-crd-docs:
	$(MAKE) -C docs/crds all
	
.PHONY: generate-kwctl-cli-docs
generate-kwctl-cli-docs:
	$(MAKE) -C crates/kwctl build-docs
	
.PHONY: generate-policyserver-cli-docs
generate-policyserver-cli-docs:
	$(MAKE) -C crates/policy-server build-docs

.PHONY: manifests
manifests: ## Generate WebhookConfiguration, ClusterRole and CustomResourceDefinition objects.
	$(GO_BUILD_ENV) $(CONTROLLER_GEN) rbac:roleName=kubewarden-controller-manager,fileName=controller-rbac-roles.yaml crd webhook \
			paths="./api/policies/v1" paths="./api/policies/v1alpha2" \
			paths="./internal/controller" paths="./cmd/controller" \
			output:crd:artifacts:config=charts/admission-controller/templates/crds \
			output:rbac:artifacts:config=charts/admission-controller/templates/controller \
			output:webhook:artifacts:config=internal/bootstrap
	sed -i '/^metadata:/a\  labels:\n    {{- include "admission-controller.labels" . | nindent 4 }}\n  annotations:\n    {{- include "admission-controller.annotations" . | nindent 4 }}' charts/admission-controller/templates/controller/controller-rbac-roles.yaml
	sed -i 's/  namespace: kubewarden/  namespace: {{ .Release.Namespace }}/' charts/admission-controller/templates/controller/controller-rbac-roles.yaml

.PHONY: generate-chart
generate-chart: ## Generate Helm chart values schema.
	$(HELM_SCHEMA) --values charts/admission-controller/values.yaml --output charts/admission-controller/values.schema.json

.PHONY: check-questions
check-questions: ## Check that questions.yaml is in sync with values.yaml.
	go run ./hack/check-questions

.PHONY: check-generate
check-generate: check-questions generate
	@./hack/check-for-auto-generated-changes.sh

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p $(LOCALBIN)

## Tool Versions
# renovate: datasource=github-releases depName=golangci/golangci-lint
GOLANGCI_LINT_VERSION := v2.16.0
# renovate: datasource=github-releases depName=zizmorcore/zizmor extractVersion=^v(?<version>.*)$
ZIZMOR_VERSION := 1.33.1
# renovate: datasource=github-releases depName=crate-ci/typos extractVersion=^v(?<version>.*)$
TYPOS_VERSION := 1.53.0
# renovate: datasource=github-releases depName=aquasecurity/trivy extractVersion=^v(?<version>.*)$
TRIVY_VERSION := 0.77.0

## Tool Binaries
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint-$(GOLANGCI_LINT_VERSION)
ZIZMOR_LINT = $(LOCALBIN)/zizmor-$(ZIZMOR_VERSION)
TYPOS_LINT = $(LOCALBIN)/typos-$(TYPOS_VERSION)
TRIVY_BIN = $(LOCALBIN)/trivy-$(TRIVY_VERSION)
TRIVY ?= $(TRIVY_BIN)

.PHONY: zizmor
zizmor: $(ZIZMOR_LINT) ## Run zizmor static analysis on GitHub Actions workflows
	$(ZIZMOR_LINT) .github/
$(ZIZMOR_LINT): $(LOCALBIN)
	@[ -f $(ZIZMOR_LINT) ] || { \
	set -e; \
	echo "Installing zizmor@$(ZIZMOR_VERSION)" ;\
	cargo install --locked --root $(shell pwd) zizmor@$(ZIZMOR_VERSION) ;\
	mv $(LOCALBIN)/zizmor $(ZIZMOR_LINT) ;\
	}

.PHONY: typos
typos: $(TYPOS_LINT) ## Check spelling with typos
	$(TYPOS_LINT)
.PHONY: typos-fix
typos-fix: $(TYPOS_LINT) ## Check spelling with typos and apply fixes
	$(TYPOS_LINT) -w
$(TYPOS_LINT): $(LOCALBIN)
	@[ -f $(TYPOS_LINT) ] || { \
	set -e; \
	echo "Installing typos-cli@$(TYPOS_VERSION)" ;\
	cargo install --locked --root $(shell pwd) typos-cli@$(TYPOS_VERSION) ;\
	mv $(LOCALBIN)/typos $(TYPOS_LINT) ;\
	}

.PHONY: trivy
trivy: $(filter $(TRIVY_BIN),$(TRIVY)) ## Scan the repository dependencies with Trivy for known vulnerabilities
	$(TRIVY) fs --scanners vuln --skip-dirs ./bin --skip-dirs ./target --skip-dirs ./.envtest --exit-code 1 .
$(TRIVY_BIN): $(LOCALBIN)
	@[ -f $(TRIVY_BIN) ] || { \
	set -e; \
	echo "Installing trivy@$(TRIVY_VERSION)" ;\
	tmpdir=$$(mktemp -d) ;\
	trap 'rm -rf "$$tmpdir"' EXIT ;\
	base=https://github.com/aquasecurity/trivy/releases/download/v$(TRIVY_VERSION) ;\
	tarball=trivy_$(TRIVY_VERSION)_Linux-64bit.tar.gz ;\
	curl -fsSL -o $$tmpdir/$$tarball $$base/$$tarball ;\
	curl -fsSL -o $$tmpdir/checksums.txt $$base/trivy_$(TRIVY_VERSION)_checksums.txt ;\
	(cd $$tmpdir && grep " $$tarball\$$" checksums.txt | sha256sum --check --strict -) ;\
	tar -xzf $$tmpdir/$$tarball -C $$tmpdir trivy ;\
	mv $$tmpdir/trivy $(TRIVY_BIN) ;\
	}

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): $(LOCALBIN)
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,${GOLANGCI_LINT_VERSION})

# go-install-tool will 'go install' any package with custom target and name of binary, if it doesn't exist
# $1 - target path with name of binary (ideally with version)
# $2 - package url which can be installed
# $3 - specific version of package
define go-install-tool
@[ -f $(1) ] || { \
set -e; \
package=$(2)@$(3) ;\
echo "Downloading $${package}" ;\
GOBIN=$(LOCALBIN) go install $${package} ;\
mv "$$(echo "$(1)" | sed "s/-$(3)$$//")" $(1) ;\
}
endef
