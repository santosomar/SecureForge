# SecureForge Build Automation Makefile
# Usage: make <target>

SHELL := /bin/bash
.PHONY: all help build-base build-all sign scan sbom audit push clean setup check-tools

# Configuration
REGISTRY        ?= registry.internal
REGISTRY_PREFIX ?= $(REGISTRY)/secureforge
FORGE_BUILD     := python3 cli/forge-build.py
FORGE_SIGN      := python3 cli/forge-sign.py
FORGE_SCAN      := python3 cli/forge-scan.py
FORGE_SBOM      := python3 cli/forge-sbom.py
FORGE_CHANGELOG := python3 cli/forge-changelog.py
FORGE_RBAC      := python3 cli/forge-rbac.py
ARCHS           ?= x86_64,aarch64
BUILD_DIR       ?= ./build
LOG_LEVEL       ?= INFO
GIT_SHA         := $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
DATE            := $(shell date -u +%Y%m%d)

# Base image configs
BASE_CONFIGS := \
	configs/base/static.yaml \
	configs/base/wolfi-base.yaml \
	configs/base/glibc-base.yaml

# Application image configs
APP_CONFIGS := \
	configs/images/python3.yaml \
	configs/images/nodejs.yaml \
	configs/images/go.yaml \
	configs/images/java.yaml \
	configs/images/nginx.yaml \
	configs/images/redis.yaml \
	configs/images/postgres.yaml

ALL_CONFIGS := $(BASE_CONFIGS) $(APP_CONFIGS)

# Derive image names from config files
BASE_IMAGES := $(patsubst configs/base/%.yaml,$(REGISTRY_PREFIX)/base/%:$(DATE),$(BASE_CONFIGS))
APP_IMAGES  := $(patsubst configs/images/%.yaml,$(REGISTRY_PREFIX)/%:latest,$(APP_CONFIGS))

##@ Help
help: ## Show this help message
	@echo 'SecureForge Build System'
	@echo ''
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-25s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Setup
setup: ## Install dependencies and initialize workspace
	@echo "==> Installing Python dependencies..."
	pip install -r cli/requirements.txt
	@echo "==> Checking required tools..."
	$(MAKE) check-tools
	@echo "==> Generating signing keys (if not present)..."
	@[ -f keys/cosign.key ] || ./scripts/generate-keys.sh

check-tools: ## Verify required tools are installed
	@echo "Checking tools..."
	@command -v docker >/dev/null 2>&1 || { echo "ERROR: docker not found"; exit 1; }
	@command -v cosign >/dev/null 2>&1 || echo "WARN: cosign not found — signing disabled"
	@command -v trivy  >/dev/null 2>&1 || echo "WARN: trivy not found  — CVE scanning will use mock data"
	@command -v syft   >/dev/null 2>&1 || echo "WARN: syft not found   — SBOM generation will use fallback"
	@python3 --version
	@echo "Tools check complete"

##@ Building
build-base: ## Build all base images
	@echo "==> Building base images..."
	@for config in $(BASE_CONFIGS); do \
		name=$$(basename $$config .yaml); \
		tag=$(REGISTRY_PREFIX)/base/$$name:$(DATE); \
		echo "--> Building $$tag"; \
		$(FORGE_BUILD) build \
			--config $$config \
			--tag $$tag \
			--arch $(ARCHS) \
			--output-dir $(BUILD_DIR); \
	done

build-all: build-base ## Build all application images (after base)
	@echo "==> Building application images..."
	@for config in $(APP_CONFIGS); do \
		name=$$(basename $$config .yaml); \
		tag=$(REGISTRY_PREFIX)/$$name:latest; \
		echo "--> Building $$tag"; \
		$(FORGE_BUILD) build \
			--config $$config \
			--tag $$tag \
			--arch $(ARCHS) \
			--sbom \
			--slsa \
			--output-dir $(BUILD_DIR); \
	done

build-dev: ## Build dev variants of all images (with shell)
	@echo "==> Building dev variants..."
	@for config in $(APP_CONFIGS); do \
		name=$$(basename $$config .yaml); \
		tag=$(REGISTRY_PREFIX)/dev/$$name:latest; \
		echo "--> Building dev variant: $$tag"; \
		$(FORGE_BUILD) build \
			--config $$config \
			--tag $$tag \
			--variant dev \
			--arch $(ARCHS) \
			--output-dir $(BUILD_DIR); \
	done

dry-run: ## Preview all builds without executing
	@echo "==> Dry run — no images will be built..."
	@for config in $(ALL_CONFIGS); do \
		echo "--> Config: $$config"; \
		$(FORGE_BUILD) build --config $$config --dry-run; \
	done

##@ Signing
sign: ## Sign all built images
	@echo "==> Signing images..."
	@for config in $(APP_CONFIGS); do \
		name=$$(basename $$config .yaml); \
		tag=$(REGISTRY_PREFIX)/$$name:latest; \
		echo "--> Signing $$tag"; \
		$(FORGE_SIGN) sign --image $$tag --keyless || true; \
	done

sign-key: ## Sign images with key-based signing (set COSIGN_KEY env)
	@[ -n "$(COSIGN_KEY)" ] || { echo "ERROR: COSIGN_KEY not set"; exit 1; }
	@for config in $(APP_CONFIGS); do \
		name=$$(basename $$config .yaml); \
		tag=$(REGISTRY_PREFIX)/$$name:latest; \
		$(FORGE_SIGN) sign --image $$tag --key $(COSIGN_KEY); \
	done

verify: ## Verify all image signatures
	@for config in $(APP_CONFIGS); do \
		name=$$(basename $$config .yaml); \
		tag=$(REGISTRY_PREFIX)/$$name:latest; \
		echo "--> Verifying $$tag"; \
		$(FORGE_SIGN) verify --image $$tag --key keys/cosign.pub || echo "UNVERIFIED: $$tag"; \
	done

##@ SBOM Generation
sbom: ## Generate SBOMs for all images (SPDX + CycloneDX)
	@echo "==> Generating SBOMs..."
	@mkdir -p $(BUILD_DIR)/sboms
	@for config in $(APP_CONFIGS); do \
		name=$$(basename $$config .yaml); \
		tag=$(REGISTRY_PREFIX)/$$name:latest; \
		echo "--> SBOM: $$tag"; \
		$(FORGE_SBOM) --image $$tag --format spdx-json \
			--output $(BUILD_DIR)/sboms/$$name.spdx.json || true; \
		$(FORGE_SBOM) --image $$tag --format cyclonedx-json \
			--output $(BUILD_DIR)/sboms/$$name.cdx.json || true; \
	done

##@ Scanning
scan: ## Scan all images for CVEs and compliance
	@echo "==> Scanning images..."
	@mkdir -p $(BUILD_DIR)/reports
	@for config in $(APP_CONFIGS); do \
		name=$$(basename $$config .yaml); \
		tag=$(REGISTRY_PREFIX)/$$name:latest; \
		echo "--> Scanning $$tag"; \
		$(FORGE_SCAN) \
			--image $$tag \
			--config $$config \
			--framework cis-docker-1.6,nist-sp800-190 \
			--output json \
			--report-file $(BUILD_DIR)/reports/$$name-scan.json || true; \
	done

audit: ## Run full compliance audit on all images
	@echo "==> Running compliance audit..."
	./scripts/run-compliance-audit.sh

scan-critical: ## Scan for CRITICAL CVEs only — fail on any found
	@echo "==> Critical CVE scan..."
	@for config in $(APP_CONFIGS); do \
		name=$$(basename $$config .yaml); \
		tag=$(REGISTRY_PREFIX)/$$name:latest; \
		$(FORGE_SCAN) --image $$tag --severity CRITICAL --fail-on CRITICAL \
			--output table || { echo "CRITICAL CVEs found in $$name"; exit 1; }; \
	done
	@echo "All images pass critical CVE gate"

##@ Pushing
push: ## Push all images to registry (sign + sbom first)
	$(MAKE) sbom
	$(MAKE) sign
	@echo "==> Pushing images to $(REGISTRY_PREFIX)..."
	@for config in $(APP_CONFIGS); do \
		name=$$(basename $$config .yaml); \
		tag=$(REGISTRY_PREFIX)/$$name:latest; \
		echo "--> Pushing $$tag"; \
		docker push $$tag || true; \
	done

push-base: ## Push base images to registry
	@for config in $(BASE_CONFIGS); do \
		name=$$(basename $$config .yaml); \
		tag=$(REGISTRY_PREFIX)/base/$$name:$(DATE); \
		echo "--> Pushing $$tag"; \
		docker push $$tag || true; \
	done

##@ Changelogs
changelog: ## Generate changelogs for all images
	@echo "==> Generating changelogs..."
	@mkdir -p $(BUILD_DIR)/changelogs
	@for config in $(APP_CONFIGS); do \
		name=$$(basename $$config .yaml); \
		$(FORGE_CHANGELOG) \
			--image $(REGISTRY_PREFIX)/$$name \
			--from previous \
			--to latest \
			--format markdown \
			--output $(BUILD_DIR)/changelogs/$$name.md || true; \
	done

##@ RBAC
rbac-apply: ## Apply RBAC policies
	$(FORGE_RBAC) apply --policy policies/rbac/policies.yaml

rbac-audit: ## Show RBAC audit log
	$(FORGE_RBAC) audit --json | python3 -m json.tool | head -100

##@ Full Pipeline
all: build-all scan sbom sign push changelog ## Full build pipeline: build → scan → sbom → sign → push → changelog
	@echo "==> Full pipeline complete"

ci: build-all scan-critical sbom sign push ## CI pipeline (fails on critical CVEs)
	@echo "==> CI pipeline complete"

##@ Cleanup
clean: ## Remove build artifacts
	rm -rf $(BUILD_DIR)
	find . -name "*.pyc" -delete
	find . -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true

clean-images: ## Remove locally built Docker images
	@for config in $(ALL_CONFIGS); do \
		name=$$(basename $$config .yaml); \
		docker rmi $(REGISTRY_PREFIX)/$$name:latest 2>/dev/null || true; \
	done
