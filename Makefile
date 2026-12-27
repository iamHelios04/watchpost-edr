GO ?= go
export GOTOOLCHAIN = local
export GOMAXPROCS = 1
export GOFLAGS = -p=1
export CGO_ENABLED = 0

.PHONY: generate test build verify
generate:
	$(GO) generate ./sensors/linux/loader
	sha256sum sensors/linux/loader/*_bpfel.o

test:
	$(GO) test ./...
	$(GO) vet ./...

build:
	mkdir -p build
	$(GO) build -trimpath -buildvcs=false -o build/helios-agent ./cmd/agent

verify:
	GOPROXY=off $(MAKE) test build

.PHONY: build-lab stage-lab
build-lab: build
	$(GO) build -trimpath -buildvcs=false -o build/helios-labspool ./cmd/labspool
	$(GO) build -trimpath -buildvcs=false -o build/helios-labrelease ./cmd/labrelease

stage-lab: build-lab
	@set -eu; stage=$$(mktemp -d build/helios-lab.XXXXXXXX); \
	install -m 0755 build/helios-agent build/helios-labspool build/helios-labrelease "$$stage/"; \
	install -m 0644 packaging/lab/helios-prune-history@.service packaging/lab/helios-prune-history@.timer packaging/lab/helios-rotate-spool@.service packaging/lab/helios-rotate-history@.service packaging/lab/helios-identity@.service packaging/lab/helios-identity@.timer packaging/lab/helios-health@.service packaging/lab/helios-health@.timer packaging/lab/helios-diagnostics.service packaging/lab/helios-observe@.service packaging/lab/helios-durable@.service THIRD_PARTY_NOTICES.md "$$stage/"; \
	(cd "$$stage" && sha256sum helios-agent helios-labspool helios-labrelease helios-prune-history@.service helios-prune-history@.timer helios-rotate-spool@.service helios-rotate-history@.service helios-identity@.service helios-identity@.timer helios-health@.service helios-health@.timer helios-diagnostics.service helios-observe@.service helios-durable@.service THIRD_PARTY_NOTICES.md > SHA256SUMS && sha256sum -c SHA256SUMS); \
	printf 'Staged private lab bundle at %s\n' "$$stage"

.PHONY: test-deb
test-deb: build-lab
	python3 -B tests/integration/linux_deb.py

.PHONY: build-receiver
build-receiver:
	mkdir -p build
	$(GO) build -trimpath -buildvcs=false -o build/helios-labreceiver ./cmd/labreceiver

.PHONY: test-console
test-console: build-receiver
	python3 -B tests/integration/live_view.py
	python3 -B tests/integration/layer8_console.py
	python3 -B tests/integration/layer7_relay.py

.PHONY: test-console-services
test-console-services: test-console
	python3 -B tests/integration/layer8_services.py
	python3 -B tests/integration/layer8_recovery.py

.PHONY: build-console-fixtures test-console-operations
build-console-fixtures: build-lab
	$(GO) build -trimpath -buildvcs=false -ldflags="-s -w" -o build/fleet-upgrade-agent ./cmd/agent

test-console-operations: test-console-services build-console-fixtures
	python3 -B tests/integration/layer8_fleet.py
	python3 -B tests/integration/layer8_load.py
