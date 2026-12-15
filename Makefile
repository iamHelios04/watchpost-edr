GO ?= go
export GOTOOLCHAIN = local
export GOMAXPROCS = 1
export GOFLAGS = -p=1
export CGO_ENABLED = 0

.PHONY: generate test build verify
generate:
	$(GO) generate ./sensors/linux/loader
	sha256sum sensors/linux/loader/exec_bpfel.o

test:
	$(GO) test ./...
	$(GO) vet ./...

build:
	mkdir -p build
	$(GO) build -trimpath -buildvcs=false -o build/helios-agent ./cmd/agent

verify:
	GOPROXY=off $(MAKE) test build
