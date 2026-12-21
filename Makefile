VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build bpf test e2e evidence install-check ui-check cli-check lint fuzz demo clean release

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ghostline ./cmd/ghostline

# Rebuild the eBPF object (needs clang and libbpf headers). The .o is committed
# so a normal build does not need clang.
bpf:
	clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/$(shell uname -m)-linux-gnu \
		-c internal/ebpf/bpf/ghostline.bpf.c -o internal/ebpf/bpf/ghostline.bpf.o

test:
	go test ./...

# End-to-end tests need root (eBPF, fanotify, real shells). Run with sudo.
e2e: build
	GHOSTLINE_E2E=1 go test -count=1 -v ./internal/ebpf/... ./e2e/...

# Unit tests, three demo runs in a container, and the independent grade of
# each, written to evidence/ with a SHA256SUMS file. Needs root and Docker.
evidence:
	e2e/record-evidence.sh

# Real service install under systemd (Ubuntu) and OpenRC (Alpine) in
# containers: capture, restart, kill, uninstall --purge. Needs root and Docker.
install-check:
	e2e/install-check/run.sh

# Every dashboard page and button in headless Chrome against the demo.
# Needs root, Docker, Node 18+ and Chrome.
ui-check:
	e2e/ui-check/run.sh

# Every CLI command with good and bad input, inside the demo container.
cli-check:
	e2e/cli-check/run.sh

# One command for judges: build, run the demo story, grade it, keep the dashboard up.
demo:
	./demo.sh

# Run every fuzz test for FUZZTIME each (default 30s).
FUZZTIME ?= 30s
fuzz:
	@for t in "FuzzParseFor ./internal/web/" "FuzzMaskSecrets ./internal/capture/" "FuzzSpoolLine ./internal/capture/" \
	          "FuzzUnescapeAndTime ./internal/capture/" "FuzzParseAuthorizedKey ./internal/collect/" "FuzzParseProcNet ./internal/collect/"; do \
		set -- $$t; echo "== $$1"; o=$$(go test -run '^$$' -fuzz "^$$1\$$" -fuzztime $(FUZZTIME) $$2 2>&1); s=$$?; if [ $$s -eq 0 ]; then echo "$$o" | tail -2; else echo "$$o" | tail -60; exit 1; fi; \
	done

lint:
	go vet ./...
	gofmt -l . | (! grep .)

release:
	for arch in amd64; do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/ghostline-linux-$$arch ./cmd/ghostline && \
		(cd dist && sha256sum ghostline-linux-$$arch > ghostline-linux-$$arch.sha256); \
	done

clean:
	rm -rf bin dist
