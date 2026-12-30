BINARY      := vigil
DIST_DIR    := dist
VERSION     := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT      := $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILD_DATE  := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS     := -s -w -X main.Version=$(VERSION) -X main.Commit=$(COMMIT) -X main.BuildDate=$(BUILD_DATE)

.PHONY: build build-privsep build-web build-linux test vet clean

build-web:
	cd web && npm ci && npm run build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/vigil

build-privsep:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o vigil-execd ./cmd/vigil-execd
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o vigil-agent ./cmd/vigil-agent
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o vigil-hub ./cmd/vigil-hub
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o vigil-cli ./cmd/vigil-cli

build-linux: clean
	mkdir -p $(DIST_DIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/vigil ./cmd/vigil
	tar -czf $(DIST_DIR)/vigil-linux-amd64.tar.gz -C $(DIST_DIR) vigil
	rm -f $(DIST_DIR)/vigil
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/vigil ./cmd/vigil
	tar -czf $(DIST_DIR)/vigil-linux-arm64.tar.gz -C $(DIST_DIR) vigil
	rm -f $(DIST_DIR)/vigil
	cd $(DIST_DIR) && sha256sum vigil-linux-amd64.tar.gz vigil-linux-arm64.tar.gz > checksums.txt

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

clean:
	rm -rf $(BINARY) vigil-* $(DIST_DIR) coverage.out
