BINARY_DIR ?= bin
VERSION ?= 1.0.0
SERVER_URL ?= wss://hosto.sytes.net/_tunnel
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -X reverse/internal/version.Version=$(VERSION) -X reverse/internal/version.Commit=$(COMMIT) -X reverse/internal/version.Date=$(DATE) -X reverse/internal/version.DefaultServerURL=$(SERVER_URL)

.PHONY: build test version run-server run-client clean

build:
	@mkdir -p $(BINARY_DIR)
	go build -ldflags "$(LDFLAGS)" -o $(BINARY_DIR)/server ./cmd/server
	go build -ldflags "$(LDFLAGS)" -o $(BINARY_DIR)/client ./cmd/client

test:
	go test ./...

version:
	@echo $(VERSION)

run-server:
	go run ./cmd/server

run-client:
	go run ./cmd/client

clean:
	rm -rf $(BINARY_DIR)
