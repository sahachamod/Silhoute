BINARY   := silhouette
VERSION  := 3.1.0
COMMIT   := $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
BUILD    := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
GOFLAGS  := -trimpath
LDFLAGS  := -s -w -X main.Version=$(VERSION) -X main.Commit=$(COMMIT) -X main.BuildDate=$(BUILD)

.PHONY: all build clean install uninstall test lint

all: build

build:
	@echo "[*] Building $(BINARY) v$(VERSION)..."
	go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/$(BINARY) .
	@echo "[+] Built: bin/$(BINARY)"

build-all: clean
	@echo "[*] Building for all platforms..."
	GOOS=linux   GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-linux-amd64 .
	GOOS=linux   GOARCH=arm64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-linux-arm64 .
	GOOS=darwin  GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-darwin-amd64 .
	GOOS=darwin  GOARCH=arm64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-darwin-arm64 .
	GOOS=windows GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-windows-amd64.exe .
	@echo "[+] All platform builds complete"

clean:
	rm -rf bin/

install: build
	@echo "[*] Installing to /usr/local/bin/$(BINARY)..."
	sudo cp bin/$(BINARY) /usr/local/bin/$(BINARY)
	sudo chmod +x /usr/local/bin/$(BINARY)
	@test -f silhouette.1 && sudo install -m 644 silhouette.1 /usr/share/man/man1/silhouette.1 || true
	@echo "[+] Installed: /usr/local/bin/$(BINARY)"

uninstall:
	@echo "[*] Removing /usr/local/bin/$(BINARY)..."
	sudo rm -f /usr/local/bin/$(BINARY)
	sudo rm -f /usr/share/man/man1/silhouette.1
	@echo "[+] Uninstalled"

test:
	go test -race -cover ./...

test-verbose:
	go test -race -cover -v ./...

lint:
	golangci-lint run ./...

fmt:
	gofmt -w .
	goimports -w .
