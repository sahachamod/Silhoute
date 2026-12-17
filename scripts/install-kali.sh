#!/usr/bin/env bash
set -euo pipefail

BINARY="silhouette"
INSTALL_DIR="/usr/local/bin"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${CYAN}"
echo "   _____ _ _ _                      _   _       "
echo "  / ____(_) | |                    | | | |      "
echo " | (___  _| | |__   ___  _   _  ___| |_| |_ ___"
echo "  \\___ \\| | | '_ \\ / _ \\| | | |/ _ \\ __| __/ _ \\"
echo "  ____) | | | | | | (_) | |_| |  __/ |_| ||  __/"
echo " |_____/|_|_|_| |_|\\___/ \\__,_|\\___|\\__|\\__\\___|"
echo -e "${NC}"
echo ""
echo "  Infrastructure Fingerprinting Tool — Installer"
echo "  ───────────────────────────────────────────────"
echo ""

if ! command -v go &>/dev/null; then
    echo -e "${RED}[!] Go is not installed. Install Go 1.21+ first:${NC}"
    echo "    sudo apt install golang-go"
    exit 1
fi

GO_VERSION=$(go version | grep -oP '\d+\.\d+' | head -1)
echo -e "${GREEN}[+] Go version: ${GO_VERSION}${NC}"

echo "[*] Building ${BINARY}..."
cd "$REPO_DIR"
go mod tidy
go build -trimpath -ldflags "-s -w" -o "bin/${BINARY}" .
echo -e "${GREEN}[+] Build successful${NC}"

echo "[*] Installing to ${INSTALL_DIR}/${BINARY}..."
sudo cp "bin/${BINARY}" "${INSTALL_DIR}/${BINARY}"
sudo chmod +x "${INSTALL_DIR}/${BINARY}"
echo -e "${GREEN}[+] Installed: ${INSTALL_DIR}/${BINARY}${NC}"

echo ""
echo -e "${GREEN}[+] Installation complete!${NC}"
echo ""
echo "  Usage:"
echo "    silhouette -t https://example.com"
echo "    silhouette -t https://example.com -o json -f report.json"
echo "    silhouette -t https://example.com -m waf,tls"
echo ""
echo "  Run 'silhouette --help' for all options."
