#!/usr/bin/env bash
set -e

CAMERADAR_VERSION="v6.1.1"

echo "==> Installing nmap..."
sudo apt-get update -qq && sudo apt-get install -y -qq nmap

echo "==> Detecting architecture..."
ARCH=$(uname -m)
case "$ARCH" in
  armv6l)  BINARY="cameradar_linux_armv6.tar.gz" ;;
  armv7l)  BINARY="cameradar_linux_armv7.tar.gz" ;;
  aarch64) BINARY="cameradar_linux_arm64.tar.gz" ;;
  x86_64)  BINARY="cameradar_linux_amd64.tar.gz" ;;
  i386|i686) BINARY="cameradar_linux_386.tar.gz" ;;
  *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
esac

echo "==> Downloading cameradar $CAMERADAR_VERSION ($BINARY)..."
URL="https://github.com/Ullaakut/cameradar/releases/download/$CAMERADAR_VERSION/$BINARY"
curl -sL "$URL" | sudo tar -xz -C /usr/local/bin/ cameradar
sudo chmod +x /usr/local/bin/cameradar

echo "==> Installing Python deps..."
python3 -m venv .venv
.venv/bin/pip install -q -r requirements.txt

echo ""
echo "Done. Versions:"
cameradar --version 2>&1 | grep -v metrics
nmap --version | head -1
echo ""
echo "Run with:"
echo "  BJORN_DATA_DIR=/home/bjorn/Bjorn/data .venv/bin/python app.py"
