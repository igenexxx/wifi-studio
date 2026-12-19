#!/usr/bin/env bash
set -euo pipefail

PKG="wifi-studio"
VER="0.1.1"
REV="1"
ARCH="arm64"

echo "[1/5] Running tests..."
go test -race ./...

echo "[2/5] Ensuring screenshots and 256x256 icon exist..."
go run ./cmd/shots -out assets/screenshots -icon assets/images/wifi-studio-icon.png

echo "[3/5] Cross-compiling ${ARCH} static binary (CGO_ENABLED=0)..."
mkdir -p dist
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "dist/${PKG}" ./cmd/wifi-studio

echo "[4/5] Staging Debian package (zero /etc/, zero postinst, non-root)..."
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "${STAGE}/DEBIAN"
mkdir -p "${STAGE}/usr/share/APPLaunch/bin"
mkdir -p "${STAGE}/usr/share/APPLaunch/applications"
mkdir -p "${STAGE}/usr/share/APPLaunch/share/images"

install -m 0755 "dist/${PKG}" "${STAGE}/usr/share/APPLaunch/bin/${PKG}"
install -m 0644 "assets/images/wifi-studio-icon.png" "${STAGE}/usr/share/APPLaunch/share/images/wifi-studio-icon.png"

cat << 'EOF' > "${STAGE}/usr/share/APPLaunch/applications/wifi-studio.desktop"
[Desktop Entry]
Type=Application
Name=WiFi Studio
Comment=2.4 GHz Wi-Fi Planner, IE Forensics, Evil-Twin WIDS, Motion Tripwire & LAN Recon
Exec=/usr/share/APPLaunch/bin/wifi-studio
Icon=/usr/share/APPLaunch/share/images/wifi-studio-icon.png
Terminal=false
Sysplause=true
Categories=Utility;Network;
EOF
chmod 0644 "${STAGE}/usr/share/APPLaunch/applications/wifi-studio.desktop"

cat << EOF > "${STAGE}/DEBIAN/control"
Package: ${PKG}
Version: ${VER}-${REV}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: Zhenya <61760187+igenexxx@users.noreply.github.com>
Description: CardputerZero 2.4 GHz Wi-Fi Engineering, WIDS & EDC Sensing Lab (Pure Go)
 Non-root wpa_supplicant1 D-Bus & netdev Wi-Fi studio featuring 6 Guided Quick
 Missions, 22 MHz Bell-Curve Channel Planner (1/6/11), 802.11 Beacon IE Forensics
 & Security Grade A-F, SHA-256 Evil-Twin WIDS, 1D-Kalman Foxhunt, Through-Wall
 Wi-Fi Motion Tripwire, Crowd Pulse, Hidden Camera Sweep, Room Heatmap, LAN/IoT
 Recon & Wake-on-LAN, 3-model INT8 Neural Suite (WiFiAPNet-1D, WiFiMotionNet-1D,
 WiFiThreatAE), Wireshark RadioTap PCAP export, and opt-in 24-tool MCP.
EOF

echo "[5/5] Building dist/${PKG}_${VER}-${REV}_${ARCH}.deb..."
dpkg-deb --root-owner-group --build "${STAGE}" "dist/${PKG}_${VER}-${REV}_${ARCH}.deb"
ls -lh "dist/${PKG}_${VER}-${REV}_${ARCH}.deb"
