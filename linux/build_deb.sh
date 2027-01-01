#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[ -x dist/PackageSentinel ] || ./linux/build_linux.sh
VER=$(grep -m1 '^version' pyproject.toml | cut -d'"' -f2)
rm -rf pkgroot && mkdir -p pkgroot/DEBIAN pkgroot/usr/bin pkgroot/usr/share/applications
cp dist/PackageSentinel pkgroot/usr/bin/packagesentinel
cat > pkgroot/DEBIAN/control <<EOF
Package: packagesentinel
Version: $VER
Section: devel
Priority: optional
Architecture: amd64
Maintainer: PackageSentinel Team 10
Description: Version-aware npm/PyPI package security analysis (research prototype)
EOF
cat > pkgroot/usr/share/applications/packagesentinel.desktop <<'EOF'
[Desktop Entry]
Name=PackageSentinel
Exec=packagesentinel
Type=Application
Categories=Development;Security;
EOF
chmod -R g-s pkgroot; chmod 755 pkgroot/DEBIAN; dpkg-deb --build pkgroot "packagesentinel_${VER}_amd64.deb"
