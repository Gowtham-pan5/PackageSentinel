#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[ -x dist/PackageSentinel ] || ./linux/build_linux.sh
rm -rf AppDir && mkdir -p AppDir/usr/bin
cp dist/PackageSentinel AppDir/usr/bin/
cat > AppDir/AppRun <<'EOF'
#!/bin/sh
exec "$(dirname "$0")/usr/bin/PackageSentinel" "$@"
EOF
chmod +x AppDir/AppRun
cat > AppDir/packagesentinel.desktop <<'EOF'
[Desktop Entry]
Name=PackageSentinel
Exec=PackageSentinel
Icon=packagesentinel
Type=Application
Categories=Development;Security;
EOF
# 1x1 placeholder icon (replace with real artwork)
python3 -c "import base64;open('AppDir/packagesentinel.png','wb').write(base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII='))"
if command -v appimagetool >/dev/null; then
  ARCH=x86_64 appimagetool AppDir PackageSentinel-x86_64.AppImage
else
  echo "appimagetool not found: download from https://github.com/AppImage/appimagetool/releases" >&2; exit 1
fi
