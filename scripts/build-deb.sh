#!/bin/bash
set -e
VERSION=0.1.0
ARCH=$(dpkg-architecture -qDEB_HOST_ARCH 2>/dev/null || echo amd64)
STAGE=/tmp/mxuti-deb-stage
OUT=dist
mkdir -p "$OUT"
rm -rf "$STAGE"

mkdir -p "$STAGE/DEBIAN"
mkdir -p "$STAGE/usr/local/bin"
mkdir -p "$STAGE/usr/share/applications"
mkdir -p "$STAGE/usr/share/icons/hicolor/scalable/apps"
mkdir -p "$STAGE/usr/share/doc/mxuti"

install -m 755 build/mxuti      "$STAGE/usr/local/bin/mxuti"
install -m 755 build/mxuti-gui  "$STAGE/usr/local/bin/mxuti-gui"
install -m 644 data/mxuti.desktop          "$STAGE/usr/share/applications/"
install -m 644 data/mxuti-terminal.desktop "$STAGE/usr/share/applications/"
install -m 644 data/mxuti.svg              "$STAGE/usr/share/icons/hicolor/scalable/apps/"
install -m 644 README.md ECOSYSTEM.md      "$STAGE/usr/share/doc/mxuti/"
install -m 644 docs/LICENSE                "$STAGE/usr/share/doc/mxuti/LICENSE"
install -m 644 docs/copyright              "$STAGE/usr/share/doc/mxuti/copyright"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: mxuti
Version: $VERSION
Architecture: $ARCH
Maintainer: Mayuuej <mayuujay@gmail.com>
Section: devel
Priority: optional
Depends: libc6, libgtk-3-0
Description: MayuuniX Universal Trust Infrastructure
 Manufacturing engine, trust layer, scanner, library extractor,
 catalogue service. GTK3 GUI + CLI. Integrates with tinydata
 and handshake.
EOF

dpkg-deb --build --root-owner-group "$STAGE" "$OUT/mxuti_${VERSION}_${ARCH}.deb"
echo "built: $OUT/mxuti_${VERSION}_${ARCH}.deb"
dpkg-deb -I "$OUT/mxuti_${VERSION}_${ARCH}.deb" | head -15
