#!/usr/bin/env bash
set -eu
MXUTI=${MXUTI:-./build/mxuti}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fail() { echo "test_package: FAIL - $*"; exit 1; }

for tool in ar dpkg-deb; do
    command -v "$tool" >/dev/null 2>&1 || { echo "test_package: skipped ($tool missing)"; exit 0; }
done

cat > "$tmp/spec.json" <<'EOF'
{
  "schema": "mxuti.library-spec.v1",
  "name": "smokepkg",
  "version": "0.1.0",
  "namespace_id": "mx:artifact:smokepkg",
  "license": "MIT",
  "target": "linux-amd64",
  "api": { "prefix": "smokepkg",
    "functions": [ { "name": "ping", "returns": "int", "params": [] } ] }
}
EOF

"$MXUTI" generate library "$tmp/spec.json" "$tmp/lib" --build >/dev/null || fail "generate"
"$MXUTI" generate package deb "$tmp/lib/mxuti-manifest.json" >/dev/null || fail "package"

[ -f "$tmp/lib/mxuti-package.json" ] || fail "receipt missing"
grep -q '"kind":"runtime"' "$tmp/lib/mxuti-package.json" || fail "runtime package not recorded"
grep -q '"kind":"dev"'     "$tmp/lib/mxuti-package.json" || fail "dev package not recorded"

RT=$(grep -o '"kind":"runtime","path":"[^"]*"' "$tmp/lib/mxuti-package.json" | sed 's|.*"path":"||;s|"||')
DV=$(grep -o '"kind":"dev","path":"[^"]*"'     "$tmp/lib/mxuti-package.json" | sed 's|.*"path":"||;s|"||')
[ -f "$RT" ] || fail "runtime deb not on disk: $RT"
[ -f "$DV" ] || fail "dev deb not on disk: $DV"

# Package metadata checks.
dpkg-deb -f "$RT" Package | grep -qx "libsmokepkg0"    || fail "runtime package name"
dpkg-deb -f "$DV" Package | grep -qx "libsmokepkg-dev" || fail "dev package name"
dpkg-deb -f "$DV" Version | grep -qx "0.1.0-1"         || fail "dev version"
dpkg-deb -f "$DV" Architecture | grep -qx "amd64"      || fail "dev arch"
dpkg-deb -f "$DV" Depends | grep -q "libsmokepkg0"     || fail "dev Depends on runtime"

# Contents checks.
dpkg-deb -c "$RT" | grep -q 'libsmokepkg\.so\.0\.1\.0'  || fail "runtime .so missing"
dpkg-deb -c "$RT" | grep -q 'libsmokepkg\.so\.0'        || fail "runtime major symlink missing"
dpkg-deb -c "$DV" | grep -q '/usr/include/smokepkg\.h'  || fail "header missing in dev"
dpkg-deb -c "$DV" | grep -q 'libsmokepkg\.a'            || fail "static lib missing in dev"
dpkg-deb -c "$DV" | grep -q 'libsmokepkg\.so ->'        || fail "dev .so symlink missing"

# Receipt is canonical on disk.
"$MXUTI" manifest canonicalize "$tmp/lib/mxuti-package.json" | tr -d '\n' > "$tmp/c"
tr -d '\n' < "$tmp/lib/mxuti-package.json" > "$tmp/r"
cmp -s "$tmp/c" "$tmp/r" || fail "receipt not canonical on disk"

echo "test_package: OK"
