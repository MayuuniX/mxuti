#!/usr/bin/env bash
set -eu
MXUTI=${MXUTI:-./build/mxuti}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fail() { echo "test_generate: FAIL - $*"; exit 1; }

if ! command -v ar >/dev/null 2>&1; then
    echo "test_generate: skipped (ar not found)"; exit 0
fi

cat > "$tmp/spec.json" <<'EOF'
{
  "schema": "mxuti.library-spec.v1",
  "name": "smoke",
  "version": "0.1.0",
  "namespace_id": "mx:artifact:smoke",
  "license": "MIT",
  "target": "linux-amd64",
  "api": {
    "prefix": "smoke",
    "functions": [
      { "name": "add", "returns": "int", "params": [
          {"name": "a", "type": "int"},
          {"name": "b", "type": "int"}
      ]},
      { "name": "greeting", "returns": "const char *", "params": [] }
    ]
  }
}
EOF

"$MXUTI" generate library "$tmp/spec.json" "$tmp/out" >/dev/null || fail "generate"
[ -f "$tmp/out/include/smoke.h" ]     || fail "header missing"
[ -f "$tmp/out/src/smoke.c" ]         || fail "source missing"
[ -f "$tmp/out/tests/test_smoke.c" ]  || fail "test source missing"
[ -f "$tmp/out/Makefile" ]            || fail "Makefile missing"
[ -f "$tmp/out/mxuti-manifest.json" ] || fail "manifest missing"

# On-disk manifest must already be canonical (modulo CLI's trailing newline).
"$MXUTI" manifest canonicalize "$tmp/out/mxuti-manifest.json" | tr -d '\n' > "$tmp/canon1"
tr -d '\n' < "$tmp/out/mxuti-manifest.json" > "$tmp/m1"
cmp -s "$tmp/canon1" "$tmp/m1" || fail "manifest not canonical on disk"

# Manifest must list generated files and carry truthful test status.
grep -q '"path":"include/smoke.h"'    "$tmp/out/mxuti-manifest.json" || fail "manifest missing header"
grep -q '"path":"src/smoke.c"'        "$tmp/out/mxuti-manifest.json" || fail "manifest missing source"
grep -q '"path":"tests/test_smoke.c"' "$tmp/out/mxuti-manifest.json" || fail "manifest missing test"
grep -q '"status":"not_run"'          "$tmp/out/mxuti-manifest.json" || fail "expected not_run"

# Second generate into same outdir must refuse.
if "$MXUTI" generate library "$tmp/spec.json" "$tmp/out" >/dev/null 2>&1; then
    fail "should refuse to clobber existing manifest"
fi

# --build must produce the artifact and flip tests.status to passed.
"$MXUTI" generate library "$tmp/spec.json" "$tmp/out2" --build >/dev/null || fail "generate --build"
[ -f "$tmp/out2/build/libsmoke.a" ] || fail "static lib not built"
[ -f "$tmp/out2/build/test_smoke" ] || fail "test binary not built"
grep -q '"status":"passed"'                  "$tmp/out2/mxuti-manifest.json" || fail "expected tests.status=passed"
grep -q '"path":"build/libsmoke.a"'          "$tmp/out2/mxuti-manifest.json" || fail "manifest missing .a"
grep -q '"path":"build/test.log"'            "$tmp/out2/mxuti-manifest.json" || fail "manifest missing test.log"

# --sign path (skipped if OpenSSL 3 unavailable).
if command -v openssl >/dev/null 2>&1 && openssl version 2>/dev/null | grep -q '^OpenSSL 3'; then
    "$MXUTI" keygen "$tmp/k" >/dev/null
    "$MXUTI" generate library "$tmp/spec.json" "$tmp/out3" --build --sign "$tmp/k.key" >/dev/null || fail "generate --sign"
    [ -f "$tmp/out3/mxuti-manifest.json.sig" ] || fail "sig missing"
    "$MXUTI" manifest verify "$tmp/out3/mxuti-manifest.json" "$tmp/k.pub" > "$tmp/v" \
        || { cat "$tmp/v"; fail "verify"; }
    grep -q '^signature: valid$' "$tmp/v" || fail "signature not valid"
fi

echo "test_generate: OK"
