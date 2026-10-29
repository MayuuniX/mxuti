#!/usr/bin/env bash
set -eu

MXUTI=${MXUTI:-./build/mxuti}

if ! command -v openssl >/dev/null 2>&1; then
    echo "test_sign: skipped (openssl not found)"
    exit 0
fi
if ! openssl version 2>/dev/null | grep -q '^OpenSSL 3'; then
    echo "test_sign: skipped (requires OpenSSL 3.x for Ed25519 pkeyutl -rawin)"
    exit 0
fi
if [ ! -x "$MXUTI" ]; then
    echo "test_sign: FAIL - $MXUTI not built"
    exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fail() { echo "test_sign: FAIL - $*"; exit 1; }

cp manifests/example.json "$tmp/m.json"

"$MXUTI" keygen "$tmp/k" >/dev/null || fail "keygen"
[ -f "$tmp/k.key" ] || fail "private key not created"
[ -f "$tmp/k.pub" ] || fail "public key not created"

"$MXUTI" manifest sign "$tmp/m.json" "$tmp/k.key" >/dev/null || fail "sign"
[ -f "$tmp/m.json.sig" ] || fail "signature sidecar not created"

"$MXUTI" manifest verify "$tmp/m.json" "$tmp/k.pub" >/dev/null || fail "verify good manifest"

"$MXUTI" keygen "$tmp/other" >/dev/null || fail "keygen other"
if "$MXUTI" manifest verify "$tmp/m.json" "$tmp/other.pub" >/dev/null 2>&1; then
    fail "verified with wrong key"
fi

sed 's/"version": *"1\.0\.0"/"version": "1.0.1"/' "$tmp/m.json" > "$tmp/m2.json"
cp "$tmp/m.json.sig" "$tmp/m2.json.sig"
if "$MXUTI" manifest verify "$tmp/m2.json" "$tmp/k.pub" >/dev/null 2>&1; then
    fail "verified tampered manifest"
fi

cp "$tmp/m.json" "$tmp/m3.json"
if "$MXUTI" manifest verify "$tmp/m3.json" "$tmp/k.pub" >/dev/null 2>&1; then
    fail "verified manifest with missing signature"
fi

cp "$tmp/m.json" "$tmp/m4.json"
head -c 32 "$tmp/m.json.sig" > "$tmp/m4.json.sig"
if "$MXUTI" manifest verify "$tmp/m4.json" "$tmp/k.pub" >/dev/null 2>&1; then
    fail "verified manifest with truncated signature"
fi

echo "test_sign: OK"
