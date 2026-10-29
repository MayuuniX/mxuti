#!/usr/bin/env bash
set -eu
MXUTI=${MXUTI:-./build/mxuti}
if ! command -v openssl >/dev/null 2>&1; then
    echo "test_trust: skipped (openssl not found)"; exit 0
fi
if ! openssl version 2>/dev/null | grep -q '^OpenSSL 3'; then
    echo "test_trust: skipped (requires OpenSSL 3.x)"; exit 0
fi
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fail() { echo "test_trust: FAIL - $*"; exit 1; }

cp manifests/example.json "$tmp/m.json"
"$MXUTI" keygen "$tmp/signer" >/dev/null || fail "keygen"
"$MXUTI" manifest sign "$tmp/m.json" "$tmp/signer.key" >/dev/null || fail "sign"
FP=$("$MXUTI" key fingerprint "$tmp/signer.pub") || fail "fingerprint"
[ ${#FP} -eq 64 ] || fail "fingerprint not 64 hex (got ${#FP})"

cat > "$tmp/pol.json" <<EOF
{
  "schema": "mxuti.trust-policy.v1",
  "created_at": "2026-10-29T12:00:00Z",
  "identities": [
    {
      "id": "mx:identity:example",
      "namespace": "mx:artifact:example-*",
      "artifact_types": ["library"],
      "allowed_keys": ["$FP"],
      "required_signatures": 1
    }
  ],
  "revocations": []
}
EOF

"$MXUTI" manifest verify "$tmp/m.json" "$tmp/signer.pub" --policy "$tmp/pol.json" > "$tmp/o" \
    || { cat "$tmp/o"; fail "trusted verification failed"; }
grep -q '^signature: valid$'   "$tmp/o" || fail "expected signature: valid"
grep -q '^trust: trusted'      "$tmp/o" || fail "expected trust: trusted"

"$MXUTI" keygen "$tmp/other" >/dev/null
if "$MXUTI" manifest verify "$tmp/m.json" "$tmp/other.pub" --policy "$tmp/pol.json" >/dev/null 2>&1; then
    fail "wrong key should fail"
fi

cat > "$tmp/pol-rev.json" <<EOF
{
  "schema": "mxuti.trust-policy.v1",
  "created_at": "2026-10-29T12:00:00Z",
  "identities": [
    {
      "id": "mx:identity:example",
      "namespace": "mx:artifact:example-*",
      "artifact_types": ["library"],
      "allowed_keys": ["$FP"],
      "required_signatures": 1
    }
  ],
  "revocations": [
    { "fingerprint": "$FP", "effective_at": "2026-10-29T12:00:00Z", "reason": "test" }
  ]
}
EOF
if "$MXUTI" manifest verify "$tmp/m.json" "$tmp/signer.pub" --policy "$tmp/pol-rev.json" > "$tmp/o" 2>&1; then
    fail "revoked key should fail"
fi
grep -q '^trust: revoked' "$tmp/o" || fail "expected trust: revoked"

cat > "$tmp/pol-ns.json" <<EOF
{
  "schema": "mxuti.trust-policy.v1",
  "created_at": "2026-10-29T12:00:00Z",
  "identities": [
    {
      "id": "mx:identity:other",
      "namespace": "mx:artifact:other-*",
      "artifact_types": ["library"],
      "allowed_keys": ["$FP"],
      "required_signatures": 1
    }
  ],
  "revocations": []
}
EOF
if "$MXUTI" manifest verify "$tmp/m.json" "$tmp/signer.pub" --policy "$tmp/pol-ns.json" > "$tmp/o" 2>&1; then
    fail "namespace mismatch should fail"
fi
grep -q '^trust: untrusted' "$tmp/o" || fail "expected trust: untrusted"

"$MXUTI" manifest verify "$tmp/m.json" "$tmp/signer.pub" > "$tmp/o" 2>&1 || true
grep -q '^trust: indeterminate$' "$tmp/o" || fail "expected trust: indeterminate without policy"

echo "test_trust: OK"
