# MXUTI — v0.1.0-dev foundation

Milestone 1, slice 2. Pure C11, no external dependencies at link time.
OpenSSL 3.x is used at runtime as the signing backend (invoked via exec).

## What this proves

- SHA-256 against FIPS 180-4 vectors.
- RFC 8785 JSON Canonicalization Scheme for integer-only documents.
- Rejection of duplicate keys, malformed input, leading zeros, floats,
  and raw control characters inside strings.
- Deterministic canonical bytes and their SHA-256 digest.
- Detached Ed25519 signatures over the exact canonical bytes.
- Verification that rejects wrong keys, tampered data, missing sidecars
  and truncated signatures.
- Build and sign are separated: the build process never touches the key.

## v1 limitations (deliberate, documented)

- Non-integer numbers are rejected. MXUTI v1 manifests use integers only.
- Object keys are sorted by UTF-8 byte order. For ASCII keys this matches
  the UTF-16 order required by RFC 8785. Full UTF-16 ordering is deferred.
- Verification reports `trust: indeterminate`, `freshness: unknown`,
  `version_policy: not_evaluated`. No trust policy loader exists yet;
  the exit code reflects signature validity only. The decision record
  lists the four fields from the spec so the trust layer can fill them in.
- Key generation writes raw PEM files to disk. This is for testing; a
  production key store and explicit signing authorization come later.
- Signing requires OpenSSL 3.x. `pkeyutl -rawin` was added in 3.0.
- Sidecar signature name is conventional: `<manifest>.sig`.

## Usage

    make
    ./build/mxuti version

    ./build/mxuti manifest canonicalize manifests/example.json
    ./build/mxuti manifest digest       manifests/example.json

    ./build/mxuti keygen keys/test
    ./build/mxuti manifest sign   manifests/example.json keys/test.key
    ./build/mxuti manifest verify manifests/example.json keys/test.pub

    make test
    CC=clang make clean test
