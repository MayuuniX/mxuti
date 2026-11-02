# MXUTI — MayuuniX Universal Trust Infrastructure

Manufacturing engine, trust layer, scanner, library extractor, and
catalogue service for the MayuuniX ecosystem.

## What it does

- Manufactures C libraries from JSON specs (public header + source + tests + manifest)
- Signs artifacts with Ed25519 detached signatures
- Verifies against default-deny trust policies
- Packages Debian runtime + dev `.deb` pairs with embedded source
- Discovers installed MayuuniX apps across all standard locations
- Writes its catalogue to tinydata (via `tinydata-cli @mxuti put`)
- Triggers handshake scans for ecosystem-wide synchronisation
- Extracts source trees into optimized LTO universal libraries
- GTK3 graphical front end (all actions call the tested CLI)

## Build

    make            # CLI
    make gui        # GUI (needs libgtk-3-dev)
    make test       # full test suite (SHA-256, JCS, sign, trust, generate, package)
    make install    # install to ~/.local (default)
    sudo make install PREFIX=/usr/local   # system-wide

## Commands

    mxuti version
    mxuti about [--json]
    mxuti keygen <prefix>
    mxuti key fingerprint <pubkey.pem>
    mxuti generate library <spec.json> <outdir> [--build] [--sign <key.pem>]
    mxuti generate package deb <manifest> [--outdir <dir>] [--install]
    mxuti scan <path> [--json]
    mxuti libextract <src-dir> <out-dir> [--name <name>]
    mxuti catalogue scan [--json] [--path <p>] [--no-write] [--no-handshake]
    mxuti manifest canonicalize <file>
    mxuti manifest digest <file>
    mxuti manifest sign <file> <private-key>
    mxuti manifest verify <file> <public-key> [--policy <policy.json>]

## Licence

MayuuniX Free Development Licence v1.0 (MXFDL) — see `docs/LICENSE`.
Governing law: Republic of South Africa.

## Part of MayuuniX

- Website: https://mayuujay.codeberg.page/mayuunix/
- Source: https://codeberg.org/Mayuujay/Mayuunix
