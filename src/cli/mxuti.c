/* SPDX-License-Identifier: MXFDL-1.0 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "mxuti/sha256.h"
#include "mxuti/jcs.h"
#include "mxuti/sign.h"
#include "mxuti/trust.h"
#include "mxuti/util.h"
#include "mxuti/generator.h"
#include "mxuti/packager.h"
#include "mxuti/scanner.h"
#include "mxuti/libextract.h"
#include "mxuti/knowledge.h"
#include "mxuti/knowledge.h"

#define MXUTI_VERSION "0.1.0-dev"

static int usage(void) {
    fprintf(stderr,
        "mxuti %s\n"
        "usage:\n"
        "  mxuti version\n"
        "  mxuti about [--json]\n"
        "  mxuti catalogue scan [--json] [--path <p>] [--no-write] [--no-handshake]\n"
        "  mxuti keygen <prefix>\n"
        "  mxuti key fingerprint <pubkey.pem>\n"
        "  mxuti generate library <spec.json> <outdir> [--build] [--sign <key.pem>]\n"
        "  mxuti generate package deb <manifest> [--outdir <dir>] [--install]\n"
        "  mxuti scan <path> [--json]\n"
        "  mxuti libextract <src-dir> <out-dir> [--name <name>]\n"
        "  mxuti knowledge record <id> <name> <version> <sha256|unknown> <observed|inferred|unknown> <statement> <evidence>\n"
        "  mxuti knowledge list\n"
        "  mxuti knowledge export <file>\n"
        "  mxuti knowledge record <id> <name> <version> <sha256|unknown> <observed|inferred|unknown> <statement> <evidence>\n"
        "  mxuti knowledge list\n"
        "  mxuti knowledge export <file>\n"
        "  mxuti manifest canonicalize <file>\n"
        "  mxuti manifest digest <file>\n"
        "  mxuti manifest sign <file> <private-key>\n"
        "  mxuti manifest verify <file> <public-key> [--policy <policy.json>]\n",
        MXUTI_VERSION);
    return 2;
}

static int cmd_canonicalize(const char *path) {
    size_t len = 0;
    char *data = read_file(path, &len);
    char *out = NULL;
    size_t out_len = 0;
    if (!data) { fprintf(stderr, "mxuti: cannot read %s\n", path); return 1; }
    if (mxuti_jcs_canonicalize(data, len, &out, &out_len) != 0) {
        fprintf(stderr, "mxuti: canonicalization failed: %s\n", mxuti_jcs_error());
        free(data); return 1;
    }
    free(data);
    fwrite(out, 1, out_len, stdout);
    fputc('\n', stdout);
    mxuti_jcs_free(out);
    return 0;
}

static int cmd_digest(const char *path) {
    size_t len = 0;
    char *data = read_file(path, &len);
    char *out = NULL;
    size_t out_len = 0;
    uint8_t hash[32];
    char hex[65];
    if (!data) { fprintf(stderr, "mxuti: cannot read %s\n", path); return 1; }
    if (mxuti_jcs_canonicalize(data, len, &out, &out_len) != 0) {
        fprintf(stderr, "mxuti: canonicalization failed: %s\n", mxuti_jcs_error());
        free(data); return 1;
    }
    free(data);
    mxuti_sha256((const uint8_t *)out, out_len, hash);
    mxuti_jcs_free(out);
    hex_encode(hash, 32, hex);
    printf("%s\n", hex);
    return 0;
}

static int cmd_keygen(const char *prefix) {
    char err[512];
    if (mxuti_keygen_ed25519(prefix, err, sizeof(err)) != 0) {
        fprintf(stderr, "mxuti: keygen failed: %s\n", err);
        return 1;
    }
    printf("private: %s.key\n", prefix);
    printf("public:  %s.pub\n", prefix);
    return 0;
}

static int cmd_fingerprint(const char *path) {
    char hex[65];
    char err[512];
    if (mxuti_fingerprint_pubkey(path, hex, sizeof(hex), err, sizeof(err)) != 0) {
        fprintf(stderr, "mxuti: fingerprint failed: %s\n", err);
        return 1;
    }
    printf("%s\n", hex);
    return 0;
}

static int cmd_sign(const char *mpath, const char *kpath) {
    size_t len = 0, canon_len = 0, sig_len = 0;
    char *data = read_file(mpath, &len);
    char *canon = NULL;
    uint8_t *sig = NULL;
    char err[512];
    char sig_path[4096];
    FILE *f;

    if (!data) { fprintf(stderr, "mxuti: cannot read %s\n", mpath); return 1; }
    if (mxuti_jcs_canonicalize(data, len, &canon, &canon_len) != 0) {
        fprintf(stderr, "mxuti: canonicalization failed: %s\n", mxuti_jcs_error());
        free(data); return 1;
    }
    free(data);
    if (mxuti_sign_canonical((const uint8_t *)canon, canon_len, kpath,
                             &sig, &sig_len, err, sizeof(err)) != 0) {
        fprintf(stderr, "mxuti: sign failed: %s\n", err);
        mxuti_jcs_free(canon); return 1;
    }
    mxuti_jcs_free(canon);
    snprintf(sig_path, sizeof(sig_path), "%s.sig", mpath);
    f = fopen(sig_path, "wb");
    if (!f) { fprintf(stderr, "mxuti: cannot write %s\n", sig_path); free(sig); return 1; }
    if (fwrite(sig, 1, sig_len, f) != sig_len) {
        fprintf(stderr, "mxuti: short write\n");
        fclose(f); free(sig); return 1;
    }
    fclose(f);
    printf("signed: %s\n", sig_path);
    printf("signature_bytes: %zu\n", sig_len);
    free(sig);
    return 0;
}

static int cmd_verify(int argc, char **argv) {
    const char *mpath, *ppath, *policy_path = NULL;
    char *data;
    size_t len = 0;
    char *canon = NULL;
    size_t canon_len = 0;
    uint8_t *sig = NULL;
    size_t sig_len = 0;
    char err[512];
    char sig_path[4096];
    char fp[65];
    char idbuf[512] = "", typebuf[64] = "";
    int i, sig_ok = 0, sig_missing = 0, trust_ok = 1;
    mxuti_trust_result tr;
    tr.verdict = MXUTI_TRUST_INDETERMINATE;
    tr.reason  = "no policy";

    if (argc < 2) return usage();
    mpath = argv[0]; ppath = argv[1]; i = 2;
    while (i < argc) {
        if (!strcmp(argv[i], "--policy") && i + 1 < argc) { policy_path = argv[i+1]; i += 2; }
        else { fprintf(stderr, "mxuti: unknown option: %s\n", argv[i]); return usage(); }
    }

    data = read_file(mpath, &len);
    if (!data) { fprintf(stderr, "mxuti: cannot read %s\n", mpath); return 1; }

    {
        mxuti_json *man = mxuti_json_parse(data, len);
        const mxuti_json *art, *id_v, *type_v;
        if (!man) {
            fprintf(stderr, "mxuti: manifest parse: %s\n", mxuti_jcs_error());
            free(data); return 1;
        }
        art = mxuti_json_object_get(man, "artifact");
        id_v = mxuti_json_object_get(art, "id");
        type_v = mxuti_json_object_get(art, "type");
        if (id_v && mxuti_json_type(id_v) == MXUTI_JSON_STR)
            snprintf(idbuf, sizeof(idbuf), "%s", mxuti_json_string(id_v));
        if (type_v && mxuti_json_type(type_v) == MXUTI_JSON_STR)
            snprintf(typebuf, sizeof(typebuf), "%s", mxuti_json_string(type_v));
        mxuti_json_free(man);
    }

    if (mxuti_jcs_canonicalize(data, len, &canon, &canon_len) != 0) {
        fprintf(stderr, "mxuti: canonicalization failed: %s\n", mxuti_jcs_error());
        free(data); return 1;
    }
    free(data);

    snprintf(sig_path, sizeof(sig_path), "%s.sig", mpath);
    sig = (uint8_t *)read_file(sig_path, &sig_len);
    if (!sig) sig_missing = 1;
    else sig_ok = (mxuti_verify_canonical((const uint8_t *)canon, canon_len,
                                          ppath, sig, sig_len,
                                          err, sizeof(err)) == 0);
    mxuti_jcs_free(canon);
    free(sig);

    if (policy_path) {
        if (mxuti_fingerprint_pubkey(ppath, fp, sizeof(fp), err, sizeof(err)) != 0) {
            fprintf(stderr, "mxuti: fingerprint: %s\n", err); return 1;
        }
        if (mxuti_trust_evaluate(policy_path, fp, idbuf, typebuf,
                                 &tr, err, sizeof(err)) != 0) {
            fprintf(stderr, "mxuti: trust eval: %s\n", err); return 1;
        }
        trust_ok = (tr.verdict == MXUTI_TRUST_TRUSTED);
    }

    printf("manifest: %s\n", mpath);
    if (sig_missing) printf("signature: missing\n");
    else             printf("signature: %s\n", sig_ok ? "valid" : "invalid");
    if (policy_path)
        printf("trust: %s (%s)\n", mxuti_trust_verdict_name(tr.verdict), tr.reason);
    else
        printf("trust: indeterminate\n");
    printf("freshness: unknown\n");
    printf("version_policy: not_evaluated\n");

    if (!sig_ok) return 1;
    if (policy_path && !trust_ok) return 1;
    return 0;
}

static int cmd_generate_library(int argc, char **argv) {
    const char *spec_path, *outdir;
    mxuti_gen_opts opts;
    char err[1024];
    int i;

    opts.do_build = 0;
    opts.sign_key = NULL;

    if (argc < 2) return usage();
    spec_path = argv[0]; outdir = argv[1]; i = 2;
    while (i < argc) {
        if (!strcmp(argv[i], "--build")) { opts.do_build = 1; i++; }
        else if (!strcmp(argv[i], "--sign") && i + 1 < argc) {
            opts.sign_key = argv[i+1]; i += 2;
        } else { fprintf(stderr, "mxuti: unknown option: %s\n", argv[i]); return usage(); }
    }
    if (mxuti_generate_library(spec_path, outdir, &opts, err, sizeof(err)) != 0) {
        fprintf(stderr, "mxuti: generate failed: %s\n", err);
        return 1;
    }
    printf("generated: %s\n", outdir);
    printf("manifest:  %s/mxuti-manifest.json\n", outdir);
    if (opts.sign_key) printf("signed:    %s/mxuti-manifest.json.sig\n", outdir);
    if (opts.do_build) printf("tests:     see %s/build/test.log\n", outdir);
    return 0;
}

static int cmd_catalogue(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "mxuti: catalogue requires subcommand (scan|json)\n"); return usage(); }

    int do_json = 0;
    int do_handshake = 1;
    int do_write = 1;
    const char *extra[8] = {0};
    int n_extra = 0;
    int argi = 1;
    const char *sub = argv[0];

    while (argi < argc) {
        if (!strcmp(argv[argi], "--json"))        { do_json = 1; argi++; }
        else if (!strcmp(argv[argi], "--no-write")) { do_write = 0; argi++; }
        else if (!strcmp(argv[argi], "--no-handshake")) { do_handshake = 0; argi++; }
        else if (!strcmp(argv[argi], "--path") && argi + 1 < argc) {
            if (n_extra < 8) extra[n_extra++] = argv[argi + 1];
            argi += 2;
        }
        else { fprintf(stderr, "mxuti: catalogue unknown arg: %s\n", argv[argi]); return usage(); }
    }

    mxuti_catalogue_result *r = calloc(1, sizeof(*r));
    if (!r) { fprintf(stderr, "mxuti: oom\n"); return 1; }

    char err[512];
    if (mxuti_catalogue_discover(extra, n_extra, r, err, sizeof(err)) != 0) {
        fprintf(stderr, "mxuti: catalogue discover: %s\n", err);
        free(r); return 1;
    }

    if (do_write) {
        int n_new = 0;
        char werr[256];
        if (mxuti_catalogue_write_tinydata(r, &n_new, werr, sizeof(werr)) == 0) {
            fprintf(stderr, "catalogue: wrote %d new record(s) to tinydata @mxuti\n", n_new);
        } else {
            fprintf(stderr, "catalogue: tinydata skipped: %s\n", werr);
        }
    }

    if (do_handshake) {
        char herr[256];
        if (mxuti_catalogue_handshake(herr, sizeof(herr)) == 0) {
            fprintf(stderr, "catalogue: handshake scan triggered\n");
        } else {
            fprintf(stderr, "catalogue: handshake skipped: %s\n", herr);
        }
    }

    char *out = NULL;
    size_t out_len = 0;
    if (do_json) mxuti_catalogue_to_json(r, &out, &out_len, err, sizeof(err));
    else         mxuti_catalogue_to_text(r, &out, &out_len, err, sizeof(err));
    if (out) {
        fwrite(out, 1, out_len, stdout);
        free(out);
    }
    free(r);
    (void)sub;
    return 0;
}


static int cmd_knowledge(int argc, char **argv) {
    char err[512];

    if (argc < 1) return usage();

    if (!strcmp(argv[0], "record")) {
        if (argc != 8) return usage();
        if (mxuti_knowledge_record(argv[1], argv[2], argv[3], argv[4],
                argv[5], argv[6], argv[7], err, sizeof(err)) != 0) {
            fprintf(stderr, "mxuti: knowledge record failed: %s\n", err);
            return 1;
        }
        puts("Knowledge record appended.");
        return 0;
    }

    if (!strcmp(argv[0], "list")) {
        if (argc != 1) return usage();
        if (mxuti_knowledge_list(err, sizeof(err)) != 0) {
            fprintf(stderr, "mxuti: knowledge list failed: %s\n", err);
            return 1;
        }
        return 0;
    }

    if (!strcmp(argv[0], "export")) {
        if (argc != 2) return usage();
        if (mxuti_knowledge_export(argv[1], err, sizeof(err)) != 0) {
            fprintf(stderr, "mxuti: knowledge export failed: %s\n", err);
            return 1;
        }
        printf("Knowledge exported to %s\n", argv[1]);
        return 0;
    }

    return usage();
}


static int cmd_about(const char *prog, int argc, char **argv) {
    int want_json = 0;
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--json")) want_json = 1;
    }

    char self_path[8192] = "unavailable";
    ssize_t n = readlink("/proc/self/exe", self_path, sizeof(self_path)-1);
    if (n > 0) { self_path[n] = 0; }
    else if (prog && prog[0]) {
        snprintf(self_path, sizeof(self_path), "%s", prog);
    }

    char self_hash[65] = "unavailable";
    if (strcmp(self_path, "unavailable") &&
        mxuti_hash_file(self_path, self_hash, sizeof(self_hash)) != 0) {
        snprintf(self_hash, sizeof(self_hash), "unavailable");
    }

    if (want_json) {
        printf("{");
        printf("\"schema\":\"mxuti.about.v1\",");
        printf("\"version\":\"%s\",", MXUTI_VERSION);
        printf("\"name\":\"MXUTI\",");
        printf("\"description\":\"MayuuniX Universal Trust Infrastructure\",");
        printf("\"binary_path\":\"%s\",", self_path);
        printf("\"binary_sha256\":\"%s\",", self_hash);
        printf("\"build_date\":\"%s\",", __DATE__);
        printf("\"build_time\":\"%s\",", __TIME__);
        printf("\"license\":\"MayuuniX-Open-Licence-2.0\",");
        printf("\"features\":[");
        printf("\"SHA-256 FIPS 180-4\",");
        printf("\"RFC 8785 JCS\",");
        printf("\"Ed25519 sign/verify\",");
        printf("\"default-deny trust policy\",");
        printf("\"library generator\",");
        printf("\"Debian runtime+dev packages\",");
        printf("\"application scanner\",");
        printf("\"library extraction\"");
        printf("]}\n");
        return 0;
    }

    printf("MXUTI %s\n", MXUTI_VERSION);
    printf("MayuuniX Universal Trust Infrastructure\n");
    printf("========================================\n\n");
    printf("Binary:    %s\n", self_path);
    printf("SHA-256:   %s\n", self_hash);
    printf("Built:     %s %s\n", __DATE__, __TIME__);
    printf("License:   MayuuniX Open Licence v2.0 (South Africa). Generated artifacts use their own declared license.\n\n");
    printf("Features:\n");
    printf("  * SHA-256 hashing (FIPS 180-4 test vectors)\n");
    printf("  * RFC 8785 JSON canonicalization\n");
    printf("  * Ed25519 detached signatures (OpenSSL 3.x)\n");
    printf("  * Default-deny trust policy evaluation\n");
    printf("  * Library generator: static + shared + tests + manifest\n");
    printf("  * Debian packaging: runtime and dev .deb pairs\n");
    printf("  * Application scanner: manifests, debs, keys, identities\n");
    printf("  * Library extraction: source tree -> optimized universal library\n");
    return 0;
}

static int cmd_scan(int argc, char **argv) {
    const char *path;
    int json = 0, i;
    mxuti_scan_result *r;
    char err[512];
    char *out = NULL;
    size_t out_len = 0;

    if (argc < 1) return usage();
    path = argv[0];
    i = 1;
    while (i < argc) {
        if (!strcmp(argv[i], "--json")) { json = 1; i++; }
        else { fprintf(stderr, "mxuti: unknown option: %s\n", argv[i]); return usage(); }
    }
    r = calloc(1, sizeof(*r));
    if (!r) { fprintf(stderr, "mxuti: out of memory\n"); return 1; }
    if (mxuti_scan(path, r, err, sizeof(err)) != 0) {
        fprintf(stderr, "mxuti: scan failed: %s\n", err);
        free(r);
        return 1;
    }
    if (json) mxuti_scan_to_json(r, &out, &out_len, err, sizeof(err));
    else       mxuti_scan_to_text(r, &out, &out_len, err, sizeof(err));
    free(r);
    if (!out) { fprintf(stderr, "mxuti: serialize failed\n"); return 1; }
    fwrite(out, 1, out_len, stdout);
    free(out);
    return 0;
}

static int cmd_libextract(int argc, char **argv) {
    const char *src_dir, *out_dir, *name = NULL;
    mxuti_libextract_stats stats;
    char err[512];
    int i;

    if (argc < 2) return usage();
    src_dir = argv[0];
    out_dir = argv[1];
    i = 2;
    while (i < argc) {
        if (!strcmp(argv[i], "--name") && i + 1 < argc) { name = argv[i+1]; i += 2; }
        else { fprintf(stderr, "mxuti: unknown option: %s\n", argv[i]); return usage(); }
    }
    if (mxuti_libextract(src_dir, out_dir, name, &stats, err, sizeof(err)) != 0) {
        fprintf(stderr, "mxuti: libextract failed: %s\n", err);
        return 1;
    }
    return 0;
}

static int cmd_generate_package_deb(int argc, char **argv) {
    const char *manifest;
    mxuti_pkg_opts opts;
    char err[1024];
    int i;

    opts.outdir = NULL;
    opts.do_install = 0;

    if (argc < 1) return usage();
    manifest = argv[0]; i = 1;
    while (i < argc) {
        if (!strcmp(argv[i], "--outdir") && i + 1 < argc) { opts.outdir = argv[i+1]; i += 2; }
        else if (!strcmp(argv[i], "--install")) { opts.do_install = 1; i++; }
        else { fprintf(stderr, "mxuti: unknown option: %s\n", argv[i]); return usage(); }
    }
    if (mxuti_package_deb(manifest, &opts, err, sizeof(err)) != 0) {
        fprintf(stderr, "mxuti: package failed: %s\n", err);
        return 1;
    }
    return 0;
}

static int cmd_generate_package_deb(int argc, char **argv);

int main(int argc, char **argv) {
    if (argc < 2) return usage();
    if (!strcmp(argv[1], "version")) { printf("mxuti %s\n", MXUTI_VERSION); return 0; }
    if (!strcmp(argv[1], "knowledge")) return cmd_knowledge(argc - 2, argv + 2);
    if (!strcmp(argv[1], "knowledge")) return cmd_knowledge(argc - 2, argv + 2);
    if (!strcmp(argv[1], "about")) return cmd_about(argv[0], argc - 2, argv + 2);
    if (!strcmp(argv[1], "catalogue") && argc >= 3)
        return cmd_catalogue(argc - 2, argv + 2);
    if (!strcmp(argv[1], "keygen") && argc == 3) return cmd_keygen(argv[2]);
    if (!strcmp(argv[1], "key") && argc == 4 && !strcmp(argv[2], "fingerprint"))
        return cmd_fingerprint(argv[3]);
    if (!strcmp(argv[1], "generate") && argc >= 4) {
        if (!strcmp(argv[2], "library"))
            return cmd_generate_library(argc - 3, argv + 3);
        if (!strcmp(argv[2], "package") && argc >= 5 && !strcmp(argv[3], "deb"))
            return cmd_generate_package_deb(argc - 4, argv + 4);
    }
    if (!strcmp(argv[1], "libextract") && argc >= 4)
        return cmd_libextract(argc - 2, argv + 2);
    if (!strcmp(argv[1], "scan") && argc >= 3)
        return cmd_scan(argc - 2, argv + 2);
    if (!strcmp(argv[1], "manifest") && argc >= 3) {
        if (!strcmp(argv[2], "canonicalize") && argc == 4) return cmd_canonicalize(argv[3]);
        if (!strcmp(argv[2], "digest")       && argc == 4) return cmd_digest(argv[3]);
        if (!strcmp(argv[2], "sign")         && argc == 5) return cmd_sign(argv[3], argv[4]);
        if (!strcmp(argv[2], "verify"))       return cmd_verify(argc - 3, argv + 3);
    }
    return usage();
}
