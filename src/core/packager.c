/* SPDX-License-Identifier: MXFDL-1.0 */
#define _POSIX_C_SOURCE 200809L
#include "mxuti/packager.h"
#include "mxuti/jcs.h"
#include "mxuti/sha256.h"
#include "mxuti/util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* TMPDIR-aware mkdtemp template helper. */
static void mxuti_tmp_template_d(char *out, size_t outsz, const char *prefix) {
    const char *base = getenv("TMPDIR");
    if (!base || !*base) base = "/tmp";
    snprintf(out, outsz, "%s/%s-XXXXXX", base, prefix);
}


typedef struct { char *p; size_t len, cap; } sbuf;

static int sb_put(sbuf *s, const char *d, size_t n) {
    if (s->len + n + 1 > s->cap) {
        size_t nc = s->cap ? s->cap : 256;
        char *nb;
        while (nc < s->len + n + 1) nc *= 2;
        nb = realloc(s->p, nc);
        if (!nb) return -1;
        s->p = nb; s->cap = nc;
    }
    memcpy(s->p + s->len, d, n);
    s->len += n;
    s->p[s->len] = 0;
    return 0;
}
static int sb_puts(sbuf *s, const char *t) { return sb_put(s, t, strlen(t)); }
static int sb_printf(sbuf *s, const char *fmt, ...) {
    va_list ap, ap2;
    int need;
    va_start(ap, fmt); va_copy(ap2, ap);
    need = vsnprintf(NULL, 0, fmt, ap); va_end(ap);
    if (need < 0) { va_end(ap2); return -1; }
    if (s->len + (size_t)need + 1 > s->cap) {
        size_t nc = s->cap ? s->cap : 256;
        char *nb;
        while (nc < s->len + (size_t)need + 1) nc *= 2;
        nb = realloc(s->p, nc);
        if (!nb) { va_end(ap2); return -1; }
        s->p = nb; s->cap = nc;
    }
    vsnprintf(s->p + s->len, s->cap - s->len, fmt, ap2); va_end(ap2);
    s->len += (size_t)need;
    return 0;
}
static int sb_json_string(sbuf *s, const char *str) {
    const unsigned char *p;
    sb_put(s, "\"", 1);
    for (p = (const unsigned char *)str; *p; p++) {
        unsigned char c = *p;
        switch (c) {
            case '"':  sb_puts(s, "\\\""); break;
            case '\\': sb_puts(s, "\\\\"); break;
            case '\n': sb_puts(s, "\\n"); break;
            case '\r': sb_puts(s, "\\r"); break;
            case '\t': sb_puts(s, "\\t"); break;
            default:
                if (c < 0x20) { char t[8]; snprintf(t, sizeof(t), "\\u%04x", c); sb_puts(s, t); }
                else sb_put(s, (const char*)p, 1);
        }
    }
    return sb_put(s, "\"", 1);
}

static int mk_path(char *out, size_t outlen, const char *a, const char *b) {
    size_t al = strlen(a), bl = strlen(b);
    if (al + bl + 1 > outlen) return -1;
    memcpy(out, a, al); memcpy(out + al, b, bl); out[al + bl] = 0;
    return 0;
}

static void dirname_of(const char *path, char *out, size_t outlen) {
    const char *slash = strrchr(path, '/');
    if (!slash) { snprintf(out, outlen, "."); return; }
    size_t n = (size_t)(slash - path);
    if (n == 0) { snprintf(out, outlen, "/"); return; }
    if (n >= outlen) n = outlen - 1;
    memcpy(out, path, n); out[n] = 0;
}

static int target_to_arch(const char *target, char *deb_arch, size_t dl,
                          char *ma_lib, size_t ml) {
    if (!strcmp(target, "linux-amd64")) { snprintf(deb_arch, dl, "amd64"); snprintf(ma_lib, ml, "x86_64-linux-gnu"); return 0; }
    if (!strcmp(target, "linux-arm64")) { snprintf(deb_arch, dl, "arm64"); snprintf(ma_lib, ml, "aarch64-linux-gnu"); return 0; }
    if (!strcmp(target, "linux-armhf")) { snprintf(deb_arch, dl, "armhf"); snprintf(ma_lib, ml, "arm-linux-gnueabihf"); return 0; }
    if (!strcmp(target, "linux-i386"))  { snprintf(deb_arch, dl, "i386");  snprintf(ma_lib, ml, "i386-linux-gnu"); return 0; }
    return -1;
}

static int run_exec(char *const argv[]) {
    pid_t pid = fork();
    int status;
    if (pid < 0) return -1;
    if (pid == 0) {
        int null = open("/dev/null", O_WRONLY);
        if (null >= 0) { dup2(null, STDOUT_FILENO); if (null > 2) close(null); }
        execvp(argv[0], argv);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int mk_symlink(const char *target, const char *linkpath) {
    unlink(linkpath);
    return symlink(target, linkpath) == 0 ? 0 : -1;
}

typedef struct {
    char path[512];
    char kind[32];
} artifact_t;

#define MAX_ARTIFACTS 64

typedef struct {
    char name[128];
    char version[64];
    char major[16];
    char target[64];
    char license[64];
    char deb_arch[16];
    char ma_lib[64];
    artifact_t artifacts[MAX_ARTIFACTS];
    int        n_artifacts;
    int        has_runtime;
    int        has_dev;
    const char *manifest_dir;
    const char *outdir;
} pkgstate_t;

static int classify_output(pkgstate_t *s, const char *path) {
    size_t n = strlen(path);
    artifact_t *a;
    int is_header = (n > 2 && !strcmp(path + n - 2, ".h") && !strncmp(path, "include/", 8));
    int is_static = (n > 2 && !strcmp(path + n - 2, ".a") && !strncmp(path, "build/", 6));
    int is_shared = (n > 3 && strstr(path, ".so") != NULL && !strncmp(path, "build/", 6));

    if (!is_header && !is_static && !is_shared) return 0;
    if (s->n_artifacts >= MAX_ARTIFACTS) return -1;
    if (n >= sizeof(a->path)) return -1;

    a = &s->artifacts[s->n_artifacts++];
    memcpy(a->path, path, n + 1);

    if (is_header) {
        snprintf(a->kind, sizeof(a->kind), "header");
        s->has_dev = 1;
    } else if (is_static) {
        snprintf(a->kind, sizeof(a->kind), "static-lib");
        s->has_dev = 1;
    } else if (is_shared) {
        snprintf(a->kind, sizeof(a->kind), "shared-lib");
        s->has_runtime = 1;
        s->has_dev = 1;
    }
    return 0;
}

static int prepare_staging(pkgstate_t *s, const char *staging,
                           const char *control_text) {
    char p[4096];
    (void)s;
    if (mxuti_mkdir_p(staging) != 0) return -1;
    mk_path(p, sizeof(p), staging, "/DEBIAN");
    if (mxuti_mkdir_p(p) != 0) return -1;
    mk_path(p, sizeof(p), staging, "/DEBIAN/control");
    if (mxuti_write_file(p, control_text, strlen(control_text)) != 0) return -1;
    return 0;
}

static int copy_file(const char *src, const char *dst) {
    size_t len = 0;
    char *data = read_file(src, &len);
    int rc;
    if (!data) return -1;
    rc = mxuti_write_file(dst, data, len);
    free(data);
    return rc;
}

static int install_header(pkgstate_t *s, const char *root, const artifact_t *a,
                          const char *staging) {
    char src[4096], dst_dir[4096], dst[4096];
    const char *base = strrchr(a->path, '/');
    (void)s;
    mk_path(src, sizeof(src), root, "/");
    mk_path(src, sizeof(src), src, a->path);
    mk_path(dst_dir, sizeof(dst_dir), staging, "/usr/include");
    if (mxuti_mkdir_p(dst_dir) != 0) return -1;
    mk_path(dst, sizeof(dst), dst_dir, "/");
    mk_path(dst, sizeof(dst), dst, base ? base + 1 : a->path);
    return copy_file(src, dst);
}

static int install_static(pkgstate_t *s, const char *root, const artifact_t *a,
                          const char *staging) {
    char src[4096], dst_dir[4096], dst[4096], libdir[4096];
    const char *base = strrchr(a->path, '/');
    mk_path(libdir, sizeof(libdir), "/usr/lib/", s->ma_lib);
    mk_path(src, sizeof(src), root, "/");
    mk_path(src, sizeof(src), src, a->path);
    mk_path(dst_dir, sizeof(dst_dir), staging, libdir);
    if (mxuti_mkdir_p(dst_dir) != 0) return -1;
    mk_path(dst, sizeof(dst), dst_dir, "/");
    mk_path(dst, sizeof(dst), dst, base ? base + 1 : a->path);
    return copy_file(src, dst);
}

static int install_shared(pkgstate_t *s, const char *root, const artifact_t *a,
                          const char *staging, int for_dev) {
    char src[4096], dst_dir[4096], dst[4096], libdir[4096];
    char versioned[512], major_link[512];
    mk_path(libdir, sizeof(libdir), "/usr/lib/", s->ma_lib);
    mk_path(src, sizeof(src), root, "/");
    mk_path(src, sizeof(src), src, a->path);
    mk_path(dst_dir, sizeof(dst_dir), staging, libdir);
    if (mxuti_mkdir_p(dst_dir) != 0) return -1;

    if (!for_dev) {
        snprintf(versioned, sizeof(versioned), "lib%s.so.%s", s->name, s->version);
        mk_path(dst, sizeof(dst), dst_dir, "/");
        mk_path(dst, sizeof(dst), dst, versioned);
        if (copy_file(src, dst) != 0) return -1;
        snprintf(major_link, sizeof(major_link), "lib%s.so.%s", s->name, s->major);
        mk_path(dst, sizeof(dst), dst_dir, "/");
        mk_path(dst, sizeof(dst), dst, major_link);
        if (mk_symlink(versioned, dst) != 0) return -1;
    } else {
        snprintf(versioned, sizeof(versioned), "lib%s.so.%s", s->name, s->version);
        snprintf(major_link, sizeof(major_link), "lib%s.so", s->name);
        mk_path(dst, sizeof(dst), dst_dir, "/");
        mk_path(dst, sizeof(dst), dst, major_link);
        if (mk_symlink(versioned, dst) != 0) return -1;
    }
    return 0;
}

static void build_control(pkgstate_t *s, const char *kind, sbuf *b) {
    if (!strcmp(kind, "runtime")) {
        sb_printf(b, "Package: lib%s%s\n", s->name, s->major);
        sb_printf(b, "Version: %s-1\n", s->version);
        sb_printf(b, "Architecture: %s\n", s->deb_arch);
        sb_puts(b, "Maintainer: MXUTI <mxuti@localhost>\n");
        sb_puts(b, "Section: libs\n");
        sb_puts(b, "Priority: optional\n");
        sb_printf(b, "Description: %s - mxuti-generated shared library\n", s->name);
        sb_printf(b, " MXUTI-generated shared library. Version %s, license %s.\n", s->version, s->license);
    } else {
        sb_printf(b, "Package: lib%s-dev\n", s->name);
        sb_printf(b, "Version: %s-1\n", s->version);
        sb_printf(b, "Architecture: %s\n", s->deb_arch);
        sb_puts(b, "Maintainer: MXUTI <mxuti@localhost>\n");
        sb_puts(b, "Section: libdevel\n");
        sb_puts(b, "Priority: optional\n");
        if (s->has_runtime)
            sb_printf(b, "Depends: lib%s%s (= %s-1)\n", s->name, s->major, s->version);
        sb_printf(b, "Description: %s - mxuti-generated development files\n", s->name);
        sb_printf(b, " Headers and linker inputs for %s (%s).\n", s->name, s->license);
    }
}

int mxuti_package_deb(const char *manifest_path,
                      const mxuti_pkg_opts *opts,
                      char *err, size_t errlen) {
    size_t man_len = 0;
    char *man_data;
    mxuti_json *root = NULL;
    pkgstate_t s;
    char man_dir[4096];
    char staging_root[512]; mxuti_tmp_template_d(staging_root, sizeof(staging_root), "mxuti-pkg");
    char runtime_stage[4096], dev_stage[4096];
    char rt_deb[4096], dv_deb[4096];
    char outdir_buf[4096];
    sbuf control_rt = {0}, control_dv = {0}, receipt = {0};
    int rc = -1, i;

    memset(&s, 0, sizeof(s));

    if (!opts) { snprintf(err, errlen, "opts required"); return -1; }

    man_data = read_file(manifest_path, &man_len);
    if (!man_data) { snprintf(err, errlen, "cannot read manifest: %s", manifest_path); return -1; }
    root = mxuti_json_parse(man_data, man_len);
    if (!root) { snprintf(err, errlen, "manifest parse: %s", mxuti_jcs_error()); free(man_data); return -1; }

    {
        const mxuti_json *art = mxuti_json_object_get(root, "artifact");
        const mxuti_json *v;
        if (!art) { snprintf(err, errlen, "manifest: missing artifact"); goto cleanup; }
#define GRAB(field, dest) do { \
    v = mxuti_json_object_get(art, field); \
    if (!v || mxuti_json_type(v) != MXUTI_JSON_STR) { snprintf(err, errlen, "manifest.artifact.%s missing", field); goto cleanup; } \
    snprintf((dest), sizeof(dest), "%s", mxuti_json_string(v)); \
} while (0)
        GRAB("name", s.name);
        GRAB("version", s.version);
        GRAB("target", s.target);
        GRAB("license", s.license);
#undef GRAB
    }

    {
        const char *dot = strchr(s.version, '.');
        size_t n = dot ? (size_t)(dot - s.version) : strlen(s.version);
        if (n >= sizeof(s.major)) n = sizeof(s.major) - 1;
        memcpy(s.major, s.version, n); s.major[n] = 0;
    }

    if (target_to_arch(s.target, s.deb_arch, sizeof(s.deb_arch), s.ma_lib, sizeof(s.ma_lib)) != 0) {
        snprintf(err, errlen, "unsupported target: %s", s.target);
        goto cleanup;
    }

    {
        const mxuti_json *outs = mxuti_json_object_get(root, "outputs");
        size_t n, idx;
        if (!outs || mxuti_json_type(outs) != MXUTI_JSON_ARR) {
            snprintf(err, errlen, "manifest.outputs missing"); goto cleanup;
        }
        n = mxuti_json_array_len(outs);
        for (idx = 0; idx < n; idx++) {
            const mxuti_json *o = mxuti_json_array_get(outs, idx);
            const mxuti_json *pth;
            if (!o) continue;
            pth = mxuti_json_object_get(o, "path");
            if (!pth || mxuti_json_type(pth) != MXUTI_JSON_STR) continue;
            if (classify_output(&s, mxuti_json_string(pth)) != 0) {
                snprintf(err, errlen, "cannot classify output: %s", mxuti_json_string(pth));
                goto cleanup;
            }
        }
    }

    if (!s.has_dev && !s.has_runtime) {
        snprintf(err, errlen, "manifest outputs contain no packageable files");
        goto cleanup;
    }

    dirname_of(manifest_path, man_dir, sizeof(man_dir));
    s.manifest_dir = man_dir;
    if (opts->outdir && *opts->outdir) {
        snprintf(outdir_buf, sizeof(outdir_buf), "%s", opts->outdir);
    } else {
        mk_path(outdir_buf, sizeof(outdir_buf), man_dir, "/dist");
    }
    s.outdir = outdir_buf;
    if (mxuti_mkdir_p(s.outdir) != 0) {
        snprintf(err, errlen, "mkdir %s: %s", s.outdir, strerror(errno)); goto cleanup;
    }

    {
        char *argv[] = {"dpkg-deb", "--version", NULL};
        if (run_exec(argv) != 0) { snprintf(err, errlen, "dpkg-deb not available"); goto cleanup; }
    }

    if (!mkdtemp(staging_root)) {
        snprintf(err, errlen, "mkdtemp: %s", strerror(errno)); goto cleanup;
    }
    mk_path(runtime_stage, sizeof(runtime_stage), staging_root, "/runtime");
    mk_path(dev_stage,     sizeof(dev_stage),     staging_root, "/dev");

    if (s.has_runtime) {
        build_control(&s, "runtime", &control_rt);
        if (prepare_staging(&s, runtime_stage, control_rt.p) != 0) {
            snprintf(err, errlen, "runtime staging failed: %s", strerror(errno)); goto cleanup;
        }
    }
    if (s.has_dev) {
        build_control(&s, "dev", &control_dv);
        if (prepare_staging(&s, dev_stage, control_dv.p) != 0) {
            snprintf(err, errlen, "dev staging failed: %s", strerror(errno)); goto cleanup;
        }
    }

    for (i = 0; i < s.n_artifacts; i++) {
        const artifact_t *a = &s.artifacts[i];
        if (!strcmp(a->kind, "header")) {
            if (s.has_dev && install_header(&s, man_dir, a, dev_stage) != 0) {
                snprintf(err, errlen, "install header: %s", a->path); goto cleanup;
            }
        } else if (!strcmp(a->kind, "static-lib")) {
            if (s.has_dev && install_static(&s, man_dir, a, dev_stage) != 0) {
                snprintf(err, errlen, "install static lib: %s", a->path); goto cleanup;
            }
        } else if (!strcmp(a->kind, "shared-lib")) {
            if (s.has_runtime && install_shared(&s, man_dir, a, runtime_stage, 0) != 0) {
                snprintf(err, errlen, "install shared lib: %s", a->path); goto cleanup;
            }
            if (s.has_dev && install_shared(&s, man_dir, a, dev_stage, 1) != 0) {
                snprintf(err, errlen, "install shared symlink: %s", a->path); goto cleanup;
            }
        }
    }

    {
        char buf[4096];
        if (s.has_runtime) {
            snprintf(buf, sizeof(buf), "%s/lib%s%s_%s-1_%s.deb",
                     s.outdir, s.name, s.major, s.version, s.deb_arch);
            snprintf(rt_deb, sizeof(rt_deb), "%s", buf);
            char *argv[] = {"dpkg-deb", "--build", "--root-owner-group", runtime_stage, rt_deb, NULL};
            if (run_exec(argv) != 0) { snprintf(err, errlen, "dpkg-deb runtime build failed"); goto cleanup; }
        }
        if (s.has_dev) {
            snprintf(buf, sizeof(buf), "%s/lib%s-dev_%s-1_%s.deb",
                     s.outdir, s.name, s.version, s.deb_arch);
            snprintf(dv_deb, sizeof(dv_deb), "%s", buf);
            char *argv[] = {"dpkg-deb", "--build", "--root-owner-group", dev_stage, dv_deb, NULL};
            if (run_exec(argv) != 0) { snprintf(err, errlen, "dpkg-deb dev build failed"); goto cleanup; }
        }
    }

    {
        time_t now = time(NULL);
        struct tm tmv; char ts[64];
        uint8_t man_hash[32]; char man_hex[65];
        gmtime_r(&now, &tmv);
        strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tmv);
        mxuti_sha256((const uint8_t *)man_data, man_len, man_hash);
        hex_encode(man_hash, 32, man_hex);

        sb_puts(&receipt, "{");
        sb_puts(&receipt, "\"schema\":\"mxuti.package.v1\",");
        sb_puts(&receipt, "\"created_at\":"); sb_json_string(&receipt, ts); sb_puts(&receipt, ",");
        sb_puts(&receipt, "\"manifest\":{\"path\":"); sb_json_string(&receipt, manifest_path);
        sb_puts(&receipt, ",\"sha256\":\""); sb_puts(&receipt, man_hex); sb_puts(&receipt, "\"},");
        sb_puts(&receipt, "\"packages\":[");

        int first = 1;
        for (int k = 0; k < 2; k++) {
            const char *path = k == 0 ? (s.has_runtime ? rt_deb : NULL) : (s.has_dev ? dv_deb : NULL);
            const char *kind = k == 0 ? "runtime" : "dev";
            if (!path) continue;
            size_t sz = 0;
            char *bytes = read_file(path, &sz);
            uint8_t h[32]; char hx[65];
            if (!bytes) { snprintf(err, errlen, "cannot re-read %s", path); free(receipt.p); free(control_rt.p); free(control_dv.p); goto cleanup; }
            mxuti_sha256((const uint8_t *)bytes, sz, h); hex_encode(h, 32, hx);
            free(bytes);
            if (!first) sb_puts(&receipt, ",");
            sb_puts(&receipt, "{\"kind\":"); sb_json_string(&receipt, kind);
            sb_puts(&receipt, ",\"path\":"); sb_json_string(&receipt, path);
            sb_printf(&receipt, ",\"size\":%zu,\"sha256\":\"%s\"}", sz, hx);
            first = 0;
        }
        sb_puts(&receipt, "],\"install\":{\"attempted\":");
        sb_puts(&receipt, opts->do_install ? "true" : "false");
        sb_puts(&receipt, ",\"succeeded\":null}}");
    }

    {
        char *canon = NULL; size_t canon_len = 0;
        char rcpt_path[4096];
        if (mxuti_jcs_canonicalize(receipt.p, receipt.len, &canon, &canon_len) != 0) {
            snprintf(err, errlen, "receipt canonicalize: %s", mxuti_jcs_error()); goto cleanup;
        }
        mk_path(rcpt_path, sizeof(rcpt_path), man_dir, "/mxuti-package.json");
        if (mxuti_write_file(rcpt_path, canon, canon_len) != 0) {
            snprintf(err, errlen, "write receipt: %s", strerror(errno));
            mxuti_jcs_free(canon); goto cleanup;
        }
        mxuti_jcs_free(canon);
    }

    if (opts->do_install) {
        const char *debs[2]; int nd = 0, inst_ok = 1;
        if (s.has_runtime) debs[nd++] = rt_deb;
        if (s.has_dev)     debs[nd++] = dv_deb;
        for (int k = 0; k < nd; k++) {
            char *argv[] = {"dpkg", "-i", (char *)debs[k], NULL};
            if (run_exec(argv) != 0) { inst_ok = 0; break; }
        }
        if (!inst_ok) {
            snprintf(err, errlen, "dpkg -i failed; run manually as root:\n  sudo dpkg -i %s", debs[0]);
            goto cleanup;
        }
    }

    printf("packaged: %s\n", s.has_runtime ? rt_deb : "(no runtime lib)");
    if (s.has_dev) printf("packaged: %s\n", dv_deb);
    printf("receipt:  %s/mxuti-package.json\n", man_dir);
    rc = 0;

cleanup:
    { char cmd[1024]; if (snprintf(cmd, sizeof(cmd), "rm -rf '%s'", staging_root) >= (int)sizeof(cmd)) { /* path too long */ } else { (void)system(cmd); } }
    free(control_rt.p); free(control_dv.p); free(receipt.p);
    mxuti_json_free(root);
    free(man_data);
    return rc;
}
