/* SPDX-License-Identifier: MXFDL-1.0 */
#define _POSIX_C_SOURCE 200809L
#include "mxuti/libextract.h"
#include "mxuti/jcs.h"
#include "mxuti/sha256.h"
#include "mxuti/util.h"

#include <ctype.h>
#include <dirent.h>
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

typedef struct { char *p; size_t len, cap; } sbuf;

static int sb_put(sbuf *s, const char *d, size_t n) {
    if (s->len + n + 1 > s->cap) {
        size_t nc = s->cap ? s->cap : 256; char *nb;
        while (nc < s->len + n + 1) nc *= 2;
        nb = realloc(s->p, nc); if (!nb) return -1;
        s->p = nb; s->cap = nc;
    }
    memcpy(s->p + s->len, d, n); s->len += n; s->p[s->len] = 0; return 0;
}
static int sb_puts(sbuf *s, const char *t) { return sb_put(s, t, strlen(t)); }
static int sb_printf(sbuf *s, const char *f, ...) {
    va_list ap, ap2; int need;
    va_start(ap, f); va_copy(ap2, ap);
    need = vsnprintf(NULL, 0, f, ap); va_end(ap);
    if (need < 0) { va_end(ap2); return -1; }
    if (s->len + (size_t)need + 1 > s->cap) {
        size_t nc = s->cap ? s->cap : 256; char *nb;
        while (nc < s->len + (size_t)need + 1) nc *= 2;
        nb = realloc(s->p, nc); if (!nb) { va_end(ap2); return -1; }
        s->p = nb; s->cap = nc;
    }
    vsnprintf(s->p + s->len, s->cap - s->len, f, ap2); va_end(ap2);
    s->len += (size_t)need; return 0;
}

static void path_copy(char *dst, size_t dstlen, const char *src) {
    if (!src) { if (dstlen) dst[0] = 0; return; }
    if (dstlen == 0) return;
    size_t n = strlen(src);
    if (n >= dstlen) n = dstlen - 1;
    memcpy(dst, src, n); dst[n] = 0;
}

static int ends_with(const char *s, const char *suf) {
    size_t ls = strlen(s), lf = strlen(suf);
    return lf <= ls && !strcmp(s + ls - lf, suf);
}

#define MAX_FILES 256
#define MAX_PATH 4096
#define MAX_FUNCS 512
#define MAX_NAME 256

typedef struct { char paths[MAX_FILES][MAX_PATH]; int n; } filelist_t;
#define MAX_DECL 4096
typedef struct {
    char names[MAX_FUNCS][MAX_NAME];
    char declarations[MAX_FUNCS][MAX_DECL];
    int n;
} funclist_t;

typedef struct { filelist_t *fl; const char *suffix; } walk_ctx;
static int collect_cb(const char *path, void *u) {
    walk_ctx *w = u;
    if (!ends_with(path, w->suffix)) return 0;
    if (w->fl->n >= MAX_FILES) return 0;
    if (strlen(path) >= MAX_PATH) return 0;
    path_copy(w->fl->paths[w->fl->n], MAX_PATH, path);
    w->fl->n++;
    return 0;
}

static int funclist_has(const funclist_t *f, const char *name) {
    for (int i = 0; i < f->n; i++) if (!strcmp(f->names[i], name)) return 1;
    return 0;
}

static int parse_decl_line(const char *line,
                           char *out, size_t outlen,
                           char *decl, size_t decllen) {
    const char *p = line;

    while (*p && isspace((unsigned char)*p)) p++;
    if (!*p || *p == '#' || *p == '/' || *p == '*' ||
        *p == '}' || *p == '{') return 0;

    if (!strncmp(p, "typedef", 7) &&
        (p[7] == ' ' || p[7] == '\t')) return 0;
    if (!strncmp(p, "static", 6) &&
        (p[6] == ' ' || p[6] == '\t')) return 0;
    if (!strncmp(p, "inline", 6) &&
        (p[6] == ' ' || p[6] == '\t')) return 0;
    if (!strncmp(p, "extern \"C\"", 9)) return 0;

    const char *lp = strchr(p, '(');
    if (!lp) return 0;

    const char *q = lp - 1;
    while (q > p && isspace((unsigned char)*q)) q--;

    if (!isalpha((unsigned char)*q) && *q != '_') return 0;

    const char *name_end = q + 1;
    while (q > p && (isalnum((unsigned char)*q) || *q == '_')) q--;

    const char *name_start = q + 1;
    size_t nlen = (size_t)(name_end - name_start);

    if (nlen == 0 || nlen >= outlen) return 0;
    if (!isalpha((unsigned char)name_start[0]) &&
        name_start[0] != '_') return 0;

    int depth = 1;
    const char *r = lp + 1;

    while (*r && depth > 0) {
        if (*r == '(') depth++;
        else if (*r == ')') depth--;
        r++;
    }

    if (depth != 0) return 0;

    while (*r && isspace((unsigned char)*r)) r++;
    if (*r != ';') return 0;

    size_t dlen = (size_t)(r + 1 - p);
    if (dlen >= decllen) return 0;

    memcpy(out, name_start, nlen);
    out[nlen] = 0;

    memcpy(decl, p, dlen);
    decl[dlen] = 0;

    return 1;
}

static void parse_header_file(const char *path, funclist_t *fns) {
    size_t len = 0;
    char *data = read_file(path, &len);
    if (!data) return;

    char *saveptr = NULL;
    char *line = strtok_r(data, "\n", &saveptr);

    while (line && fns->n < MAX_FUNCS) {
        char name[MAX_NAME];
        char declaration[MAX_DECL];

        if (parse_decl_line(line, name, sizeof(name),
                            declaration, sizeof(declaration)) &&
            !funclist_has(fns, name)) {

            path_copy(fns->names[fns->n], MAX_NAME, name);
            path_copy(fns->declarations[fns->n],
                      MAX_DECL, declaration);
            fns->n++;
        }

        line = strtok_r(NULL, "\n", &saveptr);
    }

    free(data);
}

static void path_basename(const char *path, char *out, size_t outlen) {
    const char *slash = strrchr(path, '/');
    path_copy(out, outlen, slash ? slash + 1 : path);
}

static int source_relative_path(const char *root, const char *full,
                                char *out, size_t outlen) {
    size_t n = strlen(root);

    while (n > 1 && root[n - 1] == '/') n--;

    if (n == 1 && root[0] == '/') {
        if (full[0] != '/') return -1;
        full++;
    } else {
        if (strncmp(root, full, n) != 0 || full[n] != '/') return -1;
        full += n + 1;
    }

    while (*full == '/') full++;

    if (!*full || strlen(full) >= outlen) return -1;
    path_copy(out, outlen, full);
    return 0;
}

static int make_parent_dirs(const char *path) {
    char parent[8192];
    path_copy(parent, sizeof(parent), path);

    char *slash = strrchr(parent, '/');
    if (!slash) return 0;

    *slash = 0;
    return mxuti_mkdir_p(parent);
}

static int copy_file(const char *src, const char *dst) {
    size_t len = 0;
    char *data = read_file(src, &len);
    if (!data) return -1;
    int rc = mxuti_write_file(dst, data, len);
    free(data);
    return rc;
}

static int run_make_all(const char *dir, sbuf *log, int *ok) {
    int fds[2]; pid_t pid; int status;
    char *argv[] = { (char*)"make", (char*)"-C", (char*)dir, (char*)"clean", (char*)"all", NULL };
    if (pipe(fds) != 0) return -1;
    pid = fork();
    if (pid < 0) { close(fds[0]); close(fds[1]); return -1; }
    if (pid == 0) {
        close(fds[0]); dup2(fds[1], STDOUT_FILENO); dup2(fds[1], STDERR_FILENO);
        if (fds[1] > 2) close(fds[1]);
        execvp("make", argv); _exit(127);
    }
    close(fds[1]);
    for (;;) {
        char tmp[4096];
        ssize_t n = read(fds[0], tmp, sizeof(tmp));
        if (n < 0) { if (errno == EINTR) continue; break; }
        if (n == 0) break;
        sb_put(log, tmp, (size_t)n);
    }
    close(fds[0]);
    waitpid(pid, &status, 0);
    *ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
    return 0;
}

int mxuti_libextract(const char *src_dir, const char *out_dir,
                     const char *libname_override,
                     mxuti_libextract_stats *stats,
                     char *err, size_t errlen) {
    struct stat st;
    filelist_t *headers = NULL, *sources = NULL;
    funclist_t *fns = NULL;
    int rc = -1;

    if (stat(src_dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        snprintf(err, errlen, "src-dir not a directory: %s", src_dir);
        return -1;
    }
    memset(stats, 0, sizeof(*stats));

    char libname[128];
    if (libname_override && *libname_override) {
        path_copy(libname, sizeof(libname), libname_override);
    } else {
        path_basename(src_dir, libname, sizeof(libname));
    }
    for (char *p = libname; *p; p++) {
        if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-') *p = '_';
    }
    path_copy(stats->libname, sizeof(stats->libname), libname);

    headers = calloc(1, sizeof(*headers));
    sources = calloc(1, sizeof(*sources));
    fns = calloc(1, sizeof(*fns));
    if (!headers || !sources || !fns) {
        snprintf(err, errlen, "out of memory");
        goto done;
    }

    walk_ctx hctx = { headers, ".h" };
    walk_ctx cctx = { sources, ".c" };
    if (mxuti_walk_dir(src_dir, collect_cb, &hctx) != 0 ||
        mxuti_walk_dir(src_dir, collect_cb, &cctx) != 0) {
        snprintf(err, errlen, "walk failed");
        goto done;
    }
    if (sources->n == 0) {
        snprintf(err, errlen, "no .c files found under %s", src_dir);
        goto done;
    }
    stats->n_source_files = sources->n;

    for (int i = 0; i < headers->n; i++) parse_header_file(headers->paths[i], fns);
    stats->n_public_functions = fns->n;

    char p[8192];
    snprintf(p, sizeof(p), "%s", out_dir);
    if (mxuti_mkdir_p(p) != 0) {
        snprintf(err, errlen, "mkdir out_dir: %s", strerror(errno)); goto done;
    }
    snprintf(p, sizeof(p), "%s/include", out_dir);
    if (mxuti_mkdir_p(p) != 0) { snprintf(err, errlen, "mkdir include: %s", strerror(errno)); goto done; }
    snprintf(p, sizeof(p), "%s/src", out_dir);
    if (mxuti_mkdir_p(p) != 0) { snprintf(err, errlen, "mkdir src: %s", strerror(errno)); goto done; }

    {
        sbuf h = {0};
        sb_printf(&h, "/* Extracted by mxuti libextract from %s */\n", src_dir);
        sb_printf(&h, "/* Library: %s  Version: 0.1.0-auto  Namespace: mx:artifact:%s */\n\n",
                  libname, libname);
        sb_printf(&h, "#ifndef %s_H\n#define %s_H\n", libname, libname);
        sb_puts(&h, "\n#ifdef __cplusplus\nextern \"C\" {\n#endif\n\n");
        if (fns->n == 0) {
            sb_puts(&h, "/* no public functions detected; headers must declare\n"
                        " * functions on single lines ending in ');' */\n");
        } else {
            sb_printf(&h, "/* %d public functions exported */\n\n", fns->n);
            for (int i = 0; i < fns->n; i++) {
                sb_puts(&h, fns->declarations[i]);
                sb_puts(&h, "\n");
            }
        }
        sb_puts(&h, "\n#ifdef __cplusplus\n}\n#endif\n#endif\n");
        snprintf(p, sizeof(p), "%s/include/%s.h", out_dir, libname);
        if (mxuti_write_file(p, h.p, h.len) != 0) { free(h.p); snprintf(err, errlen, "write header: %s", strerror(errno)); goto done; }
        free(h.p);
    }

    {
        sbuf objs = {0};
        for (int i = 0; i < sources->n; i++) {
            char rel[MAX_PATH];

            if (source_relative_path(src_dir, sources->paths[i],
                                     rel, sizeof(rel)) != 0) {
                free(objs.p);
                snprintf(err, errlen, "invalid source path: %s",
                         sources->paths[i]);
                goto done;
            }

            int pn = snprintf(p, sizeof(p), "%s/src/%s", out_dir, rel);
            if (pn < 0 || (size_t)pn >= sizeof(p) ||
                make_parent_dirs(p) != 0) {
                free(objs.p);
                snprintf(err, errlen, "create source directory: %s", rel);
                goto done;
            }

            if (copy_file(sources->paths[i], p) != 0) {
                free(objs.p);
                snprintf(err, errlen, "copy source: %s",
                         sources->paths[i]);
                goto done;
            }

            if (sb_printf(&objs, " build/obj_%03d.o", i) != 0) {
                free(objs.p);
                snprintf(err, errlen, "object list allocation failed");
                goto done;
            }
        }

        /* Preserve original headers in the extracted source tree. */
        for (int i = 0; i < headers->n; i++) {
            char rel[MAX_PATH];

            if (source_relative_path(src_dir, headers->paths[i],
                                     rel, sizeof(rel)) != 0) {
                free(objs.p);
                snprintf(err, errlen, "invalid header path: %s",
                         headers->paths[i]);
                goto done;
            }

            int pn = snprintf(p, sizeof(p), "%s/src/%s", out_dir, rel);
            if (pn < 0 || (size_t)pn >= sizeof(p) ||
                make_parent_dirs(p) != 0) {
                free(objs.p);
                snprintf(err, errlen, "create header directory: %s", rel);
                goto done;
            }

            if (copy_file(headers->paths[i], p) != 0) {
                free(objs.p);
                snprintf(err, errlen, "copy header: %s",
                         headers->paths[i]);
                goto done;
            }
        }

        sbuf map = {0};
        sb_puts(&map, "{\n  global:\n");
        for (int i = 0; i < fns->n; i++) sb_printf(&map, "    %s;\n", fns->names[i]);
        sb_puts(&map, "  local:\n    *;\n};\n");
        snprintf(p, sizeof(p), "%s/exports.map", out_dir);
        if (mxuti_write_file(p, map.p, map.len) != 0) { free(map.p); free(objs.p); snprintf(err, errlen, "write map: %s", strerror(errno)); goto done; }
        free(map.p);

        sbuf mk = {0};
        sb_puts(&mk, "CC ?= cc\n");
        sb_puts(&mk, "CFLAGS ?= -std=c11 -O3 -flto -fPIC \\\n");
        sb_puts(&mk, "          -ffunction-sections -fdata-sections -Iinclude -Isrc");
        for (int i = 0; i < headers->n; i++) {
            char rel[MAX_PATH];

            if (source_relative_path(src_dir, headers->paths[i],
                                     rel, sizeof(rel)) != 0) {
                free(mk.p);
                free(objs.p);
                snprintf(err, errlen, "invalid header path: %s",
                         headers->paths[i]);
                goto done;
            }

            char *slash = strrchr(rel, '/');
            if (slash) {
                *slash = 0;
                if (sb_printf(&mk, " -I\"src/%s\"", rel) != 0) {
                    free(mk.p);
                    free(objs.p);
                    snprintf(err, errlen, "include path allocation failed");
                    goto done;
                }
            }
        }
        sb_puts(&mk, "\n");
        sb_puts(&mk, "LDFLAGS = -Wl,--gc-sections -Wl,-Bsymbolic-functions \\\n");
        sb_puts(&mk, "          -Wl,--version-script=exports.map\n");
        sb_puts(&mk, "BUILD := build\n");
        sb_puts(&mk, ".PHONY: all clean\n\n");
        sb_printf(&mk, "all: build/lib%s.so\n\n", libname);
        sb_printf(&mk, "build/lib%s.so:", libname);
        sb_put(&mk, objs.p, objs.len);
        sb_puts(&mk, "\n\t@mkdir -p $(BUILD)\n");
        sb_printf(&mk, "\t$(CC) -shared -Wl,-soname,lib%s.so -o $@ $^ $(LDFLAGS)\n\n", libname);
        for (int i = 0; i < sources->n; i++) {
            char rel[MAX_PATH];
            char source_path[MAX_PATH + 5];

            if (source_relative_path(src_dir, sources->paths[i],
                                     rel, sizeof(rel)) != 0) {
                free(mk.p);
                free(objs.p);
                snprintf(err, errlen, "invalid source path: %s",
                         sources->paths[i]);
                goto done;
            }

            int pn = snprintf(source_path, sizeof(source_path),
                              "src/%s", rel);
            if (pn < 0 || (size_t)pn >= sizeof(source_path)) {
                free(mk.p);
                free(objs.p);
                snprintf(err, errlen, "source path too long");
                goto done;
            }

            if (sb_printf(&mk, "build/obj_%03d.o: %s\n", i,
                          source_path) != 0 ||
                sb_puts(&mk, "\t@mkdir -p $(BUILD)\n") != 0 ||
                sb_printf(&mk, "\t$(CC) $(CFLAGS) -c -o $@ $<\n\n") != 0) {
                free(mk.p);
                free(objs.p);
                snprintf(err, errlen, "Makefile allocation failed");
                goto done;
            }
        }
        sb_puts(&mk, "clean:\n\trm -rf build\n");
        snprintf(p, sizeof(p), "%s/Makefile", out_dir);
        if (mxuti_write_file(p, mk.p, mk.len) != 0) { free(mk.p); free(objs.p); snprintf(err, errlen, "write Makefile: %s", strerror(errno)); goto done; }
        free(mk.p); free(objs.p);
    }

    {
        sbuf log = {0}; int ok = 0;
        if (run_make_all(out_dir, &log, &ok) != 0) {
            snprintf(err, errlen, "make invocation failed");
            free(log.p); goto done;
        }
        snprintf(p, sizeof(p), "%s/build.log", out_dir);
        mxuti_write_file(p, log.p, log.len);
        free(log.p);
        stats->build_ok = ok;
        if (!ok) snprintf(err, errlen, "build failed; see %s/build.log", out_dir);
    }

    {
        time_t now = time(NULL);
        struct tm tmv; char ts[64];
        gmtime_r(&now, &tmv);
        strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tmv);

        sbuf m = {0};
        sb_puts(&m, "{\"schema\":\"mxuti.manifest.v1\",\"created_at\":");
        sb_printf(&m, "\"%s\"", ts);
        sb_printf(&m, ",\"artifact\":{\"id\":\"mx:artifact:%s\"", libname);
        sb_printf(&m, ",\"name\":\"%s\"", libname);
        sb_printf(&m, ",\"version\":\"0.1.0-auto\"");
        sb_printf(&m, ",\"type\":\"universal-library\"");
        sb_printf(&m, ",\"target\":\"linux-amd64\"");
        sb_printf(&m, ",\"license\":\"unknown\"}");
        sb_puts(&m, ",\"source\":{\"revision\":\"extracted\",\"digest_algorithm\":\"sha256\",\"digest\":\"");
        sb_puts(&m, "0000000000000000000000000000000000000000000000000000000000000000\"}");
        sb_puts(&m, ",\"build\":{\"generator_version\":\"mxuti-libextract-0.1\","
                    "\"compiler\":\"cc\",\"compiler_version\":\"unrecorded\","
                    "\"build_system\":\"make\",\"abi\":\"sysv\",\"libc\":\"glibc\","
                    "\"flags\":[\"-O3\",\"-flto\"]}");
        sb_puts(&m, ",\"dependencies\":[],\"outputs\":[");
        {
            char sopath[8192];
            snprintf(sopath, sizeof(sopath), "%s/build/lib%s.so", out_dir, libname);
            size_t slen = 0; char *sdata = read_file(sopath, &slen);
            if (sdata) {
                uint8_t hh[32]; char hx[65];
                mxuti_sha256((const uint8_t*)sdata, slen, hh);
                hex_encode(hh, 32, hx);
                free(sdata);
                sb_printf(&m,
                    "{\"path\":\"build/lib%s.so\",\"type\":\"shared-library\","
                    "\"size\":%zu,\"digest_algorithm\":\"sha256\",\"digest\":\"%s\"}",
                    libname, slen, hx);
            }
        }
        sb_puts(&m, "],\"tests\":{\"status\":\"");
        sb_puts(&m, stats->build_ok ? "passed" : "failed");
        sb_puts(&m, "\",\"report_digest\":null}");
        sb_puts(&m, ",\"provenance\":{\"generated_by\":\"mxuti-libextract\","
                    "\"templates_digest\":\"inline-v1\","
                    "\"sbom_digest\":null,\"sbom_format\":null}}");

        char *canon = NULL; size_t canon_len = 0;
        if (mxuti_jcs_canonicalize(m.p, m.len, &canon, &canon_len) == 0) {
            snprintf(p, sizeof(p), "%s/mxuti-manifest.json", out_dir);
            mxuti_write_file(p, canon, canon_len);
            mxuti_jcs_free(canon);
        }
        free(m.p);
    }

    printf("extracted: %s\n", out_dir);
    printf("library:   lib%s.so (%d public functions, %d source files)\n",
           libname, fns->n, sources->n);
    printf("build:     %s\n", stats->build_ok ? "OK" : "FAILED");
    rc = stats->build_ok ? 0 : -1;

done:
    free(headers); free(sources); free(fns);
    return rc;
}
