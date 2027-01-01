/* SPDX-License-Identifier: MXFDL-1.0 */
#define _POSIX_C_SOURCE 200809L
#include "mxuti/generator.h"
#include "mxuti/jcs.h"
#include "mxuti/sha256.h"
#include "mxuti/sign.h"
#include "mxuti/util.h"

#include <ctype.h>
#include <errno.h>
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
static int sb_putc(sbuf *s, char c) { return sb_put(s, &c, 1); }

static int sb_printf(sbuf *s, const char *fmt, ...) {
    va_list ap, ap2;
    int need;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0) { va_end(ap2); return -1; }
    if (s->len + (size_t)need + 1 > s->cap) {
        size_t nc = s->cap ? s->cap : 256;
        char *nb;
        while (nc < s->len + (size_t)need + 1) nc *= 2;
        nb = realloc(s->p, nc);
        if (!nb) { va_end(ap2); return -1; }
        s->p = nb; s->cap = nc;
    }
    vsnprintf(s->p + s->len, s->cap - s->len, fmt, ap2);
    va_end(ap2);
    s->len += (size_t)need;
    return 0;
}

static int sb_json_string(sbuf *s, const char *str) {
    const unsigned char *p;
    sb_putc(s, '"');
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
                else sb_putc(s, (char)c);
        }
    }
    return sb_putc(s, '"');
}

/* --- spec parsing --- */

#define MAX_FUNCS   16

#define MAX_PARAMS  16

static int valid_c_identifier(const char *s) {
    static const char *const keywords[] = {
        "auto", "break", "case", "char", "const", "continue",
        "default", "do", "double", "else", "enum", "extern",
        "float", "for", "goto", "if", "inline", "int", "long",
        "register", "restrict", "return", "short", "signed",
        "sizeof", "static", "struct", "switch", "typedef",
        "union", "unsigned", "void", "volatile", "while",
        "_Alignas", "_Alignof", "_Atomic", "_Bool", "_Complex",
        "_Generic", "_Imaginary", "_Noreturn", "_Static_assert",
        "_Thread_local"
    };
    size_t i;

    if (!s || !(isalpha((unsigned char)s[0]) || s[0] == '_'))
        return 0;

    for (i = 1; s[i]; i++) {
        if (!(isalnum((unsigned char)s[i]) || s[i] == '_'))
            return 0;
    }

    for (i = 0; i < sizeof(keywords) / sizeof(keywords[0]); i++) {
        if (strcmp(s, keywords[i]) == 0)
            return 0;
    }

    return 1;
}

typedef struct {
    const char *name;
    const char *type;
} param_t;

typedef struct {
    const char *name;
    const char *returns;
    const char *stub_body;
    int         nparams;
    param_t     params[MAX_PARAMS];
} func_t;

typedef struct {
    const char *name;
    const char *version;
    const char *namespace_id;
    const char *license;
    const char *target;
    const char *prefix;
    int         major, minor, patch;
    int         nfuncs;
    func_t      funcs[MAX_FUNCS];
} spec_t;

static int spec_parse(mxuti_json *root, spec_t *out, char *err, size_t errlen) {
    const mxuti_json *v, *api, *fns;
    size_t i;
    memset(out, 0, sizeof(*out));

    v = mxuti_json_object_get(root, "schema");
    if (!v || mxuti_json_type(v) != MXUTI_JSON_STR ||
        strcmp(mxuti_json_string(v), "mxuti.library-spec.v1") != 0) {
        snprintf(err, errlen, "spec: schema must be mxuti.library-spec.v1");
        return -1;
    }
#define REQ_STR(field, dest) do { \
    v = mxuti_json_object_get(root, field); \
    if (!v || mxuti_json_type(v) != MXUTI_JSON_STR) { \
        snprintf(err, errlen, "spec: missing or invalid '%s'", field); return -1; } \
    dest = mxuti_json_string(v); \
} while (0)
    REQ_STR("name", out->name);
    REQ_STR("version", out->version);
    REQ_STR("namespace_id", out->namespace_id);
    REQ_STR("license", out->license);
    REQ_STR("target", out->target);

    if (sscanf(out->version, "%d.%d.%d",
               &out->major, &out->minor, &out->patch) != 3) {
        out->major = 1; out->minor = 0; out->patch = 0;
    }

    api = mxuti_json_object_get(root, "api");
    if (!api || mxuti_json_type(api) != MXUTI_JSON_OBJ) {
        snprintf(err, errlen, "spec: missing 'api'"); return -1;
    }
    v = mxuti_json_object_get(api, "prefix");
    if (!v || mxuti_json_type(v) != MXUTI_JSON_STR) {
        snprintf(err, errlen, "spec: api.prefix required"); return -1;
    }
    out->prefix = mxuti_json_string(v);

    fns = mxuti_json_object_get(api, "functions");
    if (fns && mxuti_json_type(fns) == MXUTI_JSON_ARR) {
        size_t n = mxuti_json_array_len(fns);
        if (n > MAX_FUNCS) { snprintf(err, errlen, "spec: too many functions (max %d)", MAX_FUNCS); return -1; }
        for (i = 0; i < n; i++) {
            const mxuti_json *f = mxuti_json_array_get(fns, i);
            const mxuti_json *ps, *sv;
            func_t *fn;
            size_t j, np;
            if (!f || mxuti_json_type(f) != MXUTI_JSON_OBJ) {
                snprintf(err, errlen, "spec: function must be object"); return -1;
            }
            fn = &out->funcs[out->nfuncs];
            v = mxuti_json_object_get(f, "name");
            if (!v || mxuti_json_type(v) != MXUTI_JSON_STR) { snprintf(err, errlen, "spec: fn.name"); return -1; }
            fn->name = mxuti_json_string(v);
            v = mxuti_json_object_get(f, "returns");
            if (!v || mxuti_json_type(v) != MXUTI_JSON_STR) { snprintf(err, errlen, "spec: fn.returns"); return -1; }
            fn->returns = mxuti_json_string(v);
            sv = mxuti_json_object_get(f, "stub_body");
            if (sv && mxuti_json_type(sv) == MXUTI_JSON_STR) fn->stub_body = mxuti_json_string(sv);
            ps = mxuti_json_object_get(f, "params");
            if (ps && mxuti_json_type(ps) == MXUTI_JSON_ARR) {
                np = mxuti_json_array_len(ps);
                if (np > MAX_PARAMS) { snprintf(err, errlen, "spec: too many params (max %d)", MAX_PARAMS); return -1; }
                for (j = 0; j < np; j++) {
                    const mxuti_json *p = mxuti_json_array_get(ps, j);
                    if (!p || mxuti_json_type(p) != MXUTI_JSON_OBJ) { snprintf(err, errlen, "spec: param must be object"); return -1; }
                    v = mxuti_json_object_get(p, "name");
                    if (!v || mxuti_json_type(v) != MXUTI_JSON_STR) { snprintf(err, errlen, "spec: param.name"); return -1; }
                    fn->params[j].name = mxuti_json_string(v);
                    v = mxuti_json_object_get(p, "type");
                    if (!v || mxuti_json_type(v) != MXUTI_JSON_STR) { snprintf(err, errlen, "spec: param.type"); return -1; }
                    fn->params[j].type = mxuti_json_string(v);
                    fn->nparams++;
                }
            }
            out->nfuncs++;
        }
    }

    if (!valid_c_identifier(out->name)) {
        snprintf(err, errlen, "spec: name must be a valid C identifier");
        return -1;
    }
    if (!valid_c_identifier(out->prefix)) {
        snprintf(err, errlen, "spec: api.prefix must be a valid C identifier");
        return -1;
    }

    for (i = 0; i < (size_t)out->nfuncs; i++) {
        const func_t *fn = &out->funcs[i];
        size_t j, k;

        if (!valid_c_identifier(fn->name)) {
            snprintf(err, errlen, "spec: invalid function name");
            return -1;
        }

        for (j = 0; j < (size_t)fn->nparams; j++) {
            if (!valid_c_identifier(fn->params[j].name)) {
                snprintf(err, errlen, "spec: invalid parameter name in function '%s'",
                         fn->name);
                return -1;
            }

            for (k = 0; k < j; k++) {
                if (strcmp(fn->params[j].name, fn->params[k].name) == 0) {
                    snprintf(err, errlen, "spec: duplicate parameter '%s' in function '%s'",
                             fn->params[j].name, fn->name);
                    return -1;
                }
            }
        }

        for (j = 0; j < i; j++) {
            if (strcmp(fn->name, out->funcs[j].name) == 0) {
                snprintf(err, errlen, "spec: duplicate function name '%s'", fn->name);
                return -1;
            }
        }
    }

#undef REQ_STR
    return 0;
}

/* --- source generation --- */

static void make_upper(const char *name, char *out, size_t outlen) {
    size_t i = 0;
    for (const char *p = name; *p && i + 1 < outlen; p++)
        out[i++] = isalnum((unsigned char)*p) ? (char)toupper((unsigned char)*p) : '_';
    out[i] = 0;
}

static void make_guard(const char *name, char *out, size_t outlen) {
    size_t i = 0;
    for (const char *p = name; *p && i + 5 < outlen; p++) {
        if (isalnum((unsigned char)*p)) out[i++] = (char)toupper((unsigned char)*p);
        else out[i++] = '_';
    }
    memcpy(out + i, "_H", 3);
}

static void make_sym(const spec_t *sp, const func_t *fn, char *out, size_t outlen) {
    snprintf(out, outlen, "%s_%s", sp->prefix, fn->name);
}

static int gen_header(const spec_t *sp, sbuf *b) {
    char guard[128], sym[256];
    size_t i, j;
    make_guard(sp->name, guard, sizeof(guard));
    sb_printf(b, "/* Generated by mxuti. Do not edit by hand; regenerate from spec. */\n");
    sb_printf(b, "#ifndef %s\n#define %s\n", guard, guard);
    sb_puts(b, "#include <stddef.h>\n");
    sb_puts(b, "#include <stdint.h>\n\n");
    {
        char UPPER[128];
        make_upper(sp->name, UPPER, sizeof(UPPER));
        sb_printf(b, "#define %s_VERSION_MAJOR %d\n", UPPER, sp->major);
        sb_printf(b, "#define %s_VERSION_MINOR %d\n", UPPER, sp->minor);
        sb_printf(b, "#define %s_VERSION_PATCH %d\n", UPPER, sp->patch);
        sb_printf(b, "#define %s_VERSION_STRING \"%s\"\n\n", UPPER, sp->version);
    }
    sb_puts(b, "#ifdef __cplusplus\nextern \"C\" {\n#endif\n\n");
    if (sp->nfuncs == 0) {
        sb_puts(b, "/* No functions declared in spec. */\n");
    }
    for (i = 0; i < (size_t)sp->nfuncs; i++) {
        const func_t *fn = &sp->funcs[i];
        make_sym(sp, fn, sym, sizeof(sym));
        sb_printf(b, "%s %s(", fn->returns, sym);
        for (j = 0; j < (size_t)fn->nparams; j++) {
            if (j) sb_puts(b, ", ");
            sb_printf(b, "%s %s", fn->params[j].type, fn->params[j].name);
        }
        if (fn->nparams == 0) sb_puts(b, "void");
        sb_puts(b, ");\n");
    }
    sb_puts(b, "\n#ifdef __cplusplus\n}\n#endif\n#endif\n");
    return 0;
}

static int gen_source(const spec_t *sp, sbuf *b) {
    char sym[256];
    size_t i, j;
    sb_printf(b, "/* Generated by mxuti. TODO: implement stub bodies. */\n");
    sb_printf(b, "#include \"%s.h\"\n", sp->name);
    sb_puts(b, "#include <stddef.h>\n");
    sb_puts(b, "#include <stdint.h>\n");
    sb_puts(b, "#include <stdlib.h>\n");
    sb_puts(b, "#include <string.h>\n");
    sb_puts(b, "#include <stdio.h>\n\n");
    for (i = 0; i < (size_t)sp->nfuncs; i++) {
        const func_t *fn = &sp->funcs[i];
        make_sym(sp, fn, sym, sizeof(sym));
        sb_printf(b, "%s %s(", fn->returns, sym);
        for (j = 0; j < (size_t)fn->nparams; j++) {
            if (j) sb_puts(b, ", ");
            sb_printf(b, "%s %s", fn->params[j].type, fn->params[j].name);
        }
        if (fn->nparams == 0) sb_puts(b, "void");
        sb_puts(b, ") {\n");
        if (fn->stub_body) {
            sb_puts(b, "    "); sb_puts(b, fn->stub_body); sb_puts(b, "\n");
        } else {
            for (j = 0; j < (size_t)fn->nparams; j++)
                sb_printf(b, "    (void)%s;\n", fn->params[j].name);
            if (strcmp(fn->returns, "void") != 0) {
                sb_printf(b, "    /* TODO: implement */\n");
                sb_printf(b, "    return (%s){0};\n", fn->returns);
            } else {
                sb_puts(b, "    /* TODO: implement */\n");
            }
        }
        sb_puts(b, "}\n\n");
    }
    return 0;
}

static int gen_test(const spec_t *sp, sbuf *b) {
    char sym[256];
    size_t i, j;
    sb_printf(b, "/* Generated by mxuti. Smoke test: verifies linkage and callability. */\n");
    sb_puts(b, "#include <stdio.h>\n");
    sb_printf(b, "#include \"%s.h\"\n\n", sp->name);
    sb_puts(b, "int main(void) {\n");
    if (sp->nfuncs == 0) {
        sb_puts(b, "    puts(\"test: OK (no functions declared)\");\n");
    }
    for (i = 0; i < (size_t)sp->nfuncs; i++) {
        const func_t *fn = &sp->funcs[i];
        int is_void = strcmp(fn->returns, "void") == 0;
        make_sym(sp, fn, sym, sizeof(sym));
        if (is_void) {
            sb_printf(b, "    %s(", sym);
        } else {
            sb_printf(b, "    { %s r = %s(", fn->returns, sym);
        }
        for (j = 0; j < (size_t)fn->nparams; j++) {
            if (j) sb_puts(b, ", ");
            sb_printf(b, "(%s){0}", fn->params[j].type);
        }
        if (is_void) {
            sb_puts(b, ");\n");
        } else {
            sb_puts(b, "); (void)r; }\n");
        }
    }
    sb_printf(b, "    printf(\"test_%s: OK\\n\");\n", sp->name);
    sb_puts(b, "    return 0;\n}\n");
    return 0;
}

static int gen_makefile(const spec_t *sp, sbuf *b) {
    sb_printf(b, "CC ?= cc\n");
    sb_printf(b, "CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Wpedantic -Wno-misleading-indentation -fPIC -Iinclude\n");
    sb_printf(b, "BUILD := build\n");
    sb_printf(b, "VERSION_MAJOR := %d\n", sp->major);
    sb_printf(b, "VERSION       := %s\n\n", sp->version);
    sb_printf(b, ".PHONY: all test clean\n\n");
    sb_printf(b, "all: $(BUILD)/lib%s.a $(BUILD)/lib%s.so.$(VERSION)\n\n", sp->name, sp->name);
    sb_printf(b, "$(BUILD)/%s.o: src/%s.c include/%s.h\n", sp->name, sp->name, sp->name);
    sb_printf(b, "\t@mkdir -p $(BUILD)\n");
    sb_printf(b, "\t$(CC) $(CFLAGS) -c -o $@ src/%s.c\n\n", sp->name);
    sb_printf(b, "$(BUILD)/lib%s.a: $(BUILD)/%s.o\n", sp->name, sp->name);
    sb_printf(b, "\tar rcs $@ $^\n\n");
    sb_printf(b, "$(BUILD)/lib%s.so.$(VERSION): $(BUILD)/%s.o\n", sp->name, sp->name);
    sb_printf(b, "\t$(CC) -shared -Wl,-soname,lib%s.so.$(VERSION_MAJOR) -o $@ $^\n", sp->name);
    sb_printf(b, "\t@ln -sf lib%s.so.$(VERSION) $(BUILD)/lib%s.so.$(VERSION_MAJOR)\n", sp->name, sp->name);
    sb_printf(b, "\t@ln -sf lib%s.so.$(VERSION_MAJOR) $(BUILD)/lib%s.so\n\n", sp->name, sp->name);
    sb_printf(b, "$(BUILD)/test_%s: tests/test_%s.c $(BUILD)/lib%s.a include/%s.h\n", sp->name, sp->name, sp->name, sp->name);
    sb_printf(b, "\t$(CC) $(CFLAGS) -o $@ tests/test_%s.c -L$(BUILD) -l%s\n\n", sp->name, sp->name);
    sb_printf(b, "test: $(BUILD)/test_%s\n\tLD_LIBRARY_PATH=$(BUILD) ./$(BUILD)/test_%s\n\n", sp->name, sp->name);
    sb_printf(b, "clean:\n\trm -rf $(BUILD)\n");
    return 0;
}

static int gen_pkgconfig(const spec_t *sp, sbuf *b) {
    sb_printf(b, "prefix=/usr/local\n");
    sb_puts(b, "exec_prefix=${prefix}\n");
    sb_puts(b, "libdir=${exec_prefix}/lib\n");
    sb_puts(b, "includedir=${prefix}/include\n\n");
    sb_printf(b, "Name: lib%s\n", sp->name);
    sb_printf(b, "Description: MayuuniX %s library\n", sp->name);
    sb_printf(b, "Version: %s\n", sp->version);
    sb_printf(b, "Libs: -L${libdir} -l%s\n", sp->name);
    sb_puts(b, "Cflags: -I${includedir}\n");
    return 0;
}

static int run_make(const char *outdir, sbuf *log, int *make_ok) {
    int fds[2];
    pid_t pid;
    int status;
    char *argv[] = { (char*)"make", (char*)"-C", (char*)outdir, (char*)"clean", (char*)"all", (char*)"test", NULL };
    if (pipe(fds) != 0) return -1;
    pid = fork();
    if (pid < 0) { close(fds[0]); close(fds[1]); return -1; }
    if (pid == 0) {
        close(fds[0]);
        dup2(fds[1], STDOUT_FILENO);
        dup2(fds[1], STDERR_FILENO);
        if (fds[1] > 2) close(fds[1]);
        execvp("make", argv);
        _exit(127);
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
    *make_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
    return 0;
}

/* --- manifest generation --- */

typedef struct {
    sbuf        arr;
    const char *root;
    size_t      root_len;
    int         count;
    int         first_error;
} manifest_walk_t;

static const char *ext_type(const char *rel) {
    size_t n = strlen(rel);
    if (n >= 2 && !strcmp(rel + n - 2, ".h")) return "public-header";
    if (n >= 2 && !strcmp(rel + n - 2, ".c")) return "source";
    if (n >= 2 && !strcmp(rel + n - 2, ".a")) return "static-library";
    if (n >= 2 && !strcmp(rel + n - 2, ".o")) return "object";
    if (n >= 4 && !strcmp(rel + n - 4, ".log")) return "log";
    if (!strcmp(rel, "Makefile")) return "build-file";
    return "file";
}

static int walk_cb(const char *path, void *user) {
    manifest_walk_t *c = user;
    const char *rel = path + c->root_len;
    size_t len;
    char *data;
    uint8_t h[32];
    char hex[65];
    struct stat st;
    sbuf entry = {0};

    while (*rel == '/') rel++;
    if (!strcmp(rel, "mxuti-manifest.json")) return 0;
    if (strlen(rel) >= 4 && !strcmp(rel + strlen(rel) - 4, ".sig")) return 0;

    data = read_file(path, &len);
    if (!data) { c->first_error = 1; return -1; }
    mxuti_sha256((const uint8_t *)data, len, h);
    free(data);
    hex_encode(h, 32, hex);
    if (stat(path, &st) != 0) { c->first_error = 1; return -1; }

    sb_puts(&entry, "{\"path\":");
    sb_json_string(&entry, rel);
    sb_puts(&entry, ",\"type\":");
    sb_json_string(&entry, ext_type(rel));
    sb_printf(&entry, ",\"size\":%lld,\"digest_algorithm\":\"sha256\",\"digest\":",
              (long long)st.st_size);
    sb_json_string(&entry, hex);
    sb_puts(&entry, "}");

    if (!entry.p) { c->first_error = 1; return -1; }

    if (c->count > 0) sb_put(&c->arr, ",", 1);
    sb_put(&c->arr, entry.p, entry.len);
    free(entry.p);
    c->count++;
    return 0;
}

int mxuti_generate_library(const char *spec_path,
                           const char *outdir,
                           const mxuti_gen_opts *opts,
                           char *err, size_t errlen) {
    size_t spec_len = 0;
    char *spec_data;
    mxuti_json *root;
    spec_t sp;
    sbuf h = {0}, s = {0}, t = {0}, mk = {0};
    sbuf log = {0};
    char p[8192];
    int rc = -1, make_ok = 0;
    int did_build = 0;

    spec_data = read_file(spec_path, &spec_len);
    if (!spec_data) { snprintf(err, errlen, "cannot read spec: %s", spec_path); return -1; }
    root = mxuti_json_parse(spec_data, spec_len);
    if (!root) { snprintf(err, errlen, "spec parse: %s", mxuti_jcs_error()); free(spec_data); return -1; }
    if (spec_parse(root, &sp, err, errlen) != 0) { mxuti_json_free(root); free(spec_data); return -1; }

    /* Refuse to clobber an existing generated manifest. */
    snprintf(p, sizeof(p), "%s/mxuti-manifest.json", outdir);
    struct stat st;
    if (stat(p, &st) == 0) {
        snprintf(err, errlen, "%s already contains mxuti-manifest.json; remove it first", outdir);
        free(spec_data); return -1;
    }

    if (mxuti_mkdir_p(outdir) != 0) { snprintf(err, errlen, "mkdir %s: %s", outdir, strerror(errno)); free(spec_data); return -1; }
    snprintf(p, sizeof(p), "%s/include", outdir); if (mxuti_mkdir_p(p) != 0) goto io;
    snprintf(p, sizeof(p), "%s/src",     outdir); if (mxuti_mkdir_p(p) != 0) goto io;
    snprintf(p, sizeof(p), "%s/tests",   outdir); if (mxuti_mkdir_p(p) != 0) goto io;

    gen_header(&sp, &h);
    gen_source(&sp, &s);
    gen_test(&sp, &t);
    gen_makefile(&sp, &mk);
    { sbuf pc = {0}; gen_pkgconfig(&sp, &pc);

    snprintf(p, sizeof(p), "%s/include/%s.h", outdir, sp.name);
    if (mxuti_write_file(p, h.p, h.len) != 0) goto io;
    snprintf(p, sizeof(p), "%s/src/%s.c", outdir, sp.name);
    if (mxuti_write_file(p, s.p, s.len) != 0) goto io;
    snprintf(p, sizeof(p), "%s/tests/test_%s.c", outdir, sp.name);
    if (mxuti_write_file(p, t.p, t.len) != 0) goto io;
    snprintf(p, sizeof(p), "%s/Makefile", outdir);
    if (mxuti_write_file(p, mk.p, mk.len) != 0) goto io;
    snprintf(p, sizeof(p), "%s/%s.pc", outdir, sp.name);
    if (mxuti_write_file(p, pc.p, pc.len) != 0) goto io;
    free(pc.p); }

    if (opts && opts->do_build) {
        if (run_make(outdir, &log, &make_ok) != 0) {
            snprintf(err, errlen, "make invocation failed: %s", strerror(errno));
            goto done;
        }
        did_build = 1;
        snprintf(p, sizeof(p), "%s/build", outdir);
        mxuti_mkdir_p(p);
        snprintf(p, sizeof(p), "%s/build/test.log", outdir);
        if (log.len) mxuti_write_file(p, log.p, log.len);
    }

    /* Build the manifest JSON (canonicalize via JCS after assembly). */
    {
        time_t now = time(NULL);
        struct tm tmv;
        char ts[64];
        gmtime_r(&now, &tmv);
        strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tmv);

        uint8_t hh[32];
        char spec_hex[65];
        mxuti_sha256((const uint8_t *)spec_data, spec_len, hh);
        hex_encode(hh, 32, spec_hex);

        sbuf m = {0};
        sb_puts(&m, "{");
        sb_puts(&m, "\"schema\":\"mxuti.manifest.v1\",");
        sb_puts(&m, "\"created_at\":"); sb_json_string(&m, ts); sb_puts(&m, ",");
        sb_puts(&m, "\"artifact\":{");
        sb_puts(&m, "\"id\":"); sb_json_string(&m, sp.namespace_id); sb_puts(&m, ",");
        sb_puts(&m, "\"name\":"); sb_json_string(&m, sp.name); sb_puts(&m, ",");
        sb_puts(&m, "\"version\":"); sb_json_string(&m, sp.version); sb_puts(&m, ",");
        sb_puts(&m, "\"type\":\"library\",");
        sb_puts(&m, "\"target\":"); sb_json_string(&m, sp.target); sb_puts(&m, ",");
        sb_puts(&m, "\"license\":"); sb_json_string(&m, sp.license);
        sb_puts(&m, "},");
        sb_puts(&m, "\"source\":{\"revision\":\"generated\",\"digest_algorithm\":\"sha256\",\"digest\":\"");
        sb_puts(&m, spec_hex);
        sb_puts(&m, "\"},");
        sb_puts(&m, "\"build\":{\"generator_version\":\"mxuti 1.0.0\",\"compiler\":\"");
        { const char *cc = getenv("CC"); sb_puts(&m, cc && *cc ? cc : "cc"); }
        sb_puts(&m, "\",\"compiler_version\":\"unrecorded\",\"build_system\":\"make\","
                    "\"abi\":\"sysv\",\"libc\":\"glibc\",\"flags\":[]},");
        sb_puts(&m, "\"dependencies\":[],");
        sb_puts(&m, "\"outputs\":[");
        {
            manifest_walk_t w;
            memset(&w, 0, sizeof(w));
            w.root = outdir; w.root_len = strlen(outdir);
            mxuti_walk_dir(outdir, walk_cb, &w);
            if (w.first_error) {
                free(m.p); snprintf(err, errlen, "failed to hash an output file"); goto done;
            }
            sb_put(&m, w.arr.p ? w.arr.p : "", w.arr.len);
            free(w.arr.p);
        }
        sb_puts(&m, "],");
        sb_puts(&m, "\"tests\":{");
        if (did_build)
            sb_puts(&m, make_ok ? "\"status\":\"passed\"" : "\"status\":\"failed\"");
        else
            sb_puts(&m, "\"status\":\"not_run\"");
        sb_puts(&m, ",\"report_digest\":null},");
        sb_puts(&m, "\"provenance\":{\"generated_by\":\"mxuti\","
                    "\"templates_digest\":\"inline-v1\","
                    "\"sbom_digest\":null,\"sbom_format\":null}");
        sb_puts(&m, "}");

        /* Canonicalize so signature is literally over the on-disk bytes. */
        char *canon = NULL;
        size_t canon_len = 0;
        if (mxuti_jcs_canonicalize(m.p, m.len, &canon, &canon_len) != 0) {
            { char rp[8192]; snprintf(rp, sizeof(rp), "%s/mxuti-manifest.raw.json", outdir); mxuti_write_file(rp, m.p, m.len); }
            snprintf(err, errlen, "manifest canonicalization failed: %s", mxuti_jcs_error());
            free(m.p); goto done;
        }
        free(m.p);

        snprintf(p, sizeof(p), "%s/mxuti-manifest.json", outdir);
        if (mxuti_write_file(p, canon, canon_len) != 0) {
            snprintf(err, errlen, "cannot write manifest: %s", strerror(errno));
            mxuti_jcs_free(canon); goto done;
        }

        if (opts && opts->sign_key) {
            uint8_t *sig = NULL;
            size_t sig_len = 0;
            char serr[512];
            if (mxuti_sign_canonical((const uint8_t *)canon, canon_len,
                                     opts->sign_key,
                                     &sig, &sig_len, serr, sizeof(serr)) != 0) {
                snprintf(err, errlen, "sign failed: %s", serr);
                mxuti_jcs_free(canon); free(sig); goto done;
            }
            char sig_path[8200];
            snprintf(sig_path, sizeof(sig_path), "%s.sig", p);
            if (mxuti_write_file(sig_path, sig, sig_len) != 0) {
                snprintf(err, errlen, "cannot write sig: %s", strerror(errno));
                mxuti_jcs_free(canon); free(sig); goto done;
            }
            free(sig);
            if (did_build && !make_ok)
                fprintf(stderr, "mxuti: warning: signing manifest with tests.status=failed\n");
        }
        mxuti_jcs_free(canon);
    }

    rc = 0;
    goto done;

io:
    snprintf(err, errlen, "I/O error writing generated files: %s", strerror(errno));
done:
    free(h.p); free(s.p); free(t.p); free(mk.p); free(log.p); free(spec_data);
    mxuti_json_free(root);
    return rc;
}
