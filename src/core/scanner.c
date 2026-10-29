#define _POSIX_C_SOURCE 200809L
#include "mxuti/scanner.h"
#include "mxuti/jcs.h"
#include "mxuti/sign.h"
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
#include <unistd.h>

typedef struct { char *p; size_t len, cap; } sbuf;
static void path_copy(char *dst, size_t dstlen, const char *src) {
    if (!src) { if (dstlen) dst[0] = 0; return; }
    if (dstlen == 0) return;
    size_t n = strlen(src);
    if (n >= dstlen) n = dstlen - 1;
    memcpy(dst, src, n);
    dst[n] = 0;
}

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
    va_list ap, ap2; int need;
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
static int sb_json(sbuf *s, const char *str) {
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

static const char *skip_field_prefix(const char *s) {
    const char *c = strstr(s, ": ");
    return c ? c + 2 : s;
}

static int ends_with(const char *s, const char *suf) {
    size_t ls = strlen(s), lf = strlen(suf);
    return lf <= ls && !strcmp(s + ls - lf, suf);
}

static void dirname_of(const char *path, char *out, size_t outlen) {
    const char *slash = strrchr(path, '/');
    if (!slash) { snprintf(out, outlen, "."); return; }
    size_t n = (size_t)(slash - path);
    if (n == 0) n = 1;
    if (n >= outlen) n = outlen - 1;
    memcpy(out, path, n); out[n] = 0;
}

static void basename_of(const char *path, char *out, size_t outlen) {
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    snprintf(out, outlen, "%s", base);
}

static int join_path(char *out, size_t outlen, const char *a, const char *b) {
    size_t al = strlen(a), bl = strlen(b);
    if (al + bl + 2 > outlen) return -1;
    memcpy(out, a, al);
    out[al] = '/';
    memcpy(out + al + 1, b, bl);
    out[al + bl + 1] = 0;
    return 0;
}

static int file_exists(const char *p) {
    struct stat st;
    return stat(p, &st) == 0 && S_ISREG(st.st_mode);
}

static int compute_fingerprint(const char *pubkey_path, char *hex, size_t hexlen) {
    char err[256];
    if (mxuti_fingerprint_pubkey(pubkey_path, hex, hexlen, err, sizeof(err)) != 0) {
        snprintf(hex, hexlen, "?");
        return -1;
    }
    return 0;
}

/* Find siblings: <manifest>.sig, identity.json, trust-policy.json, *.pub, robot text */
static void fill_siblings(mxuti_scan_item *it) {
    char dir[MXUTI_SCAN_PATH_MAX];
    char base[MXUTI_SCAN_PATH_MAX];
    char candidate[MXUTI_SCAN_PATH_MAX * 2];
    DIR *d;
    struct dirent *e;

    dirname_of(it->path, dir, sizeof(dir));
    basename_of(it->path, base, sizeof(base));

    /* signature: <path>.sig */
    if (snprintf(candidate, sizeof(candidate), "%s.sig", it->path) > 0 &&
        file_exists(candidate)) {
        it->has_signature = 1;
        it->sig_status = 0; /* unknown until verified */
        path_copy(it->sig_path, sizeof(it->sig_path), candidate);
    }

    d = opendir(dir);
    if (!d) return;

    while ((e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (join_path(candidate, sizeof(candidate), dir, e->d_name) != 0) continue;

        if (!it->has_identity &&
            (!strcmp(e->d_name, "identity.json") ||
             !strcmp(e->d_name, "mxuti-identity.json"))) {
            size_t len = 0;
            char *data = read_file(candidate, &len);
            if (data) {
                mxuti_json *j = mxuti_json_parse(data, len);
                if (j) {
                    const mxuti_json *id = mxuti_json_object_get(j, "identity_id");
                    if (id && mxuti_json_type(id) == MXUTI_JSON_STR)
                        snprintf(it->identity_id, sizeof(it->identity_id),
                                 "%s", mxuti_json_string(id));
                    mxuti_json_free(j);
                }
                free(data);
                it->has_identity = 1;
                path_copy(it->identity_path, sizeof(it->identity_path), candidate);
            }
        }
        if (!it->has_trust_policy &&
            (!strcmp(e->d_name, "trust-policy.json") ||
             !strcmp(e->d_name, "mxuti-trust-policy.json"))) {
            it->has_trust_policy = 1;
            path_copy(it->trust_policy_path, sizeof(it->trust_policy_path), candidate);
        }
        if (!it->has_robot_text &&
            (!strcmp(e->d_name, "robot.txt") ||
             !strcmp(e->d_name, "robots.txt") ||
             ends_with(e->d_name, ".robot"))) {
            it->has_robot_text = 1;
            path_copy(it->robot_text_path, sizeof(it->robot_text_path), candidate);
        }
        if (ends_with(e->d_name, ".pub") && it->n_pubkeys < MXUTI_SCAN_MAX_KEYS) {
            path_copy(it->pubkey_paths[it->n_pubkeys],
                      sizeof(it->pubkey_paths[it->n_pubkeys]), candidate);
            compute_fingerprint(candidate, it->pubkey_fps[it->n_pubkeys],
                                sizeof(it->pubkey_fps[it->n_pubkeys]));
            it->n_pubkeys++;
        }
    }
    closedir(d);
}

static int scan_json_file(const char *path, mxuti_scan_result *out, char *err, size_t errlen) {
    size_t len = 0;
    char *data = read_file(path, &len);
    mxuti_json *j;
    const mxuti_json *schema;
    const char *schema_str;
    mxuti_scan_item *it;

    if (!data) return 0;
    j = mxuti_json_parse(data, len);
    if (!j) { free(data); return 0; }

    schema = mxuti_json_object_get(j, "schema");
    if (!schema || mxuti_json_type(schema) != MXUTI_JSON_STR) {
        mxuti_json_free(j); free(data); return 0;
    }
    schema_str = mxuti_json_string(schema);

    if (out->n_items >= MXUTI_SCAN_MAX_ITEMS) {
        mxuti_json_free(j); free(data); return 0;
    }
    it = &out->items[out->n_items];

    if (!strcmp(schema_str, "mxuti.manifest.v1")) {
        const mxuti_json *art = mxuti_json_object_get(j, "artifact");
        const mxuti_json *v;
        memset(it, 0, sizeof(*it));
        snprintf(it->kind, sizeof(it->kind), "manifest");
        snprintf(it->path, sizeof(it->path), "%s", path);
        it->sig_status = -1;
        if (art) {
            v = mxuti_json_object_get(art, "id");
            if (v && mxuti_json_type(v) == MXUTI_JSON_STR)
                snprintf(it->artifact_id, sizeof(it->artifact_id), "%s", mxuti_json_string(v));
            v = mxuti_json_object_get(art, "name");
            if (v && mxuti_json_type(v) == MXUTI_JSON_STR)
                snprintf(it->name, sizeof(it->name), "%s", mxuti_json_string(v));
            v = mxuti_json_object_get(art, "version");
            if (v && mxuti_json_type(v) == MXUTI_JSON_STR)
                snprintf(it->version, sizeof(it->version), "%s", mxuti_json_string(v));
            v = mxuti_json_object_get(art, "type");
            if (v && mxuti_json_type(v) == MXUTI_JSON_STR)
                snprintf(it->type, sizeof(it->type), "%s", mxuti_json_string(v));
            v = mxuti_json_object_get(art, "license");
            if (v && mxuti_json_type(v) == MXUTI_JSON_STR)
                snprintf(it->license, sizeof(it->license), "%s", mxuti_json_string(v));
        }
        fill_siblings(it);
        mxuti_hash_file(path, it->file_sha256, sizeof(it->file_sha256));
        out->n_items++;
    } else if (!strcmp(schema_str, "mxuti.identity.v1")) {
        const mxuti_json *v;
        memset(it, 0, sizeof(*it));
        snprintf(it->kind, sizeof(it->kind), "identity");
        snprintf(it->path, sizeof(it->path), "%s", path);
        it->sig_status = -1;
        v = mxuti_json_object_get(j, "identity_id");
        if (v && mxuti_json_type(v) == MXUTI_JSON_STR)
            snprintf(it->identity_id, sizeof(it->identity_id), "%s", mxuti_json_string(v));
        out->n_items++;
    } else if (!strcmp(schema_str, "mxuti.trust-policy.v1")) {
        memset(it, 0, sizeof(*it));
        snprintf(it->kind, sizeof(it->kind), "trust-policy");
        snprintf(it->path, sizeof(it->path), "%s", path);
        it->sig_status = -1;
        it->has_trust_policy = 1;
        snprintf(it->trust_policy_path, sizeof(it->trust_policy_path), "%s", path);
        out->n_items++;
    } else if (!strcmp(schema_str, "mxuti.package.v1")) {
        memset(it, 0, sizeof(*it));
        snprintf(it->kind, sizeof(it->kind), "package");
        path_copy(it->path, sizeof(it->path), path);
        path_copy(it->name, sizeof(it->name),
                  strrchr(path, '/') ? strrchr(path, '/') + 1 : path);
        it->sig_status = -1;
        out->n_items++;
    }

    mxuti_json_free(j);
    free(data);
    (void)err; (void)errlen;
    return 0;
}

static int scan_deb_file(const char *path, mxuti_scan_result *out, char *err, size_t errlen) {
    mxuti_scan_item *it;
    pid_t pid;
    int fds[2], status;
    char buf[8192];
    size_t total = 0;
    char *argv[] = {"dpkg-deb", "-f", (char*)path, "Package", "Version", NULL};

    if (out->n_items >= MXUTI_SCAN_MAX_ITEMS) return 0;
    if (pipe(fds) != 0) return -1;
    pid = fork();
    if (pid < 0) { close(fds[0]); close(fds[1]); return -1; }
    if (pid == 0) {
        int null = open("/dev/null", O_WRONLY);
        if (null >= 0) { dup2(null, STDERR_FILENO); if (null > 2) close(null); }
        close(fds[0]); dup2(fds[1], STDOUT_FILENO);
        if (fds[1] > 2) close(fds[1]);
        execvp("dpkg-deb", argv);
        _exit(127);
    }
    close(fds[1]);
    for (;;) {
        ssize_t n = read(fds[0], buf + total, sizeof(buf) - 1 - total);
        if (n < 0) { if (errno == EINTR) continue; break; }
        if (n == 0) break;
        total += (size_t)n;
        if (total >= sizeof(buf) - 1) break;
    }
    close(fds[0]);
    waitpid(pid, &status, 0);

    it = &out->items[out->n_items];
    memset(it, 0, sizeof(*it));
    snprintf(it->kind, sizeof(it->kind), "deb");
    path_copy(it->path, sizeof(it->path), path);
    mxuti_hash_file(path, it->file_sha256, sizeof(it->file_sha256));
    it->sig_status = -1;
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0 && total > 0) {
        buf[total] = 0;
        char *line1 = buf;
        char *nl1 = strchr(line1, '\n');
        if (nl1) *nl1 = 0;
        path_copy(it->name, sizeof(it->name), skip_field_prefix(line1));
        if (nl1 && *(nl1 + 1)) {
            char *line2 = nl1 + 1;
            char *nl2 = strchr(line2, '\n');
            if (nl2) *nl2 = 0;
            path_copy(it->version, sizeof(it->version), skip_field_prefix(line2));
        }
    }
    (void)err; (void)errlen;
    out->n_items++;
    return 0;
}

typedef struct { mxuti_scan_result *r; char *err; size_t errlen; } scan_ctx;
static int scan_file_cb(const char *path, void *u) {
    scan_ctx *c = u;
    if (ends_with(path, ".json"))               scan_json_file(path, c->r, c->err, c->errlen);
    else if (ends_with(path, ".deb"))           scan_deb_file(path, c->r, c->err, c->errlen);
    else if (ends_with(path, ".pub")) {
        if (c->r->n_items >= MXUTI_SCAN_MAX_ITEMS) return 0;
        mxuti_scan_item *it = &c->r->items[c->r->n_items];
        memset(it, 0, sizeof(*it));
        snprintf(it->kind, sizeof(it->kind), "key");
        snprintf(it->path, sizeof(it->path), "%s", path);
        mxuti_hash_file(path, it->file_sha256, sizeof(it->file_sha256));
        it->sig_status = -1;
        snprintf(it->pubkey_paths[0], sizeof(it->pubkey_paths[0]), "%s", path);
        compute_fingerprint(path, it->pubkey_fps[0], sizeof(it->pubkey_fps[0]));
        it->n_pubkeys = 1;
        c->r->n_items++;
    }
    return 0;
}

int mxuti_scan(const char *path, mxuti_scan_result *out, char *err, size_t errlen) {
    struct stat st;
    memset(out, 0, sizeof(*out));
    if (stat(path, &st) != 0) {
        snprintf(err, errlen, "stat: %s", strerror(errno)); return -1;
    }
    if (S_ISDIR(st.st_mode)) {
        scan_ctx c = { out, err, errlen };
        return mxuti_walk_dir(path, scan_file_cb, &c);
    }
    if (S_ISREG(st.st_mode)) {
        scan_ctx c = { out, err, errlen };
        return scan_file_cb(path, &c);
    }
    snprintf(err, errlen, "unsupported file type");
    return -1;
}

int mxuti_scan_to_json(const mxuti_scan_result *r, char **out, size_t *out_len,
                       char *err, size_t errlen) {
    sbuf b = {0};
    sb_puts(&b, "{\"schema\":\"mxuti.scan.v1\",\"items\":[");
    for (int i = 0; i < r->n_items; i++) {
        const mxuti_scan_item *it = &r->items[i];
        if (i) sb_puts(&b, ",");
        sb_puts(&b, "{\"kind\":"); sb_json(&b, it->kind);
        sb_puts(&b, ",\"path\":"); sb_json(&b, it->path);
        sb_puts(&b, ",\"artifact_id\":"); sb_json(&b, it->artifact_id);
        sb_puts(&b, ",\"name\":"); sb_json(&b, it->name);
        sb_puts(&b, ",\"version\":"); sb_json(&b, it->version);
        sb_puts(&b, ",\"type\":"); sb_json(&b, it->type);
        sb_puts(&b, ",\"license\":"); sb_json(&b, it->license);
        sb_puts(&b, ",\"has_signature\":");
        sb_puts(&b, it->has_signature ? "true" : "false");
        sb_printf(&b, ",\"sig_status\":%d", it->sig_status);
        sb_puts(&b, ",\"has_identity\":");
        sb_puts(&b, it->has_identity ? "true" : "false");
        sb_puts(&b, ",\"identity_id\":"); sb_json(&b, it->identity_id);
        sb_puts(&b, ",\"has_trust_policy\":");
        sb_puts(&b, it->has_trust_policy ? "true" : "false");
        sb_puts(&b, ",\"has_robot_text\":");
        sb_puts(&b, it->has_robot_text ? "true" : "false");
        sb_puts(&b, ",\"file_sha256\":"); sb_json(&b, it->file_sha256);
        sb_puts(&b, ",\"pubkeys\":[");
        for (int k = 0; k < it->n_pubkeys; k++) {
            if (k) sb_puts(&b, ",");
            sb_puts(&b, "{\"path\":"); sb_json(&b, it->pubkey_paths[k]);
            sb_puts(&b, ",\"fingerprint\":"); sb_json(&b, it->pubkey_fps[k]);
            sb_puts(&b, "}");
        }
        sb_puts(&b, "]}");
    }
    sb_puts(&b, "]}");
    *out = b.p; *out_len = b.len;
    (void)err; (void)errlen;
    return 0;
}

int mxuti_scan_to_text(const mxuti_scan_result *r, char **out, size_t *out_len,
                       char *err, size_t errlen) {
    sbuf b = {0};
    sb_printf(&b, "%-10s %-28s %-10s %-7s %-4s %-4s %-3s %-3s\n",
              "KIND", "NAME", "VERSION", "SIGNED", "ID", "TRUST", "ROBOT", "KEY");
    sb_printf(&b, "---------- ---------------------------- "
                  "---------- ------- ---- ---- --- ---\n");
    for (int i = 0; i < r->n_items; i++) {
        const mxuti_scan_item *it = &r->items[i];
        char signed_s[8];
        if (it->sig_status == 1) snprintf(signed_s, sizeof(signed_s), "valid");
        else if (it->sig_status == 2) snprintf(signed_s, sizeof(signed_s), "invalid");
        else if (it->has_signature) snprintf(signed_s, sizeof(signed_s), "present");
        else snprintf(signed_s, sizeof(signed_s), "-");
        sb_printf(&b, "%-10s %-28s %-10s %-7s %-4s %-4s %-3s %-3d\n",
                  it->kind[0] ? it->kind : "-",
                  it->name[0] ? it->name : it->path,
                  it->version[0] ? it->version : "-",
                  signed_s,
                  it->has_identity ? "yes" : "-",
                  it->has_trust_policy ? "yes" : "-",
                  it->has_robot_text ? "yes" : "-",
                  it->n_pubkeys);
    }
    if (r->n_items == 0) sb_puts(&b, "(no MayuuniX artifacts found)\n");
    *out = b.p; *out_len = b.len;
    (void)err; (void)errlen;
    return 0;
}
