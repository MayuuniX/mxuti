/* SPDX-License-Identifier: MXFDL-1.0 */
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

/* ============================================================
 * Catalogue: discover + tinydata + handshake
 * ============================================================ */

#include <time.h>
#include <sys/wait.h>

static int name_safe(const char *n) {
    if (!n || !*n) return 0;
    for (int i = 0; n[i]; i++) {
        if (!( (n[i] >= 'a' && n[i] <= 'z') ||
               (n[i] >= 'A' && n[i] <= 'Z') ||
               (n[i] >= '0' && n[i] <= '9') ||
               n[i] == '-' || n[i] == '_' || n[i] == '.' || n[i] == '+' ))
            return 0;
    }
    return 1;
}

static void iso_now(char *out, size_t outlen) {
    time_t t = time(NULL);
    struct tm tmv;
    gmtime_r(&t, &tmv);
    strftime(out, outlen, "%Y-%m-%dT%H:%M:%SZ", &tmv);
}

static mxuti_catalogue_entry *cat_find(mxuti_catalogue_result *r, const char *name) {
    for (int i = 0; i < r->n_entries; i++)
        if (!strcmp(r->entries[i].name, name)) return &r->entries[i];
    return NULL;
}

static void cat_add_source(mxuti_catalogue_entry *e, const char *src) {
    for (int i = 0; i < e->n_sources; i++)
        if (!strcmp(e->sources[i], src)) return;
    if (e->n_sources >= MXUTI_CATALOGUE_MAX_SOURCES) return;
    path_copy(e->sources[e->n_sources], sizeof(e->sources[e->n_sources]), src);
    e->n_sources++;
}

static mxuti_catalogue_entry *cat_get(mxuti_catalogue_result *r, const char *name) {
    mxuti_catalogue_entry *e = cat_find(r, name);
    if (e) return e;
    if (r->n_entries >= MXUTI_CATALOGUE_MAX_ITEMS) return NULL;
    e = &r->entries[r->n_entries++];
    memset(e, 0, sizeof(*e));
    path_copy(e->name, sizeof(e->name), name);
    snprintf(e->installed, sizeof(e->installed), "none");
    snprintf(e->availability, sizeof(e->availability), "available");
    snprintf(e->abi, sizeof(e->abi), "unknown");
    iso_now(e->discovered_at, sizeof(e->discovered_at));
    return e;
}

static void cat_add_format(mxuti_catalogue_entry *e, const char *fmt) {
    if (!e || !fmt || !fmt[0]) return;
    if (strstr(e->formats, fmt)) return;

    if (e->formats[0])
        strncat(e->formats, ",",
                sizeof(e->formats) - strlen(e->formats) - 1);

    strncat(e->formats, fmt,
            sizeof(e->formats) - strlen(e->formats) - 1);

    const char *category = NULL;

    if (!strcmp(fmt, "source"))
        category = "User Project";
    else if (!strcmp(fmt, "desktop"))
        category = "Desktop Application";
    else if (!strcmp(fmt, "binary"))
        category = "CLI Utility";
    else if (!strcmp(fmt, "appimage"))
        category = "Portable Application";
    else if (!strcmp(fmt, "cosmocc"))
        category = "Cosmo Application";
    else if (!strcmp(fmt, "deb") || !strcmp(fmt, "deb-package"))
        category = "Debian Package";

    if (category &&
        (!e->category[0] ||
         !strcmp(e->category, "Unclassified") ||
         !strcmp(e->category, "User Project")))
        path_copy(e->category, sizeof(e->category), category);
}

static int has_file(const char *dir, const char *fname, char *out, size_t outlen) {
    char p[4096];
    size_t dl = strlen(dir), fl = strlen(fname);
    if (dl + fl + 2 > sizeof(p)) return 0;
    memcpy(p, dir, dl);
    p[dl] = '/';
    memcpy(p + dl + 1, fname, fl);
    p[dl + fl + 1] = 0;
    struct stat st;
    if (stat(p, &st) == 0 && S_ISREG(st.st_mode)) {
        if (out && outlen) path_copy(out, outlen, p);
        return 1;
    }
    return 0;
}

/* If dir has PURPOSE, ECOSYSTEM.md, LICENSE, or bin/ subdir: treat as app */
static int looks_like_app_dir(const char *dir, const char *name) {
    (void)name;
    char tmp[4096];
    if (has_file(dir, "PURPOSE", tmp, sizeof(tmp))) return 1;
    if (has_file(dir, "ECOSYSTEM.md", tmp, sizeof(tmp))) return 1;
    if (has_file(dir, "README.md", tmp, sizeof(tmp))) {
        if (has_file(dir, "LICENSE", tmp, sizeof(tmp)) ||
            has_file(dir, "COPYING", tmp, sizeof(tmp))) return 1;
    }
    size_t dl = strlen(dir);
    if (dl + 5 <= sizeof(tmp)) {
        memcpy(tmp, dir, dl);
        memcpy(tmp + dl, "/bin", 4);
        tmp[dl + 4] = 0;
        struct stat st;
        if (stat(tmp, &st) == 0 && S_ISDIR(st.st_mode)) return 1;
    }
    if (dl + 5 <= sizeof(tmp)) {
        memcpy(tmp, dir, dl);
        memcpy(tmp + dl, "/src", 4);
        tmp[dl + 4] = 0;
        struct stat st;
        if (stat(tmp, &st) == 0 && S_ISDIR(st.st_mode)) return 1;
    }
    return 0;
}

static void scan_apps_shallow(mxuti_catalogue_result *r, const char *base) {
    DIR *d = opendir(base);
    if (!d) return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        if (!name_safe(ent->d_name)) continue;
        char path[4096];
        snprintf(path, sizeof(path), "%s/%s", base, ent->d_name);
        struct stat st;
        if (stat(path, &st) != 0) continue;

        if (S_ISDIR(st.st_mode) && looks_like_app_dir(path, ent->d_name)) {
            mxuti_catalogue_entry *e = cat_get(r, ent->d_name);
            if (!e) continue;
            cat_add_format(e, "source");
            cat_add_source(e, path);
            e->has_source = 1;
            if (!e->origin[0])
                path_copy(e->origin, sizeof(e->origin), "local filesystem");
        } else if (S_ISREG(st.st_mode)) {
            size_t n = strlen(ent->d_name);
            char name[128] = {0};
            if (n > 4 && !strcmp(ent->d_name + n - 4, ".deb")) {
                size_t i = 0;
                while (i < n && ent->d_name[i] != '_' && ent->d_name[i] != '.' && i < 127) { name[i] = ent->d_name[i]; i++; }
                name[i] = 0;
                if (name_safe(name)) {
                    mxuti_catalogue_entry *e = cat_get(r, name);
                    if (e) {
                        cat_add_format(e, "deb");
                        cat_add_source(e, path);
                        if (!e->origin[0])
                            path_copy(e->origin, sizeof(e->origin), "local filesystem");
                    }
                }
            } else if (n > 9 && !strcmp(ent->d_name + n - 9, ".AppImage")) {
                size_t i = 0;
                while (i + 9 < n && i < 127) { name[i] = ent->d_name[i]; i++; }
                name[i] = 0;
                if (name_safe(name)) {
                    mxuti_catalogue_entry *e = cat_get(r, name);
                    if (e) {
                        cat_add_format(e, "appimage");
                        cat_add_source(e, path);
                        if (!e->origin[0])
                            path_copy(e->origin, sizeof(e->origin), "local filesystem");
                    }
                }
            } else if ((n > 4 && !strcmp(ent->d_name + n - 4, ".com")) ||
                       (n > 4 && !strcmp(ent->d_name + n - 4, ".ape"))) {
                size_t i = 0;
                while (i + 4 < n && i < 127) { name[i] = ent->d_name[i]; i++; }
                name[i] = 0;
                if (name_safe(name)) {
                    mxuti_catalogue_entry *e = cat_get(r, name);
                    if (e) {
                        cat_add_format(e, "cosmocc");
                        cat_add_source(e, path);
                        if (!e->origin[0])
                            path_copy(e->origin, sizeof(e->origin), "local filesystem");
                    }
                }
            }
        }
    }
    closedir(d);
}

static void scan_bin_dir(mxuti_catalogue_result *r, const char *base, int create) {
    DIR *d = opendir(base);
    if (!d) return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        if (!name_safe(ent->d_name)) continue;
        char path[4096];
        snprintf(path, sizeof(path), "%s/%s", base, ent->d_name);
        struct stat st;
        if (stat(path, &st) != 0) continue;
        if (!S_ISREG(st.st_mode)) continue;
        if (!(st.st_mode & S_IXUSR)) continue;
        mxuti_catalogue_entry *e = create ? cat_get(r, ent->d_name) : cat_find(r, ent->d_name);
        if (!e) continue;
        cat_add_format(e, "binary");
        cat_add_source(e, path);
        path_copy(e->install_location, sizeof(e->install_location), path);
        if (!e->origin[0])
            path_copy(e->origin, sizeof(e->origin), "local filesystem");
        path_copy(e->availability, sizeof(e->availability), "installed");
    }
    closedir(d);
}

static void scan_desktop_dir(mxuti_catalogue_result *r, const char *base, int create) {
    DIR *d = opendir(base);
    if (!d) return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        size_t n = strlen(ent->d_name);
        if (n <= 8 || strcmp(ent->d_name + n - 8, ".desktop")) continue;
        char name[128];
        size_t i = 0;
        while (i < n - 8 && i < 127) { name[i] = ent->d_name[i]; i++; }
        name[i] = 0;
        if (!name_safe(name)) continue;
        char path[4096];
        snprintf(path, sizeof(path), "%s/%s", base, ent->d_name);
        mxuti_catalogue_entry *e = create ? cat_get(r, name) : cat_find(r, name);
        if (!e) continue;
        cat_add_format(e, "desktop");
        cat_add_source(e, path);
        path_copy(e->install_location, sizeof(e->install_location), path);
        if (!e->origin[0])
            path_copy(e->origin, sizeof(e->origin), "desktop entry");
        path_copy(e->availability, sizeof(e->availability), "installed");

        if (!strcmp(e->installed, "none")) {
            if (!strcmp(base, "/usr/share/applications") ||
                !strcmp(base, "/usr/local/share/applications"))
                path_copy(e->installed, sizeof(e->installed), "system-app");
            else
                path_copy(e->installed, sizeof(e->installed), "user-app");
        }

        /* read Comment= */
        size_t llen = 0;
        char *data = read_file(path, &llen);
        if (data) {
            char *line = data;
            while (line && *line) {
                if (!strncmp(line, "Comment=", 8)) {
                    char *nl = strchr(line, '\n');
                    if (nl) *nl = 0;
                    if (nl) *nl = 0;
                    path_copy(e->description, sizeof(e->description), line + 8);
                    if (!e->purpose[0])
                        path_copy(e->purpose, sizeof(e->purpose), line + 8);
                    break;
                }
                line = strchr(line, '\n');
                if (line) line++;
            }
            free(data);
        }
    }
    closedir(d);
}

static void scan_doc_dir(mxuti_catalogue_result *r, const char *base) {
    DIR *d = opendir(base);
    if (!d) return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        if (!name_safe(ent->d_name)) continue;
        char path[4096];
        snprintf(path, sizeof(path), "%s/%s", base, ent->d_name);
        struct stat st;
        if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode)) continue;
        char tmp[4096];
        int is_app = 0;
        if (has_file(path, "PURPOSE", tmp, sizeof(tmp))) is_app = 1;
        else if (has_file(path, "mxuti-manifest.json", tmp, sizeof(tmp))) is_app = 1;
        if (!is_app) continue;
        mxuti_catalogue_entry *e = cat_get(r, ent->d_name);
        if (!e) continue;
        path_copy(e->doc_dir, sizeof(e->doc_dir), path);
        cat_add_source(e, path);
        char lic[4096];
        if (has_file(path, "LICENSE", lic, sizeof(lic)) ||
            has_file(path, "COPYING", lic, sizeof(lic))) {
            size_t llen = 0;
            char *data = read_file(lic, &llen);
            if (data) {
                /* extract first line as license marker */
                size_t j = 0;
                while (j < llen && j < sizeof(e->license) - 1 &&
                       data[j] != '\n' && data[j] != '\r') {
                    e->license[j] = data[j]; j++;
                }
                e->license[j] = 0;
                free(data);
            }
        }
        /* source is present if PURPOSE + .c files */
        if (has_file(path, "tinydata.c", tmp, sizeof(tmp))) e->has_source = 1;
        snprintf(tmp, sizeof(tmp), "%s/PURPOSE", path);
        struct stat s2;
        if (stat(tmp, &s2) == 0) e->has_source = 1;
    }
    closedir(d);
}


/* Discover installed Debian packages through dpkg's package database. */
static void classify_dpkg_entry(
    mxuti_catalogue_entry *e,
    const char *section,
    const char *priority,
    const char *essential,
    const char *synopsis
) {
    if (!e) return;

    const char *sec = section ? strrchr(section, '/') : NULL;
    sec = sec ? sec + 1 : (section ? section : "");

    if (!strcmp(sec, "libdevel")) {
        path_copy(e->category, sizeof(e->category), "Development Library");
    } else if (!strcmp(sec, "libs") ||
               !strcmp(sec, "interpreters")) {
        path_copy(e->category, sizeof(e->category), "Shared Library");
    } else if (!strcmp(sec, "doc")) {
        path_copy(e->category, sizeof(e->category), "Documentation");
    } else if (!strcmp(sec, "devel")) {
        path_copy(e->category, sizeof(e->category), "Development Tool");
    } else if (!strcmp(sec, "utils")) {
        path_copy(e->category, sizeof(e->category), "CLI Utility");
    } else if ((essential && !strcmp(essential, "yes")) ||
               (priority && (!strcmp(priority, "required") ||
                             !strcmp(priority, "important"))) ||
               !strcmp(sec, "admin") ||
               !strcmp(sec, "base") ||
               !strcmp(sec, "kernel")) {
        path_copy(e->category, sizeof(e->category), "System Component");
    } else if (!strcmp(sec, "x11") ||
               !strcmp(sec, "gnome") ||
               !strcmp(sec, "kde") ||
               !strcmp(sec, "games") ||
               !strcmp(sec, "graphics") ||
               !strcmp(sec, "sound") ||
               !strcmp(sec, "video") ||
               !strcmp(sec, "web") ||
               !strcmp(sec, "net")) {
        path_copy(e->category, sizeof(e->category), "Application");
    } else if (synopsis && strstr(synopsis, "library")) {
        path_copy(e->category, sizeof(e->category), "Shared Library");
    } else {
        path_copy(e->category, sizeof(e->category), "Debian Package");
    }
}

static void scan_dpkg_packages(mxuti_catalogue_result *r) {
    FILE *fp = popen(
        "dpkg-query -W -f='${binary:Package}\\t${Version}\\t${db:Status-Status}\\t${Section}\\t${Priority}\\t${Essential}\\t${binary:Synopsis}\\t${Architecture}\\t${Depends}\\t${Origin}\\n' 2>/dev/null",
        "r"
    );
    if (!fp) return;

    char line[4096];

    while (fgets(line, sizeof(line), fp)) {
        char *fields[10];
        char *cursor = line;
        int valid = 1;

        for (int i = 0; i < 9; i++) {
            fields[i] = cursor;
            char *tab = strchr(cursor, '\t');
            if (!tab) {
                valid = 0;
                break;
            }
            *tab = 0;
            cursor = tab + 1;
        }

        if (!valid) continue;

        fields[9] = cursor;
        fields[9][strcspn(fields[9], "\r\n")] = 0;

        char *name = fields[0];
        char *version = fields[1];
        char *status = fields[2];
        char *section = fields[3];
        char *priority = fields[4];
        char *essential = fields[5];
        char *synopsis = fields[6];
        char *architecture = fields[7];
        char *dependencies = fields[8];
        char *origin = fields[9];

        if (strcmp(status, "installed") != 0) continue;

        char *arch = strchr(name, ':');
        if (arch) *arch = 0;

        if (!name_safe(name)) continue;

        mxuti_catalogue_entry *e = cat_get(r, name);
        if (!e) break;

        int has_available_artifact =
            strstr(e->formats, "source") != NULL ||
            strstr(e->formats, "deb") != NULL ||
            strstr(e->formats, "appimage") != NULL ||
            strstr(e->formats, "cosmocc") != NULL;

        cat_add_format(e, "deb-package");

        if (!e->version[0] && version[0])
            path_copy(e->version, sizeof(e->version), version);

        if (!strcmp(e->installed, "none"))
            path_copy(e->installed, sizeof(e->installed), "system-package");

        path_copy(e->availability, sizeof(e->availability),
                  has_available_artifact ? "both" : "installed");
        if (synopsis[0]) {
            path_copy(e->description, sizeof(e->description), synopsis);
            path_copy(e->purpose, sizeof(e->purpose), synopsis);
        }
        if (architecture[0])
            path_copy(e->architecture, sizeof(e->architecture), architecture);
        if (dependencies[0])
            path_copy(e->dependencies, sizeof(e->dependencies), dependencies);
        if (origin[0])
            path_copy(e->origin, sizeof(e->origin), origin);
        else if (!e->origin[0])
            path_copy(e->origin, sizeof(e->origin), "dpkg package database");

        classify_dpkg_entry(e, section, priority, essential, synopsis);
    }

    pclose(fp);
}

static void detect_installed(mxuti_catalogue_result *r) {
    /* Check ~/.local/bin, /usr/bin, /usr/local/bin for each name */
    const char *home = getenv("HOME");
    char buf[4096];
    for (int i = 0; i < r->n_entries; i++) {
        mxuti_catalogue_entry *e = &r->entries[i];
        if (strcmp(e->installed, "none") != 0) continue;
        if (home) {
            snprintf(buf, sizeof(buf), "%s/.local/bin/%s", home, e->name);
            if (access(buf, X_OK) == 0) {
                path_copy(e->installed, sizeof(e->installed), "binary");
                continue;
            }
        }
        snprintf(buf, sizeof(buf), "/usr/bin/%s", e->name);
        if (access(buf, X_OK) == 0) {
            path_copy(e->installed, sizeof(e->installed), "usrbin");
            continue;
        }
        snprintf(buf, sizeof(buf), "/usr/local/bin/%s", e->name);
        if (access(buf, X_OK) == 0) {
            path_copy(e->installed, sizeof(e->installed), "localbin");
            continue;
        }
    }
}

int mxuti_catalogue_discover(const char **extra_paths, int n_extra,
                              mxuti_catalogue_result *out,
                              char *err, size_t errlen) {
    memset(out, 0, sizeof(*out));
    const char *home = getenv("HOME");
    if (!home) { snprintf(err, errlen, "HOME not set"); return -1; }

    char p[4096];

    /* Home-relative app sources */
    const char *home_subdirs[] = {
        "mayuunix", "forkrepo", "forkstore",
        "forge", "forge-dist", "forge-pages",
        "PROJECTS", "Downloads", "Desktop", NULL
    };
    for (int i = 0; home_subdirs[i]; i++) {
        snprintf(p, sizeof(p), "%s/%s", home, home_subdirs[i]);
        scan_apps_shallow(out, p);
    }
    /* Downloads sub-folders */
    const char *dl_sub[] = { "MayuuniX-debs", "mayuunix debs", "MayuuniX-latest", NULL };
    for (int i = 0; dl_sub[i]; i++) {
        snprintf(p, sizeof(p), "%s/Downloads/%s", home, dl_sub[i]);
        scan_apps_shallow(out, p);
    }

    /* Binaries: ~/.local/bin creates; system paths enrich only */
    snprintf(p, sizeof(p), "%s/.local/bin", home); scan_bin_dir(out, p, 0);
    scan_bin_dir(out, "/usr/local/bin", 0);
    scan_bin_dir(out, "/usr/bin", 0);

    /* Desktop entries: user creates; system enriches only */
    snprintf(p, sizeof(p), "%s/.local/share/applications", home); scan_desktop_dir(out, p, 1);
    scan_desktop_dir(out, "/usr/share/applications", 1);

    /* Installed docs */
    scan_doc_dir(out, "/usr/share/doc");

    /* Installed Debian packages, including libraries and CLI tools */
    scan_dpkg_packages(out);

    /* Extra paths from caller */
    for (int i = 0; i < n_extra; i++) scan_apps_shallow(out, extra_paths[i]);

    detect_installed(out);

    /* Drop entries with no sources (nothing found) */
    int w = 0;
    for (int i = 0; i < out->n_entries; i++) {
        if (out->entries[i].n_sources > 0 ||
            strcmp(out->entries[i].installed, "none") != 0) {
            if (w != i) out->entries[w] = out->entries[i];
            w++;
        }
    }
    out->n_entries = w;
    (void)err; (void)errlen;
    return 0;
}

static int run_cli(const char *const argv[], char *err, size_t errlen) {
    pid_t pid = fork();
    int status;
    if (pid < 0) { snprintf(err, errlen, "fork: %s", strerror(errno)); return -1; }
    if (pid == 0) {
        int null = open("/dev/null", O_WRONLY);
        if (null >= 0) { dup2(null, STDOUT_FILENO); if (null > 2) close(null); }
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0) {
        snprintf(err, errlen, "waitpid: %s", strerror(errno)); return -1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        snprintf(err, errlen, "%s exit %d", argv[0],
                 WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        return -1;
    }
    return 0;
}

static int cli_exists(const char *name, const char *const extra_dirs[], int n_extra) {
    if (strchr(name, '/')) {
        return access(name, X_OK) == 0;
    }
    /* try plain name (PATH) then extra dirs */
    char buf[4096];
    for (int i = 0; i < n_extra; i++) {
        snprintf(buf, sizeof(buf), "%s/%s", extra_dirs[i], name);
        if (access(buf, X_OK) == 0) return 1;
    }
    /* try PATH via command -v style */
    const char *path = getenv("PATH");
    if (path) {
        char *copy = strdup(path);
        if (copy) {
            char *tok = strtok(copy, ":");
            while (tok) {
                snprintf(buf, sizeof(buf), "%s/%s", tok, name);
                if (access(buf, X_OK) == 0) { free(copy); return 1; }
                tok = strtok(NULL, ":");
            }
            free(copy);
        }
    }
    return 0;
}

static int find_tinydata_cli(char *out, size_t outlen) {
    const char *extra[] = {"/usr/local/bin", "/home/mayuu/forge/pool/bin", "/home/mayuu/forge-dist/pool/bin"};
    const char *name = "tinydata-cli";
    char buf[4096];
    if (cli_exists(name, extra, 3)) {
        for (int i = 0; i < 3; i++) {
            snprintf(buf, sizeof(buf), "%s/%s", extra[i], name);
            if (access(buf, X_OK) == 0) { path_copy(out, outlen, buf); return 0; }
        }
        path_copy(out, outlen, name);
        return 0;
    }
    /* also look at ~/mayuunix/bin/tinydata */
    const char *home = getenv("HOME");
    if (home) {
        snprintf(buf, sizeof(buf), "%s/mayuunix/bin/tinydata", home);
        if (access(buf, X_OK) == 0) { path_copy(out, outlen, buf); return 0; }
    }
    return -1;
}

int mxuti_catalogue_write_tinydata(const mxuti_catalogue_result *r,
                                    int *n_new, char *err, size_t errlen) {
    *n_new = 0;
    char td_cli[4096];
    if (find_tinydata_cli(td_cli, sizeof(td_cli)) != 0) {
        snprintf(err, errlen, "tinydata-cli not found");
        return -1;
    }

    for (int i = 0; i < r->n_entries; i++) {
        const mxuti_catalogue_entry *e = &r->entries[i];

        sbuf payload = {0};

        sb_puts(&payload, "{\"name\":");
        sb_json(&payload, e->name);
        sb_puts(&payload, ",\"installed\":");
        sb_json(&payload, e->installed);
        sb_puts(&payload, ",\"availability\":");
        sb_json(&payload, e->availability);
        sb_puts(&payload, ",\"category\":");
        sb_json(&payload, e->category);
        sb_puts(&payload, ",\"formats\":");
        sb_json(&payload, e->formats);
        sb_puts(&payload, ",\"description\":");
        sb_json(&payload, e->description);
        sb_puts(&payload, ",\"purpose\":");
        sb_json(&payload, e->purpose);
        sb_puts(&payload, ",\"origin\":");
        sb_json(&payload, e->origin);
        sb_puts(&payload, ",\"install_location\":");
        sb_json(&payload, e->install_location);
        sb_puts(&payload, ",\"architecture\":");
        sb_json(&payload, e->architecture);
        sb_puts(&payload, ",\"abi\":");
        sb_json(&payload, e->abi);
        sb_puts(&payload, ",\"dependencies\":");
        sb_json(&payload, e->dependencies);
        sb_puts(&payload, ",\"has_source\":");
        sb_puts(&payload, e->has_source ? "true" : "false");
        sb_puts(&payload, ",\"license\":");
        sb_json(&payload, e->license[0] ? e->license : "unknown");
        sb_puts(&payload, ",\"discovered_at\":");
        sb_json(&payload, e->discovered_at);
        sb_puts(&payload, ",\"sources\":[");
        for (int j = 0; j < e->n_sources; j++) {
            if (j) sb_puts(&payload, ",");
            sb_json(&payload, e->sources[j]);
        }
        sb_puts(&payload, "]}");

        if (!payload.p) continue;

        const char *argv[] = {
            td_cli, "@mxuti", "put", e->name, payload.p, NULL
        };
        char lerr[256];
        int rc = run_cli(argv, lerr, sizeof(lerr));
        free(payload.p);

        if (rc != 0) continue;
        (*n_new)++;
    }
    (void)err; (void)errlen;
    return 0;
}

int mxuti_catalogue_handshake(char *err, size_t errlen) {
    const char *extra[] = {"/usr/local/bin", "/usr/bin", NULL};
    char hs[4096];
    if (cli_exists("handshake", extra, 2)) {
        path_copy(hs, sizeof(hs), "/usr/local/bin/handshake");
        if (access(hs, X_OK) != 0) path_copy(hs, sizeof(hs), "handshake");
    } else {
        snprintf(err, errlen, "handshake not installed");
        return -1;
    }
    const char *argv[] = { hs, "once", NULL };
    return run_cli(argv, err, errlen);
}

int mxuti_catalogue_to_text(const mxuti_catalogue_result *r,
                             char **out, size_t *out_len,
                             char *err, size_t errlen) {
    sbuf b = {0};
    sb_printf(&b, "%-22s %-24s %-10s %-12s %-10s %-10s %-7s %s\n",
              "NAME", "CATEGORY", "STATUS", "ARCH", "ABI",
              "LICENSE", "SOURCE", "DESCRIPTION");
    sb_printf(&b, "---------------------- ------------------------ ---------- "
                  "------------ ---------- ---------- ------- ------------------------------\n");
    for (int i = 0; i < r->n_entries; i++) {
        const mxuti_catalogue_entry *e = &r->entries[i];
        sb_printf(&b, "%-22s %-24s %-10s %-12s %-10s %-10s %-7s %s\n",
                  e->name,
                  e->category,
                  e->availability[0] ? e->availability : e->installed,
                  e->architecture[0] ? e->architecture : "-",
                  e->abi[0] ? e->abi : "unknown",
                  e->license[0] ? e->license : "-",
                  e->has_source ? "yes" : "-",
                  e->description[0] ? e->description : "-");
    }
    if (r->n_entries == 0) sb_puts(&b, "(no MayuuniX apps discovered)\n");
    *out = b.p; *out_len = b.len;
    (void)err; (void)errlen;
    return 0;
}

int mxuti_catalogue_to_json(const mxuti_catalogue_result *r,
                             char **out, size_t *out_len,
                             char *err, size_t errlen) {
    sbuf b = {0};
    sb_puts(&b, "{\"schema\":\"mxuti.catalogue.v1\",\"entries\":[");
    for (int i = 0; i < r->n_entries; i++) {
        const mxuti_catalogue_entry *e = &r->entries[i];
        if (i) sb_puts(&b, ",");
        sb_puts(&b, "{\"name\":"); sb_json(&b, e->name);
        sb_puts(&b, ",\"installed\":"); sb_json(&b, e->installed);
        sb_puts(&b, ",\"category\":"); sb_json(&b, e->category);
        sb_puts(&b, ",\"formats\":"); sb_json(&b, e->formats);
        sb_puts(&b, ",\"availability\":"); sb_json(&b, e->availability);
        sb_puts(&b, ",\"description\":"); sb_json(&b, e->description);
        sb_puts(&b, ",\"purpose\":"); sb_json(&b, e->purpose);
        sb_puts(&b, ",\"origin\":"); sb_json(&b, e->origin);
        sb_puts(&b, ",\"install_location\":"); sb_json(&b, e->install_location);
        sb_puts(&b, ",\"architecture\":"); sb_json(&b, e->architecture);
        sb_puts(&b, ",\"abi\":"); sb_json(&b, e->abi);
        sb_puts(&b, ",\"dependencies\":"); sb_json(&b, e->dependencies);
        sb_puts(&b, ",\"has_source\":");
        sb_puts(&b, e->has_source ? "true" : "false");
        sb_puts(&b, ",\"license\":"); sb_json(&b, e->license);
        sb_puts(&b, ",\"doc_dir\":"); sb_json(&b, e->doc_dir);
        sb_puts(&b, ",\"discovered_at\":"); sb_json(&b, e->discovered_at);
        sb_puts(&b, ",\"sources\":[");
        for (int j = 0; j < e->n_sources; j++) {
            if (j) sb_puts(&b, ",");
            sb_json(&b, e->sources[j]);
        }
        sb_puts(&b, "]}");
    }
    sb_puts(&b, "]}");
    *out = b.p; *out_len = b.len;
    (void)err; (void)errlen;
    return 0;
}
