/* SPDX-License-Identifier: MXFDL-1.0 */
#include "mxuti/util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

char *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    long sz;
    size_t rd;
    char *buf;
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);
    buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (rd != (size_t)sz) { free(buf); return NULL; }
    buf[sz] = 0;
    if (out_len) *out_len = (size_t)sz;
    return buf;
}

void hex_encode(const uint8_t *in, size_t n, char *out) {
    static const char hex[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        out[i*2]   = hex[in[i] >> 4];
        out[i*2+1] = hex[in[i] & 0x0F];
    }
    out[n*2] = 0;
}

int mxuti_write_file(const char *path, const void *data, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    if (len && fwrite(data, 1, len, f) != len) { fclose(f); return -1; }
    if (fclose(f) != 0) return -1;
    return 0;
}

#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/types.h>

int mxuti_mkdir_p(const char *path) {
    char tmp[4096];
    size_t len = strlen(path);
    char *p;
    if (len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1);
    for (p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = 0;
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

int mxuti_walk_dir(const char *dir, mxuti_file_cb cb, void *user) {
    DIR *d = opendir(dir);
    struct dirent *e;
    if (!d) return -1;
    while ((e = readdir(d)) != NULL) {
        char path[8192];
        struct stat st;
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
        if (stat(path, &st) != 0) { closedir(d); return -1; }
        if (S_ISDIR(st.st_mode)) {
            if (mxuti_walk_dir(path, cb, user) != 0) { closedir(d); return -1; }
        } else if (S_ISREG(st.st_mode)) {
            if (cb(path, user) != 0) { closedir(d); return -1; }
        }
    }
    closedir(d);
    return 0;
}

#include "mxuti/sha256.h"

int mxuti_hash_file(const char *path, char *out_hex, size_t out_hex_len) {
    if (out_hex_len < 65) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    mxuti_sha256_ctx c;
    mxuti_sha256_init(&c);
    uint8_t buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        mxuti_sha256_update(&c, buf, n);
    }
    fclose(f);
    uint8_t h[32];
    mxuti_sha256_final(&c, h);
    hex_encode(h, 32, out_hex);
    return 0;
}
