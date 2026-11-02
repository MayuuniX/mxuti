/* SPDX-License-Identifier: MXFDL-1.0 */
#define _POSIX_C_SOURCE 200809L
#include "mxuti/sign.h"
#include "mxuti/sha256.h"
#include "mxuti/util.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* TMPDIR-aware mkstemp template helper.
 * Uses $TMPDIR if set, falls back to /tmp.
 * This prevents failures when /tmp is full (RAM-backed, small). */
static void mxuti_tmp_template(char *out, size_t outsz, const char *prefix) {
    const char *base = getenv("TMPDIR");
    if (!base || !*base) base = "/tmp";
    snprintf(out, outsz, "%s/%s-XXXXXX", base, prefix);
}


static int run_cmd(char *const argv[], char *err, size_t errlen) {
    pid_t pid = fork();
    int status;
    if (pid < 0) {
        snprintf(err, errlen, "fork: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        int null = open("/dev/null", O_WRONLY);
        if (null >= 0) {
            dup2(null, STDOUT_FILENO);
            if (null > 2) close(null);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0) {
        snprintf(err, errlen, "waitpid: %s", strerror(errno));
        return -1;
    }
    if (WIFEXITED(status)) {
        if (WEXITSTATUS(status) == 0) return 0;
        snprintf(err, errlen, "%s exited %d", argv[0], WEXITSTATUS(status));
        return -1;
    }
    snprintf(err, errlen, "%s terminated abnormally", argv[0]);
    return -1;
}

static int write_all(int fd, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int read_whole(const char *path, uint8_t **out, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    long sz;
    uint8_t *buf;
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    sz = ftell(f);
    if (sz < 0) { fclose(f); return -1; }
    rewind(f);
    buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return -1; }
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf); fclose(f); return -1;
    }
    fclose(f);
    *out = buf;
    *out_len = (size_t)sz;
    return 0;
}

int mxuti_keygen_ed25519(const char *prefix, char *err, size_t errlen) {
    char key[512], pub[512];
    snprintf(key, sizeof(key), "%s.key", prefix);
    snprintf(pub, sizeof(pub), "%s.pub", prefix);

    char *argv1[] = {"openssl", "genpkey", "-algorithm", "ed25519", "-out", key, NULL};
    if (run_cmd(argv1, err, errlen) != 0) return -1;

    char *argv2[] = {"openssl", "pkey", "-in", key, "-pubout", "-out", pub, NULL};
    if (run_cmd(argv2, err, errlen) != 0) return -1;

    return 0;
}

int mxuti_sign_canonical(const uint8_t *canon, size_t canon_len,
                         const char *key_path,
                         uint8_t **sig_out, size_t *sig_len,
                         char *err, size_t errlen) {
    char canon_tmpl[512]; mxuti_tmp_template(canon_tmpl, sizeof(canon_tmpl), "mxuti-canon");
    char sig_tmpl[512];   mxuti_tmp_template(sig_tmpl, sizeof(sig_tmpl), "mxuti-sig");
    int fd;

    fd = mkstemp(canon_tmpl);
    if (fd < 0) { snprintf(err, errlen, "mkstemp: %s", strerror(errno)); return -1; }
    if (write_all(fd, canon, canon_len) != 0) {
        snprintf(err, errlen, "write canon: %s", strerror(errno));
        close(fd); unlink(canon_tmpl); return -1;
    }
    close(fd);

    fd = mkstemp(sig_tmpl);
    if (fd < 0) {
        snprintf(err, errlen, "mkstemp: %s", strerror(errno));
        unlink(canon_tmpl); return -1;
    }
    close(fd);

    char *argv[] = {
        "openssl", "pkeyutl", "-sign", "-rawin",
        "-inkey", (char *)key_path,
        "-in", canon_tmpl,
        "-out", sig_tmpl,
        NULL
    };
    if (run_cmd(argv, err, errlen) != 0) {
        unlink(canon_tmpl); unlink(sig_tmpl); return -1;
    }

    if (read_whole(sig_tmpl, sig_out, sig_len) != 0) {
        snprintf(err, errlen, "read sig: %s", strerror(errno));
        unlink(canon_tmpl); unlink(sig_tmpl); return -1;
    }

    unlink(canon_tmpl);
    unlink(sig_tmpl);
    return 0;
}

int mxuti_verify_canonical(const uint8_t *canon, size_t canon_len,
                           const char *pubkey_path,
                           const uint8_t *sig, size_t sig_len,
                           char *err, size_t errlen) {
    char canon_tmpl[512]; mxuti_tmp_template(canon_tmpl, sizeof(canon_tmpl), "mxuti-canon");
    char sig_tmpl[512];   mxuti_tmp_template(sig_tmpl, sizeof(sig_tmpl), "mxuti-sig");
    int fd, rc;

    fd = mkstemp(canon_tmpl);
    if (fd < 0) { snprintf(err, errlen, "mkstemp: %s", strerror(errno)); return -1; }
    if (write_all(fd, canon, canon_len) != 0) {
        snprintf(err, errlen, "write canon: %s", strerror(errno));
        close(fd); unlink(canon_tmpl); return -1;
    }
    close(fd);

    fd = mkstemp(sig_tmpl);
    if (fd < 0) {
        snprintf(err, errlen, "mkstemp: %s", strerror(errno));
        unlink(canon_tmpl); return -1;
    }
    if (write_all(fd, sig, sig_len) != 0) {
        snprintf(err, errlen, "write sig: %s", strerror(errno));
        close(fd); unlink(canon_tmpl); unlink(sig_tmpl); return -1;
    }
    close(fd);

    char *argv[] = {
        "openssl", "pkeyutl", "-verify", "-pubin",
        "-inkey", (char *)pubkey_path,
        "-rawin",
        "-in", canon_tmpl,
        "-sigfile", sig_tmpl,
        NULL
    };
    rc = run_cmd(argv, err, errlen);

    unlink(canon_tmpl);
    unlink(sig_tmpl);
    return rc;
}

/* ---- fingerprint: SHA-256 over DER SubjectPublicKeyInfo ---- */

static int run_capture(char *const argv[], uint8_t **out, size_t *out_len,
                       char *err, size_t errlen) {
    int fds[2];
    pid_t pid;
    uint8_t *buf = NULL;
    size_t cap = 0, len = 0;
    int status;

    if (pipe(fds) != 0) { snprintf(err, errlen, "pipe: %s", strerror(errno)); return -1; }
    pid = fork();
    if (pid < 0) {
        close(fds[0]); close(fds[1]);
        snprintf(err, errlen, "fork: %s", strerror(errno)); return -1;
    }
    if (pid == 0) {
        int null = open("/dev/null", O_WRONLY);
        if (null >= 0) { dup2(null, STDERR_FILENO); if (null > 2) close(null); }
        close(fds[0]);
        dup2(fds[1], STDOUT_FILENO);
        if (fds[1] > 2) close(fds[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(fds[1]);
    for (;;) {
        ssize_t n;
        if (len + 4096 + 1 > cap) {
            size_t nc = cap ? cap * 2 : 8192;
            uint8_t *nb = realloc(buf, nc);
            if (!nb) {
                free(buf); close(fds[0]); waitpid(pid, &status, 0);
                snprintf(err, errlen, "oom"); return -1;
            }
            buf = nb; cap = nc;
        }
        n = read(fds[0], buf + len, 4096);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf); close(fds[0]); waitpid(pid, &status, 0);
            snprintf(err, errlen, "read: %s", strerror(errno)); return -1;
        }
        if (n == 0) break;
        len += (size_t)n;
    }
    close(fds[0]);
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        free(buf);
        snprintf(err, errlen, "%s failed", argv[0]); return -1;
    }
    buf = realloc(buf, len + 1);
    if (buf) buf[len] = 0;
    *out = buf; *out_len = len;
    return 0;
}

int mxuti_fingerprint_pubkey(const char *pubkey_path,
                             char *out_hex, size_t out_hex_len,
                             char *err, size_t errlen) {
    uint8_t *der = NULL;
    size_t der_len = 0;
    uint8_t hash[32];
    char *argv[] = {
        "openssl", "pkey", "-pubin", "-in", (char *)pubkey_path,
        "-outform", "DER", NULL
    };
    if (out_hex_len < 65) { snprintf(err, errlen, "hex buffer too small"); return -1; }
    if (run_capture(argv, &der, &der_len, err, errlen) != 0) return -1;
    mxuti_sha256(der, der_len, hash);
    free(der);
    hex_encode(hash, 32, out_hex);
    return 0;
}
