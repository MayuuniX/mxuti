/* SPDX-License-Identifier: MXFDL-1.0 */
#define _POSIX_C_SOURCE 200809L

#include "mxuti/knowledge.h"
#include "mxuti/util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/file.h>

#define KNOWLEDGE_PATH_MAX 4096

static int knowledge_location(char *dir, size_t dsz,
                              char *file, size_t fsz) {
    const char *base = getenv("XDG_DATA_HOME");
    const char *home = getenv("HOME");

    if (!base || !*base || base[0] != '/') {
        if (!home || !*home) return -1;
        if (snprintf(dir, dsz, "%s/.local/share/mxuti", home) >= (int)dsz)
            return -1;
    } else {
        if (snprintf(dir, dsz, "%s/mxuti", base) >= (int)dsz)
            return -1;
    }

    if (snprintf(file, fsz, "%s/knowledge.jsonl", dir) >= (int)fsz)
        return -1;
    return 0;
}

static char *json_escape(const char *s) {
    static const char hex[] = "0123456789abcdef";
    size_t len, i, n = 0;
    char *out;

    if (!s) s = "";
    len = strlen(s);
    if (len > (SIZE_MAX - 1) / 6) return NULL;

    out = malloc(len * 6 + 1);
    if (!out) return NULL;

    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            out[n++] = '\\';
            out[n++] = (char)c;
        } else if (c < 0x20) {
            out[n++] = '\\';
            out[n++] = 'u';
            out[n++] = '0';
            out[n++] = '0';
            out[n++] = hex[c >> 4];
            out[n++] = hex[c & 15];
        } else {
            out[n++] = (char)c;
        }
    }
    out[n] = '\0';
    return out;
}

static int valid_digest(const char *s) {
    size_t i;
    if (!s) return 0;
    if (!strcmp(s, "unknown")) return 1;
    if (strlen(s) != 64) return 0;
    for (i = 0; i < 64; i++) {
        if (!((s[i] >= '0' && s[i] <= '9') ||
              (s[i] >= 'a' && s[i] <= 'f') ||
              (s[i] >= 'A' && s[i] <= 'F')))
            return 0;
    }
    return 1;
}

static int valid_classification(const char *s) {
    return s && (!strcmp(s, "observed") ||
                 !strcmp(s, "inferred") ||
                 !strcmp(s, "unknown"));
}

static int write_all(int fd, const char *buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, buf + done, len - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

int mxuti_knowledge_record(
    const char *artifact_id, const char *name, const char *version,
    const char *digest, const char *classification,
    const char *statement, const char *evidence,
    char *err, size_t errlen) {

    char dir[KNOWLEDGE_PATH_MAX], path[KNOWLEDGE_PATH_MAX];
    char timestamp[40];
    char *fields[7] = {0};
    char *record = NULL;
    struct timespec ts;
    struct tm tm_utc;
    int fd = -1, rc = -1;
    int needed;

    if (!artifact_id || !*artifact_id || !name || !*name ||
        !version || !*version || !statement || !*statement ||
        !evidence || !*evidence || !valid_digest(digest) ||
        !valid_classification(classification)) {
        snprintf(err, errlen, "invalid record fields");
        return -1;
    }

    if (knowledge_location(dir, sizeof(dir), path, sizeof(path)) != 0) {
        snprintf(err, errlen, "cannot determine knowledge storage path");
        return -1;
    }

    if (mxuti_mkdir_p(dir) != 0) {
        snprintf(err, errlen, "cannot create knowledge directory: %s",
                 strerror(errno));
        return -1;
    }

    if (clock_gettime(CLOCK_REALTIME, &ts) != 0 ||
        !gmtime_r(&ts.tv_sec, &tm_utc) ||
        strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%S",
                 &tm_utc) == 0) {
        snprintf(err, errlen, "cannot obtain timestamp");
        return -1;
    }

    {
        char base[24];
        if (strftime(base, sizeof(base), "%Y-%m-%dT%H:%M:%S",
                     &tm_utc) == 0) {
            snprintf(err, errlen, "cannot format timestamp");
            goto done;
        }
        snprintf(timestamp, sizeof(timestamp), "%s.%03ldZ",
                 base, ts.tv_nsec / 1000000L);
    }

    fields[0] = json_escape(artifact_id);
    fields[1] = json_escape(name);
    fields[2] = json_escape(version);
    fields[3] = json_escape(digest);
    fields[4] = json_escape(classification);
    fields[5] = json_escape(statement);
    fields[6] = json_escape(evidence);

    for (int i = 0; i < 7; i++) {
        if (!fields[i]) {
            snprintf(err, errlen, "out of memory encoding record");
            goto done;
        }
    }

    needed = snprintf(NULL, 0,
        "{\"schema\":\"mxuti.knowledge.v1\","
        "\"timestamp\":\"%s\",\"artifact_id\":\"%s\","
        "\"name\":\"%s\",\"version\":\"%s\",\"sha256\":\"%s\","
        "\"classification\":\"%s\",\"statement\":\"%s\","
        "\"evidence\":\"%s\"}\n",
        timestamp, fields[0], fields[1], fields[2], fields[3],
        fields[4], fields[5], fields[6]);

    if (needed < 0) {
        snprintf(err, errlen, "cannot format record");
        goto done;
    }

    record = malloc((size_t)needed + 1);
    if (!record) {
        snprintf(err, errlen, "out of memory creating record");
        goto done;
    }

    snprintf(record, (size_t)needed + 1,
        "{\"schema\":\"mxuti.knowledge.v1\","
        "\"timestamp\":\"%s\",\"artifact_id\":\"%s\","
        "\"name\":\"%s\",\"version\":\"%s\",\"sha256\":\"%s\","
        "\"classification\":\"%s\",\"statement\":\"%s\","
        "\"evidence\":\"%s\"}\n",
        timestamp, fields[0], fields[1], fields[2], fields[3],
        fields[4], fields[5], fields[6]);

    fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) {
        snprintf(err, errlen, "cannot open store: %s", strerror(errno));
        goto done;
    }

    if (flock(fd, LOCK_EX) != 0) {
        snprintf(err, errlen, "cannot lock store: %s", strerror(errno));
        goto done;
    }

    if (write_all(fd, record, (size_t)needed) != 0 || fsync(fd) != 0) {
        snprintf(err, errlen, "cannot persist record: %s", strerror(errno));
        (void)flock(fd, LOCK_UN);
        goto done;
    }

    (void)flock(fd, LOCK_UN);
    rc = 0;

done:
    if (fd >= 0) close(fd);
    for (int i = 0; i < 7; i++) free(fields[i]);
    free(record);
    return rc;
}

int mxuti_knowledge_list(char *err, size_t errlen) {
    char dir[KNOWLEDGE_PATH_MAX], path[KNOWLEDGE_PATH_MAX];
    FILE *f;
    char line[65536];

    if (knowledge_location(dir, sizeof(dir), path, sizeof(path)) != 0) {
        snprintf(err, errlen, "cannot determine knowledge storage path");
        return -1;
    }

    f = fopen(path, "r");
    if (!f) {
        if (errno == ENOENT) {
            puts("No knowledge records yet.");
            return 0;
        }
        snprintf(err, errlen, "cannot read store: %s", strerror(errno));
        return -1;
    }

    while (fgets(line, sizeof(line), f)) {
        fputs(line, stdout);
        if (!strchr(line, '\n')) putchar('\n');
    }

    if (ferror(f)) {
        snprintf(err, errlen, "error reading store");
        fclose(f);
        return -1;
    }

    fclose(f);
    return 0;
}


int mxuti_knowledge_search(const char *term, char *err, size_t errlen) {
    char dir[KNOWLEDGE_PATH_MAX], path[KNOWLEDGE_PATH_MAX];
    FILE *f;
    char *line = NULL;
    size_t capacity = 0;
    ssize_t length;
    int matches = 0;

    if (!term || !*term) {
        snprintf(err, errlen, "search term is required");
        return -1;
    }

    if (knowledge_location(dir, sizeof(dir), path, sizeof(path)) != 0) {
        snprintf(err, errlen, "cannot determine knowledge storage path");
        return -1;
    }

    f = fopen(path, "r");
    if (!f) {
        if (errno == ENOENT) {
            puts("No knowledge records yet.");
            return 0;
        }
        snprintf(err, errlen, "cannot read store: %s", strerror(errno));
        return -1;
    }

    while ((length = getline(&line, &capacity, f)) >= 0) {
        if (strstr(line, term)) {
            if (fwrite(line, 1, (size_t)length, stdout) != (size_t)length) {
                snprintf(err, errlen, "cannot write search output");
                free(line);
                fclose(f);
                return -1;
            }
            matches++;
        }
    }

    free(line);

    if (ferror(f)) {
        snprintf(err, errlen, "error reading knowledge store");
        fclose(f);
        return -1;
    }

    fclose(f);
    if (!matches) printf("No records matched: %s\n", term);
    else fprintf(stderr, "knowledge: %d matching record(s)\n", matches);

    return 0;
}

int mxuti_knowledge_export(const char *destination,
                           char *err, size_t errlen) {
    char dir[KNOWLEDGE_PATH_MAX], path[KNOWLEDGE_PATH_MAX];
    char *data;
    size_t len = 0;

    if (!destination || !*destination) {
        snprintf(err, errlen, "export destination is required");
        return -1;
    }

    if (knowledge_location(dir, sizeof(dir), path, sizeof(path)) != 0) {
        snprintf(err, errlen, "cannot determine knowledge storage path");
        return -1;
    }

    data = read_file(path, &len);
    if (!data) {
        snprintf(err, errlen, "cannot read store: %s", strerror(errno));
        return -1;
    }

    if (mxuti_write_file(destination, data, len) != 0) {
        snprintf(err, errlen, "cannot write export: %s", strerror(errno));
        free(data);
        return -1;
    }

    free(data);
    return 0;
}
