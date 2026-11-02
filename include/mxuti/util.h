/* SPDX-License-Identifier: MXFDL-1.0 */
#ifndef MXUTI_UTIL_H
#define MXUTI_UTIL_H
#include <stddef.h>
#include <stdint.h>

/* Returns malloc'd, NUL-terminated buffer. Caller frees.
 * Returns NULL on failure. */
char *read_file(const char *path, size_t *out_len);

/* Writes 2*n lowercase hex chars plus a NUL to out (needs 2*n+1 bytes). */
void hex_encode(const uint8_t *in, size_t n, char *out);

#endif

/* Write file with 0644 mode. Returns 0 on success. */
int mxuti_write_file(const char *path, const void *data, size_t len);

/* Recursively create directories (mkdir -p). Returns 0 on success. */
int mxuti_mkdir_p(const char *path);

/* Walk a directory tree, calling cb for each regular file.
 * cb receives the full path. Skip by returning 0. Return -1 to abort. */
typedef int (*mxuti_file_cb)(const char *path, void *user);
int mxuti_walk_dir(const char *dir, mxuti_file_cb cb, void *user);

/* Compute SHA-256 of file contents, writing lowercase hex to out_hex.
 * out_hex must have >= 65 bytes. Returns 0 on success, -1 on error. */
int mxuti_hash_file(const char *path, char *out_hex, size_t out_hex_len);
