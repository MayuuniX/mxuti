/* SPDX-License-Identifier: MXFDL-1.0 */
#ifndef MXUTI_SCANNER_H
#define MXUTI_SCANNER_H
#include <stddef.h>

#define MXUTI_SCAN_MAX_ITEMS 256
#define MXUTI_SCAN_MAX_KEYS  8
#define MXUTI_SCAN_PATH_MAX  4096

typedef struct {
    char kind[32];    /* "manifest" | "deb" | "identity" | "trust-policy" | "key" | "robot-text" | "package" */
    char path[MXUTI_SCAN_PATH_MAX];

    char artifact_id[256];
    char name[128];
    char version[64];
    char type[32];
    char license[64];

    int  has_signature;
    int  sig_status;   /* 0=unknown 1=valid 2=invalid -1=missing */
    char sig_path[MXUTI_SCAN_PATH_MAX];

    int  has_identity;
    char identity_id[256];
    char identity_path[MXUTI_SCAN_PATH_MAX];

    int  has_trust_policy;
    char trust_policy_path[MXUTI_SCAN_PATH_MAX];

    int  has_robot_text;
    char robot_text_path[MXUTI_SCAN_PATH_MAX];

    char file_sha256[65];

    int  n_pubkeys;
    char pubkey_paths[MXUTI_SCAN_MAX_KEYS][MXUTI_SCAN_PATH_MAX];
    char pubkey_fps[MXUTI_SCAN_MAX_KEYS][65];
} mxuti_scan_item;

typedef struct {
    mxuti_scan_item items[MXUTI_SCAN_MAX_ITEMS];
    int n_items;
} mxuti_scan_result;

int mxuti_scan(const char *path, mxuti_scan_result *out, char *err, size_t errlen);
int mxuti_scan_to_json(const mxuti_scan_result *r, char **out, size_t *out_len, char *err, size_t errlen);
int mxuti_scan_to_text(const mxuti_scan_result *r, char **out, size_t *out_len, char *err, size_t errlen);

/* --- Catalogue (discovery + tinydata + handshake) --- */

#define MXUTI_CATALOGUE_MAX_ITEMS   512
#define MXUTI_CATALOGUE_MAX_SOURCES 8

typedef struct {
    char name[128];
    char version[64];
    char formats[64];
    char category[48];
    char installed[16];
    char availability[16];
    char description[256];
    char purpose[128];
    char origin[128];
    char install_location[512];
    char architecture[32];
    char abi[64];
    char dependencies[512];
    char license[64];
    char doc_dir[512];
    int  has_source;
    int  n_sources;
    char sources[MXUTI_CATALOGUE_MAX_SOURCES][512];
    char discovered_at[32];
} mxuti_catalogue_entry;

typedef struct {
    mxuti_catalogue_entry entries[MXUTI_CATALOGUE_MAX_ITEMS];
    int n_entries;
} mxuti_catalogue_result;

int mxuti_catalogue_discover(const char **extra_paths, int n_extra,
                              mxuti_catalogue_result *out,
                              char *err, size_t errlen);

int mxuti_catalogue_write_tinydata(const mxuti_catalogue_result *r,
                                    int *n_new, char *err, size_t errlen);

int mxuti_catalogue_handshake(char *err, size_t errlen);

int mxuti_catalogue_to_text(const mxuti_catalogue_result *r,
                             char **out, size_t *out_len,
                             char *err, size_t errlen);

int mxuti_catalogue_to_json(const mxuti_catalogue_result *r,
                             char **out, size_t *out_len,
                             char *err, size_t errlen);

#endif
