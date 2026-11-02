/* SPDX-License-Identifier: MXFDL-1.0 */
#ifndef MXUTI_JCS_H
#define MXUTI_JCS_H
#include <stddef.h>

int mxuti_jcs_canonicalize(const char *json, size_t len,
                           char **out, size_t *out_len);
void mxuti_jcs_free(char *buf);
const char *mxuti_jcs_error(void);

/* Public accessor API over the internal parse tree.
 * All functions are NULL-safe; they return sentinel values on bad input. */
typedef struct jval mxuti_json;

enum {
    MXUTI_JSON_NULL = 0,
    MXUTI_JSON_BOOL,
    MXUTI_JSON_INT,
    MXUTI_JSON_STR,
    MXUTI_JSON_ARR,
    MXUTI_JSON_OBJ
};

mxuti_json *mxuti_json_parse(const char *json, size_t len);
void        mxuti_json_free(mxuti_json *v);
int         mxuti_json_type(const mxuti_json *v);
int         mxuti_json_bool(const mxuti_json *v);
long long   mxuti_json_int(const mxuti_json *v);
const char *mxuti_json_string(const mxuti_json *v);
size_t      mxuti_json_array_len(const mxuti_json *v);
const mxuti_json *mxuti_json_array_get(const mxuti_json *v, size_t i);
size_t      mxuti_json_object_len(const mxuti_json *v);
const char *mxuti_json_object_key(const mxuti_json *v, size_t i);
const mxuti_json *mxuti_json_object_value(const mxuti_json *v, size_t i);
const mxuti_json *mxuti_json_object_get(const mxuti_json *v, const char *key);

#endif
