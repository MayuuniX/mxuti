/* SPDX-License-Identifier: MXFDL-1.0 */
#ifndef MXUTI_LIBEXTRACT_H
#define MXUTI_LIBEXTRACT_H
#include <stddef.h>

typedef struct {
    int  n_source_files;
    int  n_public_functions;
    int  build_ok;
    char libname[128];
} mxuti_libextract_stats;

int mxuti_libextract(const char *src_dir, const char *out_dir,
                     const char *libname_override,
                     mxuti_libextract_stats *stats,
                     char *err, size_t errlen);
#endif
