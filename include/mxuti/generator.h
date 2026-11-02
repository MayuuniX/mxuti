/* SPDX-License-Identifier: MXFDL-1.0 */
#ifndef MXUTI_GENERATOR_H
#define MXUTI_GENERATOR_H
#include <stddef.h>

typedef struct {
    int         do_build;
    const char *sign_key;   /* optional; PEM private key */
} mxuti_gen_opts;

/* Generate a C library into outdir from spec_path.
 * Returns 0 on success, -1 on error (err filled). */
int mxuti_generate_library(const char *spec_path,
                           const char *outdir,
                           const mxuti_gen_opts *opts,
                           char *err, size_t errlen);

#endif
