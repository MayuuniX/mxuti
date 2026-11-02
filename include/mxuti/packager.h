/* SPDX-License-Identifier: MXFDL-1.0 */
#ifndef MXUTI_PACKAGER_H
#define MXUTI_PACKAGER_H
#include <stddef.h>

typedef struct {
    const char *outdir;   /* optional; default <manifest-dir>/dist */
    int         do_install;
} mxuti_pkg_opts;

/* Build Debian runtime/dev packages from a signed manifest's outputs[].
 * Returns 0 on success, -1 on error (err filled).
 * Writes <manifest-dir>/mxuti-package.json canonical receipt. */
int mxuti_package_deb(const char *manifest_path,
                      const mxuti_pkg_opts *opts,
                      char *err, size_t errlen);

#endif
