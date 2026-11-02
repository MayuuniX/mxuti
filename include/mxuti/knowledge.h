/* SPDX-License-Identifier: MXFDL-1.0 */
#ifndef MXUTI_KNOWLEDGE_H
#define MXUTI_KNOWLEDGE_H

#include <stddef.h>

int mxuti_knowledge_record(
    const char *artifact_id,
    const char *name,
    const char *version,
    const char *digest,
    const char *classification,
    const char *statement,
    const char *evidence,
    char *err,
    size_t errlen
);

int mxuti_knowledge_list(char *err, size_t errlen);
int mxuti_knowledge_search(const char *term, char *err, size_t errlen);
int mxuti_knowledge_export(const char *destination, char *err, size_t errlen);

#endif
