/* SPDX-License-Identifier: MXFDL-1.0 */
#ifndef MXUTI_TRUST_H
#define MXUTI_TRUST_H
#include <stddef.h>

typedef enum {
    MXUTI_TRUST_INDETERMINATE = 0,
    MXUTI_TRUST_TRUSTED,
    MXUTI_TRUST_UNTRUSTED,
    MXUTI_TRUST_REVOKED
} mxuti_trust_verdict;

typedef struct {
    mxuti_trust_verdict verdict;
    const char *reason;
} mxuti_trust_result;

/* Returns 0 on success (verdict populated), -1 on hard error (file unreadable).
 * A parse or schema error produces INDETERMINATE, not a hard error. */
int mxuti_trust_evaluate(const char *policy_path,
                         const char *signer_fingerprint,
                         const char *artifact_id,
                         const char *artifact_type,
                         mxuti_trust_result *out,
                         char *err, size_t errlen);

const char *mxuti_trust_verdict_name(mxuti_trust_verdict v);

#endif
