/* SPDX-License-Identifier: MXFDL-1.0 */
#include "mxuti/trust.h"
#include "mxuti/jcs.h"
#include "mxuti/util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *mxuti_trust_verdict_name(mxuti_trust_verdict v) {
    switch (v) {
        case MXUTI_TRUST_TRUSTED:       return "trusted";
        case MXUTI_TRUST_UNTRUSTED:     return "untrusted";
        case MXUTI_TRUST_REVOKED:       return "revoked";
        case MXUTI_TRUST_INDETERMINATE: return "indeterminate";
    }
    return "indeterminate";
}

static int ns_matches(const char *ns, const char *id) {
    size_t nlen;
    if (!ns || !id) return 0;
    nlen = strlen(ns);
    if (nlen > 0 && ns[nlen-1] == '*') return strncmp(ns, id, nlen-1) == 0;
    return strcmp(ns, id) == 0;
}

static int arr_contains_str(const mxuti_json *arr, const char *needle) {
    size_t n, i;
    if (!arr || mxuti_json_type(arr) != MXUTI_JSON_ARR) return 0;
    n = mxuti_json_array_len(arr);
    for (i = 0; i < n; i++) {
        const mxuti_json *v = mxuti_json_array_get(arr, i);
        if (v && mxuti_json_type(v) == MXUTI_JSON_STR &&
            strcmp(mxuti_json_string(v), needle) == 0) return 1;
    }
    return 0;
}

int mxuti_trust_evaluate(const char *policy_path,
                         const char *signer_fingerprint,
                         const char *artifact_id,
                         const char *artifact_type,
                         mxuti_trust_result *out,
                         char *err, size_t errlen) {
    size_t len = 0;
    char *data;
    mxuti_json *root;
    const mxuti_json *schema, *revs, *ids;
    int key_authorized = 0;
    size_t n, i;

    if (!policy_path) {
        out->verdict = MXUTI_TRUST_INDETERMINATE;
        out->reason  = "no policy";
        return 0;
    }
    data = read_file(policy_path, &len);
    if (!data) {
        snprintf(err, errlen, "cannot read %s", policy_path);
        return -1;
    }
    root = mxuti_json_parse(data, len);
    free(data);
    if (!root) {
        out->verdict = MXUTI_TRUST_INDETERMINATE;
        out->reason  = "policy parse error";
        return 0;
    }
    schema = mxuti_json_object_get(root, "schema");
    if (!schema || mxuti_json_type(schema) != MXUTI_JSON_STR ||
        strcmp(mxuti_json_string(schema), "mxuti.trust-policy.v1") != 0) {
        mxuti_json_free(root);
        out->verdict = MXUTI_TRUST_INDETERMINATE;
        out->reason  = "unsupported policy schema";
        return 0;
    }

    revs = mxuti_json_object_get(root, "revocations");
    if (revs && mxuti_json_type(revs) == MXUTI_JSON_ARR) {
        n = mxuti_json_array_len(revs);
        for (i = 0; i < n; i++) {
            const mxuti_json *rev = mxuti_json_array_get(revs, i);
            const mxuti_json *fp;
            if (!rev || mxuti_json_type(rev) != MXUTI_JSON_OBJ) continue;
            fp = mxuti_json_object_get(rev, "fingerprint");
            if (fp && mxuti_json_type(fp) == MXUTI_JSON_STR &&
                strcmp(mxuti_json_string(fp), signer_fingerprint) == 0) {
                mxuti_json_free(root);
                out->verdict = MXUTI_TRUST_REVOKED;
                out->reason  = "signer key revoked";
                return 0;
            }
        }
    }

    ids = mxuti_json_object_get(root, "identities");
    if (!ids || mxuti_json_type(ids) != MXUTI_JSON_ARR) {
        mxuti_json_free(root);
        out->verdict = MXUTI_TRUST_INDETERMINATE;
        out->reason  = "policy missing identities";
        return 0;
    }

    n = mxuti_json_array_len(ids);
    for (i = 0; i < n; i++) {
        const mxuti_json *id  = mxuti_json_array_get(ids, i);
        const mxuti_json *keys, *ats, *ns_v, *rs_v;
        long long req = 1;

        if (!id || mxuti_json_type(id) != MXUTI_JSON_OBJ) continue;

        keys = mxuti_json_object_get(id, "allowed_keys");
        if (!arr_contains_str(keys, signer_fingerprint)) continue;
        key_authorized = 1;

        ats = mxuti_json_object_get(id, "artifact_types");
        if (ats && !arr_contains_str(ats, artifact_type)) continue;

        ns_v = mxuti_json_object_get(id, "namespace");
        if (!ns_v || mxuti_json_type(ns_v) != MXUTI_JSON_STR) continue;
        if (!ns_matches(mxuti_json_string(ns_v), artifact_id)) continue;

        rs_v = mxuti_json_object_get(id, "required_signatures");
        if (rs_v) {
            if (mxuti_json_type(rs_v) != MXUTI_JSON_INT) {
                mxuti_json_free(root);
                out->verdict = MXUTI_TRUST_INDETERMINATE;
                out->reason  = "invalid required_signatures";
                return 0;
            }
            req = mxuti_json_int(rs_v);
        }
        if (req != 1) {
            mxuti_json_free(root);
            out->verdict = MXUTI_TRUST_INDETERMINATE;
            out->reason  = "required_signatures > 1 not supported in v1";
            return 0;
        }

        mxuti_json_free(root);
        out->verdict = MXUTI_TRUST_TRUSTED;
        out->reason  = "identity matched";
        return 0;
    }

    mxuti_json_free(root);
    out->verdict = MXUTI_TRUST_UNTRUSTED;
    out->reason  = key_authorized ? "namespace or type mismatch"
                                  : "signer key not in policy";
    return 0;
}
