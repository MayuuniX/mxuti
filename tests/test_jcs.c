/* SPDX-License-Identifier: MXFDL-1.0 */
#include <stdio.h>
#include <string.h>
#include "mxuti/jcs.h"

static int check(const char *in, const char *expect) {
    char *out = NULL; size_t n = 0;
    if (mxuti_jcs_canonicalize(in, strlen(in), &out, &n) != 0) {
        fprintf(stderr, "FAIL: %s -> error %s\n", in, mxuti_jcs_error());
        return 1;
    }
    if (strcmp(out, expect)) {
        fprintf(stderr, "FAIL: %s -> %s, expected %s\n", in, out, expect);
        mxuti_jcs_free(out); return 1;
    }
    mxuti_jcs_free(out);
    return 0;
}

static int check_err(const char *in) {
    char *out = NULL; size_t n = 0;
    int rc = mxuti_jcs_canonicalize(in, strlen(in), &out, &n);
    if (rc == 0) {
        fprintf(stderr, "FAIL: %s should have been rejected, got %s\n", in, out);
        mxuti_jcs_free(out); return 1;
    }
    return 0;
}

int main(void) {
    int rc = 0;
    rc |= check("{}", "{}");
    rc |= check("[]", "[]");
    rc |= check("{\"b\":2,\"a\":1}", "{\"a\":1,\"b\":2}");
    rc |= check("[3,2,1]", "[3,2,1]");
    rc |= check("{\"x\":[\"y\",1,true,null]}", "{\"x\":[\"y\",1,true,null]}");
    rc |= check("  {\"a\" : 1}  ", "{\"a\":1}");
    rc |= check("{\"a\":\"\\u0041\"}", "{\"a\":\"A\"}");
    rc |= check("{\"a\":-0}", "{\"a\":0}");
    rc |= check("{\"z\":{\"b\":2,\"a\":1},\"y\":0}", "{\"y\":0,\"z\":{\"a\":1,\"b\":2}}");
    rc |= check("{\"a\":\"\\t\"}", "{\"a\":\"\\t\"}");
    rc |= check("{\"a\":\"\\u0001\"}", "{\"a\":\"\\u0001\"}");
    rc |= check_err("{\"a\":1,\"a\":2}");
    rc |= check_err("{\"a\":1.5}");
    rc |= check_err("01");
    rc |= check_err("{\"a\":1,}");
    rc |= check_err("{\"a\":\"\t\"}");
    if (rc == 0) { printf("test_jcs: OK\n"); return 0; }
    return 1;
}
