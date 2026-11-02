/* SPDX-License-Identifier: MXFDL-1.0 */
#include <stdio.h>
#include <string.h>
#include "mxuti/sha256.h"
#include "mxuti/util.h"

static int check(const char *in, const char *expect) {
    uint8_t h[32];
    char hex[65];
    mxuti_sha256((const uint8_t*)in, strlen(in), h);
    hex_encode(h, 32, hex);
    if (strcmp(hex, expect)) {
        fprintf(stderr, "FAIL: sha256(%s) = %s, expected %s\n", in, hex, expect);
        return 1;
    }
    return 0;
}

int main(void) {
    int rc = 0;
    rc |= check("",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    rc |= check("abc",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    rc |= check("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    if (rc == 0) { printf("test_sha256: OK\n"); return 0; }
    return 1;
}
