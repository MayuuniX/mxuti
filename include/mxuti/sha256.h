/* SPDX-License-Identifier: MXFDL-1.0 */
#ifndef MXUTI_SHA256_H
#define MXUTI_SHA256_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t  data[64];
    uint32_t datalen;
    uint64_t bitlen;
    uint32_t state[8];
} mxuti_sha256_ctx;

void mxuti_sha256_init(mxuti_sha256_ctx *c);
void mxuti_sha256_update(mxuti_sha256_ctx *c, const uint8_t *data, size_t len);
void mxuti_sha256_final(mxuti_sha256_ctx *c, uint8_t out[32]);
void mxuti_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

#endif
