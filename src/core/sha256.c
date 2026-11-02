/* SPDX-License-Identifier: MXFDL-1.0 */
#include "mxuti/sha256.h"
#include <string.h>

static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,
    0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
    0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
    0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,
    0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,
    0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

#define ROTR(x,n) (((x) >> (n)) | ((x) << (32 - (n))))

static void compress(mxuti_sha256_ctx *c, const uint8_t *p) {
    uint32_t a,b,cc,d,e,f,g,h,t1,t2;
    uint32_t m[64];
    int i;
    for (i = 0; i < 16; i++) {
        m[i] = ((uint32_t)p[i*4]   << 24)
             | ((uint32_t)p[i*4+1] << 16)
             | ((uint32_t)p[i*4+2] <<  8)
             | ((uint32_t)p[i*4+3]);
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROTR(m[i-15],7) ^ ROTR(m[i-15],18) ^ (m[i-15] >> 3);
        uint32_t s1 = ROTR(m[i-2],17) ^ ROTR(m[i-2],19) ^ (m[i-2] >> 10);
        m[i] = m[i-16] + s0 + m[i-7] + s1;
    }
    a=c->state[0]; b=c->state[1]; cc=c->state[2]; d=c->state[3];
    e=c->state[4]; f=c->state[5]; g=c->state[6];  h=c->state[7];
    for (i = 0; i < 64; i++) {
        uint32_t S1 = ROTR(e,6) ^ ROTR(e,11) ^ ROTR(e,25);
        uint32_t ch = (e & f) ^ (~e & g);
        t1 = h + S1 + ch + K[i] + m[i];
        uint32_t S0 = ROTR(a,2) ^ ROTR(a,13) ^ ROTR(a,22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
    }
    c->state[0]+=a; c->state[1]+=b; c->state[2]+=cc; c->state[3]+=d;
    c->state[4]+=e; c->state[5]+=f; c->state[6]+=g;  c->state[7]+=h;
}

void mxuti_sha256_init(mxuti_sha256_ctx *c) {
    c->datalen = 0;
    c->bitlen  = 0;
    c->state[0]=0x6a09e667; c->state[1]=0xbb67ae85;
    c->state[2]=0x3c6ef372; c->state[3]=0xa54ff53a;
    c->state[4]=0x510e527f; c->state[5]=0x9b05688c;
    c->state[6]=0x1f83d9ab; c->state[7]=0x5be0cd19;
}

void mxuti_sha256_update(mxuti_sha256_ctx *c, const uint8_t *data, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        c->data[c->datalen++] = data[i];
        if (c->datalen == 64) {
            compress(c, c->data);
            c->bitlen += 512;
            c->datalen = 0;
        }
    }
}

void mxuti_sha256_final(mxuti_sha256_ctx *c, uint8_t out[32]) {
    uint32_t i = c->datalen;
    uint32_t j;
    c->bitlen += (uint64_t)c->datalen * 8;
    c->data[i++] = 0x80;
    if (i > 56) {
        while (i < 64) c->data[i++] = 0;
        compress(c, c->data);
        i = 0;
    }
    while (i < 56) c->data[i++] = 0;
    for (j = 0; j < 8; j++)
        c->data[63 - j] = (uint8_t)(c->bitlen >> (j * 8));
    compress(c, c->data);
    for (j = 0; j < 4; j++) {
        out[j]    = (uint8_t)(c->state[0] >> (24 - j*8));
        out[j+4]  = (uint8_t)(c->state[1] >> (24 - j*8));
        out[j+8]  = (uint8_t)(c->state[2] >> (24 - j*8));
        out[j+12] = (uint8_t)(c->state[3] >> (24 - j*8));
        out[j+16] = (uint8_t)(c->state[4] >> (24 - j*8));
        out[j+20] = (uint8_t)(c->state[5] >> (24 - j*8));
        out[j+24] = (uint8_t)(c->state[6] >> (24 - j*8));
        out[j+28] = (uint8_t)(c->state[7] >> (24 - j*8));
    }
}

void mxuti_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    mxuti_sha256_ctx c;
    mxuti_sha256_init(&c);
    mxuti_sha256_update(&c, data, len);
    mxuti_sha256_final(&c, out);
}
