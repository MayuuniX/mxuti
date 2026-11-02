/* SPDX-License-Identifier: MXFDL-1.0 */
#ifndef MXUTI_SIGN_H
#define MXUTI_SIGN_H
#include <stddef.h>
#include <stdint.h>

int mxuti_keygen_ed25519(const char *prefix, char *err, size_t errlen);

int mxuti_sign_canonical(const uint8_t *canon, size_t canon_len,
                         const char *key_path,
                         uint8_t **sig_out, size_t *sig_len,
                         char *err, size_t errlen);

int mxuti_verify_canonical(const uint8_t *canon, size_t canon_len,
                           const char *pubkey_path,
                           const uint8_t *sig, size_t sig_len,
                           char *err, size_t errlen);

int mxuti_fingerprint_pubkey(const char *pubkey_path,
                         char *out_hex, size_t out_hex_len,
                         char *err, size_t errlen);

#endif
