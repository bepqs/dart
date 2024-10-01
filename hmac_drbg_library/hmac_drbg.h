// Copyright (c) 2019, the Dart project authors.  Please see the AUTHORS file
// for details. All rights reserved. Use of this source code is governed by a
// BSD-style license that can be found in the LICENSE file.

#include <openssl/evp.h>

typedef struct {
    const EVP_MD *hash; // Hash function
    unsigned char *K;    // Key
    unsigned char *V;    // Value
    int outLen;
    int minEntropy;
    unsigned long long reseed;
    unsigned long long reseedInterval;
} HmacDRBG;

void hmac(const EVP_MD *md, unsigned char *key, int key_len, unsigned char *data, int data_len, unsigned char *out);
void hmacdrbg_update(HmacDRBG *drbg, unsigned char *seed, size_t seed_len);
HmacDRBG* hmacdrbg_new();
void hmacdrbg_update(HmacDRBG *drbg, unsigned char *seed, size_t seed_len);
void hmacdrbg_init(HmacDRBG *drbg, unsigned char *entropy, size_t entropy_len, unsigned char *nonce, size_t nonce_len, unsigned char *pers, size_t pers_len, size_t minEntropyOption);
void hmacdrbg_reseed(HmacDRBG *drbg, unsigned char *entropy, size_t entropy_len, unsigned char *additional, size_t additional_len);
void hmacdrbg_generate(HmacDRBG *drbg, unsigned char *out, size_t out_len, unsigned char *additional, size_t additional_len);
