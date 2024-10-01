// Copyright (c) 2019, the Dart project authors.  Please see the AUTHORS file
// for details. All rights reserved. Use of this source code is governed by a
// BSD-style license that can be found in the LICENSE file.

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <assert.h>
#include "hmac_drbg.h"

#include <openssl/aes.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

int SHA256BlockSize = 512;
int SHA256OutSize = 256;
int SHA256HmacStrength = 192;
int SHA256PadLength = 64;


HmacDRBG* hmacdrbg_new() {
    return (HmacDRBG*) malloc(sizeof(HmacDRBG));
}

void hmacdrbg_free(HmacDRBG* drbg) {
    if (drbg != NULL) {
        if (drbg->K != NULL) {
            free(drbg->K);
            drbg->K = NULL;  // Set to NULL after free to avoid double-free
        }
        if (drbg->V != NULL) {
            free(drbg->V);
            drbg->V = NULL;  // Set to NULL after free to avoid double-free
        }
        free(drbg);
    }
}

// HMAC function using OpenSSL
void hmac(const EVP_MD *md, unsigned char *key, int key_len, unsigned char *data, int data_len, unsigned char *out) {
    unsigned int out_len;
    HMAC(md, key, key_len, data, data_len, out, &out_len);
}

// Update function for HmacDRBG
void hmacdrbg_update(HmacDRBG *drbg, unsigned char *seed, size_t seed_len) {
    assert(drbg->outLen <= EVP_MAX_MD_SIZE);
    
    // K = HMAC(K, V || 0x00 || seed)
    // total = V || 0x00 || seed
    size_t total_len = drbg->outLen + 1 + (seed && seed_len > 0 ? seed_len :0);
    unsigned char *total = (unsigned char *)malloc(total_len);
    memcpy(total, drbg->V, drbg->outLen);
    if (seed && seed_len > 0) {
        memcpy(total + drbg->outLen + 1, seed, seed_len);
    }
    hmac(drbg->hash, drbg->K, drbg->outLen, total, total_len, drbg->K);

    // V = HMAC(K, V)
    hmac(drbg->hash, drbg->K, drbg->outLen, drbg->V, drbg->outLen, drbg->V);
    free(total);
    
    // If seed is provided, do the update again with 0x01
    if (seed && seed_len > 0) {
        // K = HMAC(K, V || 0x01 || seed)
        // total = V || 0x01 || seed
        size_t total_len = drbg->outLen + 1 + (seed && seed_len > 0 ? seed_len :0);
        unsigned char *total = (unsigned char *)malloc(total_len);
        memcpy(total, drbg->V, drbg->outLen);
        total[drbg->outLen] = 0x01;
        memcpy(total + drbg->outLen + 1, seed, seed_len);
        hmac(drbg->hash, drbg->K, drbg->outLen, total, total_len, drbg->K);

        // V = HMAC(K, V)
        hmac(drbg->hash, drbg->K, drbg->outLen, drbg->V, drbg->outLen, drbg->V);
        free(total);
    }
}

// Initialization of HmacDRBG
void hmacdrbg_init(HmacDRBG *drbg, unsigned char *entropy, size_t entropy_len, unsigned char *nonce, size_t nonce_len, unsigned char *pers, size_t pers_len, size_t minEntropyOption) {
    drbg->minEntropy = (minEntropyOption > 0) ? minEntropyOption : SHA256HmacStrength;
    assert(entropy_len >= drbg->minEntropy/8);
    
    // Creation of the seed = entropy || nonce || pers
    size_t seed_len = entropy_len + nonce_len + pers_len;
    unsigned char *seed = (unsigned char *)malloc(seed_len);
    if (seed == NULL) {
        // Handle allocation failure
        perror("malloc failed for seed");
        exit(1);
    }
    memcpy(seed, entropy, entropy_len);
    memcpy(seed + entropy_len, nonce, nonce_len);
    memcpy(seed + entropy_len + nonce_len, pers, pers_len);

    drbg->hash = EVP_sha256();
    drbg->minEntropy = (minEntropyOption > 0) ? minEntropyOption : SHA256HmacStrength;
    drbg->outLen = EVP_MD_size(EVP_sha256());
    drbg->K = (unsigned char*)malloc(drbg->outLen);
    if (drbg->K == NULL) {
        // Handle allocation failure
        perror("malloc failed for K");
        free(seed);
        exit(1);
    }

    drbg->V = (unsigned char*)malloc(drbg->outLen);
    if (drbg->V == NULL) {
        // Handle allocation failure
        perror("malloc failed for V");
        free(seed);
        free(drbg->K); // Avoid memory leak
        exit(1);
    }

    for(size_t i = 0; i< drbg->outLen; i++){
        drbg->K[i] = 0x00;
        drbg->V[i] = 0x01;
    }

    // Update K and V with the seed
    hmacdrbg_update(drbg, seed, seed_len);

    drbg->reseed = 1ULL;
    drbg->reseedInterval = (1ULL << 48); // 2^48

    free(seed);
}

// Reseed function for HmacDRBG
void hmacdrbg_reseed(HmacDRBG *drbg, unsigned char *entropy, size_t entropy_len, unsigned char *additional, size_t additional_len) {
    // Assert that entropy is sufficient
    assert(entropy_len >= (drbg->minEntropy / 8));

    // Concatenate entropy and additional data (if provided)
    size_t seed_len = entropy_len + (additional ? additional_len : 0);
    unsigned char seed[seed_len];

    memcpy(seed, entropy, entropy_len);
    if (additional) {
        memcpy(seed + entropy_len, additional, additional_len);
    }

    // Update the internal state with the new seed
    hmacdrbg_update(drbg, seed, seed_len);

    // Reset reseed counter
    drbg->reseed = 1;
}

// Generate function for HmacDRBG
void hmacdrbg_generate(HmacDRBG *drbg, unsigned char *out, size_t out_len, unsigned char *additional, size_t additional_len) {
    unsigned char temp[EVP_MAX_MD_SIZE];
    size_t generated = 0;

    if (drbg->reseed > drbg->reseedInterval) {
        fprintf(stderr, "Reseed required\n");
        return;
    }
    // If additional data is provided, update the state
    if (additional && additional_len > 0) {
        hmacdrbg_update(drbg, additional, additional_len);
    }

    // Generate the required number of bytes
    while (generated < out_len) {
        hmac(drbg->hash, drbg->K, drbg->outLen, drbg->V, drbg->outLen, temp);
        size_t to_copy = (out_len - generated > drbg->outLen) ? drbg->outLen : (out_len - generated);
        memcpy(out + generated, temp, to_copy);
        generated += to_copy;
        hmac(drbg->hash, drbg->K, drbg->outLen, drbg->V, drbg->outLen, drbg->V);
    }

    // Update state again
    hmacdrbg_update(drbg, additional, additional_len);

    // Increase reseed counter
    drbg->reseed++;
}

int main(){
}
