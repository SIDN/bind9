/*
 * Copyright (C) Internet Systems Consortium, Inc. ("ISC")
 *
 * SPDX-License-Identifier: MPL-2.0
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, you can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * See the COPYRIGHT file distributed with this work for additional
 * information regarding copyright ownership.
 */

#include <stdio.h>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/opensslv.h>
#include <openssl/param_build.h>

/*
 *  The ML-DSA-44 test vectors used by lib/dns/opensslmldsa_link.c were
 *  generated with this program (OpenSSL 3.5 or newer required).  The key
 *  is derived deterministically from a fixed seed and the signature is
 *  produced with the deterministic variant of ML-DSA so that rerunning
 *  the program reproduces the same vectors.
 *
 *  e.g.
 *          cc util/gen-mldsa-vectors.c -I /opt/local/include \
 *                  -L /opt/local/lib -lcrypto
 */

static void
print_array(const char *name, const unsigned char *buf, size_t len) {
	printf("static const unsigned char %s[] =", name);
	for (size_t i = 0; i < len; i++) {
		if (i % 12 == 0) {
			printf("\n\t\"");
		}
		printf("\\x%02x", buf[i]);
		if (i % 12 == 11 || i == len - 1) {
			printf("\"");
		}
	}
	printf(";\n");
}

int
main(void) {
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-44", NULL);
	EVP_PKEY *pkey = NULL;
	EVP_MD_CTX *evp_md_ctx = EVP_MD_CTX_create();
	unsigned char seed[32];
	unsigned char pub[1312];
	unsigned char sig[2420];
	size_t bytes;
	int deterministic = 1;
	OSSL_PARAM key_params[2];
	OSSL_PARAM sig_params[2];

	for (size_t i = 0; i < sizeof(seed); i++) {
		seed[i] = 0xa0 + i;
	}

	if (ctx == NULL || evp_md_ctx == NULL) {
		ERR_clear_error();
		return 1;
	}

	key_params[0] = OSSL_PARAM_construct_octet_string(
		OSSL_PKEY_PARAM_ML_DSA_SEED, seed, sizeof(seed));
	key_params[1] = OSSL_PARAM_construct_end();

	if (EVP_PKEY_fromdata_init(ctx) != 1 ||
	    EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, key_params) != 1 ||
	    pkey == NULL)
	{
		ERR_clear_error();
		return 1;
	}

	bytes = sizeof(pub);
	if (EVP_PKEY_get_raw_public_key(pkey, pub, &bytes) != 1) {
		ERR_clear_error();
		return 1;
	}
	print_array("mldsa44_pub", pub, bytes);

	sig_params[0] = OSSL_PARAM_construct_int(
		OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic);
	sig_params[1] = OSSL_PARAM_construct_end();

	bytes = sizeof(sig);
	if (EVP_DigestSignInit_ex(evp_md_ctx, NULL, NULL, NULL, NULL, pkey,
				  sig_params) != 1 ||
	    EVP_DigestSign(evp_md_ctx, sig, &bytes, (const unsigned char *)"test",
			   4) != 1)
	{
		ERR_clear_error();
		return 1;
	}
	print_array("mldsa44_sig", sig, bytes);

	EVP_MD_CTX_free(evp_md_ctx);
	EVP_PKEY_free(pkey);
	EVP_PKEY_CTX_free(ctx);

	return 0;
}
