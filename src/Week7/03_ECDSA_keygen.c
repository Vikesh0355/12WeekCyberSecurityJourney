/***************************************************************************************************
 * @file    03_ECDSA_keygen.c
 * @brief   Week 7 study example: generate a P-256 key pair for ECDSA signatures.
 *
 * Week 7 has two elliptic-curve signature families. They are not the same:
 *   ECDSA on P-256     this file, then 04_ECDSA_sign.c
 *   EdDSA / Ed25519    reviewed later, from the Week 5 preview
 *
 * This program generates a P-256 key pair for ECDSA and writes:
 *   week7_ecdsa_public.pem
 *   week7_ecdsa_private.pem
 *
 * The next program, 04_ECDSA_sign.c, loads these files to sign and verify.
 * These keys are not Ed25519 keys.
 *
 * Main wolfCrypt ECC APIs used in this file:
 *
 *   wc_InitRng(rng)
 *     Initialize the random number generator.
 *     P-256 key generation needs random bytes.
 *     Return 0 on success.
 *
 *   wc_ecc_init(key)
 *     Initialize the P-256 key object.
 *     Return 0 on success.
 *
 *   wc_ecc_make_key_ex(rng, keysize, key, curve_id)
 *     Generate a P-256 key pair.
 *     keysize is 32 bytes for P-256.
 *     curve_id is ECC_SECP256R1 for P-256.
 *     Return 0 on success.
 *
 *   wc_ecc_size(key)
 *     Return the key size in bytes. P-256 returns 32.
 *
 *   wc_EccPublicKeyToDer(key, output, outLen, with_AlgCurve)
 *     Export the public key as DER bytes.
 *     with_AlgCurve = 1 writes a SubjectPublicKeyInfo public key.
 *     Return the DER length on success.
 *     Return a negative value on failure.
 *
 *   wc_EccKeyToDer(key, output, outLen)
 *     Export the private key as DER bytes.
 *     Return the DER length on success.
 *     Return a negative value on failure.
 *
 *   wc_DerToPem(der, derSz, output, outSz, type)
 *     Convert DER key bytes into PEM text.
 *     Return the PEM length on success.
 *     Return a negative value on failure.
 *
 *   wc_ecc_free(key)
 *     Release the P-256 key object.
 *
 *   wc_FreeRng(rng)
 *     Release the random number generator.
 *
 * Coding notes (MISRA C):
 * - Named constants instead of magic numbers
 * - Fixed-width integer types
 * - All API return values checked
 * - Pointer parameters that are not modified are const
 * - One exit point per function
 * - Braces on every if / for / while
 **************************************************************************************************/

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <wolfssl/options.h>               /* Generated wolfSSL build options, including HAVE_ECC. */
#include <wolfssl/wolfcrypt/asn_public.h>  /* Declares ECC DER export, wc_DerToPem(), and PEM types. */
#include <wolfssl/wolfcrypt/ecc.h>         /* Declares ecc_key and the wc_ecc_* P-256 APIs. */
#include <wolfssl/wolfcrypt/random.h>      /* Declares WC_RNG, wc_InitRng(), and wc_FreeRng(). */
#include <wolfssl/wolfcrypt/types.h>       /* Declares wolfCrypt types such as byte and word32. */

#define ECDSA_OK                 ((int32_t)0)
#define ECDSA_ERROR              ((int32_t)1)
#define ECDSA_KEY_BYTES          (32)
#define ECDSA_DER_MAX_BYTES      ((uint32_t)512U)
#define ECDSA_PEM_MAX_BYTES      ((uint32_t)1024U)

static const char ECDSA_PUBLIC_KEY_FILE[] = "week7_ecdsa_public.pem";
static const char ECDSA_PRIVATE_KEY_FILE[] = "week7_ecdsa_private.pem";

static int32_t write_file(const char *path, const uint8_t *data, uint32_t length);
static int32_t ecdsa_init_rng(WC_RNG *rng);
static int32_t ecdsa_make_keypair(ecc_key *key, WC_RNG *rng);
static int32_t ecdsa_der_to_pem_file(const uint8_t *der,
                                     uint32_t der_length,
                                     int pem_type,
                                     const char *path);
static int32_t ecdsa_save_public_key(ecc_key *key, const char *path);
static int32_t ecdsa_save_private_key(ecc_key *key, const char *path);

/***************************************************************************************************
 * @brief Write a byte buffer to a file.
 **************************************************************************************************/
static int32_t write_file(const char *path, const uint8_t *data, uint32_t length)
{
    int32_t status = ECDSA_ERROR;
    FILE *file_ptr = NULL;
    size_t written = 0U;

    if ((path != NULL) && (data != NULL) && (length > 0U))
    {
        file_ptr = fopen(path, "wb");

        if (file_ptr != NULL)
        {
            written = fwrite(data, 1U, (size_t)length, file_ptr);

            if (written == (size_t)length)
            {
                status = ECDSA_OK;
            }

            if (fclose(file_ptr) != 0)
            {
                status = ECDSA_ERROR;
            }
        }
        else
        {
            (void)printf("Failed to create %s\n", path);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Initialize the wolfCrypt random number generator.
 **************************************************************************************************/
static int32_t ecdsa_init_rng(WC_RNG *rng)
{
    int32_t status = ECDSA_ERROR;
    int wolf_status = 0;

    if (rng != NULL)
    {
        (void)memset(rng, 0, sizeof(*rng));

        /* Initialize the RNG used for P-256 key generation. */
        wolf_status = wc_InitRng(rng);

        if (wolf_status == 0)
        {
            status = ECDSA_OK;
        }
        else
        {
            (void)printf("wc_InitRng failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Generate a P-256 key pair for ECDSA.
 **************************************************************************************************/
static int32_t ecdsa_make_keypair(ecc_key *key, WC_RNG *rng)
{
    int32_t status = ECDSA_ERROR;
    int wolf_status = 0;

    if ((key != NULL) && (rng != NULL))
    {
        /* Generate the P-256 public/private key pair used by ECDSA. */
        wolf_status = wc_ecc_make_key_ex(rng,
                                         ECDSA_KEY_BYTES,
                                         key,
                                         (int)ECC_SECP256R1);

        if (wolf_status == 0)
        {
            status = ECDSA_OK;
        }
        else
        {
            (void)printf("ECDSA P-256 key generation failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Convert DER key bytes to PEM text and write the PEM file.
 **************************************************************************************************/
static int32_t ecdsa_der_to_pem_file(const uint8_t *der,
                                     uint32_t der_length,
                                     int pem_type,
                                     const char *path)
{
    int32_t status = ECDSA_ERROR;
    int pem_length = 0;
    uint8_t pem[ECDSA_PEM_MAX_BYTES];

    (void)memset(pem, 0, sizeof(pem));

    if ((der != NULL) && (path != NULL) && (der_length > 0U))
    {
        /* Convert the DER key bytes into PEM text. */
        pem_length = wc_DerToPem(der,
                                 der_length,
                                 pem,
                                 ECDSA_PEM_MAX_BYTES,
                                 pem_type);

        if (pem_length > 0)
        {
            status = write_file(path, pem, (uint32_t)pem_length);
        }
        else
        {
            (void)printf("wc_DerToPem failed: %d\n", pem_length);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Save the ECDSA public key to a PEM file.
 **************************************************************************************************/
static int32_t ecdsa_save_public_key(ecc_key *key, const char *path)
{
    int32_t status = ECDSA_ERROR;
    int der_length = 0;
    uint8_t der[ECDSA_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((key != NULL) && (path != NULL))
    {
        /* Export the public key as DER. Success returns the DER length. */
        der_length = wc_EccPublicKeyToDer(key, der, ECDSA_DER_MAX_BYTES, 1);

        if (der_length > 0)
        {
            status = ecdsa_der_to_pem_file(der,
                                           (uint32_t)der_length,
                                           PUBLICKEY_TYPE,
                                           path);
        }
        else
        {
            (void)printf("wc_EccPublicKeyToDer failed: %d\n", der_length);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Save the ECDSA private key to a PEM file.
 **************************************************************************************************/
static int32_t ecdsa_save_private_key(ecc_key *key, const char *path)
{
    int32_t status = ECDSA_ERROR;
    int der_length = 0;
    uint8_t der[ECDSA_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((key != NULL) && (path != NULL))
    {
        /* Export the private key as DER. Success returns the DER length. */
        der_length = wc_EccKeyToDer(key, der, ECDSA_DER_MAX_BYTES);

        if (der_length > 0)
        {
            status = ecdsa_der_to_pem_file(der,
                                           (uint32_t)der_length,
                                           ECC_PRIVATEKEY_TYPE,
                                           path);
        }
        else
        {
            (void)printf("wc_EccKeyToDer failed: %d\n", der_length);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Generate a P-256 ECDSA key pair and save the public and private keys.
 **************************************************************************************************/
int main(void)
{
    int32_t status = ECDSA_ERROR;
    WC_RNG rng;
    ecc_key key;
    int rng_ready = 0;
    int key_ready = 0;
    int key_size = 0;

    (void)memset(&rng, 0, sizeof(rng));
    (void)memset(&key, 0, sizeof(ecc_key));

    (void)printf("========================================\n");
    (void)printf("Week 7 ECDSA P-256 Key Generation\n");
    (void)printf("========================================\n");
    (void)printf("Algorithm     : ECDSA on P-256\n");
    (void)printf("Not this demo : EdDSA / Ed25519\n");

    /* Calls wc_InitRng() so key generation has random bytes. */
    status = ecdsa_init_rng(&rng);

    if (status == ECDSA_OK)
    {
        rng_ready = 1;

        /* Initialize the P-256 key object. */
        if (wc_ecc_init(&key) == 0)
        {
            key_ready = 1;
        }
        else
        {
            (void)printf("wc_ecc_init failed\n");
            status = ECDSA_ERROR;
        }
    }

    if (status == ECDSA_OK)
    {
        (void)printf("Generating ECDSA P-256 key pair...\n");

        /* Calls wc_ecc_make_key_ex() for curve P-256. */
        status = ecdsa_make_keypair(&key, &rng);
    }

    if (status == ECDSA_OK)
    {
        /* Read the key size in bytes. P-256 should report 32. */
        key_size = wc_ecc_size(&key);

        if (key_size != ECDSA_KEY_BYTES)
        {
            (void)printf("Unexpected P-256 key size: %d\n", key_size);
            status = ECDSA_ERROR;
        }
    }

    if (status == ECDSA_OK)
    {
        /* Save the public key so it can be shared. Verify needs this. */
        status = ecdsa_save_public_key(&key, ECDSA_PUBLIC_KEY_FILE);
    }

    if (status == ECDSA_OK)
    {
        /* Save the private key. This file must stay secret. Sign needs this. */
        status = ecdsa_save_private_key(&key, ECDSA_PRIVATE_KEY_FILE);
    }

    if (status == ECDSA_OK)
    {
        (void)printf("ECDSA key pair: generated\n");
        (void)printf("Curve         : P-256\n");
        (void)printf("Key size      : %d bytes\n", key_size);
        (void)printf("Public key    : %s\n", ECDSA_PUBLIC_KEY_FILE);
        (void)printf("Private key   : %s\n", ECDSA_PRIVATE_KEY_FILE);
        (void)printf("Week 7 job    : ECDSA private sign, public verify\n");
        (void)printf("Next step     : ./04_ECDSA_sign\n");
    }

    if (key_ready != 0)
    {
        /* Release the P-256 key object. */
        (void)wc_ecc_free(&key);
    }

    if (rng_ready != 0)
    {
        /* Release the RNG. */
        (void)wc_FreeRng(&rng);
    }

    return (status == ECDSA_OK) ? 0 : 1;
}
