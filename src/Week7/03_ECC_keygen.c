/***************************************************************************************************
 * @file    03_ECC_keygen.c
 * @brief   Week 7 study example: generate an ECC P-256 key pair for ECDSA signatures.
 *
 * Week 5 already generated P-256 keys for ECIES encrypt and decrypt.
 * Week 6 used P-256 for ECDH key agreement.
 * Week 7 uses the same kind of P-256 key pair for a different job:
 * the private key signs, and the public key verifies.
 *
 * This program generates the key pair and writes:
 *   week7_ecc_public.pem
 *   week7_ecc_private.pem
 *
 * The next program, 04_ECDSA_sign.c, loads these files to sign and verify.
 *
 * Main wolfCrypt ECC APIs used in this file:
 *
 *   wc_InitRng(rng)
 *     Initialize the random number generator.
 *     ECC key generation needs random bytes.
 *     Return 0 on success.
 *
 *   wc_ecc_init(key)
 *     Initialize the ECC key object.
 *     Return 0 on success.
 *
 *   wc_ecc_make_key_ex(rng, keysize, key, curve_id)
 *     Generate an ECC key pair on the named curve.
 *     keysize is 32 bytes for P-256.
 *     curve_id is ECC_SECP256R1 for P-256.
 *     Return 0 on success.
 *
 *   wc_ecc_size(key)
 *     Return the ECC key size in bytes. P-256 returns 32.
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
 *     Release the ECC key object.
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
#include <wolfssl/wolfcrypt/ecc.h>         /* Declares ecc_key and the wc_ecc_* APIs. */
#include <wolfssl/wolfcrypt/random.h>      /* Declares WC_RNG, wc_InitRng(), and wc_FreeRng(). */
#include <wolfssl/wolfcrypt/types.h>       /* Declares wolfCrypt types such as byte and word32. */

#define ECC_OK                   ((int32_t)0)
#define ECC_ERROR                ((int32_t)1)
#define ECC_KEY_BYTES            (32)
#define ECC_DER_MAX_BYTES        ((uint32_t)512U)
#define ECC_PEM_MAX_BYTES        ((uint32_t)1024U)

static const char ECC_PUBLIC_KEY_FILE[] = "week7_ecc_public.pem";
static const char ECC_PRIVATE_KEY_FILE[] = "week7_ecc_private.pem";

static int32_t write_file(const char *path, const uint8_t *data, uint32_t length);
static int32_t ecc_init_rng(WC_RNG *rng);
static int32_t ecc_make_keypair(ecc_key *key, WC_RNG *rng);
static int32_t ecc_der_to_pem_file(const uint8_t *der,
                                   uint32_t der_length,
                                   int pem_type,
                                   const char *path);
static int32_t ecc_save_public_key(ecc_key *key, const char *path);
static int32_t ecc_save_private_key(ecc_key *key, const char *path);

/***************************************************************************************************
 * @brief Write a byte buffer to a file.
 **************************************************************************************************/
static int32_t write_file(const char *path, const uint8_t *data, uint32_t length)
{
    int32_t status = ECC_ERROR;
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
                status = ECC_OK;
            }

            if (fclose(file_ptr) != 0)
            {
                status = ECC_ERROR;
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
static int32_t ecc_init_rng(WC_RNG *rng)
{
    int32_t status = ECC_ERROR;
    int wolf_status = 0;

    if (rng != NULL)
    {
        (void)memset(rng, 0, sizeof(*rng));

        /* Initialize the RNG used for ECC key generation. */
        wolf_status = wc_InitRng(rng);

        if (wolf_status == 0)
        {
            status = ECC_OK;
        }
        else
        {
            (void)printf("wc_InitRng failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Generate an ECC P-256 key pair.
 **************************************************************************************************/
static int32_t ecc_make_keypair(ecc_key *key, WC_RNG *rng)
{
    int32_t status = ECC_ERROR;
    int wolf_status = 0;

    if ((key != NULL) && (rng != NULL))
    {
        /* Generate the ECC public/private key pair on curve P-256. */
        wolf_status = wc_ecc_make_key_ex(rng,
                                         ECC_KEY_BYTES,
                                         key,
                                         (int)ECC_SECP256R1);

        if (wolf_status == 0)
        {
            status = ECC_OK;
        }
        else
        {
            (void)printf("ECC key generation failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Convert DER key bytes to PEM text and write the PEM file.
 **************************************************************************************************/
static int32_t ecc_der_to_pem_file(const uint8_t *der,
                                   uint32_t der_length,
                                   int pem_type,
                                   const char *path)
{
    int32_t status = ECC_ERROR;
    int pem_length = 0;
    uint8_t pem[ECC_PEM_MAX_BYTES];

    (void)memset(pem, 0, sizeof(pem));

    if ((der != NULL) && (path != NULL) && (der_length > 0U))
    {
        /* Convert the DER key bytes into PEM text. */
        pem_length = wc_DerToPem(der,
                                 der_length,
                                 pem,
                                 ECC_PEM_MAX_BYTES,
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
 * @brief Save the ECC public key to a PEM file.
 **************************************************************************************************/
static int32_t ecc_save_public_key(ecc_key *key, const char *path)
{
    int32_t status = ECC_ERROR;
    int der_length = 0;
    uint8_t der[ECC_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((key != NULL) && (path != NULL))
    {
        /* Export the public key as DER. Success returns the DER length. */
        der_length = wc_EccPublicKeyToDer(key, der, ECC_DER_MAX_BYTES, 1);

        if (der_length > 0)
        {
            status = ecc_der_to_pem_file(der,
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
 * @brief Save the ECC private key to a PEM file.
 **************************************************************************************************/
static int32_t ecc_save_private_key(ecc_key *key, const char *path)
{
    int32_t status = ECC_ERROR;
    int der_length = 0;
    uint8_t der[ECC_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((key != NULL) && (path != NULL))
    {
        /* Export the private key as DER. Success returns the DER length. */
        der_length = wc_EccKeyToDer(key, der, ECC_DER_MAX_BYTES);

        if (der_length > 0)
        {
            status = ecc_der_to_pem_file(der,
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
 * @brief Generate a P-256 key pair and save the public and private keys to files.
 **************************************************************************************************/
int main(void)
{
    int32_t status = ECC_ERROR;
    WC_RNG rng;
    ecc_key key;
    int rng_ready = 0;
    int ecc_ready = 0;
    int key_size = 0;

    (void)memset(&rng, 0, sizeof(rng));
    (void)memset(&key, 0, sizeof(ecc_key));

    (void)printf("========================================\n");
    (void)printf("Week 7 ECC P-256 Key Generation\n");
    (void)printf("========================================\n");

    /* Calls wc_InitRng() so key generation has random bytes. */
    status = ecc_init_rng(&rng);

    if (status == ECC_OK)
    {
        rng_ready = 1;

        /* Initialize the ECC key object. */
        if (wc_ecc_init(&key) == 0)
        {
            ecc_ready = 1;
        }
        else
        {
            (void)printf("wc_ecc_init failed\n");
            status = ECC_ERROR;
        }
    }

    if (status == ECC_OK)
    {
        (void)printf("Generating ECC P-256 key pair...\n");

        /* Calls wc_ecc_make_key_ex() for curve P-256. */
        status = ecc_make_keypair(&key, &rng);
    }

    if (status == ECC_OK)
    {
        /* Read the ECC key size in bytes. P-256 should report 32. */
        key_size = wc_ecc_size(&key);

        if (key_size != ECC_KEY_BYTES)
        {
            (void)printf("Unexpected ECC key size: %d\n", key_size);
            status = ECC_ERROR;
        }
    }

    if (status == ECC_OK)
    {
        /* Save the public key so it can be shared. Verify needs this. */
        status = ecc_save_public_key(&key, ECC_PUBLIC_KEY_FILE);
    }

    if (status == ECC_OK)
    {
        /* Save the private key. This file must stay secret. Sign needs this. */
        status = ecc_save_private_key(&key, ECC_PRIVATE_KEY_FILE);
    }

    if (status == ECC_OK)
    {
        (void)printf("ECC key pair  : generated\n");
        (void)printf("Curve         : P-256\n");
        (void)printf("Key size      : %d bytes\n", key_size);
        (void)printf("Public key    : %s\n", ECC_PUBLIC_KEY_FILE);
        (void)printf("Private key   : %s\n", ECC_PRIVATE_KEY_FILE);
        (void)printf("Week 5 job    : ECIES hide a short message\n");
        (void)printf("Week 6 job    : ECDH shared secret\n");
        (void)printf("Week 7 job    : private sign, public verify\n");
        (void)printf("Next step     : ./04_ECDSA_sign\n");
    }

    if (ecc_ready != 0)
    {
        /* Release the ECC key object. */
        (void)wc_ecc_free(&key);
    }

    if (rng_ready != 0)
    {
        /* Release the RNG. */
        (void)wc_FreeRng(&rng);
    }

    return (status == ECC_OK) ? 0 : 1;
}
