/***************************************************************************************************
 * @file    01_RSA_keygen.c
 * @brief   Week 7 study example: generate an RSA-2048 key pair for signatures.
 *
 * Week 5 already generated RSA keys for encrypt and decrypt.
 * Week 7 uses the same kind of RSA-2048 key pair for a different job:
 * the private key signs, and the public key verifies.
 *
 * This program generates the key pair and writes:
 *   week7_rsa_public.pem
 *   week7_rsa_private.pem
 *
 * The next program, 02_RSA_sign.c, loads these files to sign and verify.
 *
 * Main wolfCrypt RSA APIs used in this file:
 *
 *   wc_InitRng(rng)
 *     Initialize the random number generator.
 *     RSA key generation needs random bytes.
 *     Return 0 on success.
 *
 *   wc_InitRsaKey(key, heap)
 *     Initialize the RSA key object.
 *     Return 0 on success.
 *
 *   wc_MakeRsaKey(key, size, e, rng)
 *     Generate an RSA key pair.
 *     size is the modulus length in bits. This example uses 2048.
 *     e is the public exponent. This example uses WC_RSA_EXPONENT (65537).
 *     Return 0 on success.
 *
 *   wc_RsaEncryptSize(key)
 *     Return the RSA modulus size in bytes. RSA-2048 returns 256.
 *     An RSA-2048 signature is also 256 bytes.
 *
 *   wc_RsaKeyToPublicDer(key, output, outLen)
 *     Export the public key as DER bytes.
 *     Return the DER length on success.
 *
 *   wc_RsaKeyToDer(key, output, outLen)
 *     Export the private key as DER bytes.
 *     Return the DER length on success.
 *
 *   wc_DerToPem(der, derSz, output, outSz, type)
 *     Convert DER key bytes into PEM text.
 *     Return the PEM length on success.
 *
 *   wc_FreeRsaKey(key)
 *     Release the RSA key object.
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

#include <wolfssl/options.h>               /* Generated wolfSSL build options, including WOLFSSL_KEY_GEN. */
#include <wolfssl/wolfcrypt/asn_public.h>  /* Declares wc_DerToPem() and PEM type values. */
#include <wolfssl/wolfcrypt/random.h>      /* Declares WC_RNG, wc_InitRng(), and wc_FreeRng(). */
#include <wolfssl/wolfcrypt/rsa.h>         /* Declares RsaKey and the wc_MakeRsaKey APIs. */
#include <wolfssl/wolfcrypt/types.h>       /* Declares wolfCrypt types such as byte and word32. */

#define RSA_OK                   ((int32_t)0)
#define RSA_ERROR                ((int32_t)1)
#define RSA_KEY_BITS             (2048)
#define RSA_DER_MAX_BYTES        ((uint32_t)2048U)
#define RSA_PEM_MAX_BYTES        ((uint32_t)4096U)

static const char RSA_PUBLIC_KEY_FILE[] = "week7_rsa_public.pem";
static const char RSA_PRIVATE_KEY_FILE[] = "week7_rsa_private.pem";

static int32_t write_file(const char *path, const uint8_t *data, uint32_t length);
static int32_t rsa_init_rng(WC_RNG *rng);
static int32_t rsa_make_keypair(RsaKey *rsa_key, WC_RNG *rng);
static int32_t rsa_der_to_pem_file(const uint8_t *der,
                                   uint32_t der_length,
                                   int pem_type,
                                   const char *path);
static int32_t rsa_save_public_key(RsaKey *rsa_key, const char *path);
static int32_t rsa_save_private_key(RsaKey *rsa_key, const char *path);

/***************************************************************************************************
 * @brief Write a byte buffer to a file.
 **************************************************************************************************/
static int32_t write_file(const char *path, const uint8_t *data, uint32_t length)
{
    int32_t status = RSA_ERROR;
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
                status = RSA_OK;
            }

            if (fclose(file_ptr) != 0)
            {
                status = RSA_ERROR;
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
static int32_t rsa_init_rng(WC_RNG *rng)
{
    int32_t status = RSA_ERROR;
    int wolf_status = 0;

    if (rng != NULL)
    {
        (void)memset(rng, 0, sizeof(*rng));

        /* Initialize the RNG used for RSA key generation. */
        wolf_status = wc_InitRng(rng);

        if (wolf_status == 0)
        {
            status = RSA_OK;
        }
        else
        {
            (void)printf("wc_InitRng failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Generate an RSA-2048 key pair.
 **************************************************************************************************/
static int32_t rsa_make_keypair(RsaKey *rsa_key, WC_RNG *rng)
{
    int32_t status = RSA_ERROR;
    int wolf_status = 0;

    if ((rsa_key != NULL) && (rng != NULL))
    {
        /* Generate the RSA public/private key pair. */
        wolf_status = wc_MakeRsaKey(rsa_key, RSA_KEY_BITS, WC_RSA_EXPONENT, rng);

        if (wolf_status == 0)
        {
            status = RSA_OK;
        }
        else
        {
            (void)printf("RSA key generation failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Convert DER key bytes to PEM text and write the PEM file.
 **************************************************************************************************/
static int32_t rsa_der_to_pem_file(const uint8_t *der,
                                   uint32_t der_length,
                                   int pem_type,
                                   const char *path)
{
    int32_t status = RSA_ERROR;
    int pem_length = 0;
    uint8_t pem[RSA_PEM_MAX_BYTES];

    (void)memset(pem, 0, sizeof(pem));

    if ((der != NULL) && (path != NULL) && (der_length > 0U))
    {
        /* Convert the DER key bytes into PEM text. */
        pem_length = wc_DerToPem(der,
                                 der_length,
                                 pem,
                                 RSA_PEM_MAX_BYTES,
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
 * @brief Save the RSA public key to a PEM file.
 **************************************************************************************************/
static int32_t rsa_save_public_key(RsaKey *rsa_key, const char *path)
{
    int32_t status = RSA_ERROR;
    int der_length = 0;
    uint8_t der[RSA_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((rsa_key != NULL) && (path != NULL))
    {
        /* Export the public key as DER. Success returns the DER length. */
        der_length = wc_RsaKeyToPublicDer(rsa_key, der, RSA_DER_MAX_BYTES);

        if (der_length > 0)
        {
            status = rsa_der_to_pem_file(der,
                                         (uint32_t)der_length,
                                         PUBLICKEY_TYPE,
                                         path);
        }
        else
        {
            (void)printf("wc_RsaKeyToPublicDer failed: %d\n", der_length);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Save the RSA private key to a PEM file.
 **************************************************************************************************/
static int32_t rsa_save_private_key(RsaKey *rsa_key, const char *path)
{
    int32_t status = RSA_ERROR;
    int der_length = 0;
    uint8_t der[RSA_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((rsa_key != NULL) && (path != NULL))
    {
        /* Export the private key as DER. Success returns the DER length. */
        der_length = wc_RsaKeyToDer(rsa_key, der, RSA_DER_MAX_BYTES);

        if (der_length > 0)
        {
            status = rsa_der_to_pem_file(der,
                                         (uint32_t)der_length,
                                         PRIVATEKEY_TYPE,
                                         path);
        }
        else
        {
            (void)printf("wc_RsaKeyToDer failed: %d\n", der_length);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Generate an RSA key pair and save the public and private keys to files.
 **************************************************************************************************/
int main(void)
{
    int32_t status = RSA_ERROR;
    WC_RNG rng;
    RsaKey rsa_key;
    int rng_ready = 0;
    int rsa_ready = 0;
    int modulus_size = 0;

    (void)memset(&rng, 0, sizeof(rng));
    (void)memset(&rsa_key, 0, sizeof(rsa_key));

    (void)printf("========================================\n");
    (void)printf("Week 7 RSA-2048 Key Generation\n");
    (void)printf("========================================\n");

    /* Calls wc_InitRng() so key generation has random bytes. */
    status = rsa_init_rng(&rng);

    if (status == RSA_OK)
    {
        rng_ready = 1;

        /* Initialize the RSA key object. */
        if (wc_InitRsaKey(&rsa_key, NULL) == 0)
        {
            rsa_ready = 1;
        }
        else
        {
            (void)printf("wc_InitRsaKey failed\n");
            status = RSA_ERROR;
        }
    }

    if (status == RSA_OK)
    {
        (void)printf("Generating RSA-2048 key pair...\n");

        /* Calls wc_MakeRsaKey(). */
        status = rsa_make_keypair(&rsa_key, &rng);
    }

    if (status == RSA_OK)
    {
        /* Read the RSA modulus size in bytes. RSA-2048 should report 256. */
        modulus_size = wc_RsaEncryptSize(&rsa_key);

        if (modulus_size <= 0)
        {
            (void)printf("wc_RsaEncryptSize failed: %d\n", modulus_size);
            status = RSA_ERROR;
        }
    }

    if (status == RSA_OK)
    {
        /* Save the public key so it can be shared. Verify needs this. */
        status = rsa_save_public_key(&rsa_key, RSA_PUBLIC_KEY_FILE);
    }

    if (status == RSA_OK)
    {
        /* Save the private key. This file must stay secret. Sign needs this. */
        status = rsa_save_private_key(&rsa_key, RSA_PRIVATE_KEY_FILE);
    }

    if (status == RSA_OK)
    {
        (void)printf("RSA key pair  : generated\n");
        (void)printf("Modulus size  : %d bytes\n", modulus_size);
        (void)printf("Signature size: %d bytes\n", modulus_size);
        (void)printf("Public key    : %s\n", RSA_PUBLIC_KEY_FILE);
        (void)printf("Private key   : %s\n", RSA_PRIVATE_KEY_FILE);
        (void)printf("Week 5 job    : public encrypt, private decrypt\n");
        (void)printf("Week 7 job    : private sign, public verify\n");
        (void)printf("Next step     : ./02_RSA_sign\n");
    }

    if (rsa_ready != 0)
    {
        /* Release the RSA key object. */
        (void)wc_FreeRsaKey(&rsa_key);
    }

    if (rng_ready != 0)
    {
        /* Release the RNG. */
        (void)wc_FreeRng(&rng);
    }

    return (status == RSA_OK) ? 0 : 1;
}
