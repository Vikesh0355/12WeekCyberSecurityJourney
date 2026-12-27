/***************************************************************************************************
 * @file    05_Ed25519_keygen.c
 * @brief   Week 7 study example: generate an Ed25519 key pair and save it to files.
 *
 * Week 7 has three signature families. They are not the same:
 *   RSA-2048           01_RSA_keygen.c, then 02_RSA_sign.c
 *   ECDSA on P-256     03_ECDSA_keygen.c, then 04_ECDSA_sign.c
 *   EdDSA / Ed25519    this file, then 06_Ed25519_sign.c
 *
 * Ed25519 is an Edwards-curve signature algorithm. A key pair still has a
 * public key and a private key. The public key can be shared. The private key
 * must stay secret.
 *
 * Week 5 already previewed Ed25519. This Week 7 program writes its own files:
 *   week7_ed25519_public.pem
 *   week7_ed25519_private.pem
 *
 * These keys are not P-256 ECDSA keys. The next program, 06_Ed25519_sign.c,
 * loads these files to sign and verify.
 *
 * Main wolfCrypt Ed25519 APIs used in this file:
 *
 *   wc_InitRng(rng)
 *     Initialize the random number generator.
 *     Ed25519 key generation needs random bytes.
 *     Return 0 on success.
 *
 *   wc_ed25519_init(key)
 *     Initialize the Ed25519 key object.
 *     Return 0 on success.
 *
 *   wc_ed25519_make_key(rng, keysize, key)
 *     Generate an Ed25519 key pair.
 *     keysize is 32 bytes.
 *     Inside: random seed -> SHA-512 -> clamp -> A = a * B
 *     Return 0 on success.
 *
 *   wc_ed25519_size(key)
 *     Return the Ed25519 private-key size in bytes. This returns 32.
 *
 *   wc_Ed25519PublicKeyToDer(key, output, outLen, withAlg)
 *     Export the public key as DER bytes.
 *     withAlg = 1 writes a SubjectPublicKeyInfo public key.
 *     Return the DER length on success.
 *     Return a negative value on failure.
 *
 *   wc_Ed25519KeyToDer(key, output, outLen)
 *     Export the private key as DER bytes, including the public key.
 *     Return the DER length on success.
 *     Return a negative value on failure.
 *
 *   wc_DerToPem(der, derSz, output, outSz, type)
 *     Convert DER key bytes into PEM text.
 *     Return the PEM length on success.
 *     Return a negative value on failure.
 *
 *   wc_ed25519_free(key)
 *     Release the Ed25519 key object.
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

#include <wolfssl/options.h>               /* Generated wolfSSL build options, including HAVE_ED25519. */
#include <wolfssl/wolfcrypt/asn_public.h>  /* Declares Ed25519 DER export, wc_DerToPem(), and PEM types. */
#include <wolfssl/wolfcrypt/ed25519.h>     /* Declares ed25519_key and the wc_ed25519_* APIs. */
#include <wolfssl/wolfcrypt/random.h>      /* Declares WC_RNG, wc_InitRng(), and wc_FreeRng(). */
#include <wolfssl/wolfcrypt/types.h>       /* Declares wolfCrypt types such as byte and word32. */

#define ED25519_OK               ((int32_t)0)
#define ED25519_ERROR            ((int32_t)1)
#define ED25519_KEY_BYTES        (32)
#define ED25519_DER_MAX_BYTES    ((uint32_t)256U)
#define ED25519_PEM_MAX_BYTES    ((uint32_t)512U)

static const char ED25519_PUBLIC_KEY_FILE[] = "week7_ed25519_public.pem";
static const char ED25519_PRIVATE_KEY_FILE[] = "week7_ed25519_private.pem";

static int32_t write_file(const char *path, const uint8_t *data, uint32_t length);
static int32_t ed25519_init_rng(WC_RNG *rng);
static int32_t ed25519_make_keypair(ed25519_key *key, WC_RNG *rng);
static int32_t ed25519_der_to_pem_file(const uint8_t *der,
                                       uint32_t der_length,
                                       int pem_type,
                                       const char *path);
static int32_t ed25519_save_public_key(ed25519_key *key, const char *path);
static int32_t ed25519_save_private_key(ed25519_key *key, const char *path);

/***************************************************************************************************
 * @brief Write a byte buffer to a file.
 **************************************************************************************************/
static int32_t write_file(const char *path, const uint8_t *data, uint32_t length)
{
    int32_t status = ED25519_ERROR;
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
                status = ED25519_OK;
            }

            if (fclose(file_ptr) != 0)
            {
                status = ED25519_ERROR;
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
static int32_t ed25519_init_rng(WC_RNG *rng)
{
    int32_t status = ED25519_ERROR;
    int wolf_status = 0;

    if (rng != NULL)
    {
        (void)memset(rng, 0, sizeof(*rng));

        /* Initialize the RNG used for Ed25519 key generation. */
        wolf_status = wc_InitRng(rng);

        if (wolf_status == 0)
        {
            status = ED25519_OK;
        }
        else
        {
            (void)printf("wc_InitRng failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Generate an Ed25519 key pair.
 **************************************************************************************************/
static int32_t ed25519_make_keypair(ed25519_key *key, WC_RNG *rng)
{
    int32_t status = ED25519_ERROR;
    int wolf_status = 0;

    if ((key != NULL) && (rng != NULL))
    {
        /* Generate the Ed25519 public/private key pair. */
        wolf_status = wc_ed25519_make_key(rng, ED25519_KEY_SIZE, key);

        if (wolf_status == 0)
        {
            status = ED25519_OK;
        }
        else
        {
            (void)printf("Ed25519 key generation failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Convert DER key bytes to PEM text and write the PEM file.
 **************************************************************************************************/
static int32_t ed25519_der_to_pem_file(const uint8_t *der,
                                       uint32_t der_length,
                                       int pem_type,
                                       const char *path)
{
    int32_t status = ED25519_ERROR;
    int pem_length = 0;
    uint8_t pem[ED25519_PEM_MAX_BYTES];

    (void)memset(pem, 0, sizeof(pem));

    if ((der != NULL) && (path != NULL) && (der_length > 0U))
    {
        /* Convert the DER key bytes into PEM text. */
        pem_length = wc_DerToPem(der,
                                 der_length,
                                 pem,
                                 ED25519_PEM_MAX_BYTES,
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
 * @brief Save the Ed25519 public key to a PEM file.
 **************************************************************************************************/
static int32_t ed25519_save_public_key(ed25519_key *key, const char *path)
{
    int32_t status = ED25519_ERROR;
    int der_length = 0;
    uint8_t der[ED25519_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((key != NULL) && (path != NULL))
    {
        /* Export the public key as DER. Success returns the DER length. */
        der_length = wc_Ed25519PublicKeyToDer(key, der, ED25519_DER_MAX_BYTES, 1);

        if (der_length > 0)
        {
            status = ed25519_der_to_pem_file(der,
                                             (uint32_t)der_length,
                                             PUBLICKEY_TYPE,
                                             path);
        }
        else
        {
            (void)printf("wc_Ed25519PublicKeyToDer failed: %d\n", der_length);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Save the Ed25519 private key to a PEM file.
 **************************************************************************************************/
static int32_t ed25519_save_private_key(ed25519_key *key, const char *path)
{
    int32_t status = ED25519_ERROR;
    int der_length = 0;
    uint8_t der[ED25519_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((key != NULL) && (path != NULL))
    {
        /* Export the private key as DER. Success returns the DER length. */
        der_length = wc_Ed25519KeyToDer(key, der, ED25519_DER_MAX_BYTES);

        if (der_length > 0)
        {
            status = ed25519_der_to_pem_file(der,
                                             (uint32_t)der_length,
                                             EDDSA_PRIVATEKEY_TYPE,
                                             path);
        }
        else
        {
            (void)printf("wc_Ed25519KeyToDer failed: %d\n", der_length);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Generate an Ed25519 key pair and save the public and private keys.
 **************************************************************************************************/
int main(void)
{
    int32_t status = ED25519_ERROR;
    WC_RNG rng;
    ed25519_key key;
    int rng_ready = 0;
    int ed25519_ready = 0;
    int key_size = 0;

    (void)memset(&rng, 0, sizeof(rng));
    (void)memset(&key, 0, sizeof(key));

    (void)printf("========================================\n");
    (void)printf("Week 7 Ed25519 Key Generation\n");
    (void)printf("========================================\n");
    (void)printf("Algorithm     : EdDSA / Ed25519\n");
    (void)printf("Not this demo : ECDSA on P-256\n");

    /* Calls wc_InitRng() so key generation has random bytes. */
    status = ed25519_init_rng(&rng);

    if (status == ED25519_OK)
    {
        rng_ready = 1;

        /* Initialize the Ed25519 key object. */
        if (wc_ed25519_init(&key) == 0)
        {
            ed25519_ready = 1;
        }
        else
        {
            (void)printf("wc_ed25519_init failed\n");
            status = ED25519_ERROR;
        }
    }

    if (status == ED25519_OK)
    {
        (void)printf("Generating Ed25519 key pair...\n");

        /* Calls wc_ed25519_make_key(). */
        status = ed25519_make_keypair(&key, &rng);
    }

    if (status == ED25519_OK)
    {
        /* Read the Ed25519 key size in bytes. This should report 32. */
        key_size = wc_ed25519_size(&key);

        if (key_size != ED25519_KEY_BYTES)
        {
            (void)printf("Unexpected Ed25519 key size: %d\n", key_size);
            status = ED25519_ERROR;
        }
    }

    if (status == ED25519_OK)
    {
        /* Save the public key so it can be shared. Verify needs this. */
        status = ed25519_save_public_key(&key, ED25519_PUBLIC_KEY_FILE);
    }

    if (status == ED25519_OK)
    {
        /* Save the private key. This file must stay secret. Sign needs this. */
        status = ed25519_save_private_key(&key, ED25519_PRIVATE_KEY_FILE);
    }

    if (status == ED25519_OK)
    {
        (void)printf("Ed25519 key pair: generated\n");
        (void)printf("Curve           : Ed25519\n");
        (void)printf("Key size        : %d bytes\n", key_size);
        (void)printf("Public key      : %s\n", ED25519_PUBLIC_KEY_FILE);
        (void)printf("Private key     : %s\n", ED25519_PRIVATE_KEY_FILE);
        (void)printf("Week 7 job      : Ed25519 private sign, public verify\n");
        (void)printf("Next step       : ./06_Ed25519_sign\n");
    }

    if (ed25519_ready != 0)
    {
        /* Release the Ed25519 key object. */
        wc_ed25519_free(&key);
    }

    if (rng_ready != 0)
    {
        /* Release the RNG. */
        (void)wc_FreeRng(&rng);
    }

    return (status == ED25519_OK) ? 0 : 1;
}
