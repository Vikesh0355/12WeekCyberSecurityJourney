/***************************************************************************************************
 * @file    01_AES_GCM.c
 * @brief   Week 4 study example: AES-128 GCM authenticated encryption.
 *
 * AES-GCM encrypts the plaintext and also creates an authentication tag.
 * AAD is authenticated and left in plaintext. The receiver decrypts only
 * if the tag check succeeds. A changed ciphertext, tag, nonce, or AAD
 * must fail that check.
 *
 * Main wolfCrypt AES-GCM APIs used in this file:
 *
 *   wc_AesInit(aes, heap, devId)
 *     Initialize the AES context.
 *     Return 0 on success.
 *
 *   wc_AesGcmSetKey(aes, key, len)
 *     Load the AES-GCM key.
 *     len is 16, 24, or 32 bytes for AES-128/192/256.
 *     Return 0 on success.
 *
 *   wc_AesGcmEncrypt(aes, out, in, sz, iv, ivSz, authTag, authTagSz,
 *                    authIn, authInSz)
 *     Encrypt sz plaintext bytes and write the authentication tag.
 *     iv must be unique for every encryption under the same key.
 *     authIn is AAD. This example uses a 12-byte nonce and a 16-byte tag.
 *     Return 0 on success.
 *
 *   wc_AesGcmDecrypt(aes, out, in, sz, iv, ivSz, authTag, authTagSz,
 *                    authIn, authInSz)
 *     Check the tag, then decrypt only if the tag is valid.
 *     Return 0 on success.
 *     Return a non-zero value if authentication fails.
 *     If authentication fails, the output buffer is undefined and must
 *     not be used.
 *
 *   wc_AesFree(aes)
 *     Release the AES context.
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

#include <wolfssl/options.h>               /* Generated wolfSSL build options, including HAVE_AESGCM. */
#include <wolfssl/wolfcrypt/aes.h>          /* Declares Aes and the wc_AesGcm* APIs. */
#include <wolfssl/wolfcrypt/types.h>        /* Declares wolfCrypt types such as byte and word32. */

#define CRYPT_OK                 ((int32_t)0)
#define CRYPT_ERROR              ((int32_t)1)
#define AES_KEY_SIZE_BYTES       ((uint32_t)16U)
#define GCM_NONCE_SIZE_BYTES     ((uint32_t)12U)
#define GCM_TAG_SIZE_BYTES       ((uint32_t)16U)
#define GCM_TAMPER_INDEX         ((uint32_t)0U)

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static int32_t aes_init_context(Aes *aes_ctx);
static void aes_free_context(Aes *aes_ctx);
static int32_t aes_gcm_encrypt(Aes *aes_ctx,
                               const uint8_t *key,
                               const uint8_t *nonce,
                               const uint8_t *aad,
                               uint32_t aad_length,
                               const uint8_t *plaintext,
                               uint32_t plaintext_length,
                               uint8_t *ciphertext,
                               uint8_t *tag);
static int32_t aes_gcm_decrypt(Aes *aes_ctx,
                               const uint8_t *key,
                               const uint8_t *nonce,
                               const uint8_t *aad,
                               uint32_t aad_length,
                               const uint8_t *ciphertext,
                               uint32_t ciphertext_length,
                               const uint8_t *tag,
                               uint8_t *plaintext);

/***************************************************************************************************
 * @brief Print a byte buffer as hexadecimal.
 **************************************************************************************************/
static void print_hex(const char *label, const uint8_t *data, uint32_t length)
{
    uint32_t index = 0U;

    if ((label != NULL) && (data != NULL))
    {
        (void)printf("%s", label);

        for (index = 0U; index < length; index++)
        {
            (void)printf("%02X", data[index]);
        }

        (void)printf("\n");
    }
}

/***************************************************************************************************
 * @brief Initialize a wolfCrypt AES context.
 **************************************************************************************************/
static int32_t aes_init_context(Aes *aes_ctx)
{
    int32_t status = CRYPT_ERROR;
    int wolf_status = 0;

    if (aes_ctx != NULL)
    {
        (void)memset(aes_ctx, 0, sizeof(*aes_ctx));

        /* Initialize the AES context. */
        wolf_status = wc_AesInit(aes_ctx, NULL, INVALID_DEVID);

        if (wolf_status == 0)
        {
            status = CRYPT_OK;
        }
        else
        {
            (void)printf("wc_AesInit failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Release a wolfCrypt AES context.
 **************************************************************************************************/
static void aes_free_context(Aes *aes_ctx)
{
    if (aes_ctx != NULL)
    {
        /* Release the AES context created by wc_AesInit(). */
        wc_AesFree(aes_ctx);
    }
}

/***************************************************************************************************
 * @brief Encrypt plaintext with AES-GCM and write the authentication tag.
 **************************************************************************************************/
static int32_t aes_gcm_encrypt(Aes *aes_ctx,
                               const uint8_t *key,
                               const uint8_t *nonce,
                               const uint8_t *aad,
                               uint32_t aad_length,
                               const uint8_t *plaintext,
                               uint32_t plaintext_length,
                               uint8_t *ciphertext,
                               uint8_t *tag)
{
    int32_t status = CRYPT_ERROR;
    int wolf_status = 0;

    if ((aes_ctx != NULL) &&
        (key != NULL) &&
        (nonce != NULL) &&
        (aad != NULL) &&
        (plaintext != NULL) &&
        (ciphertext != NULL) &&
        (tag != NULL) &&
        (plaintext_length > 0U) &&
        (aad_length > 0U))
    {
        /* Load the AES-128 GCM key. */
        wolf_status = wc_AesGcmSetKey(aes_ctx, key, AES_KEY_SIZE_BYTES);

        if (wolf_status == 0)
        {
            /* Encrypt the message and create the authentication tag. */
            wolf_status = wc_AesGcmEncrypt(aes_ctx,
                                           ciphertext,
                                           plaintext,
                                           plaintext_length,
                                           nonce,
                                           GCM_NONCE_SIZE_BYTES,
                                           tag,
                                           GCM_TAG_SIZE_BYTES,
                                           aad,
                                           aad_length);
        }

        if (wolf_status == 0)
        {
            status = CRYPT_OK;
        }
        else
        {
            (void)printf("AES-GCM encryption failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Check the AES-GCM tag and decrypt only when authentication succeeds.
 **************************************************************************************************/
static int32_t aes_gcm_decrypt(Aes *aes_ctx,
                               const uint8_t *key,
                               const uint8_t *nonce,
                               const uint8_t *aad,
                               uint32_t aad_length,
                               const uint8_t *ciphertext,
                               uint32_t ciphertext_length,
                               const uint8_t *tag,
                               uint8_t *plaintext)
{
    int32_t status = CRYPT_ERROR;
    int wolf_status = 0;

    if ((aes_ctx != NULL) &&
        (key != NULL) &&
        (nonce != NULL) &&
        (aad != NULL) &&
        (ciphertext != NULL) &&
        (tag != NULL) &&
        (plaintext != NULL) &&
        (ciphertext_length > 0U) &&
        (aad_length > 0U))
    {
        /* Load the AES-128 GCM key on the receiver side. */
        wolf_status = wc_AesGcmSetKey(aes_ctx, key, AES_KEY_SIZE_BYTES);

        if (wolf_status == 0)
        {
            /* Check the tag, then decrypt only if the tag is valid. */
            wolf_status = wc_AesGcmDecrypt(aes_ctx,
                                           plaintext,
                                           ciphertext,
                                           ciphertext_length,
                                           nonce,
                                           GCM_NONCE_SIZE_BYTES,
                                           tag,
                                           GCM_TAG_SIZE_BYTES,
                                           aad,
                                           aad_length);
        }

        if (wolf_status == 0)
        {
            status = CRYPT_OK;
        }
        else
        {
            (void)memset(plaintext, 0, (size_t)ciphertext_length);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Demonstrate AES-GCM encrypt, decrypt, and a tamper failure.
 **************************************************************************************************/
int main(void)
{
    int32_t status = CRYPT_ERROR;
    Aes encrypt_ctx;
    Aes decrypt_ctx;
    Aes tamper_ctx;
    int encrypt_ready = 0;
    int decrypt_ready = 0;
    int tamper_ready = 0;
    uint32_t plaintext_length = 0U;
    uint32_t aad_length = 0U;

    /* Study key and nonce only. Production code must use a unique nonce per key. */
    static const uint8_t aes_key[AES_KEY_SIZE_BYTES] =
    {
        0x00U, 0x01U, 0x02U, 0x03U,
        0x04U, 0x05U, 0x06U, 0x07U,
        0x08U, 0x09U, 0x0AU, 0x0BU,
        0x0CU, 0x0DU, 0x0EU, 0x0FU
    };
    static const uint8_t gcm_nonce[GCM_NONCE_SIZE_BYTES] =
    {
        0x10U, 0x11U, 0x12U, 0x13U,
        0x14U, 0x15U, 0x16U, 0x17U,
        0x18U, 0x19U, 0x1AU, 0x1BU
    };
    static const uint8_t aad[] = "Device-ID: Qualcomm-001";
    static const uint8_t plaintext[] = "Hello AES GCM!";
    uint8_t ciphertext[sizeof(plaintext)];
    uint8_t tampered_ciphertext[sizeof(plaintext)];
    uint8_t decrypted[sizeof(plaintext)];
    uint8_t auth_tag[GCM_TAG_SIZE_BYTES];

    (void)memset(&encrypt_ctx, 0, sizeof(encrypt_ctx));
    (void)memset(&decrypt_ctx, 0, sizeof(decrypt_ctx));
    (void)memset(&tamper_ctx, 0, sizeof(tamper_ctx));
    (void)memset(ciphertext, 0, sizeof(ciphertext));
    (void)memset(tampered_ciphertext, 0, sizeof(tampered_ciphertext));
    (void)memset(decrypted, 0, sizeof(decrypted));
    (void)memset(auth_tag, 0, sizeof(auth_tag));

    plaintext_length = (uint32_t)(sizeof(plaintext) - 1U);
    aad_length = (uint32_t)(sizeof(aad) - 1U);

    (void)printf("========================================\n");
    (void)printf("AES-128 GCM Example\n");
    (void)printf("========================================\n");
    (void)printf("Plaintext  : %s\n", plaintext);
    (void)printf("AAD        : %s\n", aad);

    /* Calls wc_AesInit() so the encrypt context is ready for a key. */
    status = aes_init_context(&encrypt_ctx);

    if (status == CRYPT_OK)
    {
        encrypt_ready = 1;

        /* Calls wc_AesGcmSetKey() and wc_AesGcmEncrypt(). */
        status = aes_gcm_encrypt(&encrypt_ctx,
                                 aes_key,
                                 gcm_nonce,
                                 aad,
                                 aad_length,
                                 plaintext,
                                 plaintext_length,
                                 ciphertext,
                                 auth_tag);
    }

    if (status == CRYPT_OK)
    {
        print_hex("Ciphertext : ", ciphertext, plaintext_length);
        print_hex("Auth Tag   : ", auth_tag, GCM_TAG_SIZE_BYTES);

        /* Calls wc_AesInit() so the decrypt context is ready for a key. */
        status = aes_init_context(&decrypt_ctx);
    }

    if (status == CRYPT_OK)
    {
        decrypt_ready = 1;

        /* Calls wc_AesGcmSetKey() and wc_AesGcmDecrypt() with the original ciphertext. */
        status = aes_gcm_decrypt(&decrypt_ctx,
                                 aes_key,
                                 gcm_nonce,
                                 aad,
                                 aad_length,
                                 ciphertext,
                                 plaintext_length,
                                 auth_tag,
                                 decrypted);
    }

    if (status == CRYPT_OK)
    {
        decrypted[plaintext_length] = (uint8_t)'\0';
        (void)printf("Decrypted  : %s\n", decrypted);

        if (memcmp(plaintext, decrypted, (size_t)plaintext_length) == 0)
        {
            (void)printf("GCM authentication: SUCCESS\n");
            (void)printf("Plaintext recovered and tag accepted.\n");
        }
        else
        {
            (void)printf("GCM authentication: FAILED\n");
            status = CRYPT_ERROR;
        }
    }

    if (status == CRYPT_OK)
    {
        (void)memcpy(tampered_ciphertext, ciphertext, (size_t)plaintext_length);
        tampered_ciphertext[GCM_TAMPER_INDEX] ^= (uint8_t)0x01U;

        (void)printf("\nTampered one ciphertext byte.\n");

        /* Calls wc_AesInit() for the tamper decrypt attempt. */
        status = aes_init_context(&tamper_ctx);
    }

    if (status == CRYPT_OK)
    {
        tamper_ready = 1;
        (void)memset(decrypted, 0, sizeof(decrypted));

        /* Calls wc_AesGcmDecrypt() again. A changed ciphertext must fail here. */
        status = aes_gcm_decrypt(&tamper_ctx,
                                 aes_key,
                                 gcm_nonce,
                                 aad,
                                 aad_length,
                                 tampered_ciphertext,
                                 plaintext_length,
                                 auth_tag,
                                 decrypted);

        if (status != CRYPT_OK)
        {
            (void)printf("Tamper check: SUCCESS\n");
            (void)printf("Modified ciphertext was rejected.\n");
            status = CRYPT_OK;
        }
        else
        {
            (void)printf("Tamper check: FAILED\n");
            (void)printf("Modified ciphertext was accepted.\n");
            status = CRYPT_ERROR;
        }
    }

    if (encrypt_ready != 0)
    {
        aes_free_context(&encrypt_ctx);
    }

    if (decrypt_ready != 0)
    {
        aes_free_context(&decrypt_ctx);
    }

    if (tamper_ready != 0)
    {
        aes_free_context(&tamper_ctx);
    }

    return (status == CRYPT_OK) ? 0 : 1;
}
