/***************************************************************************************************
 * @file    03_ChaCha20_Poly1305.c
 * @brief   Week 4 study example: ChaCha20-Poly1305 authenticated encryption.
 *
 * ChaCha20-Poly1305 encrypts the plaintext with ChaCha20 and authenticates
 * the ciphertext plus AAD with Poly1305. The receiver decrypts only if the
 * tag check succeeds. A changed ciphertext, tag, nonce, or AAD must fail
 * that check.
 *
 * Main wolfCrypt ChaCha20-Poly1305 APIs used in this file:
 *
 *   wc_ChaCha20Poly1305_Encrypt(key, iv, aad, aadLen, plaintext,
 *                               plaintextLen, ciphertext, authTag)
 *     Encrypt the plaintext and write a 16-byte authentication tag.
 *     key is 32 bytes. iv is 12 bytes and must be unique per key.
 *     aad is authenticated and left in plaintext.
 *     Return 0 on success.
 *
 *   wc_ChaCha20Poly1305_Decrypt(key, iv, aad, aadLen, ciphertext,
 *                               ciphertextLen, authTag, plaintext)
 *     Check the tag, then decrypt only if the tag is valid.
 *     Return 0 on success.
 *     Return a non-zero value if authentication fails.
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

#include <wolfssl/options.h>                         /* Generated wolfSSL build options. */
#include <wolfssl/wolfcrypt/chacha20_poly1305.h>     /* Declares the ChaCha20-Poly1305 APIs. */
#include <wolfssl/wolfcrypt/types.h>                 /* Declares wolfCrypt types such as byte and word32. */

#define CRYPT_OK                 ((int32_t)0)
#define CRYPT_ERROR              ((int32_t)1)
#define CHACHA_KEY_SIZE_BYTES    ((uint32_t)32U)
#define CHACHA_NONCE_SIZE_BYTES  ((uint32_t)12U)
#define CHACHA_TAG_SIZE_BYTES    ((uint32_t)16U)
#define CHACHA_TAMPER_INDEX      ((uint32_t)0U)

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static int32_t chacha_poly_encrypt(const uint8_t *key,
                                   const uint8_t *nonce,
                                   const uint8_t *aad,
                                   uint32_t aad_length,
                                   const uint8_t *plaintext,
                                   uint32_t plaintext_length,
                                   uint8_t *ciphertext,
                                   uint8_t *tag);
static int32_t chacha_poly_decrypt(const uint8_t *key,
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
 * @brief Encrypt plaintext with ChaCha20-Poly1305 and write the authentication tag.
 **************************************************************************************************/
static int32_t chacha_poly_encrypt(const uint8_t *key,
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

    if ((key != NULL) &&
        (nonce != NULL) &&
        (aad != NULL) &&
        (plaintext != NULL) &&
        (ciphertext != NULL) &&
        (tag != NULL) &&
        (plaintext_length > 0U) &&
        (aad_length > 0U))
    {
        /* Encrypt the message and create the Poly1305 tag. */
        wolf_status = wc_ChaCha20Poly1305_Encrypt(key,
                                                  nonce,
                                                  aad,
                                                  aad_length,
                                                  plaintext,
                                                  plaintext_length,
                                                  ciphertext,
                                                  tag);

        if (wolf_status == 0)
        {
            status = CRYPT_OK;
        }
        else
        {
            (void)printf("ChaCha20-Poly1305 encryption failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Check the Poly1305 tag and decrypt only when authentication succeeds.
 **************************************************************************************************/
static int32_t chacha_poly_decrypt(const uint8_t *key,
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

    if ((key != NULL) &&
        (nonce != NULL) &&
        (aad != NULL) &&
        (ciphertext != NULL) &&
        (tag != NULL) &&
        (plaintext != NULL) &&
        (ciphertext_length > 0U) &&
        (aad_length > 0U))
    {
        /* Check the tag, then decrypt only if the tag is valid. */
        wolf_status = wc_ChaCha20Poly1305_Decrypt(key,
                                                  nonce,
                                                  aad,
                                                  aad_length,
                                                  ciphertext,
                                                  ciphertext_length,
                                                  tag,
                                                  plaintext);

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
 * @brief Demonstrate ChaCha20-Poly1305 encrypt, decrypt, and a tamper failure.
 **************************************************************************************************/
int main(void)
{
    int32_t status = CRYPT_ERROR;
    uint32_t plaintext_length = 0U;
    uint32_t aad_length = 0U;

    /* Study key and nonce only. Production code must use a unique nonce per key. */
    static const uint8_t chacha_key[CHACHA_KEY_SIZE_BYTES] =
    {
        0x00U, 0x01U, 0x02U, 0x03U,
        0x04U, 0x05U, 0x06U, 0x07U,
        0x08U, 0x09U, 0x0AU, 0x0BU,
        0x0CU, 0x0DU, 0x0EU, 0x0FU,
        0x10U, 0x11U, 0x12U, 0x13U,
        0x14U, 0x15U, 0x16U, 0x17U,
        0x18U, 0x19U, 0x1AU, 0x1BU
    };
    static const uint8_t chacha_nonce[CHACHA_NONCE_SIZE_BYTES] =
    {
        0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x01U,
        0x00U, 0x00U, 0x00U, 0x02U
    };
    static const uint8_t aad[] = "ChaCha20-Poly1305 AAD";
    static const uint8_t plaintext[] = "Hello ChaCha20-Poly1305!";
    uint8_t ciphertext[sizeof(plaintext)];
    uint8_t tampered_ciphertext[sizeof(plaintext)];
    uint8_t decrypted[sizeof(plaintext)];
    uint8_t auth_tag[CHACHA_TAG_SIZE_BYTES];

    (void)memset(ciphertext, 0, sizeof(ciphertext));
    (void)memset(tampered_ciphertext, 0, sizeof(tampered_ciphertext));
    (void)memset(decrypted, 0, sizeof(decrypted));
    (void)memset(auth_tag, 0, sizeof(auth_tag));

    plaintext_length = (uint32_t)(sizeof(plaintext) - 1U);
    aad_length = (uint32_t)(sizeof(aad) - 1U);

    (void)printf("========================================\n");
    (void)printf("ChaCha20-Poly1305 Example\n");
    (void)printf("========================================\n");
    (void)printf("Plaintext  : %s\n", plaintext);
    (void)printf("AAD        : %s\n", aad);

    /* Calls wc_ChaCha20Poly1305_Encrypt() to create ciphertext and tag. */
    status = chacha_poly_encrypt(chacha_key,
                                 chacha_nonce,
                                 aad,
                                 aad_length,
                                 plaintext,
                                 plaintext_length,
                                 ciphertext,
                                 auth_tag);

    if (status == CRYPT_OK)
    {
        print_hex("Ciphertext : ", ciphertext, plaintext_length);
        print_hex("Auth Tag   : ", auth_tag, CHACHA_TAG_SIZE_BYTES);

        /* Calls wc_ChaCha20Poly1305_Decrypt() with the original ciphertext. */
        status = chacha_poly_decrypt(chacha_key,
                                     chacha_nonce,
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
            (void)printf("ChaCha20-Poly1305 authentication: SUCCESS\n");
            (void)printf("Plaintext recovered and tag accepted.\n");
        }
        else
        {
            (void)printf("ChaCha20-Poly1305 authentication: FAILED\n");
            status = CRYPT_ERROR;
        }
    }

    if (status == CRYPT_OK)
    {
        (void)memcpy(tampered_ciphertext, ciphertext, (size_t)plaintext_length);
        tampered_ciphertext[CHACHA_TAMPER_INDEX] ^= (uint8_t)0x01U;

        (void)printf("\nTampered one ciphertext byte.\n");
        (void)memset(decrypted, 0, sizeof(decrypted));

        /* Calls wc_ChaCha20Poly1305_Decrypt() again. A changed ciphertext must fail here. */
        status = chacha_poly_decrypt(chacha_key,
                                     chacha_nonce,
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

    return (status == CRYPT_OK) ? 0 : 1;
}
