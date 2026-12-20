/***************************************************************************************************
 * @file    03_AES_CTR.c
 * @brief   Week 2 study example: AES-128 CTR encrypt and decrypt a string.
 *
 * CTR turns AES into a stream cipher. AES encrypts a counter, then the
 * keystream is XORed with the plaintext. The message can be any length.
 * The same wc_AesCtrEncrypt() call is used for decryption.
 *
 * Main wolfCrypt AES APIs used in this file:
 *
 *   wc_AesInit(aes, heap, devId)
 *     Initialize the AES context.
 *     Return 0 on success.
 *
 *   wc_AesSetKey(aes, key, len, iv, dir)
 *     Load the AES key and the initial CTR counter.
 *     CTR uses AES_ENCRYPTION for both encrypt and decrypt.
 *     Return 0 on success.
 *
 *   wc_AesCtrEncrypt(aes, out, in, sz)
 *     Encrypt or decrypt sz bytes. sz may be any length.
 *     Return 0 on success.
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

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/types.h>

#define CRYPT_OK                 ((int32_t)0)
#define CRYPT_ERROR              ((int32_t)1)
#define AES_KEY_SIZE_BYTES       ((uint32_t)16U)
#define AES_BLOCK_SIZE_BYTES     ((uint32_t)16U)

static void print_hex(const char *label, const uint8_t *data, uint32_t length);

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
            (void)printf("%02X ", data[index]);
        }

        (void)printf("\n");
    }
}

/***************************************************************************************************
 * @brief Encrypt and decrypt a string with AES-128 CTR.
 **************************************************************************************************/
int main(void)
{
    int32_t status = CRYPT_ERROR;
    int wolf_status = 0;
    int encrypt_ready = 0;
    int decrypt_ready = 0;
    Aes encrypt_ctx;
    Aes decrypt_ctx;
    uint32_t plaintext_length = 0U;

    static const uint8_t aes_key[AES_KEY_SIZE_BYTES] =
    {
        0x00U, 0x01U, 0x02U, 0x03U,
        0x04U, 0x05U, 0x06U, 0x07U,
        0x08U, 0x09U, 0x0AU, 0x0BU,
        0x0CU, 0x0DU, 0x0EU, 0x0FU
    };

    static const uint8_t aes_iv[AES_BLOCK_SIZE_BYTES] =
    {
        0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x01U
    };

    static const uint8_t plaintext[] = "Hello AES CTR mode!";
    uint8_t ciphertext[sizeof(plaintext)];
    uint8_t decrypted[sizeof(plaintext)];

    (void)memset(&encrypt_ctx, 0, sizeof(encrypt_ctx));
    (void)memset(&decrypt_ctx, 0, sizeof(decrypt_ctx));
    (void)memset(ciphertext, 0, sizeof(ciphertext));
    (void)memset(decrypted, 0, sizeof(decrypted));

    /* Encrypt the message bytes only. Do not include the hidden '\0'. */
    plaintext_length = (uint32_t)(sizeof(plaintext) - 1U);

    (void)printf("===== AES-128 CTR =====\n\n");
    (void)printf("Plaintext  : %s\n", plaintext);

    /* Initialize the AES encryption context. */
    wolf_status = wc_AesInit(&encrypt_ctx, NULL, INVALID_DEVID);

    if (wolf_status == 0)
    {
        encrypt_ready = 1;

        /* Load the AES-128 key and CTR counter. CTR uses AES_ENCRYPTION. */
        wolf_status = wc_AesSetKey(&encrypt_ctx,
                                   aes_key,
                                   AES_KEY_SIZE_BYTES,
                                   aes_iv,
                                   AES_ENCRYPTION);
    }

    if (wolf_status == 0)
    {
        /* Encrypt the plaintext with AES-CTR. */
        wolf_status = wc_AesCtrEncrypt(&encrypt_ctx,
                                       ciphertext,
                                       plaintext,
                                       plaintext_length);
    }

    if (wolf_status == 0)
    {
        print_hex("Ciphertext: ", ciphertext, plaintext_length);

        /* Initialize a separate AES context for decryption. */
        wolf_status = wc_AesInit(&decrypt_ctx, NULL, INVALID_DEVID);
    }

    if (wolf_status == 0)
    {
        decrypt_ready = 1;

        /* Reload the same key and starting counter for decryption. */
        wolf_status = wc_AesSetKey(&decrypt_ctx,
                                   aes_key,
                                   AES_KEY_SIZE_BYTES,
                                   aes_iv,
                                   AES_ENCRYPTION);
    }

    if (wolf_status == 0)
    {
        /* CTR decryption uses the same API as encryption. */
        wolf_status = wc_AesCtrEncrypt(&decrypt_ctx,
                                       decrypted,
                                       ciphertext,
                                       plaintext_length);
    }

    if (wolf_status == 0)
    {
        decrypted[plaintext_length] = (uint8_t)'\0';
        (void)printf("Decrypted  : %s\n", decrypted);
        status = CRYPT_OK;
    }
    else
    {
        (void)printf("AES-CTR failed: %d\n", wolf_status);
    }

    if (decrypt_ready != 0)
    {
        wc_AesFree(&decrypt_ctx);
    }

    if (encrypt_ready != 0)
    {
        wc_AesFree(&encrypt_ctx);
    }

    return (status == CRYPT_OK) ? 0 : 1;
}
