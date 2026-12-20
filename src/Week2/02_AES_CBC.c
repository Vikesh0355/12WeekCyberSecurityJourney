/***************************************************************************************************
 * @file    02_AES_CBC.c
 * @brief   Week 2 study example: AES-128 CBC encrypt and decrypt one block.
 *
 * CBC XORs each plaintext block with the previous ciphertext block.
 * The first block is XORed with the IV. wolfSSL CBC does not add PKCS#7
 * padding, so this in-memory demo uses one exact 16-byte block.
 * File encryption with padding is shown in 05_AES_CBC_file.c.
 *
 * Main wolfCrypt AES APIs used in this file:
 *
 *   wc_AesInit(aes, heap, devId)
 *     Initialize the AES context.
 *     Return 0 on success.
 *
 *   wc_AesSetKey(aes, key, len, iv, dir)
 *     Load the AES key and CBC IV.
 *     dir is AES_ENCRYPTION or AES_DECRYPTION.
 *     Return 0 on success.
 *
 *   wc_AesCbcEncrypt(aes, out, in, sz)
 *     Encrypt sz bytes. sz must be a multiple of 16.
 *     Return 0 on success.
 *
 *   wc_AesCbcDecrypt(aes, out, in, sz)
 *     Decrypt sz bytes. sz must be a multiple of 16.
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
 * @brief Encrypt and decrypt one AES-128 CBC block.
 **************************************************************************************************/
int main(void)
{
    int32_t status = CRYPT_ERROR;
    int wolf_status = 0;
    int encrypt_ready = 0;
    int decrypt_ready = 0;
    Aes encrypt_ctx;
    Aes decrypt_ctx;

    static const uint8_t aes_key[AES_KEY_SIZE_BYTES] =
    {
        0x00U, 0x01U, 0x02U, 0x03U,
        0x04U, 0x05U, 0x06U, 0x07U,
        0x08U, 0x09U, 0x0AU, 0x0BU,
        0x0CU, 0x0DU, 0x0EU, 0x0FU
    };

    static const uint8_t aes_iv[AES_BLOCK_SIZE_BYTES] =
    {
        0x10U, 0x11U, 0x12U, 0x13U,
        0x14U, 0x15U, 0x16U, 0x17U,
        0x18U, 0x19U, 0x1AU, 0x1BU,
        0x1CU, 0x1DU, 0x1EU, 0x1FU
    };

    static const uint8_t plaintext[AES_BLOCK_SIZE_BYTES] = "Hello AES CBC!!";
    uint8_t ciphertext[AES_BLOCK_SIZE_BYTES];
    uint8_t decrypted[AES_BLOCK_SIZE_BYTES];

    (void)memset(&encrypt_ctx, 0, sizeof(encrypt_ctx));
    (void)memset(&decrypt_ctx, 0, sizeof(decrypt_ctx));
    (void)memset(ciphertext, 0, sizeof(ciphertext));
    (void)memset(decrypted, 0, sizeof(decrypted));

    (void)printf("===== AES-128 CBC =====\n\n");
    (void)printf("Plaintext  : %s\n", plaintext);

    /* Initialize the AES encryption context. */
    wolf_status = wc_AesInit(&encrypt_ctx, NULL, INVALID_DEVID);

    if (wolf_status == 0)
    {
        encrypt_ready = 1;

        /* Load the AES-128 key and CBC IV for encryption. */
        wolf_status = wc_AesSetKey(&encrypt_ctx,
                                   aes_key,
                                   AES_KEY_SIZE_BYTES,
                                   aes_iv,
                                   AES_ENCRYPTION);
    }

    if (wolf_status == 0)
    {
        /* Encrypt one 16-byte block with AES-CBC. */
        wolf_status = wc_AesCbcEncrypt(&encrypt_ctx,
                                       ciphertext,
                                       plaintext,
                                       AES_BLOCK_SIZE_BYTES);
    }

    if (wolf_status == 0)
    {
        print_hex("Ciphertext: ", ciphertext, AES_BLOCK_SIZE_BYTES);

        /* Initialize a separate AES context for decryption. */
        wolf_status = wc_AesInit(&decrypt_ctx, NULL, INVALID_DEVID);
    }

    if (wolf_status == 0)
    {
        decrypt_ready = 1;

        /* Load the same key and IV for decryption. */
        wolf_status = wc_AesSetKey(&decrypt_ctx,
                                   aes_key,
                                   AES_KEY_SIZE_BYTES,
                                   aes_iv,
                                   AES_DECRYPTION);
    }

    if (wolf_status == 0)
    {
        /* Decrypt the 16-byte ciphertext block. */
        wolf_status = wc_AesCbcDecrypt(&decrypt_ctx,
                                       decrypted,
                                       ciphertext,
                                       AES_BLOCK_SIZE_BYTES);
    }

    if (wolf_status == 0)
    {
        (void)printf("Decrypted  : %s\n", decrypted);
        status = CRYPT_OK;
    }
    else
    {
        (void)printf("AES-CBC failed: %d\n", wolf_status);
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
