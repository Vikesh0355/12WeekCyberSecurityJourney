/***************************************************************************************************
 * @file    04_ChaCha20.c
 * @brief   Week 2 study example: ChaCha20 encrypt and decrypt a string.
 *
 * ChaCha20 is a stream cipher. It generates a keystream and XORs that
 * keystream with the input. The same process encrypts and decrypts after
 * the key and nonce are set again.
 *
 * Main wolfCrypt ChaCha20 APIs used in this file:
 *
 *   wc_Chacha_SetKey(chacha, key, keySz)
 *     Load the 32-byte ChaCha20 key.
 *     Return 0 on success.
 *
 *   wc_Chacha_SetIV(chacha, iv, counter)
 *     Load the 12-byte nonce and starting counter.
 *     Return 0 on success.
 *
 *   wc_Chacha_Process(chacha, out, in, len)
 *     XOR len bytes with the ChaCha20 keystream.
 *     Used for both encryption and decryption.
 *     Return 0 on success.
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
#include <wolfssl/wolfcrypt/chacha.h>
#include <wolfssl/wolfcrypt/types.h>

#define CRYPT_OK                 ((int32_t)0)
#define CRYPT_ERROR              ((int32_t)1)
#define CHACHA_KEY_SIZE_BYTES    ((uint32_t)32U)
#define CHACHA_IV_SIZE_BYTES     ((uint32_t)12U)
#define CHACHA_COUNTER_START     ((uint32_t)0U)

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static int32_t chacha20_crypt(const uint8_t *key,
                              const uint8_t *iv,
                              const uint8_t *input,
                              uint8_t *output,
                              uint32_t length);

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
 * @brief Encrypt or decrypt with ChaCha20. The same operation does both.
 **************************************************************************************************/
static int32_t chacha20_crypt(const uint8_t *key,
                              const uint8_t *iv,
                              const uint8_t *input,
                              uint8_t *output,
                              uint32_t length)
{
    int32_t status = CRYPT_ERROR;
    int wolf_status = 0;
    ChaCha chacha;

    if ((key != NULL) && (iv != NULL) && (input != NULL) &&
        (output != NULL) && (length > 0U))
    {
        (void)memset(&chacha, 0, sizeof(chacha));

        /* Load the 32-byte ChaCha20 key. */
        wolf_status = wc_Chacha_SetKey(&chacha, key, CHACHA_KEY_SIZE_BYTES);

        if (wolf_status == 0)
        {
            /* Load the 12-byte nonce and starting counter. */
            wolf_status = wc_Chacha_SetIV(&chacha, iv, CHACHA_COUNTER_START);
        }

        if (wolf_status == 0)
        {
            /* XOR the input with the ChaCha20 keystream. */
            wolf_status = wc_Chacha_Process(&chacha, output, input, length);
        }

        if (wolf_status == 0)
        {
            status = CRYPT_OK;
        }
        else
        {
            (void)printf("ChaCha20 failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Encrypt and decrypt a string with ChaCha20.
 **************************************************************************************************/
int main(void)
{
    int32_t status = CRYPT_ERROR;
    uint32_t plaintext_length = 0U;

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

    static const uint8_t chacha_iv[CHACHA_IV_SIZE_BYTES] =
    {
        0x00U, 0x00U, 0x00U, 0x09U,
        0x00U, 0x00U, 0x00U, 0x4AU,
        0x00U, 0x00U, 0x00U, 0x00U
    };

    static const uint8_t plaintext[] = "Hello ChaCha20!";
    uint8_t ciphertext[sizeof(plaintext)];
    uint8_t decrypted[sizeof(plaintext)];

    (void)memset(ciphertext, 0, sizeof(ciphertext));
    (void)memset(decrypted, 0, sizeof(decrypted));
    plaintext_length = (uint32_t)(sizeof(plaintext) - 1U);

    (void)printf("Plaintext : %s\n", plaintext);

    status = chacha20_crypt(chacha_key,
                            chacha_iv,
                            plaintext,
                            ciphertext,
                            plaintext_length);

    if (status == CRYPT_OK)
    {
        print_hex("Ciphertext: ", ciphertext, plaintext_length);

        /* Reset the key and nonce, then process the ciphertext. */
        status = chacha20_crypt(chacha_key,
                                chacha_iv,
                                ciphertext,
                                decrypted,
                                plaintext_length);
    }

    if (status == CRYPT_OK)
    {
        decrypted[plaintext_length] = (uint8_t)'\0';
        (void)printf("Decrypted : %s\n", decrypted);
    }

    return (status == CRYPT_OK) ? 0 : 1;
}
