/***************************************************************************************************
 * @file    05_AES_CBC_file.c
 * @brief   Week 2 study example: AES-128 CBC file encrypt and decrypt.
 *
 * wolfSSL CBC encrypts only multiples of 16 bytes. This demo adds PKCS#7
 * padding before encryption and removes that padding after decryption.
 * The recovered file is compared with the original file to show that
 * encryption and decryption reversed each other.
 *
 * This recovers the original bytes. It does not authenticate the file.
 *
 * Main wolfCrypt AES APIs used in this file:
 *
 *   wc_AesInit(aes, heap, devId)
 *     Initialize the AES context.
 *     Return 0 on success.
 *
 *   wc_AesSetKey(aes, key, len, iv, dir)
 *     Load the AES key and CBC IV.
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
#define WEEK2_FILE_BUFFER_SIZE         ((uint32_t)4096U)
#define PLAIN_FILE_NAME          "week2_cbc_plain.dat"
#define CIPHER_FILE_NAME         "week2_cbc_cipher.dat"
#define RECOVER_FILE_NAME        "week2_cbc_recover.dat"

static int32_t write_file(const char *path, const uint8_t *data, uint32_t length);
static int32_t read_file(const char *path, uint8_t *data, uint32_t data_size, uint32_t *length);
static int32_t pkcs7_pad(const uint8_t *input,
                         uint32_t input_length,
                         uint8_t *output,
                         uint32_t output_size,
                         uint32_t *output_length);
static int32_t pkcs7_unpad(const uint8_t *input,
                           uint32_t input_length,
                           uint32_t *output_length);
static int32_t aes_cbc_crypt_buffer(const uint8_t *key,
                                    const uint8_t *iv,
                                    const uint8_t *input,
                                    uint8_t *output,
                                    uint32_t length,
                                    int direction);

/***************************************************************************************************
 * @brief Write a byte buffer to a file.
 **************************************************************************************************/
static int32_t write_file(const char *path, const uint8_t *data, uint32_t length)
{
    int32_t status = CRYPT_ERROR;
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
                status = CRYPT_OK;
            }

            if (fclose(file_ptr) != 0)
            {
                status = CRYPT_ERROR;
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
 * @brief Read a whole file into a buffer.
 **************************************************************************************************/
static int32_t read_file(const char *path, uint8_t *data, uint32_t data_size, uint32_t *length)
{
    int32_t status = CRYPT_ERROR;
    FILE *file_ptr = NULL;
    size_t bytes_read = 0U;

    if ((path != NULL) && (data != NULL) && (length != NULL) && (data_size > 0U))
    {
        file_ptr = fopen(path, "rb");

        if (file_ptr != NULL)
        {
            bytes_read = fread(data, 1U, (size_t)data_size, file_ptr);

            if ((bytes_read > 0U) && (ferror(file_ptr) == 0) && (feof(file_ptr) != 0))
            {
                *length = (uint32_t)bytes_read;
                status = CRYPT_OK;
            }

            if (fclose(file_ptr) != 0)
            {
                status = CRYPT_ERROR;
            }
        }
        else
        {
            (void)printf("Failed to open %s\n", path);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Add PKCS#7 padding so the length is a multiple of 16.
 **************************************************************************************************/
static int32_t pkcs7_pad(const uint8_t *input,
                         uint32_t input_length,
                         uint8_t *output,
                         uint32_t output_size,
                         uint32_t *output_length)
{
    int32_t status = CRYPT_ERROR;
    uint32_t pad_length = 0U;
    uint32_t index = 0U;

    if ((input != NULL) && (output != NULL) && (output_length != NULL) && (input_length > 0U))
    {
        pad_length = AES_BLOCK_SIZE_BYTES - (input_length % AES_BLOCK_SIZE_BYTES);

        if ((input_length + pad_length) <= output_size)
        {
            (void)memcpy(output, input, (size_t)input_length);

            for (index = 0U; index < pad_length; index++)
            {
                output[input_length + index] = (uint8_t)pad_length;
            }

            *output_length = input_length + pad_length;
            status = CRYPT_OK;
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Check and remove PKCS#7 padding.
 **************************************************************************************************/
static int32_t pkcs7_unpad(const uint8_t *input,
                           uint32_t input_length,
                           uint32_t *output_length)
{
    int32_t status = CRYPT_ERROR;
    uint32_t pad_length = 0U;
    uint32_t index = 0U;
    uint8_t pad_ok = 1U;

    if ((input != NULL) && (output_length != NULL) &&
        (input_length >= AES_BLOCK_SIZE_BYTES) &&
        ((input_length % AES_BLOCK_SIZE_BYTES) == 0U))
    {
        pad_length = (uint32_t)input[input_length - 1U];

        if ((pad_length >= 1U) && (pad_length <= AES_BLOCK_SIZE_BYTES))
        {
            for (index = 0U; index < pad_length; index++)
            {
                if (input[input_length - 1U - index] != (uint8_t)pad_length)
                {
                    pad_ok = 0U;
                }
            }

            if (pad_ok == 1U)
            {
                *output_length = input_length - pad_length;
                status = CRYPT_OK;
            }
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Encrypt or decrypt a padded buffer with AES-128 CBC.
 **************************************************************************************************/
static int32_t aes_cbc_crypt_buffer(const uint8_t *key,
                                    const uint8_t *iv,
                                    const uint8_t *input,
                                    uint8_t *output,
                                    uint32_t length,
                                    int direction)
{
    int32_t status = CRYPT_ERROR;
    int wolf_status = 0;
    int initialized = 0;
    Aes aes_ctx;

    if ((key != NULL) && (iv != NULL) && (input != NULL) && (output != NULL) &&
        (length > 0U) && ((length % AES_BLOCK_SIZE_BYTES) == 0U))
    {
        (void)memset(&aes_ctx, 0, sizeof(aes_ctx));

        /* Initialize the AES context. */
        wolf_status = wc_AesInit(&aes_ctx, NULL, INVALID_DEVID);

        if (wolf_status == 0)
        {
            initialized = 1;

            /* Load the AES-128 key and CBC IV. */
            wolf_status = wc_AesSetKey(&aes_ctx,
                                       key,
                                       AES_KEY_SIZE_BYTES,
                                       iv,
                                       direction);
        }

        if ((wolf_status == 0) && (direction == AES_ENCRYPTION))
        {
            /* Encrypt the padded buffer with AES-CBC. */
            wolf_status = wc_AesCbcEncrypt(&aes_ctx, output, input, length);
        }
        else if ((wolf_status == 0) && (direction == AES_DECRYPTION))
        {
            /* Decrypt the padded buffer with AES-CBC. */
            wolf_status = wc_AesCbcDecrypt(&aes_ctx, output, input, length);
        }
        else
        {
            wolf_status = (int)CRYPT_ERROR;
        }

        if (wolf_status == 0)
        {
            status = CRYPT_OK;
        }
        else
        {
            (void)printf("AES-CBC file crypt failed: %d\n", wolf_status);
        }

        if (initialized != 0)
        {
            wc_AesFree(&aes_ctx);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Encrypt a sample file with AES-CBC, decrypt it, and compare the result.
 **************************************************************************************************/
int main(void)
{
    int32_t status = CRYPT_ERROR;
    static const uint8_t sample_data[] = "Week2 CBC file encryption demo";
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

    uint8_t plain[WEEK2_FILE_BUFFER_SIZE];
    uint8_t padded[WEEK2_FILE_BUFFER_SIZE];
    uint8_t cipher[WEEK2_FILE_BUFFER_SIZE];
    uint8_t decrypted[WEEK2_FILE_BUFFER_SIZE];
    uint8_t recovered[WEEK2_FILE_BUFFER_SIZE];
    uint32_t sample_length = 0U;
    uint32_t plain_length = 0U;
    uint32_t padded_length = 0U;
    uint32_t cipher_length = 0U;
    uint32_t recovered_length = 0U;

    (void)memset(plain, 0, sizeof(plain));
    (void)memset(padded, 0, sizeof(padded));
    (void)memset(cipher, 0, sizeof(cipher));
    (void)memset(decrypted, 0, sizeof(decrypted));
    (void)memset(recovered, 0, sizeof(recovered));

    sample_length = (uint32_t)(sizeof(sample_data) - 1U);

    status = write_file(PLAIN_FILE_NAME, sample_data, sample_length);

    if (status == CRYPT_OK)
    {
        status = read_file(PLAIN_FILE_NAME, plain, WEEK2_FILE_BUFFER_SIZE, &plain_length);
    }

    if (status == CRYPT_OK)
    {
        (void)printf("Plain file     : %s\n", PLAIN_FILE_NAME);
        (void)printf("Plain length   : %u bytes\n", plain_length);
        status = pkcs7_pad(plain, plain_length, padded, WEEK2_FILE_BUFFER_SIZE, &padded_length);
    }

    if (status == CRYPT_OK)
    {
        (void)printf("Padded length  : %u bytes\n", padded_length);
        status = aes_cbc_crypt_buffer(aes_key,
                                      aes_iv,
                                      padded,
                                      cipher,
                                      padded_length,
                                      AES_ENCRYPTION);
    }

    if (status == CRYPT_OK)
    {
        status = write_file(CIPHER_FILE_NAME, cipher, padded_length);
    }

    if (status == CRYPT_OK)
    {
        status = read_file(CIPHER_FILE_NAME, cipher, WEEK2_FILE_BUFFER_SIZE, &cipher_length);
    }

    if (status == CRYPT_OK)
    {
        status = aes_cbc_crypt_buffer(aes_key,
                                      aes_iv,
                                      cipher,
                                      decrypted,
                                      cipher_length,
                                      AES_DECRYPTION);
    }

    if (status == CRYPT_OK)
    {
        status = pkcs7_unpad(decrypted, cipher_length, &recovered_length);
    }

    if (status == CRYPT_OK)
    {
        (void)memcpy(recovered, decrypted, (size_t)recovered_length);
        status = write_file(RECOVER_FILE_NAME, recovered, recovered_length);
    }

    if (status == CRYPT_OK)
    {
        recovered[recovered_length] = (uint8_t)'\0';
        (void)printf("Recovered file : %s\n", RECOVER_FILE_NAME);
        (void)printf("Recovered text : %s\n", recovered);

        if ((recovered_length == plain_length) &&
            (memcmp(plain, recovered, (size_t)plain_length) == 0))
        {
            (void)printf("CBC file result: original bytes recovered\n");
        }
        else
        {
            (void)printf("CBC file result: recovered bytes do not match\n");
            status = CRYPT_ERROR;
        }
    }

    return (status == CRYPT_OK) ? 0 : 1;
}
