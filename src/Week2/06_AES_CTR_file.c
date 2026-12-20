/***************************************************************************************************
 * @file    06_AES_CTR_file.c
 * @brief   Week 2 study example: AES-128 CTR file encrypt and decrypt.
 *
 * CTR does not need padding. This demo reads a file in chunks, encrypts
 * each chunk, writes the ciphertext file, then decrypts it back.
 * The recovered file is compared with the original file.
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
#define FILE_READ_SIZE           ((uint32_t)256U)
#define WEEK2_FILE_BUFFER_SIZE         ((uint32_t)4096U)
#define PLAIN_FILE_NAME          "week2_ctr_plain.dat"
#define CIPHER_FILE_NAME         "week2_ctr_cipher.dat"
#define RECOVER_FILE_NAME        "week2_ctr_recover.dat"

static int32_t write_file(const char *path, const uint8_t *data, uint32_t length);
static int32_t read_file(const char *path, uint8_t *data, uint32_t data_size, uint32_t *length);
static int32_t aes_ctr_crypt_file(const char *in_path,
                                  const char *out_path,
                                  const uint8_t *key,
                                  const uint8_t *iv);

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
 * @brief Encrypt or decrypt a file in chunks with AES-128 CTR.
 **************************************************************************************************/
static int32_t aes_ctr_crypt_file(const char *in_path,
                                  const char *out_path,
                                  const uint8_t *key,
                                  const uint8_t *iv)
{
    int32_t status = CRYPT_ERROR;
    int wolf_status = 0;
    int initialized = 0;
    FILE *in_file = NULL;
    FILE *out_file = NULL;
    Aes aes_ctx;
    uint8_t in_buffer[FILE_READ_SIZE];
    uint8_t out_buffer[FILE_READ_SIZE];
    size_t bytes_read = 0U;
    size_t bytes_written = 0U;

    if ((in_path != NULL) && (out_path != NULL) && (key != NULL) && (iv != NULL))
    {
        (void)memset(&aes_ctx, 0, sizeof(aes_ctx));
        (void)memset(in_buffer, 0, sizeof(in_buffer));
        (void)memset(out_buffer, 0, sizeof(out_buffer));

        in_file = fopen(in_path, "rb");
        out_file = fopen(out_path, "wb");

        if ((in_file != NULL) && (out_file != NULL))
        {
            /* Initialize the AES context. */
            wolf_status = wc_AesInit(&aes_ctx, NULL, INVALID_DEVID);

            if (wolf_status == 0)
            {
                initialized = 1;

                /* Load the AES-128 key and CTR counter. */
                wolf_status = wc_AesSetKey(&aes_ctx,
                                           key,
                                           AES_KEY_SIZE_BYTES,
                                           iv,
                                           AES_ENCRYPTION);
            }

            if (wolf_status == 0)
            {
                status = CRYPT_OK;
                bytes_read = fread(in_buffer, 1U, (size_t)FILE_READ_SIZE, in_file);

                while ((status == CRYPT_OK) && (bytes_read > 0U))
                {
                    /* Encrypt or decrypt this file chunk with AES-CTR. */
                    wolf_status = wc_AesCtrEncrypt(&aes_ctx,
                                                   out_buffer,
                                                   in_buffer,
                                                   (word32)bytes_read);

                    if (wolf_status != 0)
                    {
                        status = CRYPT_ERROR;
                    }
                    else
                    {
                        bytes_written = fwrite(out_buffer, 1U, bytes_read, out_file);

                        if (bytes_written != bytes_read)
                        {
                            status = CRYPT_ERROR;
                        }
                        else
                        {
                            bytes_read = fread(in_buffer, 1U, (size_t)FILE_READ_SIZE, in_file);
                        }
                    }
                }

                if ((status == CRYPT_OK) && (ferror(in_file) != 0))
                {
                    status = CRYPT_ERROR;
                }
            }
        }
        else
        {
            (void)printf("Failed to open CTR input or output file\n");
        }

        if (in_file != NULL)
        {
            if (fclose(in_file) != 0)
            {
                status = CRYPT_ERROR;
            }
        }

        if (out_file != NULL)
        {
            if (fclose(out_file) != 0)
            {
                status = CRYPT_ERROR;
            }
        }

        if (initialized != 0)
        {
            wc_AesFree(&aes_ctx);
        }

        if ((status != CRYPT_OK) && (wolf_status != 0))
        {
            (void)printf("AES-CTR file crypt failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Encrypt a sample file with AES-CTR, decrypt it, and compare the result.
 **************************************************************************************************/
int main(void)
{
    int32_t status = CRYPT_ERROR;
    static const uint8_t sample_data[] = "Week2 CTR file encryption demo";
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

    uint8_t plain[WEEK2_FILE_BUFFER_SIZE];
    uint8_t recovered[WEEK2_FILE_BUFFER_SIZE];
    uint32_t sample_length = 0U;
    uint32_t plain_length = 0U;
    uint32_t recovered_length = 0U;

    (void)memset(plain, 0, sizeof(plain));
    (void)memset(recovered, 0, sizeof(recovered));
    sample_length = (uint32_t)(sizeof(sample_data) - 1U);

    status = write_file(PLAIN_FILE_NAME, sample_data, sample_length);

    if (status == CRYPT_OK)
    {
        (void)printf("Plain file     : %s\n", PLAIN_FILE_NAME);
        status = aes_ctr_crypt_file(PLAIN_FILE_NAME,
                                    CIPHER_FILE_NAME,
                                    aes_key,
                                    aes_iv);
    }

    if (status == CRYPT_OK)
    {
        (void)printf("Cipher file    : %s\n", CIPHER_FILE_NAME);
        status = aes_ctr_crypt_file(CIPHER_FILE_NAME,
                                    RECOVER_FILE_NAME,
                                    aes_key,
                                    aes_iv);
    }

    if (status == CRYPT_OK)
    {
        status = read_file(PLAIN_FILE_NAME, plain, WEEK2_FILE_BUFFER_SIZE, &plain_length);
    }

    if (status == CRYPT_OK)
    {
        status = read_file(RECOVER_FILE_NAME, recovered, WEEK2_FILE_BUFFER_SIZE, &recovered_length);
    }

    if (status == CRYPT_OK)
    {
        recovered[recovered_length] = (uint8_t)'\0';
        (void)printf("Recovered file : %s\n", RECOVER_FILE_NAME);
        (void)printf("Recovered text : %s\n", recovered);

        if ((recovered_length == plain_length) &&
            (memcmp(plain, recovered, (size_t)plain_length) == 0))
        {
            (void)printf("CTR file result: original bytes recovered\n");
        }
        else
        {
            (void)printf("CTR file result: recovered bytes do not match\n");
            status = CRYPT_ERROR;
        }
    }

    return (status == CRYPT_OK) ? 0 : 1;
}
