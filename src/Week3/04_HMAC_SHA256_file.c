/***************************************************************************************************
 * @file    04_HMAC_SHA256_file.c
 * @brief   Week 3 study example: HMAC-SHA256 over a file.
 *
 * A file tag is stored, then recomputed later. The file is accepted only
 * when the stored tag matches the recomputed tag. After one file byte is
 * changed, verification must fail. This is the file form of the HMAC
 * check used by a bootloader or OTA update.
 *
 * Main wolfCrypt HMAC APIs used in this file:
 *
 *   wc_HmacSetKey(hmac, type, key, keySz)
 *     Initialize the HMAC context and load the secret key.
 *     type is WC_SHA256 for HMAC-SHA256.
 *     Return 0 on success.
 *
 *   wc_HmacUpdate(hmac, msg, length)
 *     Feed the next file chunk into the HMAC context.
 *     Return 0 on success.
 *
 *   wc_HmacFinal(hmac, hash)
 *     Finish the calculation and write the 32-byte tag to hash.
 *     Return 0 on success.
 *
 *   wc_HmacFree(hmac)
 *     Release the HMAC context.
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
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/types.h>

#define HMAC_OK                  ((int32_t)0)
#define HMAC_ERROR               ((int32_t)1)
#define HMAC_KEY_SIZE_BYTES      ((uint32_t)32U)
#define HMAC_TAG_SIZE_BYTES      ((uint32_t)WC_SHA256_DIGEST_SIZE)
#define HMAC_READ_SIZE           ((uint32_t)256U)
#define TAMPER_INDEX             ((long)0L)
#define PLAIN_FILE_NAME          "week3_hmac_plain.dat"
#define TAG_FILE_NAME            "week3_hmac_tag.dat"

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static int32_t write_file(const char *path, const uint8_t *data, uint32_t length);
static int32_t read_file(const char *path, uint8_t *data, uint32_t data_size, uint32_t *length);
static int32_t hmac_sha256_file(const char *path, const uint8_t *key, uint8_t *tag);
static int32_t tamper_file(const char *path);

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
 * @brief Write a byte buffer to a file.
 **************************************************************************************************/
static int32_t write_file(const char *path, const uint8_t *data, uint32_t length)
{
    int32_t status = HMAC_ERROR;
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
                status = HMAC_OK;
            }

            if (fclose(file_ptr) != 0)
            {
                status = HMAC_ERROR;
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
    int32_t status = HMAC_ERROR;
    FILE *file_ptr = NULL;
    size_t bytes_read = 0U;

    if ((path != NULL) && (data != NULL) && (length != NULL) && (data_size > 0U))
    {
        file_ptr = fopen(path, "rb");

        if (file_ptr != NULL)
        {
            bytes_read = fread(data, 1U, (size_t)data_size, file_ptr);

            if ((bytes_read > 0U) && (ferror(file_ptr) == 0))
            {
                if (bytes_read < (size_t)data_size)
                {
                    *length = (uint32_t)bytes_read;
                    status = HMAC_OK;
                }
                else
                {
                    uint8_t extra_byte = 0U;
                    size_t extra_read = fread(&extra_byte, 1U, 1U, file_ptr);

                    if ((extra_read == 0U) && (ferror(file_ptr) == 0))
                    {
                        *length = (uint32_t)bytes_read;
                        status = HMAC_OK;
                    }
                }
            }

            if (fclose(file_ptr) != 0)
            {
                status = HMAC_ERROR;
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
 * @brief Compute HMAC-SHA256 of a file by reading it in chunks.
 **************************************************************************************************/
static int32_t hmac_sha256_file(const char *path, const uint8_t *key, uint8_t *tag)
{
    int32_t status = HMAC_ERROR;
    int wolf_status = 0;
    int initialized = 0;
    FILE *file_ptr = NULL;
    Hmac hmac_ctx;
    uint8_t buffer[HMAC_READ_SIZE];
    size_t bytes_read = 0U;

    if ((path != NULL) && (key != NULL) && (tag != NULL))
    {
        (void)memset(&hmac_ctx, 0, sizeof(hmac_ctx));
        (void)memset(buffer, 0, sizeof(buffer));

        file_ptr = fopen(path, "rb");

        if (file_ptr != NULL)
        {
            /* Initialize HMAC-SHA256 and load the secret key. */
            wolf_status = wc_HmacSetKey(&hmac_ctx, WC_SHA256, key, HMAC_KEY_SIZE_BYTES);

            if (wolf_status == 0)
            {
                initialized = 1;
                status = HMAC_OK;
                bytes_read = fread(buffer, 1U, (size_t)HMAC_READ_SIZE, file_ptr);

                while ((status == HMAC_OK) && (bytes_read > 0U))
                {
                    /* Feed the next file chunk into HMAC-SHA256. */
                    wolf_status = wc_HmacUpdate(&hmac_ctx, buffer, (word32)bytes_read);

                    if (wolf_status != 0)
                    {
                        status = HMAC_ERROR;
                    }
                    else
                    {
                        bytes_read = fread(buffer, 1U, (size_t)HMAC_READ_SIZE, file_ptr);
                    }
                }

                if ((status == HMAC_OK) && (ferror(file_ptr) != 0))
                {
                    status = HMAC_ERROR;
                }

                if (status == HMAC_OK)
                {
                    /* Finish HMAC-SHA256 and write the 32-byte tag. */
                    wolf_status = wc_HmacFinal(&hmac_ctx, tag);

                    if (wolf_status != 0)
                    {
                        status = HMAC_ERROR;
                    }
                }
            }

            if (fclose(file_ptr) != 0)
            {
                status = HMAC_ERROR;
            }
        }
        else
        {
            (void)printf("Failed to open %s\n", path);
        }

        if (initialized != 0)
        {
            /* Release the HMAC context. */
            wc_HmacFree(&hmac_ctx);
        }

        if ((status != HMAC_OK) && (wolf_status != 0))
        {
            (void)printf("HMAC-SHA256 file tag failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Flip one byte in the sample file.
 **************************************************************************************************/
static int32_t tamper_file(const char *path)
{
    int32_t status = HMAC_ERROR;
    FILE *file_ptr = NULL;
    uint8_t first_byte = 0U;

    if (path != NULL)
    {
        file_ptr = fopen(path, "r+b");

        if (file_ptr != NULL)
        {
            if (fread(&first_byte, 1U, 1U, file_ptr) == 1U)
            {
                first_byte ^= (uint8_t)0x01U;

                if (fseek(file_ptr, TAMPER_INDEX, SEEK_SET) == 0)
                {
                    if (fwrite(&first_byte, 1U, 1U, file_ptr) == 1U)
                    {
                        status = HMAC_OK;
                    }
                }
            }

            if (fclose(file_ptr) != 0)
            {
                status = HMAC_ERROR;
            }
        }
        else
        {
            (void)printf("Failed to modify %s\n", path);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Store a file HMAC, verify it, then tamper the file and verify again.
 **************************************************************************************************/
int main(void)
{
    int32_t status = HMAC_ERROR;
    static const uint8_t sample_data[] = "Week3 HMAC file authentication demo";
    static const uint8_t hmac_key[HMAC_KEY_SIZE_BYTES] =
    {
        0x00U, 0x01U, 0x02U, 0x03U,
        0x04U, 0x05U, 0x06U, 0x07U,
        0x08U, 0x09U, 0x0AU, 0x0BU,
        0x0CU, 0x0DU, 0x0EU, 0x0FU,
        0x10U, 0x11U, 0x12U, 0x13U,
        0x14U, 0x15U, 0x16U, 0x17U,
        0x18U, 0x19U, 0x1AU, 0x1BU
    };
    uint8_t stored_tag[HMAC_TAG_SIZE_BYTES];
    uint8_t calculated_tag[HMAC_TAG_SIZE_BYTES];
    uint32_t sample_length = 0U;
    uint32_t stored_tag_length = 0U;

    (void)memset(stored_tag, 0, sizeof(stored_tag));
    (void)memset(calculated_tag, 0, sizeof(calculated_tag));
    sample_length = (uint32_t)(sizeof(sample_data) - 1U);

    status = write_file(PLAIN_FILE_NAME, sample_data, sample_length);

    if (status == HMAC_OK)
    {
        (void)printf("Plain file   : %s\n", PLAIN_FILE_NAME);
        (void)printf("Content      : %s\n", sample_data);

        /* Compute the sender tag over the original file. */
        status = hmac_sha256_file(PLAIN_FILE_NAME, hmac_key, stored_tag);
    }

    if (status == HMAC_OK)
    {
        print_hex("Stored tag   : ", stored_tag, HMAC_TAG_SIZE_BYTES);
        status = write_file(TAG_FILE_NAME, stored_tag, HMAC_TAG_SIZE_BYTES);
    }

    if (status == HMAC_OK)
    {
        (void)printf("Tag file     : %s\n", TAG_FILE_NAME);
        status = read_file(TAG_FILE_NAME, stored_tag, HMAC_TAG_SIZE_BYTES, &stored_tag_length);
    }

    if ((status == HMAC_OK) && (stored_tag_length != HMAC_TAG_SIZE_BYTES))
    {
        status = HMAC_ERROR;
    }

    if (status == HMAC_OK)
    {
        /* Receiver recomputes the tag from the current file. */
        status = hmac_sha256_file(PLAIN_FILE_NAME, hmac_key, calculated_tag);
    }

    if (status == HMAC_OK)
    {
        if (memcmp(calculated_tag, stored_tag, (size_t)HMAC_TAG_SIZE_BYTES) == 0)
        {
            (void)printf("HMAC file verify: SUCCESS\n");
            (void)printf("File is authentic and unchanged.\n");
        }
        else
        {
            (void)printf("HMAC file verify: FAILED\n");
            status = HMAC_ERROR;
        }
    }

    if (status == HMAC_OK)
    {
        status = tamper_file(PLAIN_FILE_NAME);
    }

    if (status == HMAC_OK)
    {
        (void)printf("\nModified one byte in %s\n", PLAIN_FILE_NAME);
        status = hmac_sha256_file(PLAIN_FILE_NAME, hmac_key, calculated_tag);
    }

    if (status == HMAC_OK)
    {
        print_hex("New tag      : ", calculated_tag, HMAC_TAG_SIZE_BYTES);

        if (memcmp(calculated_tag, stored_tag, (size_t)HMAC_TAG_SIZE_BYTES) != 0)
        {
            (void)printf("Tamper check : SUCCESS\n");
            (void)printf("Modified file was rejected.\n");
        }
        else
        {
            (void)printf("Tamper check : FAILED\n");
            (void)printf("Modified file was accepted.\n");
            status = HMAC_ERROR;
        }
    }

    return (status == HMAC_OK) ? 0 : 1;
}
