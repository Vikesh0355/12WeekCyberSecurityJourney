/***************************************************************************************************
 * @file    02_SHA256_file.c
 * @brief   Week 1 study example: SHA-256 of a file.
 *
 * A file is hashed in chunks. wc_Sha256Update() is called once per chunk,
 * then wc_Sha256Final() produces the digest. The same SHA-256 APIs used
 * for a short string also work for a file of any size.
 *
 * Main wolfCrypt SHA-256 APIs used in this file:
 *
 *   wc_InitSha256(sha)
 *     Initialize the SHA-256 context.
 *     Return 0 on success.
 *
 *   wc_Sha256Update(sha, data, len)
 *     Feed the next file chunk into the hash.
 *     Return 0 on success.
 *
 *   wc_Sha256Final(sha, hash)
 *     Finish the calculation and write the 32-byte digest to hash.
 *     Return 0 on success.
 *
 *   wc_Sha256Free(sha)
 *     Release the SHA-256 context.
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
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/types.h>

#define HASH_OK                  ((int32_t)0)
#define HASH_ERROR               ((int32_t)1)
#define SHA256_DIGEST_BYTES      ((uint32_t)WC_SHA256_DIGEST_SIZE)
#define HASH_READ_SIZE           ((uint32_t)256U)
#define SAMPLE_FILE_NAME         "week1_sample.dat"

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static int32_t write_sample_file(const char *path, const uint8_t *data, uint32_t length);
static int32_t sha256_file(const char *path, uint8_t *digest);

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
            (void)printf("%02x", data[index]);
        }

        (void)printf("\n");
    }
}

/***************************************************************************************************
 * @brief Create the sample file that this demo hashes.
 **************************************************************************************************/
static int32_t write_sample_file(const char *path, const uint8_t *data, uint32_t length)
{
    int32_t status = HASH_ERROR;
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
                status = HASH_OK;
            }

            if (fclose(file_ptr) != 0)
            {
                status = HASH_ERROR;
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
 * @brief Compute SHA-256 of a file by reading it in chunks.
 **************************************************************************************************/
static int32_t sha256_file(const char *path, uint8_t *digest)
{
    int32_t status = HASH_ERROR;
    int wolf_status = 0;
    int initialized = 0;
    FILE *file_ptr = NULL;
    wc_Sha256 sha;
    uint8_t buffer[HASH_READ_SIZE];
    size_t bytes_read = 0U;

    if ((path != NULL) && (digest != NULL))
    {
        (void)memset(&sha, 0, sizeof(sha));
        (void)memset(buffer, 0, sizeof(buffer));

        file_ptr = fopen(path, "rb");

        if (file_ptr != NULL)
        {
            /* Initialize the SHA-256 context. */
            wolf_status = wc_InitSha256(&sha);

            if (wolf_status == 0)
            {
                initialized = 1;
                status = HASH_OK;
                bytes_read = fread(buffer, 1U, (size_t)HASH_READ_SIZE, file_ptr);

                while ((status == HASH_OK) && (bytes_read > 0U))
                {
                    /* Feed the next file chunk into SHA-256. */
                    wolf_status = wc_Sha256Update(&sha, buffer, (word32)bytes_read);

                    if (wolf_status != 0)
                    {
                        status = HASH_ERROR;
                    }
                    else
                    {
                        bytes_read = fread(buffer, 1U, (size_t)HASH_READ_SIZE, file_ptr);
                    }
                }

                if ((status == HASH_OK) && (ferror(file_ptr) != 0))
                {
                    status = HASH_ERROR;
                }

                if (status == HASH_OK)
                {
                    /* Finish SHA-256 and write the 32-byte digest. */
                    wolf_status = wc_Sha256Final(&sha, digest);

                    if (wolf_status != 0)
                    {
                        status = HASH_ERROR;
                    }
                }
            }

            if (fclose(file_ptr) != 0)
            {
                status = HASH_ERROR;
            }
        }
        else
        {
            (void)printf("Failed to open %s\n", path);
        }

        if (initialized != 0)
        {
            /* Release the SHA-256 context. */
            wc_Sha256Free(&sha);
        }

        if ((status != HASH_OK) && (wolf_status != 0))
        {
            (void)printf("SHA-256 file hash failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Create a sample file, hash it with SHA-256, and print the digest.
 **************************************************************************************************/
int main(void)
{
    int32_t status = HASH_ERROR;
    static const uint8_t sample_data[] = "Cybersecurity";
    uint8_t digest[SHA256_DIGEST_BYTES];
    uint32_t sample_length = 0U;

    (void)memset(digest, 0, sizeof(digest));
    sample_length = (uint32_t)(sizeof(sample_data) - 1U);

    status = write_sample_file(SAMPLE_FILE_NAME, sample_data, sample_length);

    if (status == HASH_OK)
    {
        (void)printf("File    : %s\n", SAMPLE_FILE_NAME);
        (void)printf("Content : %s\n", sample_data);
        status = sha256_file(SAMPLE_FILE_NAME, digest);
    }

    if (status == HASH_OK)
    {
        print_hex("SHA-256 : ", digest, SHA256_DIGEST_BYTES);
    }

    return (status == HASH_OK) ? 0 : 1;
}
