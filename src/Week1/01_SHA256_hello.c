/***************************************************************************************************
 * @file    01_SHA256_hello.c
 * @brief   Week 1 study example: SHA-256 of the string "hello".
 *
 * SHA-256 is a one-way hash. Any input length produces a 32-byte digest.
 * The digest cannot be reversed, and a tiny input change produces a
 * completely different digest.
 *
 * Main wolfCrypt SHA-256 APIs used in this file:
 *
 *   wc_InitSha256(sha)
 *     Initialize the SHA-256 context.
 *     Return 0 on success.
 *
 *   wc_Sha256Update(sha, data, len)
 *     Feed input bytes into the hash.
 *     This may be called more than once for streamed data.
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

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static int32_t sha256_message(const uint8_t *message,
                              uint32_t message_length,
                              uint8_t *digest);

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
 * @brief Compute SHA-256 over an in-memory message.
 **************************************************************************************************/
static int32_t sha256_message(const uint8_t *message,
                              uint32_t message_length,
                              uint8_t *digest)
{
    int32_t status = HASH_ERROR;
    int wolf_status = 0;
    int initialized = 0;
    wc_Sha256 sha;

    if ((message != NULL) && (digest != NULL) && (message_length > 0U))
    {
        (void)memset(&sha, 0, sizeof(sha));

        /* Initialize the SHA-256 context. */
        wolf_status = wc_InitSha256(&sha);

        if (wolf_status == 0)
        {
            initialized = 1;

            /* Feed the message bytes into SHA-256. */
            wolf_status = wc_Sha256Update(&sha, message, (word32)message_length);
        }

        if (wolf_status == 0)
        {
            /* Finish SHA-256 and write the 32-byte digest. */
            wolf_status = wc_Sha256Final(&sha, digest);
        }

        if (wolf_status == 0)
        {
            status = HASH_OK;
        }
        else
        {
            (void)printf("SHA-256 failed: %d\n", wolf_status);
        }

        if (initialized != 0)
        {
            /* Release the SHA-256 context. */
            wc_Sha256Free(&sha);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Hash "hello" with SHA-256 and print the digest.
 **************************************************************************************************/
int main(void)
{
    int32_t status = HASH_ERROR;
    static const uint8_t message[] = "hello";
    uint8_t digest[SHA256_DIGEST_BYTES];
    uint32_t message_length = 0U;

    (void)memset(digest, 0, sizeof(digest));
    message_length = (uint32_t)(sizeof(message) - 1U);

    (void)printf("Message : %s\n", message);

    status = sha256_message(message, message_length, digest);

    if (status == HASH_OK)
    {
        print_hex("SHA-256 : ", digest, SHA256_DIGEST_BYTES);
    }

    return (status == HASH_OK) ? 0 : 1;
}
