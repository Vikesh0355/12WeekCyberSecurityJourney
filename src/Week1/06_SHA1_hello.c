/***************************************************************************************************
 * @file    06_SHA1_hello.c
 * @brief   Week 1 study example: SHA-1 of the string "hello".
 *
 * SHA-1 is a historical hash. It produces a 20-byte digest.
 * SHA-1 is no longer trusted for new designs because practical collisions
 * have been found. This demo is here so the older algorithm can be compared
 * with SHA-256, SHA-384, and SHA-512.
 *
 * Main wolfCrypt SHA-1 APIs used in this file:
 *
 *   wc_InitSha(sha)
 *     Initialize the SHA-1 context.
 *     Return 0 on success.
 *
 *   wc_ShaUpdate(sha, data, len)
 *     Feed input bytes into the hash.
 *     Return 0 on success.
 *
 *   wc_ShaFinal(sha, hash)
 *     Finish the calculation and write the 20-byte digest to hash.
 *     Return 0 on success.
 *
 *   wc_ShaFree(sha)
 *     Release the SHA-1 context.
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
#include <wolfssl/wolfcrypt/sha.h>
#include <wolfssl/wolfcrypt/types.h>

#define HASH_OK                  ((int32_t)0)
#define HASH_ERROR               ((int32_t)1)
#define SHA1_DIGEST_BYTES        ((uint32_t)WC_SHA_DIGEST_SIZE)

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static int32_t sha1_message(const uint8_t *message,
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
 * @brief Compute SHA-1 over an in-memory message.
 **************************************************************************************************/
static int32_t sha1_message(const uint8_t *message,
                            uint32_t message_length,
                            uint8_t *digest)
{
    int32_t status = HASH_ERROR;
    int wolf_status = 0;
    int initialized = 0;
    wc_Sha sha;

    if ((message != NULL) && (digest != NULL) && (message_length > 0U))
    {
        (void)memset(&sha, 0, sizeof(sha));

        /* Initialize the SHA-1 context. */
        wolf_status = wc_InitSha(&sha);

        if (wolf_status == 0)
        {
            initialized = 1;

            /* Feed the message bytes into SHA-1. */
            wolf_status = wc_ShaUpdate(&sha, message, (word32)message_length);
        }

        if (wolf_status == 0)
        {
            /* Finish SHA-1 and write the 20-byte digest. */
            wolf_status = wc_ShaFinal(&sha, digest);
        }

        if (wolf_status == 0)
        {
            status = HASH_OK;
        }
        else
        {
            (void)printf("SHA-1 failed: %d\n", wolf_status);
        }

        if (initialized != 0)
        {
            /* Release the SHA-1 context. */
            wc_ShaFree(&sha);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Hash "hello" with SHA-1 and print the digest.
 **************************************************************************************************/
int main(void)
{
    int32_t status = HASH_ERROR;
    static const uint8_t message[] = "hello";
    uint8_t digest[SHA1_DIGEST_BYTES];
    uint32_t message_length = 0U;

    (void)memset(digest, 0, sizeof(digest));
    message_length = (uint32_t)(sizeof(message) - 1U);

    (void)printf("Message : %s\n", message);
    (void)printf("Note    : SHA-1 is historical and not used for new designs.\n");

    status = sha1_message(message, message_length, digest);

    if (status == HASH_OK)
    {
        print_hex("SHA-1   : ", digest, SHA1_DIGEST_BYTES);
    }

    return (status == HASH_OK) ? 0 : 1;
}
