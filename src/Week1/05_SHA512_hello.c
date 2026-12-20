/***************************************************************************************************
 * @file    05_SHA512_hello.c
 * @brief   Week 1 study example: SHA-512 of the string "hello".
 *
 * SHA-512 belongs to the SHA-2 family. It produces a 64-byte digest.
 * The API pattern is the same as SHA-256: init, update, final, free.
 *
 * Main wolfCrypt SHA-512 APIs used in this file:
 *
 *   wc_InitSha512(sha)
 *     Initialize the SHA-512 context.
 *     Return 0 on success.
 *
 *   wc_Sha512Update(sha, data, len)
 *     Feed input bytes into the hash.
 *     Return 0 on success.
 *
 *   wc_Sha512Final(sha, hash)
 *     Finish the calculation and write the 64-byte digest to hash.
 *     Return 0 on success.
 *
 *   wc_Sha512Free(sha)
 *     Release the SHA-512 context.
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
#include <wolfssl/wolfcrypt/sha512.h>
#include <wolfssl/wolfcrypt/types.h>

#define HASH_OK                  ((int32_t)0)
#define HASH_ERROR               ((int32_t)1)
#define SHA512_DIGEST_BYTES      ((uint32_t)WC_SHA512_DIGEST_SIZE)

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static int32_t sha512_message(const uint8_t *message,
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
 * @brief Compute SHA-512 over an in-memory message.
 **************************************************************************************************/
static int32_t sha512_message(const uint8_t *message,
                              uint32_t message_length,
                              uint8_t *digest)
{
    int32_t status = HASH_ERROR;
    int wolf_status = 0;
    int initialized = 0;
    wc_Sha512 sha;

    if ((message != NULL) && (digest != NULL) && (message_length > 0U))
    {
        (void)memset(&sha, 0, sizeof(sha));

        /* Initialize the SHA-512 context. */
        wolf_status = wc_InitSha512(&sha);

        if (wolf_status == 0)
        {
            initialized = 1;

            /* Feed the message bytes into SHA-512. */
            wolf_status = wc_Sha512Update(&sha, message, (word32)message_length);
        }

        if (wolf_status == 0)
        {
            /* Finish SHA-512 and write the 64-byte digest. */
            wolf_status = wc_Sha512Final(&sha, digest);
        }

        if (wolf_status == 0)
        {
            status = HASH_OK;
        }
        else
        {
            (void)printf("SHA-512 failed: %d\n", wolf_status);
        }

        if (initialized != 0)
        {
            /* Release the SHA-512 context. */
            wc_Sha512Free(&sha);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Hash "hello" with SHA-512 and print the digest.
 **************************************************************************************************/
int main(void)
{
    int32_t status = HASH_ERROR;
    static const uint8_t message[] = "hello";
    uint8_t digest[SHA512_DIGEST_BYTES];
    uint32_t message_length = 0U;

    (void)memset(digest, 0, sizeof(digest));
    message_length = (uint32_t)(sizeof(message) - 1U);

    (void)printf("Message : %s\n", message);

    status = sha512_message(message, message_length, digest);

    if (status == HASH_OK)
    {
        print_hex("SHA-512 : ", digest, SHA512_DIGEST_BYTES);
    }

    return (status == HASH_OK) ? 0 : 1;
}
