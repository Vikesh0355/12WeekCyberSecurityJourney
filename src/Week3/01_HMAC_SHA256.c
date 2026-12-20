/***************************************************************************************************
 * @file    01_HMAC_SHA256.c
 * @brief   Week 3 study example: HMAC-SHA256 generate, verify, and tamper check.
 *
 * HMAC mixes a secret key into SHA-256. The sender computes a tag over the
 * message. The receiver recomputes the tag with the same key and accepts
 * the message only when the tags match. A changed message must fail.
 *
 * Main wolfCrypt HMAC APIs used in this file:
 *
 *   wc_HmacSetKey(hmac, type, key, keySz)
 *     Initialize the HMAC context and load the secret key.
 *     type is WC_SHA256 for HMAC-SHA256.
 *     keySz is 32 bytes in this example.
 *     Return 0 on success.
 *
 *   wc_HmacUpdate(hmac, msg, length)
 *     Feed message bytes into the HMAC context.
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

#include <wolfssl/options.h>               /* Generated wolfSSL build options. */
#include <wolfssl/wolfcrypt/hmac.h>        /* Declares Hmac and the wc_Hmac* APIs. */
#include <wolfssl/wolfcrypt/sha256.h>      /* Declares WC_SHA256_DIGEST_SIZE. */
#include <wolfssl/wolfcrypt/types.h>       /* Declares wolfCrypt types such as byte and word32. */

#define HMAC_OK                  ((int32_t)0)
#define HMAC_ERROR               ((int32_t)1)
#define HMAC_KEY_SIZE_BYTES      ((uint32_t)32U)
#define HMAC_TAG_SIZE_BYTES      ((uint32_t)WC_SHA256_DIGEST_SIZE)
#define HMAC_TAMPER_INDEX        ((uint32_t)0U)

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static int32_t hmac_sha256_message(const uint8_t *key,
                                   const uint8_t *message,
                                   uint32_t message_length,
                                   uint8_t *tag);
static int32_t hmac_sha256_verify(const uint8_t *key,
                                  const uint8_t *message,
                                  uint32_t message_length,
                                  const uint8_t *received_tag);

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
 * @brief Compute HMAC-SHA256 over an in-memory message.
 **************************************************************************************************/
static int32_t hmac_sha256_message(const uint8_t *key,
                                   const uint8_t *message,
                                   uint32_t message_length,
                                   uint8_t *tag)
{
    int32_t status = HMAC_ERROR;
    int wolf_status = 0;
    int initialized = 0;
    Hmac hmac_ctx;

    if ((key != NULL) &&
        (message != NULL) &&
        (tag != NULL) &&
        (message_length > 0U))
    {
        (void)memset(&hmac_ctx, 0, sizeof(hmac_ctx));

        /* Initialize HMAC-SHA256 and load the secret key. */
        wolf_status = wc_HmacSetKey(&hmac_ctx, WC_SHA256, key, HMAC_KEY_SIZE_BYTES);

        if (wolf_status == 0)
        {
            initialized = 1;

            /* Feed the message bytes into HMAC-SHA256. */
            wolf_status = wc_HmacUpdate(&hmac_ctx, message, (word32)message_length);
        }

        if (wolf_status == 0)
        {
            /* Finish HMAC-SHA256 and write the 32-byte tag. */
            wolf_status = wc_HmacFinal(&hmac_ctx, tag);
        }

        if (wolf_status == 0)
        {
            status = HMAC_OK;
        }
        else
        {
            (void)printf("HMAC-SHA256 failed: %d\n", wolf_status);
        }

        if (initialized != 0)
        {
            /* Release the HMAC context. */
            wc_HmacFree(&hmac_ctx);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Recompute HMAC-SHA256 and compare it with the received tag.
 **************************************************************************************************/
static int32_t hmac_sha256_verify(const uint8_t *key,
                                  const uint8_t *message,
                                  uint32_t message_length,
                                  const uint8_t *received_tag)
{
    int32_t status = HMAC_ERROR;
    uint8_t calculated_tag[HMAC_TAG_SIZE_BYTES];

    if ((key != NULL) &&
        (message != NULL) &&
        (received_tag != NULL) &&
        (message_length > 0U))
    {
        (void)memset(calculated_tag, 0, sizeof(calculated_tag));

        /* Recompute the tag on the receiver side. */
        status = hmac_sha256_message(key, message, message_length, calculated_tag);

        if (status == HMAC_OK)
        {
            if (memcmp(calculated_tag, received_tag, (size_t)HMAC_TAG_SIZE_BYTES) != 0)
            {
                status = HMAC_ERROR;
            }
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Demonstrate HMAC-SHA256 generation, verification, and a tamper failure.
 **************************************************************************************************/
int main(void)
{
    int32_t status = HMAC_ERROR;
    uint32_t message_length = 0U;

    /* Study key only. Production code must keep this secret. */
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

    static const uint8_t plaintext_message[] = "Hello HMAC-SHA256";
    uint8_t tampered_message[sizeof(plaintext_message)];
    uint8_t sender_tag[HMAC_TAG_SIZE_BYTES];

    (void)memset(sender_tag, 0, sizeof(sender_tag));
    (void)memset(tampered_message, 0, sizeof(tampered_message));

    message_length = (uint32_t)(sizeof(plaintext_message) - 1U);

    (void)printf("========================================\n");
    (void)printf("HMAC-SHA256 Example\n");
    (void)printf("========================================\n");
    (void)printf("Message : %s\n", plaintext_message);

    /* Calls wc_HmacSetKey(), wc_HmacUpdate(), and wc_HmacFinal() to create the sender tag. */
    status = hmac_sha256_message(hmac_key,
                                 plaintext_message,
                                 message_length,
                                 sender_tag);

    if (status == HMAC_OK)
    {
        print_hex("Sender tag : ", sender_tag, HMAC_TAG_SIZE_BYTES);

        /* Receiver recomputes the tag and compares it with the sender tag. */
        status = hmac_sha256_verify(hmac_key,
                                    plaintext_message,
                                    message_length,
                                    sender_tag);
    }

    if (status == HMAC_OK)
    {
        (void)printf("HMAC verification: SUCCESS\n");
        (void)printf("Message is authentic and unchanged.\n");
    }
    else
    {
        (void)printf("HMAC verification: FAILED\n");
    }

    if (status == HMAC_OK)
    {
        (void)memcpy(tampered_message, plaintext_message, sizeof(plaintext_message));
        tampered_message[HMAC_TAMPER_INDEX] ^= (uint8_t)0x01U;

        (void)printf("\nTampered : %s\n", tampered_message);

        /* Receiver recomputes again. A changed message must fail here. */
        status = hmac_sha256_verify(hmac_key,
                                    tampered_message,
                                    message_length,
                                    sender_tag);

        if (status != HMAC_OK)
        {
            (void)printf("Tamper check: SUCCESS\n");
            (void)printf("Modified message was rejected.\n");
            status = HMAC_OK;
        }
        else
        {
            (void)printf("Tamper check: FAILED\n");
            (void)printf("Modified message was accepted.\n");
            status = HMAC_ERROR;
        }
    }

    return (status == HMAC_OK) ? 0 : 1;
}
