/***************************************************************************************************
 * @file    02_GMAC.c
 * @brief   Week 3 study example: GMAC authentication with wolfCrypt.
 *
 * GMAC is the authentication part of AES-GCM. It creates a tag over readable
 * data and does not encrypt that data. The receiver recomputes the tag and
 * accepts the message only when the tags match.
 *
 * Main wolfCrypt GMAC APIs used in this file:
 *
 *   wc_AesInit()
 *     Prepare the AES object inside the Gmac context. Gmac wraps Aes,
 *     so the AES context must be initialized before the key is loaded.
 *
 *   wc_GmacSetKey(gmac, key, keyLen)
 *     Load the AES key into the GMAC context.
 *     keyLen is 16, 24, or 32 bytes for AES-128/192/256.
 *     Return 0 on success.
 *
 *   wc_GmacUpdate(gmac, iv, ivSz, authIn, authInSz, authTag, authTagSz)
 *     Generate the authentication tag over readable data (authIn).
 *     This API does not encrypt the message.
 *     iv must be unique for every tag created with the same key.
 *     authTag receives the tag. This example uses a 16-byte tag.
 *     Return 0 on success.
 *
 *   wc_GmacVerify(key, keySz, iv, ivSz, authIn, authInSz, authTag, authTagSz)
 *     Recompute the tag on the receiver side and compare it with authTag.
 *     Return 0 if the message and tag are authentic.
 *     Return a non-zero value if the message or tag was changed.
 *
 *   wc_AesFree()
 *     Release the AES object inside the Gmac context.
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

#include <wolfssl/options.h>              /* Generated wolfSSL build options, including HAVE_AESGCM. */
#include <wolfssl/wolfcrypt/aes.h>          /* Declares Gmac and the wc_Gmac* APIs. */
#include <wolfssl/wolfcrypt/types.h>        /* Declares wolfCrypt types such as byte and word32. */

#define GMAC_OK                  ((int32_t)0)
#define GMAC_ERROR               ((int32_t)1)
#define GMAC_KEY_SIZE_BYTES      ((uint32_t)16U)
#define GMAC_IV_SIZE_BYTES       ((uint32_t)12U)
#define GMAC_TAG_SIZE_BYTES      ((uint32_t)16U)
#define GMAC_TAMPER_INDEX        ((uint32_t)0U)

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static int32_t gmac_init_context(Gmac *gmac_ctx);
static void gmac_free_context(Gmac *gmac_ctx);
static int32_t gmac_generate_tag(Gmac *gmac_ctx,
                                 const uint8_t *key,
                                 const uint8_t *iv,
                                 const uint8_t *message,
                                 uint32_t message_length,
                                 uint8_t *tag);
static int32_t gmac_verify_tag(const uint8_t *key,
                               const uint8_t *iv,
                               const uint8_t *message,
                               uint32_t message_length,
                               const uint8_t *tag);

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
 * @brief Initialize the wolfCrypt GMAC / AES context.
 **************************************************************************************************/
static int32_t gmac_init_context(Gmac *gmac_ctx)
{
    int32_t status = GMAC_ERROR;
    int wolf_status = 0;

    if (gmac_ctx != NULL)
    {
        (void)memset(gmac_ctx, 0, sizeof(*gmac_ctx));

        /* Initialize the AES object inside the Gmac context. */
        wolf_status = wc_AesInit(&gmac_ctx->aes, NULL, INVALID_DEVID);

        if (wolf_status == 0)
        {
            status = GMAC_OK;
        }
        else
        {
            (void)printf("wc_AesInit failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Release the wolfCrypt GMAC / AES context.
 **************************************************************************************************/
static void gmac_free_context(Gmac *gmac_ctx)
{
    if (gmac_ctx != NULL)
    {
        /* Release the AES object created by wc_AesInit(). */
        wc_AesFree(&gmac_ctx->aes);
    }
}

/***************************************************************************************************
 * @brief Generate a GMAC tag over readable message data.
 **************************************************************************************************/
static int32_t gmac_generate_tag(Gmac *gmac_ctx,
                                 const uint8_t *key,
                                 const uint8_t *iv,
                                 const uint8_t *message,
                                 uint32_t message_length,
                                 uint8_t *tag)
{
    int32_t status = GMAC_ERROR;
    int wolf_status = 0;

    if ((gmac_ctx != NULL) &&
        (key != NULL) &&
        (iv != NULL) &&
        (message != NULL) &&
        (tag != NULL) &&
        (message_length > 0U))
    {
        /* Load the AES-128 key into the GMAC context. */
        wolf_status = wc_GmacSetKey(gmac_ctx, key, GMAC_KEY_SIZE_BYTES);

        if (wolf_status == 0)
        {
            /* Create the authentication tag over the readable message. */
            wolf_status = wc_GmacUpdate(gmac_ctx,
                                        iv,
                                        GMAC_IV_SIZE_BYTES,
                                        message,
                                        message_length,
                                        tag,
                                        GMAC_TAG_SIZE_BYTES);
        }

        if (wolf_status == 0)
        {
            status = GMAC_OK;
        }
        else
        {
            (void)printf("GMAC tag generation failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Verify a GMAC tag. A non-zero wolfCrypt result means authentication failed.
 **************************************************************************************************/
static int32_t gmac_verify_tag(const uint8_t *key,
                               const uint8_t *iv,
                               const uint8_t *message,
                               uint32_t message_length,
                               const uint8_t *tag)
{
    int32_t status = GMAC_ERROR;
    int wolf_status = 0;

    if ((key != NULL) &&
        (iv != NULL) &&
        (message != NULL) &&
        (tag != NULL) &&
        (message_length > 0U))
    {
        /* Recompute the tag and compare it with the received tag. */
        wolf_status = wc_GmacVerify(key,
                                    GMAC_KEY_SIZE_BYTES,
                                    iv,
                                    GMAC_IV_SIZE_BYTES,
                                    message,
                                    message_length,
                                    tag,
                                    GMAC_TAG_SIZE_BYTES);

        if (wolf_status == 0)
        {
            status = GMAC_OK;
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Demonstrate GMAC generation, verification, and a tamper failure.
 **************************************************************************************************/
int main(void)
{
    int32_t status = GMAC_ERROR;
    Gmac gmac_ctx;
    uint32_t message_length = 0U;

    /* Study key and IV only. Production code must use a unique IV per key. */
    static const uint8_t gmac_key[GMAC_KEY_SIZE_BYTES] =
    {
        0x00U, 0x01U, 0x02U, 0x03U,
        0x04U, 0x05U, 0x06U, 0x07U,
        0x08U, 0x09U, 0x0AU, 0x0BU,
        0x0CU, 0x0DU, 0x0EU, 0x0FU
    };

    static const uint8_t gmac_iv[GMAC_IV_SIZE_BYTES] =
    {
        0x10U, 0x11U, 0x12U, 0x13U,
        0x14U, 0x15U, 0x16U, 0x17U,
        0x18U, 0x19U, 0x1AU, 0x1BU
    };

    static const uint8_t plaintext_message[] = "Hello GMAC authentication";
    uint8_t tampered_message[sizeof(plaintext_message)];
    uint8_t gmac_tag[GMAC_TAG_SIZE_BYTES];

    (void)memset(&gmac_ctx, 0, sizeof(gmac_ctx));
    (void)memset(gmac_tag, 0, sizeof(gmac_tag));
    (void)memset(tampered_message, 0, sizeof(tampered_message));

    message_length = (uint32_t)(sizeof(plaintext_message) - 1U);

    (void)printf("========================================\n");
    (void)printf("GMAC Example\n");
    (void)printf("========================================\n");
    (void)printf("Message : %s\n", plaintext_message);

    /* Calls wc_AesInit() so the Gmac / AES context is ready for a key. */
    status = gmac_init_context(&gmac_ctx);

    if (status == GMAC_OK)
    {
        /* Calls wc_GmacSetKey() and wc_GmacUpdate() to create the tag. */
        status = gmac_generate_tag(&gmac_ctx,
                                   gmac_key,
                                   gmac_iv,
                                   plaintext_message,
                                   message_length,
                                   gmac_tag);
    }

    if (status == GMAC_OK)
    {
        print_hex("GMAC Tag: ", gmac_tag, GMAC_TAG_SIZE_BYTES);

        /* Calls wc_GmacVerify() with the original message and tag. */
        status = gmac_verify_tag(gmac_key,
                                 gmac_iv,
                                 plaintext_message,
                                 message_length,
                                 gmac_tag);
    }

    if (status == GMAC_OK)
    {
        (void)printf("GMAC verification: SUCCESS\n");
        (void)printf("Message is authentic and unchanged.\n");
    }
    else
    {
        (void)printf("GMAC verification: FAILED\n");
    }

    if (status == GMAC_OK)
    {
        (void)memcpy(tampered_message, plaintext_message, sizeof(plaintext_message));
        tampered_message[GMAC_TAMPER_INDEX] ^= (uint8_t)0x01U;

        (void)printf("\nTampered : %s\n", tampered_message);

        /* Calls wc_GmacVerify() again. A changed message must fail here. */
        status = gmac_verify_tag(gmac_key,
                                 gmac_iv,
                                 tampered_message,
                                 message_length,
                                 gmac_tag);

        if (status != GMAC_OK)
        {
            (void)printf("Tamper check: SUCCESS\n");
            (void)printf("Modified message was rejected.\n");
            status = GMAC_OK;
        }
        else
        {
            (void)printf("Tamper check: FAILED\n");
            (void)printf("Modified message was accepted.\n");
            status = GMAC_ERROR;
        }
    }

    /* Calls wc_AesFree() to release the Gmac / AES context. */
    gmac_free_context(&gmac_ctx);

    return (status == GMAC_OK) ? 0 : 1;
}
