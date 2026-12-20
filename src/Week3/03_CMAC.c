/***************************************************************************************************
 * @file    03_CMAC.c
 * @brief   Week 3 study example: AES-CMAC authentication with wolfCrypt.
 *
 * CMAC is a message authentication code built from a block cipher, here AES.
 * Like HMAC and GMAC, it creates a tag over readable data and does not
 * encrypt that data. The receiver recomputes the tag and accepts the message
 * only when the tags match.
 *
 * CMAC does not take an IV. The tag is a function of the key and the message.
 *
 * Main wolfCrypt CMAC APIs used in this file:
 *
 *   wc_InitCmac(cmac, key, keySz, type, unused)
 *     Initialize the CMAC context and load the AES key.
 *     type is WC_CMAC_AES for AES-CMAC.
 *     keySz is 16, 24, or 32 bytes for AES-128/192/256.
 *     Return 0 on success.
 *
 *   wc_CmacUpdate(cmac, in, inSz)
 *     Feed message bytes into the CMAC context.
 *     This API does not encrypt the message.
 *     It may be called more than once for streamed data.
 *     Return 0 on success.
 *
 *   wc_CmacFinal(cmac, out, outSz)
 *     Finish the calculation and write the authentication tag to out.
 *     outSz is in/out: set it to the tag buffer size, then wolfCrypt
 *     updates it with the produced tag length.
 *     This call also releases the CMAC context.
 *     Return 0 on success.
 *
 *   wc_AesCmacVerify(check, checkSz, in, inSz, key, keySz)
 *     Recompute the tag on the receiver side and compare it with check.
 *     Return 0 if the message and tag are authentic.
 *     Return a non-zero value if the message or tag was changed.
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

#include <wolfssl/options.h>               /* Generated wolfSSL build options, including WOLFSSL_CMAC. */
#include <wolfssl/wolfcrypt/cmac.h>        /* Declares Cmac and the wc_Cmac* / wc_AesCmac* APIs. */
#include <wolfssl/wolfcrypt/types.h>       /* Declares wolfCrypt types such as byte and word32. */

#define CMAC_OK                  ((int32_t)0)
#define CMAC_ERROR               ((int32_t)1)
#define CMAC_KEY_SIZE_BYTES      ((uint32_t)16U)
#define CMAC_TAG_SIZE_BYTES      ((uint32_t)16U)
#define CMAC_TAMPER_INDEX        ((uint32_t)0U)

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static int32_t cmac_generate_tag(const uint8_t *key,
                                 const uint8_t *message,
                                 uint32_t message_length,
                                 uint8_t *tag);
static int32_t cmac_verify_tag(const uint8_t *key,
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
 * @brief Generate an AES-CMAC tag over readable message data.
 **************************************************************************************************/
static int32_t cmac_generate_tag(const uint8_t *key,
                                 const uint8_t *message,
                                 uint32_t message_length,
                                 uint8_t *tag)
{
    int32_t status = CMAC_ERROR;
    int wolf_status = 0;
    Cmac cmac_ctx;
    word32 tag_length = (word32)CMAC_TAG_SIZE_BYTES;

    if ((key != NULL) &&
        (message != NULL) &&
        (tag != NULL) &&
        (message_length > 0U))
    {
        (void)memset(&cmac_ctx, 0, sizeof(cmac_ctx));

        /* Initialize CMAC and load the AES-128 key. */
        wolf_status = wc_InitCmac(&cmac_ctx,
                                  key,
                                  CMAC_KEY_SIZE_BYTES,
                                  WC_CMAC_AES,
                                  NULL);

        if (wolf_status == 0)
        {
            /* Feed the readable message into the CMAC context. */
            wolf_status = wc_CmacUpdate(&cmac_ctx, message, message_length);
        }

        if (wolf_status == 0)
        {
            /* Finish CMAC and write the 16-byte authentication tag. */
            wolf_status = wc_CmacFinal(&cmac_ctx, tag, &tag_length);
        }

        if ((wolf_status == 0) && (tag_length == (word32)CMAC_TAG_SIZE_BYTES))
        {
            status = CMAC_OK;
        }
        else
        {
            (void)printf("CMAC tag generation failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Verify an AES-CMAC tag. A non-zero wolfCrypt result means authentication failed.
 **************************************************************************************************/
static int32_t cmac_verify_tag(const uint8_t *key,
                               const uint8_t *message,
                               uint32_t message_length,
                               const uint8_t *tag)
{
    int32_t status = CMAC_ERROR;
    int wolf_status = 0;

    if ((key != NULL) &&
        (message != NULL) &&
        (tag != NULL) &&
        (message_length > 0U))
    {
        /* Recompute the tag and compare it with the received tag. */
        wolf_status = wc_AesCmacVerify(tag,
                                       CMAC_TAG_SIZE_BYTES,
                                       message,
                                       message_length,
                                       key,
                                       CMAC_KEY_SIZE_BYTES);

        if (wolf_status == 0)
        {
            status = CMAC_OK;
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Demonstrate CMAC generation, verification, and a tamper failure.
 **************************************************************************************************/
int main(void)
{
    int32_t status = CMAC_ERROR;
    uint32_t message_length = 0U;

    /* Study key only. Production code must keep this secret. */
    static const uint8_t cmac_key[CMAC_KEY_SIZE_BYTES] =
    {
        0x00U, 0x01U, 0x02U, 0x03U,
        0x04U, 0x05U, 0x06U, 0x07U,
        0x08U, 0x09U, 0x0AU, 0x0BU,
        0x0CU, 0x0DU, 0x0EU, 0x0FU
    };

    static const uint8_t plaintext_message[] = "Hello CMAC authentication";
    uint8_t tampered_message[sizeof(plaintext_message)];
    uint8_t cmac_tag[CMAC_TAG_SIZE_BYTES];

    (void)memset(cmac_tag, 0, sizeof(cmac_tag));
    (void)memset(tampered_message, 0, sizeof(tampered_message));

    message_length = (uint32_t)(sizeof(plaintext_message) - 1U);

    (void)printf("========================================\n");
    (void)printf("CMAC Example\n");
    (void)printf("========================================\n");
    (void)printf("Message : %s\n", plaintext_message);

    /* Calls wc_InitCmac(), wc_CmacUpdate(), and wc_CmacFinal() to create the tag. */
    status = cmac_generate_tag(cmac_key,
                               plaintext_message,
                               message_length,
                               cmac_tag);

    if (status == CMAC_OK)
    {
        print_hex("CMAC Tag: ", cmac_tag, CMAC_TAG_SIZE_BYTES);

        /* Calls wc_AesCmacVerify() with the original message and tag. */
        status = cmac_verify_tag(cmac_key,
                                 plaintext_message,
                                 message_length,
                                 cmac_tag);
    }

    if (status == CMAC_OK)
    {
        (void)printf("CMAC verification: SUCCESS\n");
        (void)printf("Message is authentic and unchanged.\n");
    }
    else
    {
        (void)printf("CMAC verification: FAILED\n");
    }

    if (status == CMAC_OK)
    {
        (void)memcpy(tampered_message, plaintext_message, sizeof(plaintext_message));
        tampered_message[CMAC_TAMPER_INDEX] ^= (uint8_t)0x01U;

        (void)printf("\nTampered : %s\n", tampered_message);

        /* Calls wc_AesCmacVerify() again. A changed message must fail here. */
        status = cmac_verify_tag(cmac_key,
                                 tampered_message,
                                 message_length,
                                 cmac_tag);

        if (status != CMAC_OK)
        {
            (void)printf("Tamper check: SUCCESS\n");
            (void)printf("Modified message was rejected.\n");
            status = CMAC_OK;
        }
        else
        {
            (void)printf("Tamper check: FAILED\n");
            (void)printf("Modified message was accepted.\n");
            status = CMAC_ERROR;
        }
    }

    return (status == CMAC_OK) ? 0 : 1;
}
