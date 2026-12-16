#include <stdio.h>
#include <string.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/sha256.h>

#define KEY_SIZE  32
#define HMAC_SIZE 32

int main(void)
{
    Hmac hmac;

    /* 256-bit secret key */
    const byte key[KEY_SIZE] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13,
        0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B
    };

    const byte message[] = "Hello HMAC-SHA256";

    byte calculatedHmac[HMAC_SIZE];
    byte receivedHmac[HMAC_SIZE];

    int ret;

    printf("========================================\n");
    printf("        HMAC-SHA256 Example\n");
    printf("========================================\n");

    printf("Message: %s\n", message);

    /*
     * ==========================================
     * HMAC CALCULATION
     * ==========================================
     */

    ret = wc_HmacSetKey(
        &hmac,
        WC_SHA256,
        key,
        KEY_SIZE
    );

    if (ret != 0) {
        printf("HMAC SetKey failed: %d\n", ret);
        return 1;
    }

    ret = wc_HmacUpdate(
        &hmac,
        message,
        strlen((const char *)message)
    );

    if (ret != 0) {
        printf("HMAC Update failed: %d\n", ret);
        return 1;
    }

    ret = wc_HmacFinal(
        &hmac,
        calculatedHmac
    );

    if (ret != 0) {
        printf("HMAC Final failed: %d\n", ret);
        return 1;
    }

    /*
     * Print calculated HMAC
     */

    printf("Calculated HMAC: ");

    for (int i = 0; i < HMAC_SIZE; i++) {
        printf("%02X", calculatedHmac[i]);
    }

    printf("\n");

    /*
     * ==========================================
     * SIMULATE RECEIVED HMAC
     * ==========================================
     *
     * In a real system, the receiver would
     * receive the HMAC along with the message.
     *
     * Here we copy the calculated HMAC to
     * simulate a correctly received HMAC.
     */

    memcpy(
        receivedHmac,
        calculatedHmac,
        HMAC_SIZE
    );

    /*
     * ==========================================
     * HMAC VALIDATION
     * ==========================================
     */

    if (memcmp(
            calculatedHmac,
            receivedHmac,
            HMAC_SIZE) == 0)
    {
        printf("HMAC Validation: SUCCESS\n");
        printf("Message is authentic and unchanged.\n");
    }
    else
    {
        printf("HMAC Validation: FAILED\n");
        printf("Message authentication failed.\n");
    }

    return 0;
}

/* IF AES-GCM, AES-CCM can do the authencated encryption then why do we need HMAC-SHA256, GMAC, CMAC? */
/* Ans:We still need HMAC-SHA256, GMAC, CMAC, Poly1305 because AES-GCM, AES-CCM force you to encrypt the data ,
 whereas many cryptographic taskproviding authencity without hiding the data, assembling custom protocols, or avoiding nonce-reuse vulnerablities.
Sometime data needs to be remain readable to everyone, so encrypting it wastes CPU power or breaks functionality.
 Standalone Message Authentication Codes(MAC) prove who sent the data and that it wasn't altered, while keeping it in plaintext
 */