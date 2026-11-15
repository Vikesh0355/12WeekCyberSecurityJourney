/*
 * 05_AES_CCM.c
 *
 * AES-128-CCM encryption and decryption
 * using wolfSSL.
 *
 * Build:
 *     gcc 05_AES_CCM.c -o 05_AES_CCM -lwolfssl
 */

#include <stdio.h>
#include <string.h>
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/aes.h>

#define AES_KEY_SIZE 16
#define CCM_NONCE_SIZE 12
#define CCM_TAG_SIZE 16

static void print_hex(const char *label,
                      const unsigned char *data,
                      size_t len)
{
    size_t i;

    printf("%s", label);

    for (i = 0; i < len; i++) {
        printf("%02X ", data[i]);
    }

    printf("\n");
}

int main(void)
{
    /*
     * AES-128 key
     */
    unsigned char key[AES_KEY_SIZE] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F
    };

    /*
     * CCM nonce.
     *
     * Must not be reused with the same key.
     */
    unsigned char nonce[CCM_NONCE_SIZE] = {
        0x10, 0x11, 0x12, 0x13,
        0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B
    };

    /*
     * Additional Authenticated Data.
     *
     * AAD is authenticated but not encrypted.
     */
    const unsigned char aad[] =
        "Device-ID: Qualcomm-001";

    const unsigned char plaintext[] =
        "Hello AES CCM!";

    unsigned char ciphertext[sizeof(plaintext)];
    unsigned char decrypted[sizeof(plaintext)];

    unsigned char auth_tag[CCM_TAG_SIZE];

    Aes encrypt_ctx;
    Aes decrypt_ctx;

    printf("===== AES-128 CCM =====\n\n");

    printf("Plaintext  : %s\n", plaintext);
    printf("AAD        : %s\n", aad);

    /*
     * -------------------------
     * Encryption
     * -------------------------
     */

    if (wc_AesInit(&encrypt_ctx,
                   NULL,
                   INVALID_DEVID) != 0) {

        printf("wc_AesInit(encrypt) failed\n");
        return 1;
    }

    /*
     * Set CCM key.
     */
    wc_AesCcmSetKey(
        &encrypt_ctx,
        key,
        AES_KEY_SIZE
    );

    /*
     * Encrypt + generate authentication tag.
     */
    wc_AesCcmEncrypt(
        &encrypt_ctx,
        ciphertext,
        plaintext,
        sizeof(plaintext),
        nonce,
        CCM_NONCE_SIZE,
        auth_tag,
        CCM_TAG_SIZE,
        aad,
        sizeof(aad) - 1
    );

    print_hex("Ciphertext: ",
              ciphertext,
              sizeof(ciphertext));

    print_hex("Auth Tag  : ",
              auth_tag,
              CCM_TAG_SIZE);

    /*
     * -------------------------
     * Decryption
     * -------------------------
     */

    if (wc_AesInit(&decrypt_ctx,
                   NULL,
                   INVALID_DEVID) != 0) {

        printf("wc_AesInit(decrypt) failed\n");

        wc_AesFree(&encrypt_ctx);

        return 1;
    }

    wc_AesCcmSetKey(
        &decrypt_ctx,
        key,
        AES_KEY_SIZE
    );

    /*
     * Decrypt + verify authentication tag.
     *
     * CCM API returns void in the wolfSSL API
     * documented here, so authentication failure
     * is handled by the library/API behavior rather
     * than an integer return code from this call.
     */
    int ret = wc_AesCcmDecrypt(
        &decrypt_ctx,
        decrypted,
        ciphertext,
        sizeof(ciphertext),
        nonce,
        CCM_NONCE_SIZE,
        auth_tag,
        CCM_TAG_SIZE,
        aad,
        sizeof(aad) - 1
    );
    if (ret != 0) {
    printf("AES-CCM decryption/authentication FAILED! ret = %d\n", ret);
    return 1;
}
    printf("AES-CCM decryption/authentication SUCCESS\n");

    wc_AesFree(&encrypt_ctx);
    wc_AesFree(&decrypt_ctx);

    return 0;
}


/*
gcc \
-I/home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2 \
05_AES_CCM.c \
-L/home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2/src/.libs \
-Wl,-rpath,/home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2/src/.libs \
-lwolfssl \
-o 05_AES_CCM
 */

 /* ./05_AES_CCM  */