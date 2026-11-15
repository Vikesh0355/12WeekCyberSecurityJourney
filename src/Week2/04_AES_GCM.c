/*
 * 04_AES_GCM.c
 *
 * AES-128-GCM encryption and authenticated decryption
 * using wolfSSL.
 *
 * Build:
 *     gcc 04_AES_GCM.c -o 04_AES_GCM -lwolfssl
 */

#include <stdio.h>
#include <string.h>
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/aes.h>

#define AES_KEY_SIZE 16
#define GCM_IV_SIZE  12
#define GCM_TAG_SIZE 16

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
    int ret;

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
     * 96-bit GCM nonce.
     *
     * For real applications this must be unique
     * for every encryption under the same key.
     */
    unsigned char nonce[GCM_IV_SIZE] = {
        0x10, 0x11, 0x12, 0x13,
        0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B
    };

    /*
     * AAD is authenticated but NOT encrypted.
     */
    const unsigned char aad[] =
        "Device-ID: Qualcomm-001";

    const unsigned char plaintext[] =
        "Hello AES GCM!";

    unsigned char ciphertext[sizeof(plaintext)];
    unsigned char decrypted[sizeof(plaintext)];

    unsigned char auth_tag[GCM_TAG_SIZE];

    Aes encrypt_ctx;
    Aes decrypt_ctx;

    printf("===== AES-128 GCM =====\n\n");

    printf("Plaintext  : %s\n", plaintext);
    printf("AAD        : %s\n", aad);

    /*
     * -------------------------
     * Encryption
     * -------------------------
     */

    ret = wc_AesInit(&encrypt_ctx, NULL, INVALID_DEVID);

    if (ret != 0) {
        printf("wc_AesInit(encrypt) failed: %d\n", ret);
        return 1;
    }

    ret = wc_AesGcmSetKey(
        &encrypt_ctx,
        key,
        AES_KEY_SIZE
    );

    if (ret != 0) {
        printf("wc_AesGcmSetKey failed: %d\n", ret);
        wc_AesFree(&encrypt_ctx);
        return 1;
    }

    ret = wc_AesGcmEncrypt(
        &encrypt_ctx,
        ciphertext,
        plaintext,
        sizeof(plaintext),
        nonce,
        GCM_IV_SIZE,
        auth_tag,
        GCM_TAG_SIZE,
        aad,
        sizeof(aad) - 1
    );

    if (ret != 0) {
        printf("GCM encryption failed: %d\n", ret);
        wc_AesFree(&encrypt_ctx);
        return 1;
    }

    print_hex("Ciphertext: ",
              ciphertext,
              sizeof(ciphertext));

    print_hex("Auth Tag  : ",
              auth_tag,
              GCM_TAG_SIZE);

    /*
     * -------------------------
     * Decryption
     * -------------------------
     */

    ret = wc_AesInit(&decrypt_ctx, NULL, INVALID_DEVID);

    if (ret != 0) {
        printf("wc_AesInit(decrypt) failed: %d\n", ret);
        wc_AesFree(&encrypt_ctx);
        return 1;
    }

    ret = wc_AesGcmSetKey(
        &decrypt_ctx,
        key,
        AES_KEY_SIZE
    );

    if (ret != 0) {
        printf("wc_AesGcmSetKey(decrypt) failed: %d\n", ret);
        wc_AesFree(&encrypt_ctx);
        wc_AesFree(&decrypt_ctx);
        return 1;
    }

    ret = wc_AesGcmDecrypt(
        &decrypt_ctx,
        decrypted,
        ciphertext,
        sizeof(ciphertext),
        nonce,
        GCM_IV_SIZE,
        auth_tag,
        GCM_TAG_SIZE,
        aad,
        sizeof(aad) - 1
    );

    if (ret != 0) {

        /*
         * wolfSSL documents that output is undefined
         * if authentication fails.
         *
         * Therefore clear it.
         */
        memset(decrypted, 0, sizeof(decrypted));

        printf("GCM authentication FAILED: %d\n",
               ret);

        wc_AesFree(&encrypt_ctx);
        wc_AesFree(&decrypt_ctx);

        return 1;
    }

    printf("Decrypted  : %s\n", decrypted);

    printf("\nGCM authentication successful.\n");

    wc_AesFree(&encrypt_ctx);
    wc_AesFree(&decrypt_ctx);

    return 0;
} 


/*
gcc \
-I/home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2 \
04_AES_GCM.c \
-L/home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2/src/.libs \
-Wl,-rpath,/home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2/src/.libs \
-lwolfssl \
-o 04_AES_GCM
 */

 /* ./04_AES_GCM  */