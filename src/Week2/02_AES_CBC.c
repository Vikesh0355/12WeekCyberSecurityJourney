/*
 * 02_AES_CBC.c
 *
 * AES-128 CBC encryption and decryption using wolfSSL.
 *
 * Build:
 *     gcc 02_AES_CBC.c -o 02_AES_CBC -lwolfssl
 */

#include <stdio.h>
#include <string.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/aes.h>

#define AES_KEY_SIZE 16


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

    unsigned char key[AES_KEY_SIZE] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F
    };

    /*
     * CBC IV is 16 bytes for AES.
     */
    unsigned char iv[AES_BLOCK_SIZE] = {
        0x10, 0x11, 0x12, 0x13,
        0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B,
        0x1C, 0x1D, 0x1E, 0x1F
    };

    /*
     * Exactly 16 bytes.
     *
     * wolfSSL CBC does not automatically perform
     * PKCS#7 padding.
     */
    unsigned char plaintext[AES_BLOCK_SIZE] =
        "Hello AES CBC!!";

    unsigned char ciphertext[AES_BLOCK_SIZE];
    unsigned char decrypted[AES_BLOCK_SIZE];

    Aes encrypt_ctx;
    Aes decrypt_ctx;

    printf("===== AES-128 CBC =====\n\n");

    printf("Plaintext  : %s\n", plaintext);

    /*
     * Encryption context.
     */
    ret = wc_AesInit(&encrypt_ctx, NULL, INVALID_DEVID);

    if (ret != 0) {
        printf("wc_AesInit(encrypt) failed: %d\n", ret);
        return 1;
    }

    ret = wc_AesSetKey(
        &encrypt_ctx,
        key,
        AES_KEY_SIZE,
        iv,
        AES_ENCRYPTION
    );

    if (ret != 0) {
        printf("wc_AesSetKey(encrypt) failed: %d\n", ret);
        wc_AesFree(&encrypt_ctx);
        return 1;
    }

    /*
     * Encrypt.
     */
    ret = wc_AesCbcEncrypt(
        &encrypt_ctx,
        ciphertext,
        plaintext,
        AES_BLOCK_SIZE
    );

    if (ret != 0) {
        printf("CBC encryption failed: %d\n", ret);
        wc_AesFree(&encrypt_ctx);
        return 1;
    }

    print_hex("Ciphertext: ", ciphertext, AES_BLOCK_SIZE);

    /*
     * Decryption context.
     */
    ret = wc_AesInit(&decrypt_ctx, NULL, INVALID_DEVID);

    if (ret != 0) {
        printf("wc_AesInit(decrypt) failed: %d\n", ret);
        wc_AesFree(&encrypt_ctx);
        return 1;
    }

    ret = wc_AesSetKey(
        &decrypt_ctx,
        key,
        AES_KEY_SIZE,
        iv,
        AES_DECRYPTION
    );

    if (ret != 0) {
        printf("wc_AesSetKey(decrypt) failed: %d\n", ret);
        wc_AesFree(&encrypt_ctx);
        wc_AesFree(&decrypt_ctx);
        return 1;
    }

    /*
     * Decrypt.
     */
    ret = wc_AesCbcDecrypt(
        &decrypt_ctx,
        decrypted,
        ciphertext,
        AES_BLOCK_SIZE
    );

    if (ret != 0) {
        printf("CBC decryption failed: %d\n", ret);
        wc_AesFree(&encrypt_ctx);
        wc_AesFree(&decrypt_ctx);
        return 1;
    }

    printf("Decrypted  : %s\n", decrypted);

    wc_AesFree(&encrypt_ctx);
    wc_AesFree(&decrypt_ctx);

    return 0;
} 


/*
gcc \
-I/home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2 \
02_AES_CBC.c \
-L/home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2/src/.libs \
-Wl,-rpath,/home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2/src/.libs \
-lwolfssl \
-o 02_AES_CBC
 */

 /* ./02_AES_CBC  */