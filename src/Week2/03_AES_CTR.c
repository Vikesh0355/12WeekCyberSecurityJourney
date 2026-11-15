/*
 * 03_AES_CTR.c
 *
 * AES-128 CTR encryption and decryption using wolfSSL.
 *
 * Build:
 *     gcc 03_AES_CTR.c -o 03_AES_CTR -lwolfssl
 *
 * Note:
 *     wolfSSL must have AES CTR support enabled.
 */

#include <stdio.h>
#include <string.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/aes.h>

#define AES_KEY_SIZE 16
//#define AES_BLOCK_SIZE 16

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
     * CTR uses an initial counter/IV.
     */
    unsigned char iv[AES_BLOCK_SIZE] = {
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01
    };

    const unsigned char plaintext[] =
        "Hello AES CTR mode!";

    unsigned char ciphertext[sizeof(plaintext)];
    unsigned char decrypted[sizeof(plaintext)];

    Aes encrypt_ctx;
    Aes decrypt_ctx;

    printf("===== AES-128 CTR =====\n\n");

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
     * CTR encryption.
     */
    ret = wc_AesCtrEncrypt(
        &encrypt_ctx,
        ciphertext,
        plaintext,
        sizeof(plaintext)
    );

    if (ret != 0) {
        printf("CTR encryption failed: %d\n", ret);
        wc_AesFree(&encrypt_ctx);
        return 1;
    }

    print_hex("Ciphertext: ", ciphertext, sizeof(ciphertext));

    /*
     * IMPORTANT:
     *
     * Use a separate AES context for decryption.
     *
     * The counter must start from the same IV/counter
     * used for encryption.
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
        AES_ENCRYPTION
    );

    if (ret != 0) {
        printf("wc_AesSetKey(decrypt) failed: %d\n", ret);
        wc_AesFree(&encrypt_ctx);
        wc_AesFree(&decrypt_ctx);
        return 1;
    }

    /*
     * CTR uses the same API for decryption.
     */
    ret = wc_AesCtrEncrypt(
        &decrypt_ctx,
        decrypted,
        ciphertext,
        sizeof(ciphertext)
    );

    if (ret != 0) {
        printf("CTR decryption failed: %d\n", ret);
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
03_AES_CTR.c \
-L/home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2/src/.libs \
-Wl,-rpath,/home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2/src/.libs \
-lwolfssl \
-o 03_AES_CTR
 */

 /* ./03_AES_CTR  */