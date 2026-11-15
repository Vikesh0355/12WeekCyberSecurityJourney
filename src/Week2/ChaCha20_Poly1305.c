#include <stdio.h>
#include <string.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/chacha20_poly1305.h>

#define KEY_SIZE   32
#define IV_SIZE    12
#define TAG_SIZE   16

int main(void)
{
    /* 256-bit key */
    const byte key[KEY_SIZE] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13,
        0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B
    };

    /* 96-bit nonce / IV */
    const byte iv[IV_SIZE] = {
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02
    };

    /*
     * Additional Authenticated Data (AAD)
     *
     * AAD is authenticated but NOT encrypted.
     */
    const byte aad[] = "ChaCha20-Poly1305 AAD";

    const byte plaintext[] = "Hello ChaCha20-Poly1305!";

    byte ciphertext[sizeof(plaintext)];
    byte decrypted[sizeof(plaintext)];

    byte authTag[TAG_SIZE];

    word32 plaintextLen = (word32)strlen((const char *)plaintext);
    word32 aadLen = (word32)strlen((const char *)aad);

    int ret;

    printf("========================================\n");
    printf("ChaCha20-Poly1305\n");
    printf("========================================\n");

    printf("Plaintext  : %s\n", plaintext);
    printf("AAD        : %s\n", aad);

    /*
     * ==========================================
     * ENCRYPTION
     * ==========================================
     *
     * ChaCha20:
     *
     *     Plaintext -> Ciphertext
     *
     * Poly1305:
     *
     *     AAD + Ciphertext -> Authentication Tag
     *
     * The result is:
     *
     *     Ciphertext + Authentication Tag
     */

    ret = wc_ChaCha20Poly1305_Encrypt(
        key,
        iv,
        aad,
        aadLen,
        plaintext,
        plaintextLen,
        ciphertext,
        authTag
    );

    if (ret != 0) {
        printf("Encryption failed: %d\n", ret);
        return 1;
    }

    printf("\nCiphertext : ");

    for (word32 i = 0; i < plaintextLen; i++) {
        printf("%02X", ciphertext[i]);
    }

    printf("\n");

    printf("Auth Tag   : ");

    for (int i = 0; i < TAG_SIZE; i++) {
        printf("%02X", authTag[i]);
    }

    printf("\n");

    /*
     * ==========================================
     * DECRYPTION
     * ==========================================
     *
     * The decrypt function:
     *
     * 1. Calculates the authentication tag
     * 2. Compares it with the received tag
     * 3. If the tag is valid, decrypts the ciphertext
     */

    ret = wc_ChaCha20Poly1305_Decrypt(
        key,
        iv,
        aad,
        aadLen,
        ciphertext,
        plaintextLen,
        authTag,
        decrypted
    );

    if (ret != 0) {
        printf("\nDecryption failed: %d\n", ret);
        printf("Authentication tag verification FAILED!\n");
        return 1;
    }

    decrypted[plaintextLen] = '\0';

    printf("\nDecryption successful!\n");
    printf("Decrypted  : %s\n", decrypted);

    /*
     * ==========================================
     * VERIFY PLAINTEXT
     * ==========================================
     */

    if (memcmp(plaintext, decrypted, plaintextLen) == 0) {
        printf("Verification: SUCCESS\n");
    }
    else {
        printf("Verification: FAILED\n");
        return 1;
    }

    return 0;
}