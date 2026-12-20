#include <stdio.h>
#include <string.h>
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/chacha.h>

#define KEY_SIZE    32
#define IV_SIZE     12

int main(void)
{
    /* 256-bit ChaCha20 key */
    const byte key[KEY_SIZE] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13,
        0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B
    };

    /* 96-bit nonce */
    const byte iv[IV_SIZE] = {
        0x00, 0x00, 0x00, 0x09,
        0x00, 0x00, 0x00, 0x4A,
        0x00, 0x00, 0x00, 0x00
    };

    const char plaintext[] = "Hello ChaCha20!";

    byte ciphertext[sizeof(plaintext)];
    byte decrypted[sizeof(plaintext)];

    ChaCha chacha;
    int ret;

    printf("Plaintext : %s\n", plaintext);

    /*
     * ---------------------------------------------------------
     * Encryption
     * ---------------------------------------------------------
     */

    ret = wc_Chacha_SetKey(&chacha, key, KEY_SIZE);

    if (ret != 0) {
        printf("wc_Chacha_SetKey() failed: %d\n", ret);
        return 1;
    }

    ret = wc_Chacha_SetIV(&chacha, iv, 0);

    if (ret != 0) {
        printf("wc_Chacha_SetIV() failed: %d\n", ret);
        return 1;
    }

    ret = wc_Chacha_Process(
        &chacha,
        ciphertext,
        (const byte *)plaintext,
        sizeof(plaintext) - 1
    );

    if (ret != 0) {
        printf("Encryption failed: %d\n", ret);
        return 1;
    }

    printf("Ciphertext: ");

    for (size_t i = 0; i < sizeof(plaintext) - 1; i++) {
        printf("%02X", ciphertext[i]);
    }

    printf("\n");

    /*
     * ---------------------------------------------------------
     * Decryption
     * ---------------------------------------------------------
     *
     * ChaCha20 is a stream cipher.
     *
     * Encryption:
     *     plaintext XOR keystream = ciphertext
     *
     * Decryption:
     *     ciphertext XOR same keystream = plaintext
     *
     * Therefore, we reset the IV and process the ciphertext.
     */

    ret = wc_Chacha_SetKey(&chacha, key, KEY_SIZE);

    if (ret != 0) {
        printf("wc_Chacha_SetKey() failed: %d\n", ret);
        return 1;
    }

    ret = wc_Chacha_SetIV(&chacha, iv, 0);

    if (ret != 0) {
        printf("wc_Chacha_SetIV() failed: %d\n", ret);
        return 1;
    }

    ret = wc_Chacha_Process(
        &chacha,
        decrypted,
        ciphertext,
        sizeof(plaintext) - 1
    );

    if (ret != 0) {
        printf("Decryption failed: %d\n", ret);
        return 1;
    }

    decrypted[sizeof(plaintext) - 1] = '\0';

    printf("Decrypted : %s\n", decrypted);

    return 0;
}