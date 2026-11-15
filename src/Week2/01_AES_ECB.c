#include <stdio.h>
#include <string.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/aes.h>

int main(void)
{
    int ret;

    const byte key[16] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F
    };

    const byte plaintext[16] = "Hello AES ECB!!";

    byte ciphertext[16];
    byte decrypted[16];

    Aes aes;

    printf("Plaintext : %s\n", plaintext);

    /* Initialize AES */
    ret = wc_AesInit(&aes, NULL, INVALID_DEVID);
    if (ret != 0)
    {
        printf("wc_AesInit failed: %d\n", ret);
        return 1;
    }

    /* Set AES-128 key */
    ret = wc_AesSetKey(&aes, key, sizeof(key), NULL, AES_ENCRYPTION);
    if (ret != 0)
    {
        printf("wc_AesSetKey failed: %d\n", ret);
        wc_AesFree(&aes);
        return 1;
    }

    /* Encrypt */
    ret = wc_AesEcbEncrypt(&aes, ciphertext, plaintext, sizeof(plaintext));
    if (ret != 0)
    {
        printf("wc_AesEcbEncrypt failed: %d\n", ret);
        wc_AesFree(&aes);
        return 1;
    }

    printf("Ciphertext: ");

    for (size_t i = 0; i < sizeof(ciphertext); i++)
    {
        printf("%02X ", ciphertext[i]);
    }

    printf("\n");

    /* Decryption needs a separate AES context */
    Aes aes_dec;

    ret = wc_AesInit(&aes_dec, NULL, INVALID_DEVID);
    if (ret != 0)
    {
        printf("wc_AesInit decrypt failed: %d\n", ret);
        wc_AesFree(&aes);
        return 1;
    }

    ret = wc_AesSetKey(&aes_dec,
                       key,
                       sizeof(key),
                       NULL,
                       AES_DECRYPTION);

    if (ret != 0)
    {
        printf("wc_AesSetKey decrypt failed: %d\n", ret);
        wc_AesFree(&aes_dec);
        wc_AesFree(&aes);
        return 1;
    }

    /* Decrypt */
    ret = wc_AesEcbDecrypt(&aes_dec,
                           decrypted,
                           ciphertext,
                           sizeof(ciphertext));

    if (ret != 0)
    {
        printf("wc_AesEcbDecrypt failed: %d\n", ret);
        wc_AesFree(&aes_dec);
        wc_AesFree(&aes);
        return 1;
    }

    printf("Decrypted : %.*s\n",
           (int)sizeof(decrypted),
           decrypted);

    wc_AesFree(&aes);
    wc_AesFree(&aes_dec);

    return 0;
}

/*
gcc \
-I/home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2 \
01_AES_ECB.c \
-L/home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2/src/.libs \
-Wl,-rpath,/home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2/src/.libs \
-lwolfssl \
-o 01_AES_ECB
 */

 /* ./01_AES_ECB  */