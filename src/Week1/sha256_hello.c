#include <stdio.h>
#include <string.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/sha256.h>

int main(void)
{
    const char *message = "hello";

    byte hash[WC_SHA256_DIGEST_SIZE];
    wc_Sha256 sha;

    if (wc_InitSha256(&sha) != 0) {
        printf("Failed to initialize SHA-256\n");
        return 1;
    }

    wc_Sha256Update(&sha,
                    (const byte *)message,
                    strlen(message));

    wc_Sha256Final(&sha, hash);

    printf("Message : %s\n", message);
    printf("SHA-256 : ");

    for (int i = 0; i < WC_SHA256_DIGEST_SIZE; i++) {
        printf("%02x", hash[i]);
    }

    printf("\n");

    return 0;
}
