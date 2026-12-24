/***************************************************************************************************
 * @file    01_DH_agree.c
 * @brief   Week 6 study example: classic Diffie-Hellman shared secret.
 *
 * Classic Diffie-Hellman lets Alice and Bob compute the same secret over a
 * public network. The secret itself is never sent.
 *
 * Public values:
 *   p and g     FFDHE-2048 group parameters
 *   A           Alice public value, g^a mod p
 *   B           Bob public value,   g^b mod p
 *
 * Secret values:
 *   a           Alice private exponent
 *   b           Bob private exponent
 *   S           shared secret
 *
 * Alice computes S = B^a mod p.
 * Bob computes   S = A^b mod p.
 * Both sides get the same S.
 *
 * This program uses the named FFDHE-2048 parameters already enabled in this
 * wolfSSL build. The tiny p = 23 example in Week6_DH_Notes.html is only for
 * learning the math by hand. Real DH uses a large prime.
 *
 * Main wolfCrypt DH APIs used in this file:
 *
 *   wc_InitRng(rng)
 *     Initialize the random number generator.
 *     DH key generation needs random bytes.
 *     Return 0 on success.
 *
 *   wc_InitDhKey(key)
 *     Initialize the DH key object.
 *     Return 0 on success.
 *
 *   wc_DhSetNamedKey(key, name)
 *     Load a named DH group. This example uses WC_FFDHE_2048.
 *     That group supplies the public prime p and generator g.
 *     Return 0 on success.
 *
 *   wc_DhGenerateKeyPair(key, rng, priv, privSz, pub, pubSz)
 *     Create a private exponent and the matching public value.
 *     privSz and pubSz are buffer sizes on input and actual sizes on output.
 *     Return 0 on success.
 *
 *   wc_DhAgree(key, agree, agreeSz, priv, privSz, otherPub, pubSz)
 *     Mix the local private exponent with the other side public value.
 *     Write the shared secret into agree.
 *     Return 0 on success.
 *
 *   wc_FreeDhKey(key)
 *     Release the DH key object.
 *
 *   wc_FreeRng(rng)
 *     Release the random number generator.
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

#include <wolfssl/options.h>             /* Generated wolfSSL build options, including HAVE_FFDHE_2048. */
#include <wolfssl/wolfcrypt/dh.h>        /* Declares DhKey and the wc_Dh* APIs. */
#include <wolfssl/wolfcrypt/memory.h>    /* Declares wc_ForceZero() for secret buffers. */
#include <wolfssl/wolfcrypt/random.h>    /* Declares WC_RNG, wc_InitRng(), and wc_FreeRng(). */
#include <wolfssl/wolfcrypt/types.h>     /* Declares wolfCrypt types such as byte and word32. */

#define DH_OK                    ((int32_t)0)
#define DH_ERROR                 ((int32_t)1)
#define DH_PRIV_MAX_BYTES        ((uint32_t)64U)
#define DH_PUB_MAX_BYTES         ((uint32_t)256U)
#define DH_SECRET_MAX_BYTES      ((uint32_t)256U)
#define DH_PRINT_BYTES           ((uint32_t)16U)

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static uint32_t print_length(uint32_t length);
static int32_t dh_init_rng(WC_RNG *rng);
static int32_t dh_prepare_key(DhKey *key);
static int32_t dh_make_keypair(DhKey *key,
                               WC_RNG *rng,
                               uint8_t *priv,
                               uint32_t priv_size,
                               uint32_t *priv_length,
                               uint8_t *pub,
                               uint32_t pub_size,
                               uint32_t *pub_length);
static int32_t dh_agree(DhKey *key,
                        const uint8_t *priv,
                        uint32_t priv_length,
                        const uint8_t *other_pub,
                        uint32_t other_pub_length,
                        uint8_t *secret,
                        uint32_t secret_size,
                        uint32_t *secret_length);
static int32_t dh_secrets_match(const uint8_t *alice_secret,
                                uint32_t alice_length,
                                const uint8_t *bob_secret,
                                uint32_t bob_length);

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
 * @brief Choose how many leading bytes to print.
 **************************************************************************************************/
static uint32_t print_length(uint32_t length)
{
    uint32_t shown = length;

    if (shown > DH_PRINT_BYTES)
    {
        shown = DH_PRINT_BYTES;
    }

    return shown;
}

/***************************************************************************************************
 * @brief Initialize the random number generator.
 **************************************************************************************************/
static int32_t dh_init_rng(WC_RNG *rng)
{
    int32_t status = DH_ERROR;

    if (rng != NULL)
    {
        if (wc_InitRng(rng) == 0)
        {
            status = DH_OK;
        }
        else
        {
            (void)printf("wc_InitRng failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Load the public FFDHE-2048 group parameters into a DH key object.
 **************************************************************************************************/
static int32_t dh_prepare_key(DhKey *key)
{
    int32_t status = DH_ERROR;

    if (key != NULL)
    {
        if (wc_InitDhKey(key) == 0)
        {
            /* WC_FFDHE_2048 loads the public prime p and generator g. */
            if (wc_DhSetNamedKey(key, WC_FFDHE_2048) == 0)
            {
                status = DH_OK;
            }
            else
            {
                (void)printf("wc_DhSetNamedKey failed\n");
                (void)wc_FreeDhKey(key);
            }
        }
        else
        {
            (void)printf("wc_InitDhKey failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Generate one DH private exponent and public value.
 **************************************************************************************************/
static int32_t dh_make_keypair(DhKey *key,
                               WC_RNG *rng,
                               uint8_t *priv,
                               uint32_t priv_size,
                               uint32_t *priv_length,
                               uint8_t *pub,
                               uint32_t pub_size,
                               uint32_t *pub_length)
{
    int32_t status = DH_ERROR;
    word32 wolf_priv_length = 0U;
    word32 wolf_pub_length = 0U;

    if ((key != NULL) && (rng != NULL) && (priv != NULL) && (priv_length != NULL) &&
        (pub != NULL) && (pub_length != NULL) && (priv_size > 0U) && (pub_size > 0U))
    {
        wolf_priv_length = (word32)priv_size;
        wolf_pub_length = (word32)pub_size;

        if (wc_DhGenerateKeyPair(key,
                                 rng,
                                 priv,
                                 &wolf_priv_length,
                                 pub,
                                 &wolf_pub_length) == 0)
        {
            *priv_length = (uint32_t)wolf_priv_length;
            *pub_length = (uint32_t)wolf_pub_length;
            status = DH_OK;
        }
        else
        {
            (void)printf("wc_DhGenerateKeyPair failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Compute the shared secret from a local private value and the other public value.
 **************************************************************************************************/
static int32_t dh_agree(DhKey *key,
                        const uint8_t *priv,
                        uint32_t priv_length,
                        const uint8_t *other_pub,
                        uint32_t other_pub_length,
                        uint8_t *secret,
                        uint32_t secret_size,
                        uint32_t *secret_length)
{
    int32_t status = DH_ERROR;
    word32 wolf_secret_length = 0U;

    if ((key != NULL) && (priv != NULL) && (other_pub != NULL) && (secret != NULL) &&
        (secret_length != NULL) && (priv_length > 0U) && (other_pub_length > 0U) &&
        (secret_size > 0U))
    {
        wolf_secret_length = (word32)secret_size;

        if (wc_DhAgree(key,
                       secret,
                       &wolf_secret_length,
                       priv,
                       (word32)priv_length,
                       other_pub,
                       (word32)other_pub_length) == 0)
        {
            *secret_length = (uint32_t)wolf_secret_length;
            status = DH_OK;
        }
        else
        {
            (void)printf("wc_DhAgree failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Check that Alice and Bob computed the same shared secret.
 **************************************************************************************************/
static int32_t dh_secrets_match(const uint8_t *alice_secret,
                                uint32_t alice_length,
                                const uint8_t *bob_secret,
                                uint32_t bob_length)
{
    int32_t status = DH_ERROR;

    if ((alice_secret != NULL) && (bob_secret != NULL) &&
        (alice_length > 0U) && (alice_length == bob_length))
    {
        if (memcmp(alice_secret, bob_secret, (size_t)alice_length) == 0)
        {
            status = DH_OK;
        }
        else
        {
            (void)printf("Alice and Bob shared secrets do not match\n");
        }
    }
    else
    {
        (void)printf("Shared secret lengths are invalid\n");
    }

    return status;
}

/***************************************************************************************************
 * @brief Run classic Diffie-Hellman between Alice and Bob and compare the secrets.
 **************************************************************************************************/
int main(void)
{
    int32_t status = DH_ERROR;
    int32_t rng_ready = 0;
    int32_t alice_ready = 0;
    int32_t bob_ready = 0;
    WC_RNG rng;
    DhKey alice_key;
    DhKey bob_key;
    uint8_t alice_priv[DH_PRIV_MAX_BYTES];
    uint8_t alice_pub[DH_PUB_MAX_BYTES];
    uint8_t bob_priv[DH_PRIV_MAX_BYTES];
    uint8_t bob_pub[DH_PUB_MAX_BYTES];
    uint8_t alice_secret[DH_SECRET_MAX_BYTES];
    uint8_t bob_secret[DH_SECRET_MAX_BYTES];
    uint32_t alice_priv_length = 0U;
    uint32_t alice_pub_length = 0U;
    uint32_t bob_priv_length = 0U;
    uint32_t bob_pub_length = 0U;
    uint32_t alice_secret_length = 0U;
    uint32_t bob_secret_length = 0U;

    (void)memset(&rng, 0, sizeof(rng));
    (void)memset(&alice_key, 0, sizeof(alice_key));
    (void)memset(&bob_key, 0, sizeof(bob_key));
    (void)memset(alice_priv, 0, sizeof(alice_priv));
    (void)memset(alice_pub, 0, sizeof(alice_pub));
    (void)memset(bob_priv, 0, sizeof(bob_priv));
    (void)memset(bob_pub, 0, sizeof(bob_pub));
    (void)memset(alice_secret, 0, sizeof(alice_secret));
    (void)memset(bob_secret, 0, sizeof(bob_secret));

    (void)printf("Week 6: Classic Diffie-Hellman shared secret\n");
    (void)printf("============================================\n");

    status = dh_init_rng(&rng);

    if (status == DH_OK)
    {
        rng_ready = 1;
        status = dh_prepare_key(&alice_key);
    }

    if (status == DH_OK)
    {
        alice_ready = 1;
        status = dh_prepare_key(&bob_key);
    }

    if (status == DH_OK)
    {
        bob_ready = 1;
        (void)printf("Group         : FFDHE-2048\n");
        (void)printf("Generating Alice DH key pair...\n");
        status = dh_make_keypair(&alice_key,
                                 &rng,
                                 alice_priv,
                                 DH_PRIV_MAX_BYTES,
                                 &alice_priv_length,
                                 alice_pub,
                                 DH_PUB_MAX_BYTES,
                                 &alice_pub_length);
    }

    if (status == DH_OK)
    {
        (void)printf("Generating Bob DH key pair...\n");
        status = dh_make_keypair(&bob_key,
                                 &rng,
                                 bob_priv,
                                 DH_PRIV_MAX_BYTES,
                                 &bob_priv_length,
                                 bob_pub,
                                 DH_PUB_MAX_BYTES,
                                 &bob_pub_length);
    }

    if (status == DH_OK)
    {
        /* Alice mixes her private exponent with Bob's public value. */
        status = dh_agree(&alice_key,
                          alice_priv,
                          alice_priv_length,
                          bob_pub,
                          bob_pub_length,
                          alice_secret,
                          DH_SECRET_MAX_BYTES,
                          &alice_secret_length);
    }

    if (status == DH_OK)
    {
        /* Bob mixes his private exponent with Alice's public value. */
        status = dh_agree(&bob_key,
                          bob_priv,
                          bob_priv_length,
                          alice_pub,
                          alice_pub_length,
                          bob_secret,
                          DH_SECRET_MAX_BYTES,
                          &bob_secret_length);
    }

    if (status == DH_OK)
    {
        status = dh_secrets_match(alice_secret,
                                  alice_secret_length,
                                  bob_secret,
                                  bob_secret_length);
    }

    if (status == DH_OK)
    {
        (void)printf("Alice private : %u bytes, kept secret\n", alice_priv_length);
        (void)printf("Bob private   : %u bytes, kept secret\n", bob_priv_length);
        (void)printf("Alice public  : %u bytes, can be sent\n", alice_pub_length);
        print_hex("Alice public  : ", alice_pub, print_length(alice_pub_length));
        (void)printf("Bob public    : %u bytes, can be sent\n", bob_pub_length);
        print_hex("Bob public    : ", bob_pub, print_length(bob_pub_length));
        (void)printf("Alice secret  : %u bytes, never sent\n", alice_secret_length);
        print_hex("Alice secret  : ", alice_secret, print_length(alice_secret_length));
        (void)printf("Bob secret    : %u bytes, never sent\n", bob_secret_length);
        print_hex("Bob secret    : ", bob_secret, print_length(bob_secret_length));
        (void)printf("Shared secret : match\n");
        (void)printf("Public print  : first %u bytes only\n", DH_PRINT_BYTES);
    }

    wc_ForceZero(alice_priv, sizeof(alice_priv));
    wc_ForceZero(bob_priv, sizeof(bob_priv));
    wc_ForceZero(alice_secret, sizeof(alice_secret));
    wc_ForceZero(bob_secret, sizeof(bob_secret));

    if (alice_ready != 0)
    {
        (void)wc_FreeDhKey(&alice_key);
    }

    if (bob_ready != 0)
    {
        (void)wc_FreeDhKey(&bob_key);
    }

    if (rng_ready != 0)
    {
        (void)wc_FreeRng(&rng);
    }

    return (status == DH_OK) ? 0 : 1;
}
