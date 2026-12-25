/***************************************************************************************************
 * @file    03_X25519_agree.c
 * @brief   Week 6 study example: X25519 shared secret, then AES-GCM message exchange.
 *
 * X25519 lets Alice and Bob compute the same secret over a public network.
 * The secret itself is never sent. This demo then continues the full study
 * flow: HKDF turns the secret into an AES-128 key, and AES-GCM protects
 * one message from Alice to Bob and one reply from Bob to Alice.
 *
 * X25519 is the key-agreement partner of Week 5 Ed25519. Both belong to the
 * Curve25519 family. Ed25519 signs. X25519 agrees a secret.
 *
 * Public values:
 *   Curve25519 parameters
 *   Alice public key  32 bytes
 *   Bob public key    32 bytes
 *
 * Secret values:
 *   Alice private key 32 bytes
 *   Bob private key   32 bytes
 *   S                 shared secret, 32 bytes
 *   AES key           HKDF output, used only locally
 *
 * Alice computes S from her private key and Bob public key.
 * Bob computes   S from his private key and Alice public key.
 * Both sides get the same S.
 *
 * In this study program both parties live in one process. Copying the
 * exported public-key bytes stands in for the network receive.
 *
 * Main wolfCrypt APIs used in this file:
 *
 *   wc_InitRng(rng)
 *     Initialize the random number generator.
 *     X25519 key generation and GCM nonces need random bytes.
 *     Return 0 on success.
 *
 *   wc_curve25519_init(key)
 *     Initialize the X25519 key object.
 *     Return 0 on success.
 *
 *   wc_curve25519_make_key(rng, keysize, key)
 *     Create a 32-byte private key and the matching public key.
 *     keysize is CURVE25519_KEYSIZE, which is 32.
 *     Return 0 on success.
 *
 *   wc_curve25519_export_public(key, out, outLen)
 *     Export the 32-byte public key.
 *     Return 0 on success.
 *
 *   wc_curve25519_import_public(in, inLen, key)
 *     Rebuild a public key from 32 bytes.
 *     Return 0 on success.
 *
 *   wc_curve25519_shared_secret(private_key, public_key, out, outlen)
 *     Mix the local private key with the other public key.
 *     Write the shared secret into out. X25519 writes 32 bytes.
 *     Return 0 on success.
 *
 *   wc_HKDF(type, inKey, inKeySz, salt, saltSz, info, infoSz, out, outSz)
 *     Turn the shared secret into a 16-byte AES-128 key.
 *     Return 0 on success.
 *
 *   wc_AesGcmEncrypt(...)
 *     Encrypt the message and write the authentication tag.
 *     Return 0 on success.
 *
 *   wc_AesGcmDecrypt(...)
 *     Check the tag, then decrypt only if the tag is valid.
 *     Return 0 on success.
 *
 *   wc_curve25519_free(key)
 *     Release the X25519 key object.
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

#include <wolfssl/options.h>               /* Generated wolfSSL build options, including HAVE_CURVE25519. */
#include <wolfssl/wolfcrypt/aes.h>         /* Declares Aes and the wc_AesGcm* APIs. */
#include <wolfssl/wolfcrypt/curve25519.h>  /* Declares curve25519_key and the wc_curve25519* APIs. */
#include <wolfssl/wolfcrypt/hmac.h>        /* Declares wc_HKDF() and WC_SHA256. */
#include <wolfssl/wolfcrypt/memory.h>      /* Declares wc_ForceZero() for secret buffers. */
#include <wolfssl/wolfcrypt/random.h>      /* Declares WC_RNG, wc_InitRng(), and wc_FreeRng(). */
#include <wolfssl/wolfcrypt/types.h>       /* Declares wolfCrypt types such as byte and word32. */

#define X25519_OK                    ((int32_t)0)
#define X25519_ERROR                 ((int32_t)1)
#define X25519_KEY_BYTES             ((uint32_t)CURVE25519_KEYSIZE)
#define X25519_PUB_BYTES             ((uint32_t)CURVE25519_PUB_KEY_SIZE)
#define X25519_SECRET_BYTES          ((uint32_t)CURVE25519_KEYSIZE)
#define X25519_AES_KEY_BYTES         ((uint32_t)16U)
#define X25519_GCM_NONCE_BYTES       ((uint32_t)12U)
#define X25519_GCM_TAG_BYTES         ((uint32_t)16U)
#define X25519_MSG_MAX_BYTES         ((uint32_t)64U)
#define X25519_PRINT_BYTES           ((uint32_t)16U)

static const uint8_t X25519_HKDF_SALT[] = "Week6-X25519-salt";
static const uint8_t X25519_HKDF_INFO[] = "Week6-X25519-AES-128-GCM";
static const uint8_t X25519_GCM_AAD[] = "Week6-X25519";

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static uint32_t print_length(uint32_t length);
static int32_t x25519_init_rng(WC_RNG *rng);
static int32_t x25519_init_key(curve25519_key *key);
static int32_t x25519_make_keypair(curve25519_key *key, WC_RNG *rng);
static int32_t x25519_export_public(curve25519_key *key,
                                    uint8_t *pub,
                                    uint32_t pub_size,
                                    uint32_t *pub_length);
static int32_t x25519_import_public(curve25519_key *key,
                                    const uint8_t *pub,
                                    uint32_t pub_length);
static int32_t x25519_agree(curve25519_key *private_key,
                            curve25519_key *peer_public,
                            uint8_t *secret,
                            uint32_t secret_size,
                            uint32_t *secret_length);
static int32_t x25519_secrets_match(const uint8_t *alice_secret,
                                    uint32_t alice_length,
                                    const uint8_t *bob_secret,
                                    uint32_t bob_length);
static int32_t x25519_derive_aes_key(const uint8_t *secret,
                                     uint32_t secret_length,
                                     uint8_t *aes_key,
                                     uint32_t aes_key_size);
static int32_t x25519_make_nonce(WC_RNG *rng, uint8_t *nonce, uint32_t nonce_size);
static int32_t x25519_aes_gcm_encrypt(Aes *aes_ctx,
                                      const uint8_t *key,
                                      const uint8_t *nonce,
                                      const uint8_t *plaintext,
                                      uint32_t plaintext_length,
                                      uint8_t *ciphertext,
                                      uint8_t *tag);
static int32_t x25519_aes_gcm_decrypt(Aes *aes_ctx,
                                      const uint8_t *key,
                                      const uint8_t *nonce,
                                      const uint8_t *ciphertext,
                                      uint32_t ciphertext_length,
                                      const uint8_t *tag,
                                      uint8_t *plaintext);
static int32_t x25519_messages_match(const uint8_t *original,
                                     const uint8_t *recovered,
                                     uint32_t length);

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

    if (shown > X25519_PRINT_BYTES)
    {
        shown = X25519_PRINT_BYTES;
    }

    return shown;
}

/***************************************************************************************************
 * @brief Initialize the random number generator.
 **************************************************************************************************/
static int32_t x25519_init_rng(WC_RNG *rng)
{
    int32_t status = X25519_ERROR;

    if (rng != NULL)
    {
        if (wc_InitRng(rng) == 0)
        {
            status = X25519_OK;
        }
        else
        {
            (void)printf("wc_InitRng failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Initialize an X25519 key object.
 **************************************************************************************************/
static int32_t x25519_init_key(curve25519_key *key)
{
    int32_t status = X25519_ERROR;

    if (key != NULL)
    {
        if (wc_curve25519_init(key) == 0)
        {
            status = X25519_OK;
        }
        else
        {
            (void)printf("wc_curve25519_init failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Generate one X25519 private key and public key.
 **************************************************************************************************/
static int32_t x25519_make_keypair(curve25519_key *key, WC_RNG *rng)
{
    int32_t status = X25519_ERROR;

    if ((key != NULL) && (rng != NULL))
    {
        /* make_key creates 32 random private bytes, clamps them, then builds the public key. */
        if (wc_curve25519_make_key(rng, (int)X25519_KEY_BYTES, key) == 0)
        {
            status = X25519_OK;
        }
        else
        {
            (void)printf("wc_curve25519_make_key failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Export an X25519 public key as 32 bytes.
 **************************************************************************************************/
static int32_t x25519_export_public(curve25519_key *key,
                                    uint8_t *pub,
                                    uint32_t pub_size,
                                    uint32_t *pub_length)
{
    int32_t status = X25519_ERROR;
    word32 wolf_pub_length = 0U;

    if ((key != NULL) && (pub != NULL) && (pub_length != NULL) &&
        (pub_size >= X25519_PUB_BYTES))
    {
        wolf_pub_length = (word32)pub_size;

        if (wc_curve25519_export_public(key, pub, &wolf_pub_length) == 0)
        {
            *pub_length = (uint32_t)wolf_pub_length;

            if (*pub_length == X25519_PUB_BYTES)
            {
                status = X25519_OK;
            }
            else
            {
                (void)printf("Exported public key length is not 32 bytes\n");
            }
        }
        else
        {
            (void)printf("wc_curve25519_export_public failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Import a peer X25519 public key from 32 bytes.
 **************************************************************************************************/
static int32_t x25519_import_public(curve25519_key *key,
                                    const uint8_t *pub,
                                    uint32_t pub_length)
{
    int32_t status = X25519_ERROR;

    if ((key != NULL) && (pub != NULL) && (pub_length == X25519_PUB_BYTES))
    {
        /* Rebuild the peer public key from the bytes that arrived. */
        if (wc_curve25519_import_public(pub, (word32)pub_length, key) == 0)
        {
            status = X25519_OK;
        }
        else
        {
            (void)printf("wc_curve25519_import_public failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Compute the shared secret from a local private key and the peer public key.
 **************************************************************************************************/
static int32_t x25519_agree(curve25519_key *private_key,
                            curve25519_key *peer_public,
                            uint8_t *secret,
                            uint32_t secret_size,
                            uint32_t *secret_length)
{
    int32_t status = X25519_ERROR;
    word32 wolf_secret_length = 0U;

    if ((private_key != NULL) && (peer_public != NULL) && (secret != NULL) &&
        (secret_length != NULL) && (secret_size >= X25519_SECRET_BYTES))
    {
        wolf_secret_length = (word32)secret_size;

        if (wc_curve25519_shared_secret(private_key,
                                        peer_public,
                                        secret,
                                        &wolf_secret_length) == 0)
        {
            *secret_length = (uint32_t)wolf_secret_length;

            if (*secret_length == X25519_SECRET_BYTES)
            {
                status = X25519_OK;
            }
            else
            {
                (void)printf("Shared secret length is not 32 bytes\n");
            }
        }
        else
        {
            (void)printf("wc_curve25519_shared_secret failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Check that Alice and Bob computed the same shared secret.
 **************************************************************************************************/
static int32_t x25519_secrets_match(const uint8_t *alice_secret,
                                    uint32_t alice_length,
                                    const uint8_t *bob_secret,
                                    uint32_t bob_length)
{
    int32_t status = X25519_ERROR;

    if ((alice_secret != NULL) && (bob_secret != NULL) &&
        (alice_length == X25519_SECRET_BYTES) && (alice_length == bob_length))
    {
        if (memcmp(alice_secret, bob_secret, (size_t)alice_length) == 0)
        {
            status = X25519_OK;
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
 * @brief Turn the X25519 shared secret into a 16-byte AES-128 key.
 **************************************************************************************************/
static int32_t x25519_derive_aes_key(const uint8_t *secret,
                                     uint32_t secret_length,
                                     uint8_t *aes_key,
                                     uint32_t aes_key_size)
{
    int32_t status = X25519_ERROR;

    if ((secret != NULL) && (aes_key != NULL) &&
        (secret_length == X25519_SECRET_BYTES) &&
        (aes_key_size == X25519_AES_KEY_BYTES))
    {
        if (wc_HKDF(WC_SHA256,
                    secret,
                    (word32)secret_length,
                    X25519_HKDF_SALT,
                    (word32)(sizeof(X25519_HKDF_SALT) - 1U),
                    X25519_HKDF_INFO,
                    (word32)(sizeof(X25519_HKDF_INFO) - 1U),
                    aes_key,
                    (word32)aes_key_size) == 0)
        {
            status = X25519_OK;
        }
        else
        {
            (void)printf("wc_HKDF failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Create a fresh 12-byte AES-GCM nonce.
 **************************************************************************************************/
static int32_t x25519_make_nonce(WC_RNG *rng, uint8_t *nonce, uint32_t nonce_size)
{
    int32_t status = X25519_ERROR;

    if ((rng != NULL) && (nonce != NULL) && (nonce_size == X25519_GCM_NONCE_BYTES))
    {
        /* A nonce is public. It must still be unique for every message under the same key. */
        if (wc_RNG_GenerateBlock(rng, nonce, (word32)nonce_size) == 0)
        {
            status = X25519_OK;
        }
        else
        {
            (void)printf("wc_RNG_GenerateBlock failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Encrypt one message with AES-GCM and write the authentication tag.
 **************************************************************************************************/
static int32_t x25519_aes_gcm_encrypt(Aes *aes_ctx,
                                      const uint8_t *key,
                                      const uint8_t *nonce,
                                      const uint8_t *plaintext,
                                      uint32_t plaintext_length,
                                      uint8_t *ciphertext,
                                      uint8_t *tag)
{
    int32_t status = X25519_ERROR;

    if ((aes_ctx != NULL) && (key != NULL) && (nonce != NULL) &&
        (plaintext != NULL) && (ciphertext != NULL) && (tag != NULL) &&
        (plaintext_length > 0U) && (plaintext_length <= X25519_MSG_MAX_BYTES))
    {
        if (wc_AesGcmSetKey(aes_ctx, key, (word32)X25519_AES_KEY_BYTES) == 0)
        {
            if (wc_AesGcmEncrypt(aes_ctx,
                                 ciphertext,
                                 plaintext,
                                 (word32)plaintext_length,
                                 nonce,
                                 (word32)X25519_GCM_NONCE_BYTES,
                                 tag,
                                 (word32)X25519_GCM_TAG_BYTES,
                                 X25519_GCM_AAD,
                                 (word32)(sizeof(X25519_GCM_AAD) - 1U)) == 0)
            {
                status = X25519_OK;
            }
            else
            {
                (void)printf("wc_AesGcmEncrypt failed\n");
            }
        }
        else
        {
            (void)printf("wc_AesGcmSetKey failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Check the AES-GCM tag and decrypt only when authentication succeeds.
 **************************************************************************************************/
static int32_t x25519_aes_gcm_decrypt(Aes *aes_ctx,
                                      const uint8_t *key,
                                      const uint8_t *nonce,
                                      const uint8_t *ciphertext,
                                      uint32_t ciphertext_length,
                                      const uint8_t *tag,
                                      uint8_t *plaintext)
{
    int32_t status = X25519_ERROR;

    if ((aes_ctx != NULL) && (key != NULL) && (nonce != NULL) &&
        (ciphertext != NULL) && (tag != NULL) && (plaintext != NULL) &&
        (ciphertext_length > 0U) && (ciphertext_length <= X25519_MSG_MAX_BYTES))
    {
        if (wc_AesGcmSetKey(aes_ctx, key, (word32)X25519_AES_KEY_BYTES) == 0)
        {
            if (wc_AesGcmDecrypt(aes_ctx,
                                 plaintext,
                                 ciphertext,
                                 (word32)ciphertext_length,
                                 nonce,
                                 (word32)X25519_GCM_NONCE_BYTES,
                                 tag,
                                 (word32)X25519_GCM_TAG_BYTES,
                                 X25519_GCM_AAD,
                                 (word32)(sizeof(X25519_GCM_AAD) - 1U)) == 0)
            {
                status = X25519_OK;
            }
            else
            {
                (void)printf("wc_AesGcmDecrypt failed\n");
                (void)memset(plaintext, 0, (size_t)ciphertext_length);
            }
        }
        else
        {
            (void)printf("wc_AesGcmSetKey failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Check that the recovered message matches the original message.
 **************************************************************************************************/
static int32_t x25519_messages_match(const uint8_t *original,
                                     const uint8_t *recovered,
                                     uint32_t length)
{
    int32_t status = X25519_ERROR;

    if ((original != NULL) && (recovered != NULL) && (length > 0U))
    {
        if (memcmp(original, recovered, (size_t)length) == 0)
        {
            status = X25519_OK;
        }
        else
        {
            (void)printf("Recovered message does not match the original\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Run X25519, derive an AES key, and exchange two AES-GCM messages.
 **************************************************************************************************/
int main(void)
{
    int32_t status = X25519_ERROR;
    int32_t rng_ready = 0;
    int32_t alice_ready = 0;
    int32_t bob_ready = 0;
    int32_t alice_peer_ready = 0;
    int32_t bob_peer_ready = 0;
    int32_t aes_ready = 0;
    WC_RNG rng;
    curve25519_key alice_key;
    curve25519_key bob_key;
    curve25519_key alice_peer_pub;
    curve25519_key bob_peer_pub;
    Aes aes_ctx;
    uint8_t alice_pub[X25519_PUB_BYTES];
    uint8_t bob_pub[X25519_PUB_BYTES];
    uint8_t alice_secret[X25519_SECRET_BYTES];
    uint8_t bob_secret[X25519_SECRET_BYTES];
    uint8_t alice_aes_key[X25519_AES_KEY_BYTES];
    uint8_t bob_aes_key[X25519_AES_KEY_BYTES];
    uint8_t alice_nonce[X25519_GCM_NONCE_BYTES];
    uint8_t bob_nonce[X25519_GCM_NONCE_BYTES];
    uint8_t alice_cipher[X25519_MSG_MAX_BYTES];
    uint8_t bob_cipher[X25519_MSG_MAX_BYTES];
    uint8_t alice_tag[X25519_GCM_TAG_BYTES];
    uint8_t bob_tag[X25519_GCM_TAG_BYTES];
    uint8_t bob_recovered[X25519_MSG_MAX_BYTES];
    uint8_t alice_recovered[X25519_MSG_MAX_BYTES];
    uint32_t alice_pub_length = 0U;
    uint32_t bob_pub_length = 0U;
    uint32_t alice_secret_length = 0U;
    uint32_t bob_secret_length = 0U;
    uint32_t alice_plain_length = 0U;
    uint32_t bob_plain_length = 0U;
    static const uint8_t alice_plain[] = "Hello Bob, this is Alice";
    static const uint8_t bob_plain[] = "Hello Alice, this is Bob";

    (void)memset(&rng, 0, sizeof(rng));
    (void)memset(&alice_key, 0, sizeof(alice_key));
    (void)memset(&bob_key, 0, sizeof(bob_key));
    (void)memset(&alice_peer_pub, 0, sizeof(alice_peer_pub));
    (void)memset(&bob_peer_pub, 0, sizeof(bob_peer_pub));
    (void)memset(&aes_ctx, 0, sizeof(aes_ctx));
    (void)memset(alice_pub, 0, sizeof(alice_pub));
    (void)memset(bob_pub, 0, sizeof(bob_pub));
    (void)memset(alice_secret, 0, sizeof(alice_secret));
    (void)memset(bob_secret, 0, sizeof(bob_secret));
    (void)memset(alice_aes_key, 0, sizeof(alice_aes_key));
    (void)memset(bob_aes_key, 0, sizeof(bob_aes_key));
    (void)memset(alice_nonce, 0, sizeof(alice_nonce));
    (void)memset(bob_nonce, 0, sizeof(bob_nonce));
    (void)memset(alice_cipher, 0, sizeof(alice_cipher));
    (void)memset(bob_cipher, 0, sizeof(bob_cipher));
    (void)memset(alice_tag, 0, sizeof(alice_tag));
    (void)memset(bob_tag, 0, sizeof(bob_tag));
    (void)memset(bob_recovered, 0, sizeof(bob_recovered));
    (void)memset(alice_recovered, 0, sizeof(alice_recovered));

    alice_plain_length = (uint32_t)(sizeof(alice_plain) - 1U);
    bob_plain_length = (uint32_t)(sizeof(bob_plain) - 1U);

    (void)printf("Week 6: X25519 complete flow\n");
    (void)printf("============================\n");

    status = x25519_init_rng(&rng);

    if (status == X25519_OK)
    {
        rng_ready = 1;
        /* Prepare Alice's local X25519 key object. */
        status = x25519_init_key(&alice_key);
    }

    if (status == X25519_OK)
    {
        alice_ready = 1;
        /* Prepare Bob's local X25519 key object. */
        status = x25519_init_key(&bob_key);
    }

    if (status == X25519_OK)
    {
        bob_ready = 1;
        /* Prepare Alice's object for Bob's imported public key. */
        status = x25519_init_key(&alice_peer_pub);
    }

    if (status == X25519_OK)
    {
        alice_peer_ready = 1;
        /* Prepare Bob's object for Alice's imported public key. */
        status = x25519_init_key(&bob_peer_pub);
    }

    if (status == X25519_OK)
    {
        bob_peer_ready = 1;

        if (wc_AesInit(&aes_ctx, NULL, INVALID_DEVID) == 0)
        {
            aes_ready = 1;
        }
        else
        {
            (void)printf("wc_AesInit failed\n");
            status = X25519_ERROR;
        }
    }

    if (status == X25519_OK)
    {
        (void)printf("Curve         : Curve25519 / X25519\n");
        (void)printf("Generating Alice X25519 key pair...\n");
        status = x25519_make_keypair(&alice_key, &rng);
    }

    if (status == X25519_OK)
    {
        (void)printf("Generating Bob X25519 key pair...\n");
        status = x25519_make_keypair(&bob_key, &rng);
    }

    if (status == X25519_OK)
    {
        /* Alice exports the public key that she can send to Bob. */
        status = x25519_export_public(&alice_key,
                                      alice_pub,
                                      X25519_PUB_BYTES,
                                      &alice_pub_length);
    }

    if (status == X25519_OK)
    {
        /* Bob exports the public key that he can send to Alice. */
        status = x25519_export_public(&bob_key,
                                      bob_pub,
                                      X25519_PUB_BYTES,
                                      &bob_pub_length);
    }

    if (status == X25519_OK)
    {
        /* Alice receives Bob public-key bytes and rebuilds Bob public key. */
        status = x25519_import_public(&alice_peer_pub, bob_pub, bob_pub_length);
    }

    if (status == X25519_OK)
    {
        /* Bob receives Alice public-key bytes and rebuilds Alice public key. */
        status = x25519_import_public(&bob_peer_pub, alice_pub, alice_pub_length);
    }

    if (status == X25519_OK)
    {
        /* Alice mixes her private key with Bob public key. */
        status = x25519_agree(&alice_key,
                              &alice_peer_pub,
                              alice_secret,
                              X25519_SECRET_BYTES,
                              &alice_secret_length);
    }

    if (status == X25519_OK)
    {
        /* Bob mixes his private key with Alice public key. */
        status = x25519_agree(&bob_key,
                              &bob_peer_pub,
                              bob_secret,
                              X25519_SECRET_BYTES,
                              &bob_secret_length);
    }

    if (status == X25519_OK)
    {
        status = x25519_secrets_match(alice_secret,
                                      alice_secret_length,
                                      bob_secret,
                                      bob_secret_length);
    }

    if (status == X25519_OK)
    {
        status = x25519_derive_aes_key(alice_secret,
                                       alice_secret_length,
                                       alice_aes_key,
                                       X25519_AES_KEY_BYTES);
    }

    if (status == X25519_OK)
    {
        status = x25519_derive_aes_key(bob_secret,
                                       bob_secret_length,
                                       bob_aes_key,
                                       X25519_AES_KEY_BYTES);
    }

    if (status == X25519_OK)
    {
        if (memcmp(alice_aes_key, bob_aes_key, (size_t)X25519_AES_KEY_BYTES) != 0)
        {
            (void)printf("Alice and Bob AES keys do not match\n");
            status = X25519_ERROR;
        }
    }

    if (status == X25519_OK)
    {
        status = x25519_make_nonce(&rng, alice_nonce, X25519_GCM_NONCE_BYTES);
    }

    if (status == X25519_OK)
    {
        /* Alice encrypts the first message for Bob. */
        status = x25519_aes_gcm_encrypt(&aes_ctx,
                                        alice_aes_key,
                                        alice_nonce,
                                        alice_plain,
                                        alice_plain_length,
                                        alice_cipher,
                                        alice_tag);
    }

    if (status == X25519_OK)
    {
        /* Bob decrypts Alice message with the same AES key. */
        status = x25519_aes_gcm_decrypt(&aes_ctx,
                                        bob_aes_key,
                                        alice_nonce,
                                        alice_cipher,
                                        alice_plain_length,
                                        alice_tag,
                                        bob_recovered);
    }

    if (status == X25519_OK)
    {
        status = x25519_messages_match(alice_plain, bob_recovered, alice_plain_length);
    }

    if (status == X25519_OK)
    {
        status = x25519_make_nonce(&rng, bob_nonce, X25519_GCM_NONCE_BYTES);
    }

    if (status == X25519_OK)
    {
        /* Bob encrypts a reply for Alice. A new nonce is required. */
        status = x25519_aes_gcm_encrypt(&aes_ctx,
                                        bob_aes_key,
                                        bob_nonce,
                                        bob_plain,
                                        bob_plain_length,
                                        bob_cipher,
                                        bob_tag);
    }

    if (status == X25519_OK)
    {
        /* Alice decrypts Bob reply with the same AES key. */
        status = x25519_aes_gcm_decrypt(&aes_ctx,
                                        alice_aes_key,
                                        bob_nonce,
                                        bob_cipher,
                                        bob_plain_length,
                                        bob_tag,
                                        alice_recovered);
    }

    if (status == X25519_OK)
    {
        status = x25519_messages_match(bob_plain, alice_recovered, bob_plain_length);
    }

    if (status == X25519_OK)
    {
        bob_recovered[alice_plain_length] = (uint8_t)'\0';
        alice_recovered[bob_plain_length] = (uint8_t)'\0';

        (void)printf("Alice public  : %u bytes, can be sent\n", alice_pub_length);
        print_hex("Alice public  : ", alice_pub, print_length(alice_pub_length));
        (void)printf("Bob public    : %u bytes, can be sent\n", bob_pub_length);
        print_hex("Bob public    : ", bob_pub, print_length(bob_pub_length));
        (void)printf("Alice secret  : %u bytes, never sent\n", alice_secret_length);
        print_hex("Alice secret  : ", alice_secret, print_length(alice_secret_length));
        (void)printf("Bob secret    : %u bytes, never sent\n", bob_secret_length);
        print_hex("Bob secret    : ", bob_secret, print_length(bob_secret_length));
        (void)printf("Shared secret : match\n");
        (void)printf("AES key       : %u bytes, never sent\n", X25519_AES_KEY_BYTES);
        print_hex("AES key       : ", alice_aes_key, X25519_AES_KEY_BYTES);
        (void)printf("Alice message : %s\n", alice_plain);
        print_hex("Alice nonce   : ", alice_nonce, X25519_GCM_NONCE_BYTES);
        print_hex("Alice cipher  : ", alice_cipher, alice_plain_length);
        print_hex("Alice tag     : ", alice_tag, X25519_GCM_TAG_BYTES);
        (void)printf("Bob recovered : %s\n", bob_recovered);
        (void)printf("Bob reply     : %s\n", bob_plain);
        print_hex("Bob nonce     : ", bob_nonce, X25519_GCM_NONCE_BYTES);
        print_hex("Bob cipher    : ", bob_cipher, bob_plain_length);
        print_hex("Bob tag       : ", bob_tag, X25519_GCM_TAG_BYTES);
        (void)printf("Alice recovered: %s\n", alice_recovered);
        (void)printf("Message flow  : match\n");
        (void)printf("Public print  : first %u bytes of keys and secrets\n",
                     X25519_PRINT_BYTES);
    }

    wc_ForceZero(alice_secret, sizeof(alice_secret));
    wc_ForceZero(bob_secret, sizeof(bob_secret));
    wc_ForceZero(alice_aes_key, sizeof(alice_aes_key));
    wc_ForceZero(bob_aes_key, sizeof(bob_aes_key));
    wc_ForceZero(bob_recovered, sizeof(bob_recovered));
    wc_ForceZero(alice_recovered, sizeof(alice_recovered));

    if (aes_ready != 0)
    {
        wc_AesFree(&aes_ctx);
    }

    if (alice_ready != 0)
    {
        wc_curve25519_free(&alice_key);
    }

    if (bob_ready != 0)
    {
        wc_curve25519_free(&bob_key);
    }

    if (alice_peer_ready != 0)
    {
        wc_curve25519_free(&alice_peer_pub);
    }

    if (bob_peer_ready != 0)
    {
        wc_curve25519_free(&bob_peer_pub);
    }

    if (rng_ready != 0)
    {
        (void)wc_FreeRng(&rng);
    }

    return (status == X25519_OK) ? 0 : 1;
}
