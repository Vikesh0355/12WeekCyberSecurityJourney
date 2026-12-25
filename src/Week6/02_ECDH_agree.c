/***************************************************************************************************
 * @file    02_ECDH_agree.c
 * @brief   Week 6 study example: ECDH on P-256, then AES-GCM message exchange.
 *
 * ECDH lets Alice and Bob compute the same secret over a public network.
 * The secret itself is never sent. This demo then continues the full study
 * flow: HKDF turns the secret into an AES-128 key, and AES-GCM protects
 * one message from Alice to Bob and one reply from Bob to Alice.
 *
 * Public values:
 *   curve and G  P-256 parameters
 *   QA           Alice public key, dA * G, 65 uncompressed bytes
 *   QB           Bob public key,   dB * G, 65 uncompressed bytes
 *
 * Secret values:
 *   dA           Alice private scalar
 *   dB           Bob private scalar
 *   S            shared secret
 *   AES key      HKDF output, used only locally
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
 *     ECC key generation and GCM nonces need random bytes.
 *     Return 0 on success.
 *
 *   wc_ecc_init(key)
 *     Initialize the ECC key object.
 *     Return 0 on success.
 *
 *   wc_ecc_make_key_ex(rng, keysize, key, curve_id)
 *     Create a P-256 private scalar and the matching public point.
 *     keysize is 32 bytes for P-256. curve_id is ECC_SECP256R1.
 *     Return 0 on success.
 *
 *   wc_ecc_set_rng(key, rng)
 *     Attach the RNG so ECC operations can use timing resistance.
 *     Return 0 on success.
 *
 *   wc_ecc_export_x963(key, out, outLen)
 *     Export the public key as uncompressed X9.63 bytes.
 *     P-256 writes 65 bytes: 0x04 || X || Y.
 *     Return 0 on success.
 *
 *   wc_ecc_import_x963_ex(in, inLen, key, curve_id)
 *     Rebuild a public key from uncompressed X9.63 bytes.
 *     Return 0 on success.
 *
 *   wc_ecc_shared_secret(private_key, public_key, out, outlen)
 *     Mix the local private key with the other public key.
 *     Write the shared secret into out. P-256 writes 32 bytes.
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
 *   wc_ecc_free(key)
 *     Release the ECC key object.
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

#include <wolfssl/options.h>               /* Generated wolfSSL build options, including HAVE_ECC. */
#include <wolfssl/wolfcrypt/aes.h>         /* Declares Aes and the wc_AesGcm* APIs. */
#include <wolfssl/wolfcrypt/ecc.h>         /* Declares ecc_key and the wc_ecc* APIs. */
#include <wolfssl/wolfcrypt/hmac.h>        /* Declares wc_HKDF() and WC_SHA256. */
#include <wolfssl/wolfcrypt/memory.h>      /* Declares wc_ForceZero() for secret buffers. */
#include <wolfssl/wolfcrypt/random.h>      /* Declares WC_RNG, wc_InitRng(), and wc_FreeRng(). */
#include <wolfssl/wolfcrypt/types.h>       /* Declares wolfCrypt types such as byte and word32. */

#define ECDH_OK                    ((int32_t)0)
#define ECDH_ERROR                 ((int32_t)1)
#define ECDH_KEY_BYTES             ((int32_t)32)
#define ECDH_PUB_BYTES             ((uint32_t)65U)
#define ECDH_SECRET_BYTES          ((uint32_t)32U)
#define ECDH_AES_KEY_BYTES         ((uint32_t)16U)
#define ECDH_GCM_NONCE_BYTES       ((uint32_t)12U)
#define ECDH_GCM_TAG_BYTES         ((uint32_t)16U)
#define ECDH_MSG_MAX_BYTES         ((uint32_t)64U)
#define ECDH_PRINT_BYTES           ((uint32_t)16U)

static const uint8_t ECDH_HKDF_SALT[] = "Week6-ECDH-P256-salt";
static const uint8_t ECDH_HKDF_INFO[] = "Week6-ECDH-P256-AES-128-GCM";
static const uint8_t ECDH_GCM_AAD[] = "Week6-ECDH-P256";

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static uint32_t print_length(uint32_t length);
static int32_t ecdh_init_rng(WC_RNG *rng);
static int32_t ecdh_init_key(ecc_key *key, WC_RNG *rng);
static int32_t ecdh_make_keypair(ecc_key *key, WC_RNG *rng);
static int32_t ecdh_export_public(ecc_key *key,
                                  uint8_t *pub,
                                  uint32_t pub_size,
                                  uint32_t *pub_length);
static int32_t ecdh_import_public(ecc_key *key,
                                  const uint8_t *pub,
                                  uint32_t pub_length);
static int32_t ecdh_agree(ecc_key *private_key,
                          ecc_key *peer_public,
                          uint8_t *secret,
                          uint32_t secret_size,
                          uint32_t *secret_length);
static int32_t ecdh_secrets_match(const uint8_t *alice_secret,
                                  uint32_t alice_length,
                                  const uint8_t *bob_secret,
                                  uint32_t bob_length);
static int32_t ecdh_derive_aes_key(const uint8_t *secret,
                                   uint32_t secret_length,
                                   uint8_t *aes_key,
                                   uint32_t aes_key_size);
static int32_t ecdh_make_nonce(WC_RNG *rng, uint8_t *nonce, uint32_t nonce_size);
static int32_t ecdh_aes_gcm_encrypt(Aes *aes_ctx,
                                    const uint8_t *key,
                                    const uint8_t *nonce,
                                    const uint8_t *plaintext,
                                    uint32_t plaintext_length,
                                    uint8_t *ciphertext,
                                    uint8_t *tag);
static int32_t ecdh_aes_gcm_decrypt(Aes *aes_ctx,
                                    const uint8_t *key,
                                    const uint8_t *nonce,
                                    const uint8_t *ciphertext,
                                    uint32_t ciphertext_length,
                                    const uint8_t *tag,
                                    uint8_t *plaintext);
static int32_t ecdh_messages_match(const uint8_t *original,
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

    if (shown > ECDH_PRINT_BYTES)
    {
        shown = ECDH_PRINT_BYTES;
    }

    return shown;
}

/***************************************************************************************************
 * @brief Initialize the random number generator.
 **************************************************************************************************/
static int32_t ecdh_init_rng(WC_RNG *rng)
{
    int32_t status = ECDH_ERROR;

    if (rng != NULL)
    {
        if (wc_InitRng(rng) == 0)
        {
            status = ECDH_OK;
        }
        else
        {
            (void)printf("wc_InitRng failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Initialize an ECC key object and attach the RNG.
 **************************************************************************************************/
static int32_t ecdh_init_key(ecc_key *key, WC_RNG *rng)
{
    int32_t status = ECDH_ERROR;

    if ((key != NULL) && (rng != NULL))
    {
        if (wc_ecc_init(key) == 0)
        {
            /* Attach the RNG so ECC operations can use timing resistance. */
            if (wc_ecc_set_rng(key, rng) == 0)
            {
                status = ECDH_OK;
            }
            else
            {
                (void)printf("wc_ecc_set_rng failed\n");
                (void)wc_ecc_free(key);
            }
        }
        else
        {
            (void)printf("wc_ecc_init failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Generate one P-256 private scalar and public point.
 **************************************************************************************************/
static int32_t ecdh_make_keypair(ecc_key *key, WC_RNG *rng)
{
    int32_t status = ECDH_ERROR;

    if ((key != NULL) && (rng != NULL))
    {
        /* ECC_SECP256R1 is the wolfSSL name for curve P-256. */
        if (wc_ecc_make_key_ex(rng, ECDH_KEY_BYTES, key, (int)ECC_SECP256R1) == 0)
        {
            status = ECDH_OK;
        }
        else
        {
            (void)printf("wc_ecc_make_key_ex failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Export a P-256 public key as 65 uncompressed bytes.
 **************************************************************************************************/
static int32_t ecdh_export_public(ecc_key *key,
                                  uint8_t *pub,
                                  uint32_t pub_size,
                                  uint32_t *pub_length)
{
    int32_t status = ECDH_ERROR;
    word32 wolf_pub_length = 0U;

    if ((key != NULL) && (pub != NULL) && (pub_length != NULL) &&
        (pub_size >= ECDH_PUB_BYTES))
    {
        wolf_pub_length = (word32)pub_size;

        /* Uncompressed P-256 public key: 0x04 || X || Y. */
        if (wc_ecc_export_x963(key, pub, &wolf_pub_length) == 0)
        {
            *pub_length = (uint32_t)wolf_pub_length;

            if (*pub_length == ECDH_PUB_BYTES)
            {
                status = ECDH_OK;
            }
            else
            {
                (void)printf("Exported public key length is not 65 bytes\n");
            }
        }
        else
        {
            (void)printf("wc_ecc_export_x963 failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Import a peer P-256 public key from 65 uncompressed bytes.
 **************************************************************************************************/
static int32_t ecdh_import_public(ecc_key *key,
                                  const uint8_t *pub,
                                  uint32_t pub_length)
{
    int32_t status = ECDH_ERROR;

    if ((key != NULL) && (pub != NULL) && (pub_length == ECDH_PUB_BYTES))
    {
        /* Rebuild the peer public point from the bytes that arrived. */
        if (wc_ecc_import_x963_ex(pub,
                                  (word32)pub_length,
                                  key,
                                  (int)ECC_SECP256R1) == 0)
        {
            status = ECDH_OK;
        }
        else
        {
            (void)printf("wc_ecc_import_x963_ex failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Compute the shared secret from a local private key and the peer public key.
 **************************************************************************************************/
static int32_t ecdh_agree(ecc_key *private_key,
                          ecc_key *peer_public,
                          uint8_t *secret,
                          uint32_t secret_size,
                          uint32_t *secret_length)
{
    int32_t status = ECDH_ERROR;
    word32 wolf_secret_length = 0U;

    if ((private_key != NULL) && (peer_public != NULL) && (secret != NULL) &&
        (secret_length != NULL) && (secret_size >= ECDH_SECRET_BYTES))
    {
        wolf_secret_length = (word32)secret_size;

        if (wc_ecc_shared_secret(private_key,
                                 peer_public,
                                 secret,
                                 &wolf_secret_length) == 0)
        {
            *secret_length = (uint32_t)wolf_secret_length;

            if (*secret_length == ECDH_SECRET_BYTES)
            {
                status = ECDH_OK;
            }
            else
            {
                (void)printf("Shared secret length is not 32 bytes\n");
            }
        }
        else
        {
            (void)printf("wc_ecc_shared_secret failed\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Check that Alice and Bob computed the same shared secret.
 **************************************************************************************************/
static int32_t ecdh_secrets_match(const uint8_t *alice_secret,
                                  uint32_t alice_length,
                                  const uint8_t *bob_secret,
                                  uint32_t bob_length)
{
    int32_t status = ECDH_ERROR;

    if ((alice_secret != NULL) && (bob_secret != NULL) &&
        (alice_length == ECDH_SECRET_BYTES) && (alice_length == bob_length))
    {
        if (memcmp(alice_secret, bob_secret, (size_t)alice_length) == 0)
        {
            status = ECDH_OK;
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
 * @brief Turn the ECDH shared secret into a 16-byte AES-128 key.
 **************************************************************************************************/
static int32_t ecdh_derive_aes_key(const uint8_t *secret,
                                   uint32_t secret_length,
                                   uint8_t *aes_key,
                                   uint32_t aes_key_size)
{
    int32_t status = ECDH_ERROR;

    if ((secret != NULL) && (aes_key != NULL) &&
        (secret_length == ECDH_SECRET_BYTES) &&
        (aes_key_size == ECDH_AES_KEY_BYTES))
    {
        if (wc_HKDF(WC_SHA256,
                    secret,
                    (word32)secret_length,
                    ECDH_HKDF_SALT,
                    (word32)(sizeof(ECDH_HKDF_SALT) - 1U),
                    ECDH_HKDF_INFO,
                    (word32)(sizeof(ECDH_HKDF_INFO) - 1U),
                    aes_key,
                    (word32)aes_key_size) == 0)
        {
            status = ECDH_OK;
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
static int32_t ecdh_make_nonce(WC_RNG *rng, uint8_t *nonce, uint32_t nonce_size)
{
    int32_t status = ECDH_ERROR;

    if ((rng != NULL) && (nonce != NULL) && (nonce_size == ECDH_GCM_NONCE_BYTES))
    {
        /* A nonce is public. It must still be unique for every message under the same key. */
        if (wc_RNG_GenerateBlock(rng, nonce, (word32)nonce_size) == 0)
        {
            status = ECDH_OK;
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
static int32_t ecdh_aes_gcm_encrypt(Aes *aes_ctx,
                                    const uint8_t *key,
                                    const uint8_t *nonce,
                                    const uint8_t *plaintext,
                                    uint32_t plaintext_length,
                                    uint8_t *ciphertext,
                                    uint8_t *tag)
{
    int32_t status = ECDH_ERROR;

    if ((aes_ctx != NULL) && (key != NULL) && (nonce != NULL) &&
        (plaintext != NULL) && (ciphertext != NULL) && (tag != NULL) &&
        (plaintext_length > 0U) && (plaintext_length <= ECDH_MSG_MAX_BYTES))
    {
        if (wc_AesGcmSetKey(aes_ctx, key, (word32)ECDH_AES_KEY_BYTES) == 0)
        {
            if (wc_AesGcmEncrypt(aes_ctx,
                                 ciphertext,
                                 plaintext,
                                 (word32)plaintext_length,
                                 nonce,
                                 (word32)ECDH_GCM_NONCE_BYTES,
                                 tag,
                                 (word32)ECDH_GCM_TAG_BYTES,
                                 ECDH_GCM_AAD,
                                 (word32)(sizeof(ECDH_GCM_AAD) - 1U)) == 0)
            {
                status = ECDH_OK;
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
static int32_t ecdh_aes_gcm_decrypt(Aes *aes_ctx,
                                    const uint8_t *key,
                                    const uint8_t *nonce,
                                    const uint8_t *ciphertext,
                                    uint32_t ciphertext_length,
                                    const uint8_t *tag,
                                    uint8_t *plaintext)
{
    int32_t status = ECDH_ERROR;

    if ((aes_ctx != NULL) && (key != NULL) && (nonce != NULL) &&
        (ciphertext != NULL) && (tag != NULL) && (plaintext != NULL) &&
        (ciphertext_length > 0U) && (ciphertext_length <= ECDH_MSG_MAX_BYTES))
    {
        if (wc_AesGcmSetKey(aes_ctx, key, (word32)ECDH_AES_KEY_BYTES) == 0)
        {
            if (wc_AesGcmDecrypt(aes_ctx,
                                 plaintext,
                                 ciphertext,
                                 (word32)ciphertext_length,
                                 nonce,
                                 (word32)ECDH_GCM_NONCE_BYTES,
                                 tag,
                                 (word32)ECDH_GCM_TAG_BYTES,
                                 ECDH_GCM_AAD,
                                 (word32)(sizeof(ECDH_GCM_AAD) - 1U)) == 0)
            {
                status = ECDH_OK;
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
static int32_t ecdh_messages_match(const uint8_t *original,
                                   const uint8_t *recovered,
                                   uint32_t length)
{
    int32_t status = ECDH_ERROR;

    if ((original != NULL) && (recovered != NULL) && (length > 0U))
    {
        if (memcmp(original, recovered, (size_t)length) == 0)
        {
            status = ECDH_OK;
        }
        else
        {
            (void)printf("Recovered message does not match the original\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Run ECDH on P-256, derive an AES key, and exchange two AES-GCM messages.
 **************************************************************************************************/
int main(void)
{
    int32_t status = ECDH_ERROR;
    int32_t rng_ready = 0;
    int32_t alice_ready = 0;
    int32_t bob_ready = 0;
    int32_t alice_peer_ready = 0;
    int32_t bob_peer_ready = 0;
    int32_t aes_ready = 0;
    WC_RNG rng;
    ecc_key alice_key;
    ecc_key bob_key;
    ecc_key alice_peer_pub;
    ecc_key bob_peer_pub;
    Aes aes_ctx;
    uint8_t alice_pub[ECDH_PUB_BYTES];
    uint8_t bob_pub[ECDH_PUB_BYTES];
    uint8_t alice_secret[ECDH_SECRET_BYTES];
    uint8_t bob_secret[ECDH_SECRET_BYTES];
    uint8_t alice_aes_key[ECDH_AES_KEY_BYTES];
    uint8_t bob_aes_key[ECDH_AES_KEY_BYTES];
    uint8_t alice_nonce[ECDH_GCM_NONCE_BYTES];
    uint8_t bob_nonce[ECDH_GCM_NONCE_BYTES];
    uint8_t alice_cipher[ECDH_MSG_MAX_BYTES];
    uint8_t bob_cipher[ECDH_MSG_MAX_BYTES];
    uint8_t alice_tag[ECDH_GCM_TAG_BYTES];
    uint8_t bob_tag[ECDH_GCM_TAG_BYTES];
    uint8_t bob_recovered[ECDH_MSG_MAX_BYTES];
    uint8_t alice_recovered[ECDH_MSG_MAX_BYTES];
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

    (void)printf("Week 6: ECDH on P-256 complete flow\n");
    (void)printf("===================================\n");

    status = ecdh_init_rng(&rng);

    if (status == ECDH_OK)
    {
        rng_ready = 1;
        /* Prepare Alice's local P-256 key object. */
        status = ecdh_init_key(&alice_key, &rng);
    }

    if (status == ECDH_OK)
    {
        alice_ready = 1;
        /* Prepare Bob's local P-256 key object. */
        status = ecdh_init_key(&bob_key, &rng);
    }

    if (status == ECDH_OK)
    {
        bob_ready = 1;
        /* Prepare Alice's object for Bob's imported public key. */
        status = ecdh_init_key(&alice_peer_pub, &rng);
    }

    if (status == ECDH_OK)
    {
        alice_peer_ready = 1;
        /* Prepare Bob's object for Alice's imported public key. */
        status = ecdh_init_key(&bob_peer_pub, &rng);
    }

    if (status == ECDH_OK)
    {
        bob_peer_ready = 1;

        if (wc_AesInit(&aes_ctx, NULL, INVALID_DEVID) == 0)
        {
            aes_ready = 1;
        }
        else
        {
            (void)printf("wc_AesInit failed\n");
            status = ECDH_ERROR;
        }
    }

    if (status == ECDH_OK)
    {
        (void)printf("Curve         : P-256\n");
        (void)printf("Generating Alice P-256 key pair...\n");
        status = ecdh_make_keypair(&alice_key, &rng);
    }

    if (status == ECDH_OK)
    {
        (void)printf("Generating Bob P-256 key pair...\n");
        status = ecdh_make_keypair(&bob_key, &rng);
    }

    if (status == ECDH_OK)
    {
        /* Alice exports the public key that she can send to Bob. */
        status = ecdh_export_public(&alice_key,
                                    alice_pub,
                                    ECDH_PUB_BYTES,
                                    &alice_pub_length);
    }

    if (status == ECDH_OK)
    {
        /* Bob exports the public key that he can send to Alice. */
        status = ecdh_export_public(&bob_key,
                                    bob_pub,
                                    ECDH_PUB_BYTES,
                                    &bob_pub_length);
    }

    if (status == ECDH_OK)
    {
        /* Alice receives Bob public-key bytes and rebuilds Bob public key. */
        status = ecdh_import_public(&alice_peer_pub, bob_pub, bob_pub_length);
    }

    if (status == ECDH_OK)
    {
        /* Bob receives Alice public-key bytes and rebuilds Alice public key. */
        status = ecdh_import_public(&bob_peer_pub, alice_pub, alice_pub_length);
    }

    if (status == ECDH_OK)
    {
        /* Alice mixes her private key with Bob public key. */
        status = ecdh_agree(&alice_key,
                            &alice_peer_pub,
                            alice_secret,
                            ECDH_SECRET_BYTES,
                            &alice_secret_length);
    }

    if (status == ECDH_OK)
    {
        /* Bob mixes his private key with Alice public key. */
        status = ecdh_agree(&bob_key,
                            &bob_peer_pub,
                            bob_secret,
                            ECDH_SECRET_BYTES,
                            &bob_secret_length);
    }

    if (status == ECDH_OK)
    {
        status = ecdh_secrets_match(alice_secret,
                                    alice_secret_length,
                                    bob_secret,
                                    bob_secret_length);
    }

    if (status == ECDH_OK)
    {
        status = ecdh_derive_aes_key(alice_secret,
                                     alice_secret_length,
                                     alice_aes_key,
                                     ECDH_AES_KEY_BYTES);
    }

    if (status == ECDH_OK)
    {
        status = ecdh_derive_aes_key(bob_secret,
                                     bob_secret_length,
                                     bob_aes_key,
                                     ECDH_AES_KEY_BYTES);
    }

    if (status == ECDH_OK)
    {
        if (memcmp(alice_aes_key, bob_aes_key, (size_t)ECDH_AES_KEY_BYTES) != 0)
        {
            (void)printf("Alice and Bob AES keys do not match\n");
            status = ECDH_ERROR;
        }
    }

    if (status == ECDH_OK)
    {
        status = ecdh_make_nonce(&rng, alice_nonce, ECDH_GCM_NONCE_BYTES);
    }

    if (status == ECDH_OK)
    {
        /* Alice encrypts the first message for Bob. */
        status = ecdh_aes_gcm_encrypt(&aes_ctx,
                                      alice_aes_key,
                                      alice_nonce,
                                      alice_plain,
                                      alice_plain_length,
                                      alice_cipher,
                                      alice_tag);
    }

    if (status == ECDH_OK)
    {
        /* Bob decrypts Alice message with the same AES key. */
        status = ecdh_aes_gcm_decrypt(&aes_ctx,
                                      bob_aes_key,
                                      alice_nonce,
                                      alice_cipher,
                                      alice_plain_length,
                                      alice_tag,
                                      bob_recovered);
    }

    if (status == ECDH_OK)
    {
        status = ecdh_messages_match(alice_plain, bob_recovered, alice_plain_length);
    }

    if (status == ECDH_OK)
    {
        status = ecdh_make_nonce(&rng, bob_nonce, ECDH_GCM_NONCE_BYTES);
    }

    if (status == ECDH_OK)
    {
        /* Bob encrypts a reply for Alice. A new nonce is required. */
        status = ecdh_aes_gcm_encrypt(&aes_ctx,
                                      bob_aes_key,
                                      bob_nonce,
                                      bob_plain,
                                      bob_plain_length,
                                      bob_cipher,
                                      bob_tag);
    }

    if (status == ECDH_OK)
    {
        /* Alice decrypts Bob reply with the same AES key. */
        status = ecdh_aes_gcm_decrypt(&aes_ctx,
                                      alice_aes_key,
                                      bob_nonce,
                                      bob_cipher,
                                      bob_plain_length,
                                      bob_tag,
                                      alice_recovered);
    }

    if (status == ECDH_OK)
    {
        status = ecdh_messages_match(bob_plain, alice_recovered, bob_plain_length);
    }

    if (status == ECDH_OK)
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
        (void)printf("AES key       : %u bytes, never sent\n", ECDH_AES_KEY_BYTES);
        print_hex("AES key       : ", alice_aes_key, ECDH_AES_KEY_BYTES);
        (void)printf("Alice message : %s\n", alice_plain);
        print_hex("Alice nonce   : ", alice_nonce, ECDH_GCM_NONCE_BYTES);
        print_hex("Alice cipher  : ", alice_cipher, alice_plain_length);
        print_hex("Alice tag     : ", alice_tag, ECDH_GCM_TAG_BYTES);
        (void)printf("Bob recovered : %s\n", bob_recovered);
        (void)printf("Bob reply     : %s\n", bob_plain);
        print_hex("Bob nonce     : ", bob_nonce, ECDH_GCM_NONCE_BYTES);
        print_hex("Bob cipher    : ", bob_cipher, bob_plain_length);
        print_hex("Bob tag       : ", bob_tag, ECDH_GCM_TAG_BYTES);
        (void)printf("Alice recovered: %s\n", alice_recovered);
        (void)printf("Message flow  : match\n");
        (void)printf("Public print  : first %u bytes of keys and secrets\n",
                     ECDH_PRINT_BYTES);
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
        (void)wc_ecc_free(&alice_key);
    }

    if (bob_ready != 0)
    {
        (void)wc_ecc_free(&bob_key);
    }

    if (alice_peer_ready != 0)
    {
        (void)wc_ecc_free(&alice_peer_pub);
    }

    if (bob_peer_ready != 0)
    {
        (void)wc_ecc_free(&bob_peer_pub);
    }

    if (rng_ready != 0)
    {
        (void)wc_FreeRng(&rng);
    }

    return (status == ECDH_OK) ? 0 : 1;
}
