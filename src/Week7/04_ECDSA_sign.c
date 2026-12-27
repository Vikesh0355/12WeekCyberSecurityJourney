/***************************************************************************************************
 * @file    04_ECDSA_sign.c
 * @brief   Week 7 study example: ECDSA P-256 sign and verify using key files.
 *
 * An ECDSA signature proves two things:
 *   1. The signed message was not changed.
 *   2. The signature was made by the holder of the P-256 private key.
 *
 * The message stays readable. Signing does not hide it.
 * Week 5 P-256 used the keys to hide a short message.
 * Week 6 P-256 used the keys to make a shared secret.
 * Week 7 P-256 uses the private key to sign and the public key to verify.
 *
 * This program loads the key files created by 03_ECDSA_keygen.c:
 *   week7_ecdsa_public.pem
 *   week7_ecdsa_private.pem
 *
 * These are P-256 ECDSA keys. They are not Ed25519 keys.
 *
 * Sign path:
 *   message -> SHA-256 digest -> ECDSA private sign -> DER (r, s)
 *
 * Verify path:
 *   message -> SHA-256 digest
 *   signature -> ECDSA public verify against that digest
 *
 * ECDSA uses a fresh nonce k, so signing the same message twice can produce
 * different signature bytes. Verify still hashes the received message first,
 * then checks the signature that arrived.
 *
 * After a successful verify, the program changes one message byte and one
 * signature byte, and checks that verify rejects both changes.
 *
 * Main wolfCrypt APIs used in this file:
 *
 *   wc_InitRng(rng)
 *     Initialize the random number generator.
 *     ECDSA sign needs a nonce, and ECC operations can use timing resistance.
 *     Return 0 on success.
 *
 *   wc_ecc_init(key)
 *     Initialize the ECC key object.
 *     Return 0 on success.
 *
 *   wc_PemToDer(pem, pemSz, type, pDer, heap, info, keyFormat)
 *     Convert PEM text back into DER bytes.
 *     Return 0 on success.
 *
 *   wc_FreeDer(pDer)
 *     Release the DER buffer allocated by wc_PemToDer().
 *
 *   wc_EccPublicKeyDecode(input, inOutIdx, key, inSz)
 *     Load a public key from DER bytes into the ECC key object.
 *     Return 0 on success.
 *
 *   wc_EccPrivateKeyDecode(input, inOutIdx, key, inSz)
 *     Load a private key from DER bytes into the ECC key object.
 *     Return 0 on success.
 *
 *   wc_ecc_set_rng(key, rng)
 *     Attach the RNG to the ECC key object.
 *     Return 0 on success.
 *
 *   wc_Sha256Hash(data, len, hash)
 *     Hash the message. SHA-256 writes 32 bytes.
 *     Return 0 on success.
 *
 *   wc_ecc_sig_size(key)
 *     Return the maximum DER signature size for this key.
 *
 *   wc_ecc_sign_hash(in, inlen, out, outLen, rng, key)
 *     Sign the digest with the private key.
 *     Return 0 on success. The actual signature length is written to outLen.
 *
 *   wc_ecc_verify_hash(sig, sigLen, hash, hashLen, res, key)
 *     Verify the signature with the public key against the digest.
 *     Return 0 when the API ran. res is 1 when the signature is valid.
 *     res is 0 when the signature is not valid.
 *     A damaged signature can also return a negative value.
 *
 *   wc_ecc_free(key)
 *     Release the ECC key object.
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
#include <wolfssl/wolfcrypt/asn_public.h>  /* Declares PEM/DER conversion and ECC key decode APIs. */
#include <wolfssl/wolfcrypt/ecc.h>         /* Declares ecc_key and the ECDSA sign / verify APIs. */
#include <wolfssl/wolfcrypt/random.h>      /* Declares WC_RNG, wc_InitRng(), and wc_FreeRng(). */
#include <wolfssl/wolfcrypt/sha256.h>      /* Declares wc_Sha256Hash() and WC_SHA256_DIGEST_SIZE. */
#include <wolfssl/wolfcrypt/types.h>       /* Declares wolfCrypt types such as byte and word32. */

#define ECDSA_OK                 ((int32_t)0)
#define ECDSA_ERROR              ((int32_t)1)
#define ECDSA_VERIFY_FAIL        (0)
#define ECDSA_VERIFY_PASS        (1)
#define ECDSA_KEY_BYTES          (32)
#define ECDSA_SIG_MAX_BYTES      ((uint32_t)72U)
#define ECDSA_PRINT_BYTES        ((uint32_t)16U)
#define ECDSA_SHA256_BYTES       ((uint32_t)WC_SHA256_DIGEST_SIZE)
#define ECDSA_DER_MAX_BYTES      ((uint32_t)512U)
#define ECDSA_PEM_MAX_BYTES      ((uint32_t)1024U)
#define ECDSA_MESSAGE_MAX_BYTES  ((uint32_t)128U)

static const char ECDSA_PUBLIC_KEY_FILE[] = "week7_ecdsa_public.pem";
static const char ECDSA_PRIVATE_KEY_FILE[] = "week7_ecdsa_private.pem";

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static int32_t read_file(const char *path,
                         uint8_t *data,
                         uint32_t data_size,
                         uint32_t *length);
static int32_t ecdsa_init_rng(WC_RNG *rng);
static int32_t ecdsa_pem_file_to_der(const char *path,
                                     int pem_type,
                                     uint8_t *der,
                                     uint32_t der_size,
                                     uint32_t *der_length);
static int32_t ecdsa_load_public_key(ecc_key *key, WC_RNG *rng, const char *path);
static int32_t ecdsa_load_private_key(ecc_key *key, WC_RNG *rng, const char *path);
static int32_t ecdsa_sha256(const uint8_t *message,
                            uint32_t message_length,
                            uint8_t *digest);
static int32_t ecdsa_sign_message(ecc_key *private_key,
                                  WC_RNG *rng,
                                  const uint8_t *message,
                                  uint32_t message_length,
                                  uint8_t *signature,
                                  uint32_t signature_size,
                                  uint32_t *signature_length);
static int32_t ecdsa_verify_message(ecc_key *public_key,
                                    const uint8_t *message,
                                    uint32_t message_length,
                                    const uint8_t *signature,
                                    uint32_t signature_length,
                                    int *verified);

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
 * @brief Read a whole file into a buffer.
 **************************************************************************************************/
static int32_t read_file(const char *path,
                         uint8_t *data,
                         uint32_t data_size,
                         uint32_t *length)
{
    int32_t status = ECDSA_ERROR;
    FILE *file_ptr = NULL;
    size_t bytes_read = 0U;

    if ((path != NULL) && (data != NULL) && (length != NULL) && (data_size > 0U))
    {
        file_ptr = fopen(path, "rb");

        if (file_ptr != NULL)
        {
            bytes_read = fread(data, 1U, (size_t)data_size, file_ptr);

            if ((bytes_read > 0U) && (ferror(file_ptr) == 0))
            {
                if (bytes_read < (size_t)data_size)
                {
                    *length = (uint32_t)bytes_read;
                    status = ECDSA_OK;
                }
                else
                {
                    uint8_t extra_byte = 0U;
                    size_t extra_read = fread(&extra_byte, 1U, 1U, file_ptr);

                    if ((extra_read == 0U) && (ferror(file_ptr) == 0))
                    {
                        *length = (uint32_t)bytes_read;
                        status = ECDSA_OK;
                    }
                    else
                    {
                        (void)printf("%s is larger than the read buffer\n", path);
                    }
                }
            }

            if (fclose(file_ptr) != 0)
            {
                status = ECDSA_ERROR;
            }
        }
        else
        {
            (void)printf("Failed to open %s\n", path);
            (void)printf("Run ./03_ECDSA_keygen first\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Initialize the wolfCrypt random number generator.
 **************************************************************************************************/
static int32_t ecdsa_init_rng(WC_RNG *rng)
{
    int32_t status = ECDSA_ERROR;
    int wolf_status = 0;

    if (rng != NULL)
    {
        (void)memset(rng, 0, sizeof(*rng));

        /* Initialize the RNG used for the ECDSA nonce and ECC timing resistance. */
        wolf_status = wc_InitRng(rng);

        if (wolf_status == 0)
        {
            status = ECDSA_OK;
        }
        else
        {
            (void)printf("wc_InitRng failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Read a PEM key file and convert it to DER bytes.
 **************************************************************************************************/
static int32_t ecdsa_pem_file_to_der(const char *path,
                                     int pem_type,
                                     uint8_t *der,
                                     uint32_t der_size,
                                     uint32_t *der_length)
{
    int32_t status = ECDSA_ERROR;
    int wolf_status = 0;
    uint32_t pem_length = 0U;
    uint8_t pem[ECDSA_PEM_MAX_BYTES];
    DerBuffer *der_buffer = NULL;

    (void)memset(pem, 0, sizeof(pem));

    if ((path != NULL) &&
        (der != NULL) &&
        (der_length != NULL) &&
        (der_size > 0U))
    {
        status = read_file(path, pem, ECDSA_PEM_MAX_BYTES, &pem_length);

        if (status == ECDSA_OK)
        {
            /* Convert the PEM key text back into DER bytes. */
            wolf_status = wc_PemToDer(pem,
                                      (long)pem_length,
                                      pem_type,
                                      &der_buffer,
                                      NULL,
                                      NULL,
                                      NULL);

            if ((wolf_status == 0) &&
                (der_buffer != NULL) &&
                (der_buffer->buffer != NULL) &&
                (der_buffer->length > 0U) &&
                (der_buffer->length <= der_size))
            {
                (void)memcpy(der, der_buffer->buffer, (size_t)der_buffer->length);
                *der_length = der_buffer->length;
            }
            else
            {
                (void)printf("wc_PemToDer failed for %s: %d\n", path, wolf_status);
                status = ECDSA_ERROR;
            }

            if (der_buffer != NULL)
            {
                /* Release the DER buffer allocated by wc_PemToDer(). */
                wc_FreeDer(&der_buffer);
            }
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Load the ECC public key from a PEM file.
 **************************************************************************************************/
static int32_t ecdsa_load_public_key(ecc_key *key, WC_RNG *rng, const char *path)
{
    int32_t status = ECDSA_ERROR;
    int wolf_status = 0;
    uint32_t der_length = 0U;
    uint32_t der_index = 0U;
    uint8_t der[ECDSA_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((key != NULL) && (rng != NULL) && (path != NULL))
    {
        status = ecdsa_pem_file_to_der(path,
                                       PUBLICKEY_TYPE,
                                       der,
                                       ECDSA_DER_MAX_BYTES,
                                       &der_length);

        if (status == ECDSA_OK)
        {
            /* Load the public key from the DER bytes. */
            wolf_status = wc_EccPublicKeyDecode(der,
                                                &der_index,
                                                key,
                                                der_length);

            if (wolf_status == 0)
            {
                /* Attach the RNG so ECC operations can use timing resistance. */
                wolf_status = wc_ecc_set_rng(key, rng);
            }

            if (wolf_status == 0)
            {
                status = ECDSA_OK;
            }
            else
            {
                (void)printf("ECC public key load failed: %d\n", wolf_status);
                status = ECDSA_ERROR;
            }
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Load the ECC private key from a PEM file.
 **************************************************************************************************/
static int32_t ecdsa_load_private_key(ecc_key *key, WC_RNG *rng, const char *path)
{
    int32_t status = ECDSA_ERROR;
    int wolf_status = 0;
    uint32_t der_length = 0U;
    uint32_t der_index = 0U;
    uint8_t der[ECDSA_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((key != NULL) && (rng != NULL) && (path != NULL))
    {
        status = ecdsa_pem_file_to_der(path,
                                       ECC_PRIVATEKEY_TYPE,
                                       der,
                                       ECDSA_DER_MAX_BYTES,
                                       &der_length);

        if (status == ECDSA_OK)
        {
            /* Load the private key from the DER bytes. */
            wolf_status = wc_EccPrivateKeyDecode(der,
                                                 &der_index,
                                                 key,
                                                 der_length);

            if (wolf_status == 0)
            {
                /* Attach the RNG so ECDSA sign can use a nonce and timing resistance. */
                wolf_status = wc_ecc_set_rng(key, rng);
            }

            if (wolf_status == 0)
            {
                status = ECDSA_OK;
            }
            else
            {
                (void)printf("ECC private key load failed: %d\n", wolf_status);
                status = ECDSA_ERROR;
            }
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Hash a message with SHA-256.
 **************************************************************************************************/
static int32_t ecdsa_sha256(const uint8_t *message,
                            uint32_t message_length,
                            uint8_t *digest)
{
    int32_t status = ECDSA_ERROR;
    int wolf_status = 0;

    if ((message != NULL) && (digest != NULL) && (message_length > 0U))
    {
        /* Hash the readable message. ECDSA signs this 32-byte digest. */
        wolf_status = wc_Sha256Hash(message, message_length, digest);

        if (wolf_status == 0)
        {
            status = ECDSA_OK;
        }
        else
        {
            (void)printf("wc_Sha256Hash failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Sign a message with the P-256 private key.
 **************************************************************************************************/
static int32_t ecdsa_sign_message(ecc_key *private_key,
                                  WC_RNG *rng,
                                  const uint8_t *message,
                                  uint32_t message_length,
                                  uint8_t *signature,
                                  uint32_t signature_size,
                                  uint32_t *signature_length)
{
    int32_t status = ECDSA_ERROR;
    int wolf_status = 0;
    int max_sig_size = 0;
    word32 out_length = 0U;
    uint8_t digest[ECDSA_SHA256_BYTES];

    (void)memset(digest, 0, sizeof(digest));

    if ((private_key != NULL) &&
        (rng != NULL) &&
        (message != NULL) &&
        (signature != NULL) &&
        (signature_length != NULL) &&
        (message_length > 0U) &&
        (signature_size > 0U))
    {
        status = ecdsa_sha256(message, message_length, digest);

        if (status == ECDSA_OK)
        {
            max_sig_size = wc_ecc_sig_size(private_key);

            if ((max_sig_size <= 0) || ((uint32_t)max_sig_size > signature_size))
            {
                (void)printf("wc_ecc_sig_size failed: %d\n", max_sig_size);
                status = ECDSA_ERROR;
            }
        }

        if (status == ECDSA_OK)
        {
            out_length = (word32)signature_size;

            /*
             * Sign the SHA-256 digest with the private key.
             * wolfSSL writes a DER (r, s) signature and updates out_length.
             */
            wolf_status = wc_ecc_sign_hash(digest,
                                           ECDSA_SHA256_BYTES,
                                           signature,
                                           &out_length,
                                           rng,
                                           private_key);

            if ((wolf_status == 0) &&
                (out_length > 0U) &&
                (out_length <= signature_size))
            {
                *signature_length = (uint32_t)out_length;
                status = ECDSA_OK;
            }
            else
            {
                (void)printf("wc_ecc_sign_hash failed: %d\n", wolf_status);
                status = ECDSA_ERROR;
            }
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Verify a signature with the P-256 public key.
 *
 * Verify hashes the received message first, then checks the signature.
 * A bad signature is reported as verified = 0, not as a program crash.
 * The caller decides whether that reject is expected.
 **************************************************************************************************/
static int32_t ecdsa_verify_message(ecc_key *public_key,
                                    const uint8_t *message,
                                    uint32_t message_length,
                                    const uint8_t *signature,
                                    uint32_t signature_length,
                                    int *verified)
{
    int32_t status = ECDSA_ERROR;
    int wolf_status = 0;
    int verify_result = ECDSA_VERIFY_FAIL;
    uint8_t digest[ECDSA_SHA256_BYTES];

    (void)memset(digest, 0, sizeof(digest));

    if ((public_key != NULL) &&
        (message != NULL) &&
        (signature != NULL) &&
        (verified != NULL) &&
        (message_length > 0U) &&
        (signature_length > 0U) &&
        (signature_length <= ECDSA_SIG_MAX_BYTES))
    {
        *verified = ECDSA_VERIFY_FAIL;

        /* Hash first. The signature is checked against this digest. */
        status = ecdsa_sha256(message, message_length, digest);

        if (status == ECDSA_OK)
        {
            wolf_status = wc_ecc_verify_hash(signature,
                                             signature_length,
                                             digest,
                                             ECDSA_SHA256_BYTES,
                                             &verify_result,
                                             public_key);

            if ((wolf_status == 0) && (verify_result == ECDSA_VERIFY_PASS))
            {
                *verified = ECDSA_VERIFY_PASS;
            }

            /*
             * A damaged signature can make wc_ecc_verify_hash() return a
             * negative value. That is still a rejected signature.
             */
            status = ECDSA_OK;
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Load P-256 key files, sign with the private key, verify with the public key.
 **************************************************************************************************/
int main(void)
{
    int32_t status = ECDSA_ERROR;
    WC_RNG rng;
    ecc_key private_key;
    ecc_key public_key;
    int rng_ready = 0;
    int private_ready = 0;
    int public_ready = 0;
    int verified = ECDSA_VERIFY_FAIL;
    int key_size = 0;
    int max_sig_size = 0;
    uint32_t message_length = 0U;
    uint32_t signature_length = 0U;
    uint32_t print_length = 0U;

    static const uint8_t message_text[] = "Week7 ECDSA private sign demo";
    uint8_t message[ECDSA_MESSAGE_MAX_BYTES];
    uint8_t tampered_message[ECDSA_MESSAGE_MAX_BYTES];
    uint8_t digest[ECDSA_SHA256_BYTES];
    uint8_t signature[ECDSA_SIG_MAX_BYTES];
    uint8_t tampered_signature[ECDSA_SIG_MAX_BYTES];

    (void)memset(&rng, 0, sizeof(rng));
    (void)memset(&private_key, 0, sizeof(private_key));
    (void)memset(&public_key, 0, sizeof(public_key));
    (void)memset(message, 0, sizeof(message));
    (void)memset(tampered_message, 0, sizeof(tampered_message));
    (void)memset(digest, 0, sizeof(digest));
    (void)memset(signature, 0, sizeof(signature));
    (void)memset(tampered_signature, 0, sizeof(tampered_signature));

    message_length = (uint32_t)(sizeof(message_text) - 1U);
    (void)memcpy(message, message_text, (size_t)message_length);

    (void)printf("========================================\n");
    (void)printf("Week 7 ECDSA Sign / Verify Example\n");
    (void)printf("========================================\n");
    (void)printf("Algorithm     : ECDSA on P-256\n");
    (void)printf("Not this demo : EdDSA / Ed25519\n");
    (void)printf("Message       : %s\n", message);
    (void)printf("Message stays readable. The signature does not hide it.\n");

    status = ecdsa_init_rng(&rng);

    if (status == ECDSA_OK)
    {
        rng_ready = 1;

        if (wc_ecc_init(&private_key) == 0)
        {
            private_ready = 1;
            status = ecdsa_load_private_key(&private_key, &rng, ECDSA_PRIVATE_KEY_FILE);
        }
        else
        {
            (void)printf("wc_ecc_init failed\n");
            status = ECDSA_ERROR;
        }
    }

    if (status == ECDSA_OK)
    {
        key_size = wc_ecc_size(&private_key);

        if (key_size != ECDSA_KEY_BYTES)
        {
            (void)printf("Unexpected ECC key size: %d\n", key_size);
            status = ECDSA_ERROR;
        }
    }

    if (status == ECDSA_OK)
    {
        max_sig_size = wc_ecc_sig_size(&private_key);

        if ((max_sig_size <= 0) || ((uint32_t)max_sig_size > ECDSA_SIG_MAX_BYTES))
        {
            (void)printf("Unexpected ECDSA signature size: %d\n", max_sig_size);
            status = ECDSA_ERROR;
        }
    }

    if (status == ECDSA_OK)
    {
        status = ecdsa_sha256(message, message_length, digest);
    }

    if (status == ECDSA_OK)
    {
        (void)printf("Loaded private: %s\n", ECDSA_PRIVATE_KEY_FILE);
        (void)printf("Private key   : used to sign, kept secret\n");
        print_hex("SHA-256       : ", digest, ECDSA_SHA256_BYTES);
        (void)printf("Max sig size  : %d bytes\n", max_sig_size);

        status = ecdsa_sign_message(&private_key,
                                    &rng,
                                    message,
                                    message_length,
                                    signature,
                                    ECDSA_SIG_MAX_BYTES,
                                    &signature_length);
    }

    if (private_ready != 0)
    {
        (void)wc_ecc_free(&private_key);
        private_ready = 0;
        (void)memset(&private_key, 0, sizeof(private_key));
    }

    if (status == ECDSA_OK)
    {
        print_length = signature_length;

        if (print_length > ECDSA_PRINT_BYTES)
        {
            print_length = ECDSA_PRINT_BYTES;
        }

        (void)printf("Signature len : %u bytes\n", signature_length);
        print_hex("Signature     : ", signature, print_length);
        (void)printf("                ...\n");

        if (wc_ecc_init(&public_key) == 0)
        {
            public_ready = 1;
            status = ecdsa_load_public_key(&public_key, &rng, ECDSA_PUBLIC_KEY_FILE);
        }
        else
        {
            (void)printf("wc_ecc_init failed\n");
            status = ECDSA_ERROR;
        }
    }

    if (status == ECDSA_OK)
    {
        (void)printf("Loaded public : %s\n", ECDSA_PUBLIC_KEY_FILE);
        (void)printf("Public key    : used to verify\n");
        (void)printf("Verify order  : hash the message first, then check this signature\n");

        status = ecdsa_verify_message(&public_key,
                                      message,
                                      message_length,
                                      signature,
                                      signature_length,
                                      &verified);
    }

    if (status == ECDSA_OK)
    {
        if (verified == ECDSA_VERIFY_PASS)
        {
            (void)printf("Verify result : signature accepted\n");
        }
        else
        {
            (void)printf("Verify result : signature rejected\n");
            status = ECDSA_ERROR;
        }
    }

    if (status == ECDSA_OK)
    {
        (void)memcpy(tampered_message, message, (size_t)message_length);
        tampered_message[0] ^= (uint8_t)0x01U;

        (void)printf("Tampered one message byte.\n");

        status = ecdsa_verify_message(&public_key,
                                      tampered_message,
                                      message_length,
                                      signature,
                                      signature_length,
                                      &verified);
    }

    if (status == ECDSA_OK)
    {
        if (verified != ECDSA_VERIFY_PASS)
        {
            (void)printf("Message check : SUCCESS\n");
            (void)printf("Modified message was rejected.\n");
        }
        else
        {
            (void)printf("Message check : FAILED\n");
            status = ECDSA_ERROR;
        }
    }

    if (status == ECDSA_OK)
    {
        (void)memcpy(tampered_signature, signature, (size_t)signature_length);
        tampered_signature[signature_length - 1U] ^= (uint8_t)0x01U;

        (void)printf("Tampered one signature byte.\n");

        status = ecdsa_verify_message(&public_key,
                                      message,
                                      message_length,
                                      tampered_signature,
                                      signature_length,
                                      &verified);
    }

    if (status == ECDSA_OK)
    {
        if (verified != ECDSA_VERIFY_PASS)
        {
            (void)printf("Tamper check  : SUCCESS\n");
            (void)printf("Modified signature was rejected.\n");
        }
        else
        {
            (void)printf("Tamper check  : FAILED\n");
            status = ECDSA_ERROR;
        }
    }

    if (public_ready != 0)
    {
        (void)wc_ecc_free(&public_key);
    }

    if (rng_ready != 0)
    {
        (void)wc_FreeRng(&rng);
    }

    return (status == ECDSA_OK) ? 0 : 1;
}
