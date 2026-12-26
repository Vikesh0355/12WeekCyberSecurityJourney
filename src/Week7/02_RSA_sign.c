/***************************************************************************************************
 * @file    02_RSA_sign.c
 * @brief   Week 7 study example: RSA-2048 sign and verify using key files.
 *
 * An RSA signature proves two things:
 *   1. The signed message was not changed.
 *   2. The signature was made by the holder of the RSA private key.
 *
 * The message stays readable. Signing does not hide it.
 * Week 5 RSA used the public key to encrypt and the private key to decrypt.
 * Week 7 RSA uses the private key to sign and the public key to verify.
 *
 * This program loads the key files created by 01_RSA_keygen.c:
 *   week7_rsa_public.pem
 *   week7_rsa_private.pem
 *
 * Sign path:
 *   message -> SHA-256 digest -> DigestInfo encoding -> RSA private sign
 *
 * Verify path:
 *   message -> SHA-256 digest -> DigestInfo encoding
 *   signature -> RSA public verify -> compare recovered DigestInfo
 *
 * After a successful verify, the program changes one message byte and one
 * signature byte, and checks that verify rejects both changes.
 *
 * This demo uses RSASSA-PKCS1-v1_5 with SHA-256.
 *
 * Main wolfCrypt APIs used in this file:
 *
 *   wc_InitRng(rng)
 *     Initialize the random number generator.
 *     RSA blinding needs random bytes.
 *     Return 0 on success.
 *
 *   wc_Sha256Hash(data, len, hash)
 *     Hash the message. SHA-256 writes 32 bytes.
 *     Return 0 on success.
 *
 *   wc_HashGetOID(hash_type)
 *     Return the hash algorithm OID used in DigestInfo.
 *     Return a positive OID on success.
 *
 *   wc_EncodeSignature(out, digest, digSz, hashOID)
 *     Wrap the digest in a DigestInfo structure.
 *     Return the encoded length on success.
 *
 *   wc_RsaSSL_Sign(in, inLen, out, outLen, key, rng)
 *     Sign the encoded digest with the RSA private key.
 *     PKCS#1 v1.5 signature padding is applied inside this API.
 *     Return the signature length on success. RSA-2048 returns 256.
 *
 *   wc_RsaSSL_Verify(in, inLen, out, outLen, key)
 *     Verify the signature with the RSA public key.
 *     Return the recovered DigestInfo length on success.
 *     Return a negative value when the signature is not valid.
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

#include <wolfssl/options.h>               /* Generated wolfSSL build options. */
#include <wolfssl/wolfcrypt/asn_public.h>  /* Declares PEM/DER conversion, key decode, and wc_EncodeSignature(). */
#include <wolfssl/wolfcrypt/hash.h>        /* Declares wc_HashGetOID() and WC_HASH_TYPE_SHA256. */
#include <wolfssl/wolfcrypt/random.h>      /* Declares WC_RNG, wc_InitRng(), and wc_FreeRng(). */
#include <wolfssl/wolfcrypt/rsa.h>         /* Declares RsaKey and the RSA sign / verify APIs. */
#include <wolfssl/wolfcrypt/sha256.h>      /* Declares wc_Sha256Hash() and WC_SHA256_DIGEST_SIZE. */
#include <wolfssl/wolfcrypt/types.h>       /* Declares wolfCrypt types such as byte and word32. */

#define RSA_OK                   ((int32_t)0)
#define RSA_ERROR                ((int32_t)1)
#define RSA_VERIFY_FAIL          (0)
#define RSA_VERIFY_PASS          (1)
#define RSA_SIG_BYTES            ((uint32_t)256U)
#define RSA_PRINT_BYTES          ((uint32_t)16U)
#define RSA_SHA256_BYTES         ((uint32_t)WC_SHA256_DIGEST_SIZE)
#define RSA_DIGESTINFO_MAX_BYTES ((uint32_t)64U)
#define RSA_DER_MAX_BYTES        ((uint32_t)2048U)
#define RSA_PEM_MAX_BYTES        ((uint32_t)4096U)
#define RSA_MESSAGE_MAX_BYTES    ((uint32_t)128U)

static const char RSA_PUBLIC_KEY_FILE[] = "week7_rsa_public.pem";
static const char RSA_PRIVATE_KEY_FILE[] = "week7_rsa_private.pem";

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static int32_t read_file(const char *path,
                         uint8_t *data,
                         uint32_t data_size,
                         uint32_t *length);
static int32_t rsa_init_rng(WC_RNG *rng);
static int32_t rsa_pem_file_to_der(const char *path,
                                   int pem_type,
                                   uint8_t *der,
                                   uint32_t der_size,
                                   uint32_t *der_length);
static int32_t rsa_load_public_key(RsaKey *rsa_key, WC_RNG *rng, const char *path);
static int32_t rsa_load_private_key(RsaKey *rsa_key, WC_RNG *rng, const char *path);
static int32_t rsa_sha256_digestinfo(const uint8_t *message,
                                     uint32_t message_length,
                                     uint8_t *digest,
                                     uint8_t *digest_info,
                                     uint32_t digest_info_size,
                                     uint32_t *digest_info_length);
static int32_t rsa_sign_message(RsaKey *private_key,
                                WC_RNG *rng,
                                const uint8_t *message,
                                uint32_t message_length,
                                uint8_t *signature,
                                uint32_t signature_size,
                                uint32_t *signature_length);
static int32_t rsa_verify_message(RsaKey *public_key,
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
    int32_t status = RSA_ERROR;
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
                    status = RSA_OK;
                }
                else
                {
                    uint8_t extra_byte = 0U;
                    size_t extra_read = fread(&extra_byte, 1U, 1U, file_ptr);

                    if ((extra_read == 0U) && (ferror(file_ptr) == 0))
                    {
                        *length = (uint32_t)bytes_read;
                        status = RSA_OK;
                    }
                    else
                    {
                        (void)printf("%s is larger than the read buffer\n", path);
                    }
                }
            }

            if (fclose(file_ptr) != 0)
            {
                status = RSA_ERROR;
            }
        }
        else
        {
            (void)printf("Failed to open %s\n", path);
            (void)printf("Run ./01_RSA_keygen first\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Initialize the wolfCrypt random number generator.
 **************************************************************************************************/
static int32_t rsa_init_rng(WC_RNG *rng)
{
    int32_t status = RSA_ERROR;
    int wolf_status = 0;

    if (rng != NULL)
    {
        (void)memset(rng, 0, sizeof(*rng));

        /* Initialize the RNG used for RSA blinding. */
        wolf_status = wc_InitRng(rng);

        if (wolf_status == 0)
        {
            status = RSA_OK;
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
static int32_t rsa_pem_file_to_der(const char *path,
                                   int pem_type,
                                   uint8_t *der,
                                   uint32_t der_size,
                                   uint32_t *der_length)
{
    int32_t status = RSA_ERROR;
    int wolf_status = 0;
    uint32_t pem_length = 0U;
    uint8_t pem[RSA_PEM_MAX_BYTES];
    DerBuffer *der_buffer = NULL;

    (void)memset(pem, 0, sizeof(pem));

    if ((path != NULL) &&
        (der != NULL) &&
        (der_length != NULL) &&
        (der_size > 0U))
    {
        status = read_file(path, pem, RSA_PEM_MAX_BYTES, &pem_length);

        if (status == RSA_OK)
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
                status = RSA_ERROR;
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
 * @brief Load the RSA public key from a PEM file.
 **************************************************************************************************/
static int32_t rsa_load_public_key(RsaKey *rsa_key, WC_RNG *rng, const char *path)
{
    int32_t status = RSA_ERROR;
    int wolf_status = 0;
    uint32_t der_length = 0U;
    uint32_t der_index = 0U;
    uint8_t der[RSA_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((rsa_key != NULL) && (rng != NULL) && (path != NULL))
    {
        status = rsa_pem_file_to_der(path,
                                     PUBLICKEY_TYPE,
                                     der,
                                     RSA_DER_MAX_BYTES,
                                     &der_length);

        if (status == RSA_OK)
        {
            /* Load the public key from the DER bytes. */
            wolf_status = wc_RsaPublicKeyDecode(der,
                                                &der_index,
                                                rsa_key,
                                                der_length);

            if (wolf_status == 0)
            {
                /* Attach the RNG. This build uses RSA blinding. */
                wolf_status = wc_RsaSetRNG(rsa_key, rng);
            }

            if (wolf_status == 0)
            {
                status = RSA_OK;
            }
            else
            {
                (void)printf("RSA public key load failed: %d\n", wolf_status);
                status = RSA_ERROR;
            }
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Load the RSA private key from a PEM file.
 **************************************************************************************************/
static int32_t rsa_load_private_key(RsaKey *rsa_key, WC_RNG *rng, const char *path)
{
    int32_t status = RSA_ERROR;
    int wolf_status = 0;
    uint32_t der_length = 0U;
    uint32_t der_index = 0U;
    uint8_t der[RSA_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((rsa_key != NULL) && (rng != NULL) && (path != NULL))
    {
        status = rsa_pem_file_to_der(path,
                                     PRIVATEKEY_TYPE,
                                     der,
                                     RSA_DER_MAX_BYTES,
                                     &der_length);

        if (status == RSA_OK)
        {
            /* Load the private key from the DER bytes. */
            wolf_status = wc_RsaPrivateKeyDecode(der,
                                                 &der_index,
                                                 rsa_key,
                                                 der_length);

            if (wolf_status == 0)
            {
                /* Attach the RNG so private sign can use RSA blinding. */
                wolf_status = wc_RsaSetRNG(rsa_key, rng);
            }

            if (wolf_status == 0)
            {
                status = RSA_OK;
            }
            else
            {
                (void)printf("RSA private key load failed: %d\n", wolf_status);
                status = RSA_ERROR;
            }
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Hash a message with SHA-256 and wrap the digest as DigestInfo.
 **************************************************************************************************/
static int32_t rsa_sha256_digestinfo(const uint8_t *message,
                                     uint32_t message_length,
                                     uint8_t *digest,
                                     uint8_t *digest_info,
                                     uint32_t digest_info_size,
                                     uint32_t *digest_info_length)
{
    int32_t status = RSA_ERROR;
    int wolf_status = 0;
    int hash_oid = 0;
    word32 encoded_length = 0U;

    if ((message != NULL) &&
        (digest != NULL) &&
        (digest_info != NULL) &&
        (digest_info_length != NULL) &&
        (message_length > 0U) &&
        (digest_info_size > 0U))
    {
        /* Hash the readable message. The signature is made over this digest. */
        wolf_status = wc_Sha256Hash(message, message_length, digest);

        if (wolf_status == 0)
        {
            hash_oid = wc_HashGetOID(WC_HASH_TYPE_SHA256);

            if (hash_oid > 0)
            {
                /*
                 * PKCS#1 v1.5 RSA signatures sign DigestInfo, not the raw hash.
                 * DigestInfo names SHA-256 and carries the 32-byte digest.
                 */
                encoded_length = wc_EncodeSignature(digest_info,
                                                    digest,
                                                    RSA_SHA256_BYTES,
                                                    hash_oid);

                if ((encoded_length > 0U) && (encoded_length <= digest_info_size))
                {
                    *digest_info_length = (uint32_t)encoded_length;
                    status = RSA_OK;
                }
                else
                {
                    (void)printf("wc_EncodeSignature failed: %u\n", encoded_length);
                }
            }
            else
            {
                (void)printf("wc_HashGetOID failed: %d\n", hash_oid);
            }
        }
        else
        {
            (void)printf("wc_Sha256Hash failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Sign a message with the RSA private key.
 **************************************************************************************************/
static int32_t rsa_sign_message(RsaKey *private_key,
                                WC_RNG *rng,
                                const uint8_t *message,
                                uint32_t message_length,
                                uint8_t *signature,
                                uint32_t signature_size,
                                uint32_t *signature_length)
{
    int32_t status = RSA_ERROR;
    int wolf_status = 0;
    uint32_t digest_info_length = 0U;
    uint8_t digest[RSA_SHA256_BYTES];
    uint8_t digest_info[RSA_DIGESTINFO_MAX_BYTES];

    (void)memset(digest, 0, sizeof(digest));
    (void)memset(digest_info, 0, sizeof(digest_info));

    if ((private_key != NULL) &&
        (rng != NULL) &&
        (message != NULL) &&
        (signature != NULL) &&
        (signature_length != NULL) &&
        (message_length > 0U) &&
        (signature_size >= RSA_SIG_BYTES))
    {
        status = rsa_sha256_digestinfo(message,
                                       message_length,
                                       digest,
                                       digest_info,
                                       RSA_DIGESTINFO_MAX_BYTES,
                                       &digest_info_length);

        if (status == RSA_OK)
        {
            /* Sign DigestInfo with the private key. Success returns the signature length. */
            wolf_status = wc_RsaSSL_Sign(digest_info,
                                         digest_info_length,
                                         signature,
                                         signature_size,
                                         private_key,
                                         rng);

            if (wolf_status == (int)RSA_SIG_BYTES)
            {
                *signature_length = RSA_SIG_BYTES;
                status = RSA_OK;
            }
            else
            {
                (void)printf("wc_RsaSSL_Sign failed: %d\n", wolf_status);
                status = RSA_ERROR;
            }
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Verify a signature with the RSA public key.
 *
 * A bad signature is reported as verified = 0, not as a program crash.
 * The caller decides whether that reject is expected.
 **************************************************************************************************/
static int32_t rsa_verify_message(RsaKey *public_key,
                                  const uint8_t *message,
                                  uint32_t message_length,
                                  const uint8_t *signature,
                                  uint32_t signature_length,
                                  int *verified)
{
    int32_t status = RSA_ERROR;
    int wolf_status = 0;
    uint32_t digest_info_length = 0U;
    uint8_t digest[RSA_SHA256_BYTES];
    uint8_t digest_info[RSA_DIGESTINFO_MAX_BYTES];
    uint8_t recovered[RSA_DIGESTINFO_MAX_BYTES];

    (void)memset(digest, 0, sizeof(digest));
    (void)memset(digest_info, 0, sizeof(digest_info));
    (void)memset(recovered, 0, sizeof(recovered));

    if ((public_key != NULL) &&
        (message != NULL) &&
        (signature != NULL) &&
        (verified != NULL) &&
        (message_length > 0U) &&
        (signature_length == RSA_SIG_BYTES))
    {
        *verified = RSA_VERIFY_FAIL;

        status = rsa_sha256_digestinfo(message,
                                       message_length,
                                       digest,
                                       digest_info,
                                       RSA_DIGESTINFO_MAX_BYTES,
                                       &digest_info_length);

        if (status == RSA_OK)
        {
            /* Recover DigestInfo from the signature with the public key. */
            wolf_status = wc_RsaSSL_Verify(signature,
                                           signature_length,
                                           recovered,
                                           RSA_DIGESTINFO_MAX_BYTES,
                                           public_key);

            if ((wolf_status > 0) &&
                ((uint32_t)wolf_status == digest_info_length) &&
                (memcmp(recovered, digest_info, (size_t)digest_info_length) == 0))
            {
                *verified = RSA_VERIFY_PASS;
            }

            status = RSA_OK;
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Load RSA key files, sign with the private key, verify with the public key.
 **************************************************************************************************/
int main(void)
{
    int32_t status = RSA_ERROR;
    WC_RNG rng;
    RsaKey private_key;
    RsaKey public_key;
    int rng_ready = 0;
    int private_ready = 0;
    int public_ready = 0;
    int verified = RSA_VERIFY_FAIL;
    int modulus_size = 0;
    uint32_t message_length = 0U;
    uint32_t signature_length = 0U;
    uint32_t print_length = 0U;
    uint32_t digest_info_length = 0U;

    static const uint8_t message_text[] = "Week7 RSA private sign demo";
    uint8_t message[RSA_MESSAGE_MAX_BYTES];
    uint8_t tampered_message[RSA_MESSAGE_MAX_BYTES];
    uint8_t digest[RSA_SHA256_BYTES];
    uint8_t digest_info[RSA_DIGESTINFO_MAX_BYTES];
    uint8_t signature[RSA_SIG_BYTES];
    uint8_t tampered_signature[RSA_SIG_BYTES];

    (void)memset(&rng, 0, sizeof(rng));
    (void)memset(&private_key, 0, sizeof(private_key));
    (void)memset(&public_key, 0, sizeof(public_key));
    (void)memset(message, 0, sizeof(message));
    (void)memset(tampered_message, 0, sizeof(tampered_message));
    (void)memset(digest, 0, sizeof(digest));
    (void)memset(digest_info, 0, sizeof(digest_info));
    (void)memset(signature, 0, sizeof(signature));
    (void)memset(tampered_signature, 0, sizeof(tampered_signature));

    message_length = (uint32_t)(sizeof(message_text) - 1U);
    (void)memcpy(message, message_text, (size_t)message_length);

    (void)printf("========================================\n");
    (void)printf("Week 7 RSA Sign / Verify Example\n");
    (void)printf("========================================\n");
    (void)printf("Message       : %s\n", message);
    (void)printf("Message stays readable. The signature does not hide it.\n");

    status = rsa_init_rng(&rng);

    if (status == RSA_OK)
    {
        rng_ready = 1;

        if (wc_InitRsaKey(&private_key, NULL) == 0)
        {
            private_ready = 1;
            status = rsa_load_private_key(&private_key, &rng, RSA_PRIVATE_KEY_FILE);
        }
        else
        {
            (void)printf("wc_InitRsaKey failed\n");
            status = RSA_ERROR;
        }
    }

    if (status == RSA_OK)
    {
        modulus_size = wc_RsaEncryptSize(&private_key);

        if (modulus_size != (int)RSA_SIG_BYTES)
        {
            (void)printf("Unexpected RSA modulus size: %d\n", modulus_size);
            status = RSA_ERROR;
        }
    }

    if (status == RSA_OK)
    {
        status = rsa_sha256_digestinfo(message,
                                       message_length,
                                       digest,
                                       digest_info,
                                       RSA_DIGESTINFO_MAX_BYTES,
                                       &digest_info_length);
    }

    if (status == RSA_OK)
    {
        (void)printf("Loaded private: %s\n", RSA_PRIVATE_KEY_FILE);
        (void)printf("Private key   : used to sign, kept secret\n");
        print_hex("SHA-256       : ", digest, RSA_SHA256_BYTES);
        (void)printf("DigestInfo    : %u bytes\n", digest_info_length);

        status = rsa_sign_message(&private_key,
                                  &rng,
                                  message,
                                  message_length,
                                  signature,
                                  RSA_SIG_BYTES,
                                  &signature_length);
    }

    if (private_ready != 0)
    {
        (void)wc_FreeRsaKey(&private_key);
        private_ready = 0;
        (void)memset(&private_key, 0, sizeof(private_key));
    }

    if (status == RSA_OK)
    {
        print_length = signature_length;

        if (print_length > RSA_PRINT_BYTES)
        {
            print_length = RSA_PRINT_BYTES;
        }

        (void)printf("Signature len : %u bytes\n", signature_length);
        print_hex("Signature     : ", signature, print_length);
        (void)printf("                ...\n");

        if (wc_InitRsaKey(&public_key, NULL) == 0)
        {
            public_ready = 1;
            status = rsa_load_public_key(&public_key, &rng, RSA_PUBLIC_KEY_FILE);
        }
        else
        {
            (void)printf("wc_InitRsaKey failed\n");
            status = RSA_ERROR;
        }
    }

    if (status == RSA_OK)
    {
        (void)printf("Loaded public : %s\n", RSA_PUBLIC_KEY_FILE);
        (void)printf("Public key    : used to verify\n");

        status = rsa_verify_message(&public_key,
                                    message,
                                    message_length,
                                    signature,
                                    signature_length,
                                    &verified);
    }

    if (status == RSA_OK)
    {
        if (verified == RSA_VERIFY_PASS)
        {
            (void)printf("Verify result : signature accepted\n");
        }
        else
        {
            (void)printf("Verify result : signature rejected\n");
            status = RSA_ERROR;
        }
    }

    if (status == RSA_OK)
    {
        (void)memcpy(tampered_message, message, (size_t)message_length);
        tampered_message[0] ^= (uint8_t)0x01U;

        (void)printf("Tampered one message byte.\n");

        status = rsa_verify_message(&public_key,
                                    tampered_message,
                                    message_length,
                                    signature,
                                    signature_length,
                                    &verified);
    }

    if (status == RSA_OK)
    {
        if (verified != RSA_VERIFY_PASS)
        {
            (void)printf("Message check : SUCCESS\n");
            (void)printf("Modified message was rejected.\n");
        }
        else
        {
            (void)printf("Message check : FAILED\n");
            status = RSA_ERROR;
        }
    }

    if (status == RSA_OK)
    {
        (void)memcpy(tampered_signature, signature, (size_t)signature_length);
        tampered_signature[signature_length - 1U] ^= (uint8_t)0x01U;

        (void)printf("Tampered one signature byte.\n");

        status = rsa_verify_message(&public_key,
                                    message,
                                    message_length,
                                    tampered_signature,
                                    signature_length,
                                    &verified);
    }

    if (status == RSA_OK)
    {
        if (verified != RSA_VERIFY_PASS)
        {
            (void)printf("Tamper check  : SUCCESS\n");
            (void)printf("Modified signature was rejected.\n");
        }
        else
        {
            (void)printf("Tamper check  : FAILED\n");
            status = RSA_ERROR;
        }
    }

    if (public_ready != 0)
    {
        (void)wc_FreeRsaKey(&public_key);
    }

    if (rng_ready != 0)
    {
        (void)wc_FreeRng(&rng);
    }

    return (status == RSA_OK) ? 0 : 1;
}
