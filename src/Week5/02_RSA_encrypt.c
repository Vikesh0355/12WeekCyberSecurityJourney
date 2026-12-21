/***************************************************************************************************
 * @file    02_RSA_encrypt.c
 * @brief   Week 5 study example: RSA public encrypt and private decrypt using key files.
 *
 * RSA is asymmetric cryptography. A key pair has a public key and a private key.
 * Anyone who has the public key can encrypt. Only the private-key holder can
 * decrypt. The public key can be shared. The private key must stay secret.
 *
 * This program loads the key files created by 01_RSA_keygen.c:
 *   week5_rsa_public.pem
 *   week5_rsa_private.pem
 *
 * It encrypts a short message with the public key and decrypts it with the
 * private key. RSA encrypts a short message, not a large file. Real systems
 * usually encrypt a random AES key with RSA, then encrypt the file with AES.
 *
 * Main wolfCrypt RSA APIs used in this file:
 *
 *   wc_InitRng(rng)
 *     Initialize the random number generator.
 *     PKCS#1 padding and RSA blinding need random bytes.
 *     Return 0 on success.
 *
 *   wc_InitRsaKey(key, heap)
 *     Initialize the RSA key object.
 *     Return 0 on success.
 *
 *   wc_RsaSetRNG(key, rng)
 *     Attach the RNG to the RSA key. This build uses RSA blinding, so
 *     private decrypt needs the RNG.
 *     Return 0 on success.
 *
 *   wc_PemToDer(pem, pemSz, type, pDer, heap, info, keyFormat)
 *     Convert PEM text back into DER bytes.
 *     Return 0 on success.
 *
 *   wc_FreeDer(pDer)
 *     Release the DER buffer allocated by wc_PemToDer().
 *
 *   wc_RsaPublicKeyDecode(input, inOutIdx, key, inSz)
 *     Load a public key from DER bytes into the RSA key object.
 *     Return 0 on success.
 *
 *   wc_RsaPrivateKeyDecode(input, inOutIdx, key, inSz)
 *     Load a private key from DER bytes into the RSA key object.
 *     Return 0 on success.
 *
 *   wc_RsaEncryptSize(key)
 *     Return the RSA modulus size in bytes. RSA-2048 returns 256.
 *
 *   wc_RsaPublicEncrypt(in, inLen, out, outLen, key, rng)
 *     Encrypt with the public key.
 *     Return the ciphertext length in bytes on success.
 *     Return a negative value on failure.
 *
 *   wc_RsaPrivateDecrypt(in, inLen, out, outLen, key)
 *     Decrypt with the private key.
 *     Return the plaintext length in bytes on success.
 *     Return a negative value on failure.
 *
 *   wc_FreeRsaKey(key)
 *     Release the RSA key object.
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

#include <wolfssl/options.h>               /* Generated wolfSSL build options, including WOLFSSL_KEY_GEN. */
#include <wolfssl/wolfcrypt/asn_public.h>  /* Declares PEM/DER conversion and RSA key decode APIs. */
#include <wolfssl/wolfcrypt/random.h>      /* Declares WC_RNG, wc_InitRng(), and wc_FreeRng(). */
#include <wolfssl/wolfcrypt/rsa.h>         /* Declares RsaKey and the wc_Rsa* APIs. */
#include <wolfssl/wolfcrypt/types.h>       /* Declares wolfCrypt types such as byte and word32. */

#define RSA_OK                   ((int32_t)0)
#define RSA_ERROR                ((int32_t)1)
#define RSA_CIPHER_MAX_BYTES     ((uint32_t)256U)
#define RSA_PRINT_BYTES          ((uint32_t)16U)
#define RSA_DER_MAX_BYTES        ((uint32_t)2048U)
#define RSA_PEM_MAX_BYTES        ((uint32_t)4096U)

static const char RSA_PUBLIC_KEY_FILE[] = "week5_rsa_public.pem";
static const char RSA_PRIVATE_KEY_FILE[] = "week5_rsa_private.pem";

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
static int32_t rsa_load_public_key(RsaKey *rsa_key, const char *path);
static int32_t rsa_load_private_key(RsaKey *rsa_key, WC_RNG *rng, const char *path);
static int32_t rsa_public_encrypt(RsaKey *rsa_key,
                                  WC_RNG *rng,
                                  const uint8_t *plaintext,
                                  uint32_t plaintext_length,
                                  uint8_t *ciphertext,
                                  uint32_t ciphertext_size,
                                  uint32_t *ciphertext_length);
static int32_t rsa_private_decrypt(RsaKey *rsa_key,
                                   const uint8_t *ciphertext,
                                   uint32_t ciphertext_length,
                                   uint8_t *plaintext,
                                   uint32_t plaintext_size,
                                   uint32_t *plaintext_length);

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

        /* Initialize the RNG used for RSA padding and blinding. */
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
static int32_t rsa_load_public_key(RsaKey *rsa_key, const char *path)
{
    int32_t status = RSA_ERROR;
    int wolf_status = 0;
    uint32_t der_length = 0U;
    uint32_t der_index = 0U;
    uint8_t der[RSA_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((rsa_key != NULL) && (path != NULL))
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
                status = RSA_OK;
            }
            else
            {
                (void)printf("wc_RsaPublicKeyDecode failed: %d\n", wolf_status);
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
                /* Attach the RNG so private decrypt can use RSA blinding. */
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
 * @brief Encrypt a short message with the RSA public key.
 **************************************************************************************************/
static int32_t rsa_public_encrypt(RsaKey *rsa_key,
                                  WC_RNG *rng,
                                  const uint8_t *plaintext,
                                  uint32_t plaintext_length,
                                  uint8_t *ciphertext,
                                  uint32_t ciphertext_size,
                                  uint32_t *ciphertext_length)
{
    int32_t status = RSA_ERROR;
    int wolf_status = 0;

    if ((rsa_key != NULL) &&
        (rng != NULL) &&
        (plaintext != NULL) &&
        (ciphertext != NULL) &&
        (ciphertext_length != NULL) &&
        (plaintext_length > 0U) &&
        (ciphertext_size > 0U))
    {
        /* Encrypt with the public key. Success returns the ciphertext length. */
        wolf_status = wc_RsaPublicEncrypt(plaintext,
                                          plaintext_length,
                                          ciphertext,
                                          ciphertext_size,
                                          rsa_key,
                                          rng);

        if (wolf_status > 0)
        {
            *ciphertext_length = (uint32_t)wolf_status;
            status = RSA_OK;
        }
        else
        {
            (void)printf("RSA public encrypt failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Decrypt RSA ciphertext with the private key.
 **************************************************************************************************/
static int32_t rsa_private_decrypt(RsaKey *rsa_key,
                                   const uint8_t *ciphertext,
                                   uint32_t ciphertext_length,
                                   uint8_t *plaintext,
                                   uint32_t plaintext_size,
                                   uint32_t *plaintext_length)
{
    int32_t status = RSA_ERROR;
    int wolf_status = 0;

    if ((rsa_key != NULL) &&
        (ciphertext != NULL) &&
        (plaintext != NULL) &&
        (plaintext_length != NULL) &&
        (ciphertext_length > 0U) &&
        (plaintext_size > 0U))
    {
        /* Decrypt with the private key. Success returns the plaintext length. */
        wolf_status = wc_RsaPrivateDecrypt(ciphertext,
                                           ciphertext_length,
                                           plaintext,
                                           plaintext_size,
                                           rsa_key);

        if (wolf_status > 0)
        {
            *plaintext_length = (uint32_t)wolf_status;
            status = RSA_OK;
        }
        else
        {
            (void)printf("RSA private decrypt failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Load RSA key files, encrypt with the public key, decrypt with the private key.
 **************************************************************************************************/
int main(void)
{
    int32_t status = RSA_ERROR;
    WC_RNG rng;
    RsaKey rsa_key;
    int rng_ready = 0;
    int rsa_ready = 0;
    int encrypt_size = 0;
    uint32_t plaintext_length = 0U;
    uint32_t ciphertext_length = 0U;
    uint32_t recovered_length = 0U;
    uint32_t print_length = 0U;

    static const uint8_t plaintext[] = "Week5 RSA public encrypt demo";
    uint8_t ciphertext[RSA_CIPHER_MAX_BYTES];
    uint8_t recovered[RSA_CIPHER_MAX_BYTES];

    (void)memset(&rng, 0, sizeof(rng));
    (void)memset(&rsa_key, 0, sizeof(rsa_key));
    (void)memset(ciphertext, 0, sizeof(ciphertext));
    (void)memset(recovered, 0, sizeof(recovered));

    plaintext_length = (uint32_t)(sizeof(plaintext) - 1U);

    (void)printf("========================================\n");
    (void)printf("RSA-2048 Encrypt / Decrypt Example\n");
    (void)printf("========================================\n");
    (void)printf("Plaintext     : %s\n", plaintext);

    /* Calls wc_InitRng() so padding and blinding have random bytes. */
    status = rsa_init_rng(&rng);

    if (status == RSA_OK)
    {
        rng_ready = 1;

        /* Initialize the RSA key object for the public key file. */
        if (wc_InitRsaKey(&rsa_key, NULL) == 0)
        {
            rsa_ready = 1;
        }
        else
        {
            (void)printf("wc_InitRsaKey failed\n");
            status = RSA_ERROR;
        }
    }

    if (status == RSA_OK)
    {
        /* Load the public key saved by 01_RSA_keygen. */
        status = rsa_load_public_key(&rsa_key, RSA_PUBLIC_KEY_FILE);
    }

    if (status == RSA_OK)
    {
        /* Read the RSA modulus size in bytes. RSA-2048 should report 256. */
        encrypt_size = wc_RsaEncryptSize(&rsa_key);

        if (encrypt_size > 0)
        {
            (void)printf("Loaded public : %s\n", RSA_PUBLIC_KEY_FILE);
            (void)printf("Modulus size  : %d bytes\n", encrypt_size);
            (void)printf("Public key    : used to encrypt\n");
        }
        else
        {
            (void)printf("wc_RsaEncryptSize failed: %d\n", encrypt_size);
            status = RSA_ERROR;
        }
    }

    if (status == RSA_OK)
    {
        /* Calls wc_RsaPublicEncrypt() with the public key loaded from file. */
        status = rsa_public_encrypt(&rsa_key,
                                    &rng,
                                    plaintext,
                                    plaintext_length,
                                    ciphertext,
                                    RSA_CIPHER_MAX_BYTES,
                                    &ciphertext_length);
    }

    if (rsa_ready != 0)
    {
        /* Release the public-key object before loading the private key. */
        (void)wc_FreeRsaKey(&rsa_key);
        rsa_ready = 0;
        (void)memset(&rsa_key, 0, sizeof(rsa_key));
    }

    if (status == RSA_OK)
    {
        print_length = ciphertext_length;

        if (print_length > RSA_PRINT_BYTES)
        {
            print_length = RSA_PRINT_BYTES;
        }

        (void)printf("Cipher length : %u bytes\n", ciphertext_length);
        print_hex("Ciphertext    : ", ciphertext, print_length);
        (void)printf("                ...\n");

        /* Initialize a new RSA key object for the private key file. */
        if (wc_InitRsaKey(&rsa_key, NULL) == 0)
        {
            rsa_ready = 1;
            status = rsa_load_private_key(&rsa_key, &rng, RSA_PRIVATE_KEY_FILE);
        }
        else
        {
            (void)printf("wc_InitRsaKey failed\n");
            status = RSA_ERROR;
        }
    }

    if (status == RSA_OK)
    {
        (void)printf("Loaded private: %s\n", RSA_PRIVATE_KEY_FILE);
        (void)printf("Private key   : used to decrypt, kept secret\n");

        /* Calls wc_RsaPrivateDecrypt() with the private key loaded from file. */
        status = rsa_private_decrypt(&rsa_key,
                                     ciphertext,
                                     ciphertext_length,
                                     recovered,
                                     RSA_CIPHER_MAX_BYTES,
                                     &recovered_length);
    }

    if (status == RSA_OK)
    {
        if (recovered_length < RSA_CIPHER_MAX_BYTES)
        {
            recovered[recovered_length] = (uint8_t)'\0';
        }

        (void)printf("Recovered     : %s\n", recovered);

        if ((recovered_length == plaintext_length) &&
            (memcmp(plaintext, recovered, (size_t)plaintext_length) == 0))
        {
            (void)printf("RSA result    : original message recovered\n");
        }
        else
        {
            (void)printf("RSA result    : recovered bytes do not match\n");
            status = RSA_ERROR;
        }
    }

    if (rsa_ready != 0)
    {
        /* Release the RSA key object. */
        (void)wc_FreeRsaKey(&rsa_key);
    }

    if (rng_ready != 0)
    {
        /* Release the RNG. */
        (void)wc_FreeRng(&rng);
    }

    return (status == RSA_OK) ? 0 : 1;
}
