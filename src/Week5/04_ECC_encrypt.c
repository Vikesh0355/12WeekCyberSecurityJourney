/***************************************************************************************************
 * @file    04_ECC_encrypt.c
 * @brief   Week 5 study example: ECC encrypt and decrypt using key files.
 *
 * ECC encryption in this demo uses ECIES. The sender creates a one-time ECC
 * key, combines it with the receiver public key, and protects the message
 * with AES. The receiver uses the private key to recover the message.
 *
 * This program loads the key files created by 03_ECC_keygen.c:
 *   week5_ecc_public.pem
 *   week5_ecc_private.pem
 *
 * Default wolfSSL ECIES uses AES-128-CBC, so the plaintext is padded to a
 * multiple of 16 bytes before encryption.
 *
 * Main wolfCrypt ECC APIs used in this file:
 *
 *   wc_InitRng(rng)
 *     Initialize the random number generator.
 *     Ephemeral key generation and ECC timing resistance need random bytes.
 *     Return 0 on success.
 *
 *   wc_ecc_init(key)
 *     Initialize the ECC key object.
 *     Return 0 on success.
 *
 *   wc_ecc_make_key(rng, keysize, key)
 *     Generate the one-time sender ECC key used for encryption.
 *     Return 0 on success.
 *
 *   wc_ecc_set_rng(key, rng)
 *     Attach the RNG to the ECC key. This build uses ECC timing resistance.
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
 *   wc_ecc_encrypt(privKey, pubKey, msg, msgSz, out, outSz, ctx)
 *     Encrypt with the sender private key and receiver public key.
 *     Return 0 on success.
 *
 *   wc_ecc_decrypt(privKey, pubKey, msg, msgSz, out, outSz, ctx)
 *     Decrypt with the receiver private key.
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

#include <wolfssl/options.h>               /* Generated wolfSSL build options, including HAVE_ECC_ENCRYPT. */
#include <wolfssl/wolfcrypt/asn_public.h>  /* Declares PEM/DER conversion and ECC key decode APIs. */
#include <wolfssl/wolfcrypt/ecc.h>         /* Declares ecc_key and the wc_ecc_encrypt / decrypt APIs. */
#include <wolfssl/wolfcrypt/random.h>      /* Declares WC_RNG, wc_InitRng(), and wc_FreeRng(). */
#include <wolfssl/wolfcrypt/types.h>       /* Declares wolfCrypt types such as byte and word32. */

#define ECC_OK                   ((int32_t)0)
#define ECC_ERROR                ((int32_t)1)
#define ECC_KEY_BYTES            (32)
#define ECC_AES_BLOCK_BYTES      ((uint32_t)16U)
#define ECC_PLAIN_MAX_BYTES      ((uint32_t)64U)
#define ECC_CIPHER_MAX_BYTES     ((uint32_t)256U)
#define ECC_PRINT_BYTES          ((uint32_t)16U)
#define ECC_DER_MAX_BYTES        ((uint32_t)512U)
#define ECC_PEM_MAX_BYTES        ((uint32_t)1024U)

static const char ECC_PUBLIC_KEY_FILE[] = "week5_ecc_public.pem";
static const char ECC_PRIVATE_KEY_FILE[] = "week5_ecc_private.pem";

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static int32_t read_file(const char *path,
                         uint8_t *data,
                         uint32_t data_size,
                         uint32_t *length);
static int32_t ecc_init_rng(WC_RNG *rng);
static int32_t ecc_pem_file_to_der(const char *path,
                                   int pem_type,
                                   uint8_t *der,
                                   uint32_t der_size,
                                   uint32_t *der_length);
static int32_t ecc_load_public_key(ecc_key *key, WC_RNG *rng, const char *path);
static int32_t ecc_load_private_key(ecc_key *key, WC_RNG *rng, const char *path);
static int32_t ecc_pkcs7_pad(const uint8_t *plaintext,
                             uint32_t plaintext_length,
                             uint8_t *padded,
                             uint32_t padded_size,
                             uint32_t *padded_length);
static int32_t ecc_pkcs7_unpad(const uint8_t *padded,
                              uint32_t padded_length,
                              uint32_t *plaintext_length);
static int32_t ecc_encrypt_message(ecc_key *sender_key,
                                   ecc_key *receiver_public,
                                   const uint8_t *plaintext,
                                   uint32_t plaintext_length,
                                   uint8_t *ciphertext,
                                   uint32_t ciphertext_size,
                                   uint32_t *ciphertext_length);
static int32_t ecc_decrypt_message(ecc_key *receiver_private,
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
    int32_t status = ECC_ERROR;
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
                    status = ECC_OK;
                }
                else
                {
                    uint8_t extra_byte = 0U;
                    size_t extra_read = fread(&extra_byte, 1U, 1U, file_ptr);

                    if ((extra_read == 0U) && (ferror(file_ptr) == 0))
                    {
                        *length = (uint32_t)bytes_read;
                        status = ECC_OK;
                    }
                    else
                    {
                        (void)printf("%s is larger than the read buffer\n", path);
                    }
                }
            }

            if (fclose(file_ptr) != 0)
            {
                status = ECC_ERROR;
            }
        }
        else
        {
            (void)printf("Failed to open %s\n", path);
            (void)printf("Run ./03_ECC_keygen first\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Initialize the wolfCrypt random number generator.
 **************************************************************************************************/
static int32_t ecc_init_rng(WC_RNG *rng)
{
    int32_t status = ECC_ERROR;
    int wolf_status = 0;

    if (rng != NULL)
    {
        (void)memset(rng, 0, sizeof(*rng));

        /* Initialize the RNG used for the ephemeral key and ECC blinding. */
        wolf_status = wc_InitRng(rng);

        if (wolf_status == 0)
        {
            status = ECC_OK;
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
static int32_t ecc_pem_file_to_der(const char *path,
                                   int pem_type,
                                   uint8_t *der,
                                   uint32_t der_size,
                                   uint32_t *der_length)
{
    int32_t status = ECC_ERROR;
    int wolf_status = 0;
    uint32_t pem_length = 0U;
    uint8_t pem[ECC_PEM_MAX_BYTES];
    DerBuffer *der_buffer = NULL;

    (void)memset(pem, 0, sizeof(pem));

    if ((path != NULL) &&
        (der != NULL) &&
        (der_length != NULL) &&
        (der_size > 0U))
    {
        status = read_file(path, pem, ECC_PEM_MAX_BYTES, &pem_length);

        if (status == ECC_OK)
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
                status = ECC_ERROR;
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
static int32_t ecc_load_public_key(ecc_key *key, WC_RNG *rng, const char *path)
{
    int32_t status = ECC_ERROR;
    int wolf_status = 0;
    uint32_t der_length = 0U;
    uint32_t der_index = 0U;
    uint8_t der[ECC_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((key != NULL) && (rng != NULL) && (path != NULL))
    {
        status = ecc_pem_file_to_der(path,
                                     PUBLICKEY_TYPE,
                                     der,
                                     ECC_DER_MAX_BYTES,
                                     &der_length);

        if (status == ECC_OK)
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
                status = ECC_OK;
            }
            else
            {
                (void)printf("ECC public key load failed: %d\n", wolf_status);
                status = ECC_ERROR;
            }
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Load the ECC private key from a PEM file.
 **************************************************************************************************/
static int32_t ecc_load_private_key(ecc_key *key, WC_RNG *rng, const char *path)
{
    int32_t status = ECC_ERROR;
    int wolf_status = 0;
    uint32_t der_length = 0U;
    uint32_t der_index = 0U;
    uint8_t der[ECC_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((key != NULL) && (rng != NULL) && (path != NULL))
    {
        status = ecc_pem_file_to_der(path,
                                     ECC_PRIVATEKEY_TYPE,
                                     der,
                                     ECC_DER_MAX_BYTES,
                                     &der_length);

        if (status == ECC_OK)
        {
            /* Load the private key from the DER bytes. */
            wolf_status = wc_EccPrivateKeyDecode(der,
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
                status = ECC_OK;
            }
            else
            {
                (void)printf("ECC private key load failed: %d\n", wolf_status);
                status = ECC_ERROR;
            }
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Add PKCS#7 padding so AES-CBC receives a whole number of blocks.
 **************************************************************************************************/
static int32_t ecc_pkcs7_pad(const uint8_t *plaintext,
                             uint32_t plaintext_length,
                             uint8_t *padded,
                             uint32_t padded_size,
                             uint32_t *padded_length)
{
    int32_t status = ECC_ERROR;
    uint32_t pad_length = 0U;
    uint32_t index = 0U;

    if ((plaintext != NULL) &&
        (padded != NULL) &&
        (padded_length != NULL) &&
        (plaintext_length > 0U))
    {
        pad_length = ECC_AES_BLOCK_BYTES - (plaintext_length % ECC_AES_BLOCK_BYTES);

        if ((plaintext_length + pad_length) <= padded_size)
        {
            (void)memcpy(padded, plaintext, (size_t)plaintext_length);

            for (index = 0U; index < pad_length; index++)
            {
                padded[plaintext_length + index] = (uint8_t)pad_length;
            }

            *padded_length = plaintext_length + pad_length;
            status = ECC_OK;
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Remove PKCS#7 padding after AES-CBC decryption.
 **************************************************************************************************/
static int32_t ecc_pkcs7_unpad(const uint8_t *padded,
                              uint32_t padded_length,
                              uint32_t *plaintext_length)
{
    int32_t status = ECC_ERROR;
    uint8_t pad_length = 0U;
    uint32_t index = 0U;
    int pad_ok = 1;

    if ((padded != NULL) &&
        (plaintext_length != NULL) &&
        (padded_length >= ECC_AES_BLOCK_BYTES) &&
        ((padded_length % ECC_AES_BLOCK_BYTES) == 0U))
    {
        pad_length = padded[padded_length - 1U];

        if ((pad_length > 0U) && ((uint32_t)pad_length <= ECC_AES_BLOCK_BYTES))
        {
            for (index = 0U; index < (uint32_t)pad_length; index++)
            {
                if (padded[padded_length - 1U - index] != pad_length)
                {
                    pad_ok = 0;
                }
            }

            if (pad_ok != 0)
            {
                *plaintext_length = padded_length - (uint32_t)pad_length;
                status = ECC_OK;
            }
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Encrypt a short message with the receiver ECC public key.
 **************************************************************************************************/
static int32_t ecc_encrypt_message(ecc_key *sender_key,
                                   ecc_key *receiver_public,
                                   const uint8_t *plaintext,
                                   uint32_t plaintext_length,
                                   uint8_t *ciphertext,
                                   uint32_t ciphertext_size,
                                   uint32_t *ciphertext_length)
{
    int32_t status = ECC_ERROR;
    int wolf_status = 0;
    word32 out_length = 0U;

    if ((sender_key != NULL) &&
        (receiver_public != NULL) &&
        (plaintext != NULL) &&
        (ciphertext != NULL) &&
        (ciphertext_length != NULL) &&
        (plaintext_length > 0U) &&
        (ciphertext_size > 0U))
    {
        out_length = ciphertext_size;

        /* Encrypt with the one-time sender key and the receiver public key. */
        wolf_status = wc_ecc_encrypt(sender_key,
                                     receiver_public,
                                     plaintext,
                                     plaintext_length,
                                     ciphertext,
                                     &out_length,
                                     NULL);

        if (wolf_status == 0)
        {
            *ciphertext_length = (uint32_t)out_length;
            status = ECC_OK;
        }
        else
        {
            (void)printf("wc_ecc_encrypt failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Decrypt ECC ciphertext with the receiver private key.
 **************************************************************************************************/
static int32_t ecc_decrypt_message(ecc_key *receiver_private,
                                   const uint8_t *ciphertext,
                                   uint32_t ciphertext_length,
                                   uint8_t *plaintext,
                                   uint32_t plaintext_size,
                                   uint32_t *plaintext_length)
{
    int32_t status = ECC_ERROR;
    int wolf_status = 0;
    word32 out_length = 0U;

    if ((receiver_private != NULL) &&
        (ciphertext != NULL) &&
        (plaintext != NULL) &&
        (plaintext_length != NULL) &&
        (ciphertext_length > 0U) &&
        (plaintext_size > 0U))
    {
        out_length = plaintext_size;

        /* Decrypt with the receiver private key. The sender public point is in the ciphertext. */
        wolf_status = wc_ecc_decrypt(receiver_private,
                                     NULL,
                                     ciphertext,
                                     ciphertext_length,
                                     plaintext,
                                     &out_length,
                                     NULL);

        if (wolf_status == 0)
        {
            *plaintext_length = (uint32_t)out_length;
            status = ECC_OK;
        }
        else
        {
            (void)printf("wc_ecc_decrypt failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Load ECC key files, encrypt with the public key, decrypt with the private key.
 **************************************************************************************************/
int main(void)
{
    int32_t status = ECC_ERROR;
    WC_RNG rng;
    ecc_key receiver_public;
    ecc_key receiver_private;
    ecc_key sender_key;
    int rng_ready = 0;
    int public_ready = 0;
    int private_ready = 0;
    int sender_ready = 0;
    uint32_t plaintext_length = 0U;
    uint32_t padded_length = 0U;
    uint32_t ciphertext_length = 0U;
    uint32_t recovered_padded_length = 0U;
    uint32_t recovered_length = 0U;
    uint32_t print_length = 0U;

    static const uint8_t plaintext[] = "Week5 ECC public encrypt demo";
    uint8_t padded[ECC_PLAIN_MAX_BYTES];
    uint8_t ciphertext[ECC_CIPHER_MAX_BYTES];
    uint8_t recovered[ECC_PLAIN_MAX_BYTES];

    (void)memset(&rng, 0, sizeof(rng));
    (void)memset(&receiver_public, 0, sizeof(receiver_public));
    (void)memset(&receiver_private, 0, sizeof(receiver_private));
    (void)memset(&sender_key, 0, sizeof(sender_key));
    (void)memset(padded, 0, sizeof(padded));
    (void)memset(ciphertext, 0, sizeof(ciphertext));
    (void)memset(recovered, 0, sizeof(recovered));

    plaintext_length = (uint32_t)(sizeof(plaintext) - 1U);

    (void)printf("========================================\n");
    (void)printf("ECC P-256 Encrypt / Decrypt Example\n");
    (void)printf("========================================\n");
    (void)printf("Plaintext     : %s\n", plaintext);

    /* Calls wc_InitRng() so the ephemeral key and ECC blinding have random bytes. */
    status = ecc_init_rng(&rng);

    if (status == ECC_OK)
    {
        rng_ready = 1;

        /* Initialize the receiver public-key object. */
        if (wc_ecc_init(&receiver_public) == 0)
        {
            public_ready = 1;
        }
        else
        {
            (void)printf("wc_ecc_init failed\n");
            status = ECC_ERROR;
        }
    }

    if (status == ECC_OK)
    {
        /* Load the public key saved by 03_ECC_keygen. */
        status = ecc_load_public_key(&receiver_public, &rng, ECC_PUBLIC_KEY_FILE);
    }

    if (status == ECC_OK)
    {
        /* Initialize the one-time sender key object. */
        if (wc_ecc_init(&sender_key) == 0)
        {
            sender_ready = 1;
        }
        else
        {
            (void)printf("wc_ecc_init failed\n");
            status = ECC_ERROR;
        }
    }

    if (status == ECC_OK)
    {
        /* Generate the one-time sender key used by ECIES encryption. */
        if (wc_ecc_make_key(&rng, ECC_KEY_BYTES, &sender_key) == 0)
        {
            /* Attach the RNG so the sender key can use timing resistance. */
            if (wc_ecc_set_rng(&sender_key, &rng) != 0)
            {
                (void)printf("wc_ecc_set_rng failed\n");
                status = ECC_ERROR;
            }
        }
        else
        {
            (void)printf("wc_ecc_make_key failed\n");
            status = ECC_ERROR;
        }
    }

    if (status == ECC_OK)
    {
        status = ecc_pkcs7_pad(plaintext,
                               plaintext_length,
                               padded,
                               ECC_PLAIN_MAX_BYTES,
                               &padded_length);
    }

    if (status == ECC_OK)
    {
        (void)printf("Loaded public : %s\n", ECC_PUBLIC_KEY_FILE);
        (void)printf("Public key    : used to encrypt\n");

        /* Calls wc_ecc_encrypt() with the receiver public key. */
        status = ecc_encrypt_message(&sender_key,
                                     &receiver_public,
                                     padded,
                                     padded_length,
                                     ciphertext,
                                     ECC_CIPHER_MAX_BYTES,
                                     &ciphertext_length);
    }

    if (status == ECC_OK)
    {
        print_length = ciphertext_length;

        if (print_length > ECC_PRINT_BYTES)
        {
            print_length = ECC_PRINT_BYTES;
        }

        (void)printf("Cipher length : %u bytes\n", ciphertext_length);
        print_hex("Ciphertext    : ", ciphertext, print_length);
        (void)printf("                ...\n");

        /* Initialize the receiver private-key object. */
        if (wc_ecc_init(&receiver_private) == 0)
        {
            private_ready = 1;
            status = ecc_load_private_key(&receiver_private, &rng, ECC_PRIVATE_KEY_FILE);
        }
        else
        {
            (void)printf("wc_ecc_init failed\n");
            status = ECC_ERROR;
        }
    }

    if (status == ECC_OK)
    {
        (void)printf("Loaded private: %s\n", ECC_PRIVATE_KEY_FILE);
        (void)printf("Private key   : used to decrypt, kept secret\n");

        /* Calls wc_ecc_decrypt() with the receiver private key. */
        status = ecc_decrypt_message(&receiver_private,
                                     ciphertext,
                                     ciphertext_length,
                                     recovered,
                                     ECC_PLAIN_MAX_BYTES,
                                     &recovered_padded_length);
    }

    if (status == ECC_OK)
    {
        status = ecc_pkcs7_unpad(recovered, recovered_padded_length, &recovered_length);
    }

    if (status == ECC_OK)
    {
        if (recovered_length < ECC_PLAIN_MAX_BYTES)
        {
            recovered[recovered_length] = (uint8_t)'\0';
        }

        (void)printf("Recovered     : %s\n", recovered);

        if ((recovered_length == plaintext_length) &&
            (memcmp(plaintext, recovered, (size_t)plaintext_length) == 0))
        {
            (void)printf("ECC result    : original message recovered\n");
        }
        else
        {
            (void)printf("ECC result    : recovered bytes do not match\n");
            status = ECC_ERROR;
        }
    }

    if (private_ready != 0)
    {
        /* Release the receiver private-key object. */
        (void)wc_ecc_free(&receiver_private);
    }

    if (sender_ready != 0)
    {
        /* Release the one-time sender key object. */
        (void)wc_ecc_free(&sender_key);
    }

    if (public_ready != 0)
    {
        /* Release the receiver public-key object. */
        (void)wc_ecc_free(&receiver_public);
    }

    if (rng_ready != 0)
    {
        /* Release the RNG. */
        (void)wc_FreeRng(&rng);
    }

    return (status == ECC_OK) ? 0 : 1;
}
