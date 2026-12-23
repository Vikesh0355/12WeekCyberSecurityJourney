/***************************************************************************************************
 * @file    06_Ed25519_sign.c
 * @brief   Week 5 study example: Ed25519 sign and verify using key files.
 *
 * Ed25519 is a signature algorithm. The private key signs a message. The
 * public key checks that signature. Anyone with the public key can verify.
 * Only the private-key holder can create a valid signature.
 *
 * This program loads the key files created by 05_Ed25519_keygen.c:
 *   week5_ed25519_public.pem
 *   week5_ed25519_private.pem
 *
 * After a successful verify, the program changes one signature byte and
 * checks that verify rejects the tampered signature.
 *
 * Main wolfCrypt Ed25519 APIs used in this file:
 *
 *   wc_ed25519_init(key)
 *     Initialize the Ed25519 key object.
 *     Return 0 on success.
 *
 *   wc_PemToDer(pem, pemSz, type, pDer, heap, info, keyFormat)
 *     Convert PEM text back into DER bytes.
 *     Return 0 on success.
 *
 *   wc_FreeDer(pDer)
 *     Release the DER buffer allocated by wc_PemToDer().
 *
 *   wc_Ed25519PublicKeyDecode(input, inOutIdx, key, inSz)
 *     Load a public key from DER bytes into the Ed25519 key object.
 *     Return 0 on success.
 *
 *   wc_Ed25519PrivateKeyDecode(input, inOutIdx, key, inSz)
 *     Load a private key from DER bytes into the Ed25519 key object.
 *     Return 0 on success.
 *
 *   wc_ed25519_sign_msg(in, inLen, out, outLen, key)
 *     Sign a message with the private key.
 *     The signature is 64 bytes.
 *     Return 0 on success.
 *
 *   wc_ed25519_verify_msg(sig, sigLen, msg, msgLen, res, key)
 *     Verify a signature with the public key.
 *     Return 0 and set res to 1 when the signature is valid.
 *     Return SIG_VERIFY_E when the signature is not valid.
 *
 *   wc_ed25519_sig_size(key)
 *     Return the Ed25519 signature size in bytes. This returns 64.
 *
 *   wc_ed25519_free(key)
 *     Release the Ed25519 key object.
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

#include <wolfssl/options.h>               /* Generated wolfSSL build options, including HAVE_ED25519. */
#include <wolfssl/wolfcrypt/asn_public.h>  /* Declares PEM/DER conversion and Ed25519 key decode APIs. */
#include <wolfssl/wolfcrypt/ed25519.h>     /* Declares ed25519_key and the Ed25519 sign / verify APIs. */
#include <wolfssl/wolfcrypt/error-crypt.h> /* Declares SIG_VERIFY_E for a rejected signature. */
#include <wolfssl/wolfcrypt/types.h>       /* Declares wolfCrypt types such as byte and word32. */

#define ED25519_OK               ((int32_t)0)
#define ED25519_ERROR            ((int32_t)1)
#define ED25519_SIG_BYTES        ((uint32_t)64U)
#define ED25519_PRINT_BYTES      ((uint32_t)16U)
#define ED25519_DER_MAX_BYTES    ((uint32_t)256U)
#define ED25519_PEM_MAX_BYTES    ((uint32_t)512U)
#define ED25519_VERIFY_PASS      (1)

static const char ED25519_PUBLIC_KEY_FILE[] = "week5_ed25519_public.pem";
static const char ED25519_PRIVATE_KEY_FILE[] = "week5_ed25519_private.pem";

static void print_hex(const char *label, const uint8_t *data, uint32_t length);
static int32_t read_file(const char *path,
                         uint8_t *data,
                         uint32_t data_size,
                         uint32_t *length);
static int32_t ed25519_pem_file_to_der(const char *path,
                                       int pem_type,
                                       uint8_t *der,
                                       uint32_t der_size,
                                       uint32_t *der_length);
static int32_t ed25519_load_public_key(ed25519_key *key, const char *path);
static int32_t ed25519_load_private_key(ed25519_key *key, const char *path);
static int32_t ed25519_sign_message(ed25519_key *private_key,
                                    const uint8_t *message,
                                    uint32_t message_length,
                                    uint8_t *signature,
                                    uint32_t signature_size,
                                    uint32_t *signature_length);
static int32_t ed25519_verify_message(ed25519_key *public_key,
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
    int32_t status = ED25519_ERROR;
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
                    status = ED25519_OK;
                }
                else
                {
                    uint8_t extra_byte = 0U;
                    size_t extra_read = fread(&extra_byte, 1U, 1U, file_ptr);

                    if ((extra_read == 0U) && (ferror(file_ptr) == 0))
                    {
                        *length = (uint32_t)bytes_read;
                        status = ED25519_OK;
                    }
                    else
                    {
                        (void)printf("%s is larger than the read buffer\n", path);
                    }
                }
            }

            if (fclose(file_ptr) != 0)
            {
                status = ED25519_ERROR;
            }
        }
        else
        {
            (void)printf("Failed to open %s\n", path);
            (void)printf("Run ./05_Ed25519_keygen first\n");
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Read a PEM key file and convert it to DER bytes.
 **************************************************************************************************/
static int32_t ed25519_pem_file_to_der(const char *path,
                                       int pem_type,
                                       uint8_t *der,
                                       uint32_t der_size,
                                       uint32_t *der_length)
{
    int32_t status = ED25519_ERROR;
    int wolf_status = 0;
    uint32_t pem_length = 0U;
    uint8_t pem[ED25519_PEM_MAX_BYTES];
    DerBuffer *der_buffer = NULL;

    (void)memset(pem, 0, sizeof(pem));

    if ((path != NULL) &&
        (der != NULL) &&
        (der_length != NULL) &&
        (der_size > 0U))
    {
        status = read_file(path, pem, ED25519_PEM_MAX_BYTES, &pem_length);

        if (status == ED25519_OK)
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
                status = ED25519_ERROR;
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
 * @brief Load the Ed25519 public key from a PEM file.
 **************************************************************************************************/
static int32_t ed25519_load_public_key(ed25519_key *key, const char *path)
{
    int32_t status = ED25519_ERROR;
    int wolf_status = 0;
    uint32_t der_length = 0U;
    uint32_t der_index = 0U;
    uint8_t der[ED25519_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((key != NULL) && (path != NULL))
    {
        status = ed25519_pem_file_to_der(path,
                                         PUBLICKEY_TYPE,
                                         der,
                                         ED25519_DER_MAX_BYTES,
                                         &der_length);

        if (status == ED25519_OK)
        {
            /* Load the public key from the DER bytes. */
            wolf_status = wc_Ed25519PublicKeyDecode(der,
                                                    &der_index,
                                                    key,
                                                    der_length);

            if (wolf_status == 0)
            {
                status = ED25519_OK;
            }
            else
            {
                (void)printf("Ed25519 public key load failed: %d\n", wolf_status);
                status = ED25519_ERROR;
            }
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Load the Ed25519 private key from a PEM file.
 **************************************************************************************************/
static int32_t ed25519_load_private_key(ed25519_key *key, const char *path)
{
    int32_t status = ED25519_ERROR;
    int wolf_status = 0;
    uint32_t der_length = 0U;
    uint32_t der_index = 0U;
    uint8_t der[ED25519_DER_MAX_BYTES];

    (void)memset(der, 0, sizeof(der));

    if ((key != NULL) && (path != NULL))
    {
        status = ed25519_pem_file_to_der(path,
                                         EDDSA_PRIVATEKEY_TYPE,
                                         der,
                                         ED25519_DER_MAX_BYTES,
                                         &der_length);

        if (status == ED25519_OK)
        {
            /* Load the private key from the DER bytes. */
            wolf_status = wc_Ed25519PrivateKeyDecode(der,
                                                     &der_index,
                                                     key,
                                                     der_length);

            if (wolf_status == 0)
            {
                status = ED25519_OK;
            }
            else
            {
                (void)printf("Ed25519 private key load failed: %d\n", wolf_status);
                status = ED25519_ERROR;
            }
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Sign a message with the Ed25519 private key.
 **************************************************************************************************/
static int32_t ed25519_sign_message(ed25519_key *private_key,
                                    const uint8_t *message,
                                    uint32_t message_length,
                                    uint8_t *signature,
                                    uint32_t signature_size,
                                    uint32_t *signature_length)
{
    int32_t status = ED25519_ERROR;
    int wolf_status = 0;
    word32 out_length = 0U;

    if ((private_key != NULL) &&
        (message != NULL) &&
        (signature != NULL) &&
        (signature_length != NULL) &&
        (message_length > 0U) &&
        (signature_size >= ED25519_SIG_BYTES))
    {
        out_length = signature_size;

        /* Sign the message with the private key. Success returns 0. */
        wolf_status = wc_ed25519_sign_msg(message,
                                          message_length,
                                          signature,
                                          &out_length,
                                          private_key);

        if ((wolf_status == 0) && (out_length == ED25519_SIG_BYTES))
        {
            *signature_length = (uint32_t)out_length;
            status = ED25519_OK;
        }
        else
        {
            (void)printf("wc_ed25519_sign_msg failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Verify a signature with the Ed25519 public key.
 **************************************************************************************************/
static int32_t ed25519_verify_message(ed25519_key *public_key,
                                      const uint8_t *message,
                                      uint32_t message_length,
                                      const uint8_t *signature,
                                      uint32_t signature_length,
                                      int *verified)
{
    int32_t status = ED25519_ERROR;
    int wolf_status = 0;

    if ((public_key != NULL) &&
        (message != NULL) &&
        (signature != NULL) &&
        (verified != NULL) &&
        (message_length > 0U) &&
        (signature_length == ED25519_SIG_BYTES))
    {
        *verified = 0;

        /* Verify the signature with the public key. Success returns 0. */
        wolf_status = wc_ed25519_verify_msg(signature,
                                            signature_length,
                                            message,
                                            message_length,
                                            verified,
                                            public_key);

        if (wolf_status == 0)
        {
            status = ED25519_OK;
        }
        else if (wolf_status == SIG_VERIFY_E)
        {
            /* wolfSSL reports a bad signature as SIG_VERIFY_E. */
            *verified = 0;
            status = ED25519_OK;
        }
        else
        {
            (void)printf("wc_ed25519_verify_msg failed: %d\n", wolf_status);
        }
    }

    return status;
}

/***************************************************************************************************
 * @brief Load Ed25519 key files, sign with the private key, verify with the public key.
 **************************************************************************************************/
int main(void)
{
    int32_t status = ED25519_ERROR;
    ed25519_key private_key;
    ed25519_key public_key;
    int private_ready = 0;
    int public_ready = 0;
    int verified = 0;
    int sig_size = 0;
    uint32_t message_length = 0U;
    uint32_t signature_length = 0U;
    uint32_t print_length = 0U;

    static const uint8_t message[] = "Week5 Ed25519 private sign demo";
    uint8_t signature[ED25519_SIG_BYTES];
    uint8_t tampered[ED25519_SIG_BYTES];

    (void)memset(&private_key, 0, sizeof(private_key));
    (void)memset(&public_key, 0, sizeof(public_key));
    (void)memset(signature, 0, sizeof(signature));
    (void)memset(tampered, 0, sizeof(tampered));

    message_length = (uint32_t)(sizeof(message) - 1U);

    (void)printf("========================================\n");
    (void)printf("Ed25519 Sign / Verify Example\n");
    (void)printf("========================================\n");
    (void)printf("Message       : %s\n", message);

    /* Initialize the private-key object. */
    if (wc_ed25519_init(&private_key) == 0)
    {
        private_ready = 1;
        status = ed25519_load_private_key(&private_key, ED25519_PRIVATE_KEY_FILE);
    }
    else
    {
        (void)printf("wc_ed25519_init failed\n");
        status = ED25519_ERROR;
    }

    if (status == ED25519_OK)
    {
        /* Read the signature size in bytes. Ed25519 should report 64. */
        sig_size = wc_ed25519_sig_size(&private_key);

        if (sig_size != (int)ED25519_SIG_BYTES)
        {
            (void)printf("wc_ed25519_sig_size failed: %d\n", sig_size);
            status = ED25519_ERROR;
        }
    }

    if (status == ED25519_OK)
    {
        (void)printf("Loaded private: %s\n", ED25519_PRIVATE_KEY_FILE);
        (void)printf("Private key   : used to sign, kept secret\n");

        /* Calls wc_ed25519_sign_msg() with the private key. */
        status = ed25519_sign_message(&private_key,
                                      message,
                                      message_length,
                                      signature,
                                      ED25519_SIG_BYTES,
                                      &signature_length);
    }

    if (status == ED25519_OK)
    {
        print_length = signature_length;

        if (print_length > ED25519_PRINT_BYTES)
        {
            print_length = ED25519_PRINT_BYTES;
        }

        (void)printf("Signature len : %u bytes\n", signature_length);
        print_hex("Signature     : ", signature, print_length);
        (void)printf("                ...\n");

        /* Initialize the public-key object. */
        if (wc_ed25519_init(&public_key) == 0)
        {
            public_ready = 1;
            status = ed25519_load_public_key(&public_key, ED25519_PUBLIC_KEY_FILE);
        }
        else
        {
            (void)printf("wc_ed25519_init failed\n");
            status = ED25519_ERROR;
        }
    }

    if (status == ED25519_OK)
    {
        (void)printf("Loaded public : %s\n", ED25519_PUBLIC_KEY_FILE);
        (void)printf("Public key    : used to verify\n");

        /* Calls wc_ed25519_verify_msg() with the public key. */
        status = ed25519_verify_message(&public_key,
                                        message,
                                        message_length,
                                        signature,
                                        signature_length,
                                        &verified);
    }

    if (status == ED25519_OK)
    {
        if (verified == ED25519_VERIFY_PASS)
        {
            (void)printf("Verify result : signature accepted\n");
        }
        else
        {
            (void)printf("Verify result : signature rejected\n");
            status = ED25519_ERROR;
        }
    }

    if (status == ED25519_OK)
    {
        (void)memcpy(tampered, signature, (size_t)signature_length);
        tampered[signature_length - 1U] ^= (uint8_t)0x01U;

        (void)printf("Tampered one signature byte.\n");

        status = ed25519_verify_message(&public_key,
                                        message,
                                        message_length,
                                        tampered,
                                        signature_length,
                                        &verified);
    }

    if (status == ED25519_OK)
    {
        if (verified != ED25519_VERIFY_PASS)
        {
            (void)printf("Tamper check  : SUCCESS\n");
            (void)printf("Modified signature was rejected.\n");
        }
        else
        {
            (void)printf("Tamper check  : FAILED\n");
            status = ED25519_ERROR;
        }
    }

    if (public_ready != 0)
    {
        /* Release the public-key object. */
        wc_ed25519_free(&public_key);
    }

    if (private_ready != 0)
    {
        /* Release the private-key object. */
        wc_ed25519_free(&private_key);
    }

    return (status == ED25519_OK) ? 0 : 1;
}
