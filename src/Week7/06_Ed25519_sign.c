/***************************************************************************************************
 * @file    06_Ed25519_sign.c
 * @brief   Week 7 study example: Ed25519 sign and verify using key files.
 *
 * An Ed25519 signature proves two things:
 *   1. The signed message was not changed.
 *   2. The signature was made by the holder of the Ed25519 private key.
 *
 * The message stays readable. Signing does not hide it.
 * Week 5 previewed Ed25519. Week 7 reviews it next to RSA and ECDSA.
 *
 * This program loads the key files created by 05_Ed25519_keygen.c:
 *   week7_ed25519_public.pem
 *   week7_ed25519_private.pem
 *
 * These are Ed25519 keys. They are not P-256 ECDSA keys.
 *
 * Sign path:
 *   message -> wc_ed25519_sign_msg() -> 64-byte signature
 *   SHA-512 happens inside the Ed25519 API.
 *
 * Verify path:
 *   message and signature -> wc_ed25519_verify_msg() with the public key
 *   SHA-512 happens inside the Ed25519 API.
 *
 * Ed25519 signing is deterministic. Signing the same message twice produces
 * the same 64-byte signature. After the key pair exists, sign and verify
 * do not need an RNG.
 *
 * After a successful verify, the program changes one message byte and one
 * signature byte, and checks that verify rejects both changes.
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

#define ED25519_OK                 ((int32_t)0)
#define ED25519_ERROR              ((int32_t)1)
#define ED25519_VERIFY_FAIL        (0)
#define ED25519_VERIFY_PASS        (1)
#define ED25519_SIG_BYTES          ((uint32_t)64U)
#define ED25519_PRINT_BYTES        ((uint32_t)16U)
#define ED25519_DER_MAX_BYTES      ((uint32_t)256U)
#define ED25519_PEM_MAX_BYTES      ((uint32_t)512U)
#define ED25519_MESSAGE_MAX_BYTES  ((uint32_t)128U)

static const char ED25519_PUBLIC_KEY_FILE[] = "week7_ed25519_public.pem";
static const char ED25519_PRIVATE_KEY_FILE[] = "week7_ed25519_private.pem";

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
static int32_t signatures_match(const uint8_t *left,
                                const uint8_t *right,
                                uint32_t length,
                                int *matched);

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

        /* Sign the message with the private key. SHA-512 happens inside. */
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
 *
 * A bad signature is reported as verified = 0, not as a program crash.
 * The caller decides whether that reject is expected.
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
        *verified = ED25519_VERIFY_FAIL;

        /* Verify the signature with the public key. SHA-512 happens inside. */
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
            *verified = ED25519_VERIFY_FAIL;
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
 * @brief Compare two signature buffers byte by byte.
 **************************************************************************************************/
static int32_t signatures_match(const uint8_t *left,
                                const uint8_t *right,
                                uint32_t length,
                                int *matched)
{
    int32_t status = ED25519_ERROR;
    uint32_t index = 0U;

    if ((left != NULL) && (right != NULL) && (matched != NULL) && (length > 0U))
    {
        *matched = 1;

        for (index = 0U; index < length; index++)
        {
            if (left[index] != right[index])
            {
                *matched = 0;
            }
        }

        status = ED25519_OK;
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
    int verified = ED25519_VERIFY_FAIL;
    int matched = 0;
    int sig_size = 0;
    uint32_t message_length = 0U;
    uint32_t signature_length = 0U;
    uint32_t second_length = 0U;
    uint32_t print_length = 0U;

    static const uint8_t message_text[] = "Week7 Ed25519 private sign demo";
    uint8_t message[ED25519_MESSAGE_MAX_BYTES];
    uint8_t tampered_message[ED25519_MESSAGE_MAX_BYTES];
    uint8_t signature[ED25519_SIG_BYTES];
    uint8_t second_signature[ED25519_SIG_BYTES];
    uint8_t tampered_signature[ED25519_SIG_BYTES];

    (void)memset(&private_key, 0, sizeof(private_key));
    (void)memset(&public_key, 0, sizeof(public_key));
    (void)memset(message, 0, sizeof(message));
    (void)memset(tampered_message, 0, sizeof(tampered_message));
    (void)memset(signature, 0, sizeof(signature));
    (void)memset(second_signature, 0, sizeof(second_signature));
    (void)memset(tampered_signature, 0, sizeof(tampered_signature));

    message_length = (uint32_t)(sizeof(message_text) - 1U);
    (void)memcpy(message, message_text, (size_t)message_length);

    (void)printf("========================================\n");
    (void)printf("Week 7 Ed25519 Sign / Verify Example\n");
    (void)printf("========================================\n");
    (void)printf("Algorithm     : EdDSA / Ed25519\n");
    (void)printf("Not this demo : ECDSA on P-256\n");
    (void)printf("Message       : %s\n", message);
    (void)printf("Message stays readable. The signature does not hide it.\n");
    (void)printf("Hash          : SHA-512 inside the Ed25519 APIs\n");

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

        /* Sign the same message again. Ed25519 should produce the same bytes. */
        status = ed25519_sign_message(&private_key,
                                      message,
                                      message_length,
                                      second_signature,
                                      ED25519_SIG_BYTES,
                                      &second_length);
    }

    if (status == ED25519_OK)
    {
        status = signatures_match(signature, second_signature, signature_length, &matched);
    }

    if (status == ED25519_OK)
    {
        if ((matched != 0) && (second_length == signature_length))
        {
            (void)printf("Second sign   : same 64-byte signature\n");
            (void)printf("Deterministic : signing does not need a fresh nonce\n");
        }
        else
        {
            (void)printf("Second sign   : signature bytes changed\n");
            status = ED25519_ERROR;
        }
    }

    if (private_ready != 0)
    {
        /* Release the private-key object after signing. */
        wc_ed25519_free(&private_key);
        private_ready = 0;
        (void)memset(&private_key, 0, sizeof(private_key));
    }

    if (status == ED25519_OK)
    {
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
        (void)memcpy(tampered_message, message, (size_t)message_length);
        tampered_message[0] ^= (uint8_t)0x01U;

        (void)printf("Tampered one message byte.\n");

        status = ed25519_verify_message(&public_key,
                                        tampered_message,
                                        message_length,
                                        signature,
                                        signature_length,
                                        &verified);
    }

    if (status == ED25519_OK)
    {
        if (verified != ED25519_VERIFY_PASS)
        {
            (void)printf("Message check : SUCCESS\n");
            (void)printf("Modified message was rejected.\n");
        }
        else
        {
            (void)printf("Message check : FAILED\n");
            status = ED25519_ERROR;
        }
    }

    if (status == ED25519_OK)
    {
        (void)memcpy(tampered_signature, signature, (size_t)signature_length);
        tampered_signature[signature_length - 1U] ^= (uint8_t)0x01U;

        (void)printf("Tampered one signature byte.\n");

        status = ed25519_verify_message(&public_key,
                                        message,
                                        message_length,
                                        tampered_signature,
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
        /* Release the private-key object if it is still open. */
        wc_ed25519_free(&private_key);
    }

    return (status == ED25519_OK) ? 0 : 1;
}
