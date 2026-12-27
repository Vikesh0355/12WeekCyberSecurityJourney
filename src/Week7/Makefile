CC = gcc

WOLFSSL = /home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2

# GNU C11 keeps the WC_RNG layout aligned with this wolfSSL library build.
CFLAGS = -I$(WOLFSSL) -std=gnu11 -Wall -Wextra -Wconversion -Wshadow

LDFLAGS = -L$(WOLFSSL)/src/.libs \
          -Wl,-rpath,$(WOLFSSL)/src/.libs

LIBS = -lwolfssl

all: 01_RSA_keygen 02_RSA_sign 03_ECDSA_keygen 04_ECDSA_sign \
     05_Ed25519_keygen 06_Ed25519_sign

01_RSA_keygen: 01_RSA_keygen.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

02_RSA_sign: 02_RSA_sign.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

03_ECDSA_keygen: 03_ECDSA_keygen.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

04_ECDSA_sign: 04_ECDSA_sign.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

05_Ed25519_keygen: 05_Ed25519_keygen.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

06_Ed25519_sign: 06_Ed25519_sign.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

clean:
	rm -f 01_RSA_keygen 02_RSA_sign 03_ECDSA_keygen 03_ECC_keygen 04_ECDSA_sign \
	      05_Ed25519_keygen 06_Ed25519_sign \
	      week7_rsa_public.pem week7_rsa_private.pem \
	      week7_ecdsa_public.pem week7_ecdsa_private.pem \
	      week7_ecc_public.pem week7_ecc_private.pem \
	      week7_ed25519_public.pem week7_ed25519_private.pem
