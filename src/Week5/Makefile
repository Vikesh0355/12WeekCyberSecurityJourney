CC = gcc

WOLFSSL = /home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2

# GNU C11 keeps the WC_RNG layout aligned with this wolfSSL library build.
CFLAGS = -I$(WOLFSSL) -std=gnu11 -Wall -Wextra -Wconversion -Wshadow

LDFLAGS = -L$(WOLFSSL)/src/.libs \
          -Wl,-rpath,$(WOLFSSL)/src/.libs

LIBS = -lwolfssl

all: 01_RSA_keygen 02_RSA_encrypt 03_ECC_keygen 04_ECC_encrypt

01_RSA_keygen: 01_RSA_keygen.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

02_RSA_encrypt: 02_RSA_encrypt.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

03_ECC_keygen: 03_ECC_keygen.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

04_ECC_encrypt: 04_ECC_encrypt.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

clean:
	rm -f 01_RSA_keygen 02_RSA_encrypt 03_ECC_keygen 04_ECC_encrypt \
	      01_RSA_encrypt \
	      week5_rsa_public.pem week5_rsa_private.pem \
	      week5_ecc_public.pem week5_ecc_private.pem
