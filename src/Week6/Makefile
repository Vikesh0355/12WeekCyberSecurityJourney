CC = gcc

WOLFSSL = /home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2

# GNU C11 keeps the WC_RNG layout aligned with this wolfSSL library build.
CFLAGS = -I$(WOLFSSL) -std=gnu11 -Wall -Wextra -Wconversion -Wshadow

LDFLAGS = -L$(WOLFSSL)/src/.libs \
          -Wl,-rpath,$(WOLFSSL)/src/.libs

LIBS = -lwolfssl

all: 01_DH_agree 02_ECDH_agree 03_X25519_agree

01_DH_agree: 01_DH_agree.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

02_ECDH_agree: 02_ECDH_agree.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

03_X25519_agree: 03_X25519_agree.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

clean:
	rm -f 01_DH_agree 02_ECDH_agree 03_X25519_agree
