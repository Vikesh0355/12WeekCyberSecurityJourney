CC = gcc

WOLFSSL = /home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2

CFLAGS = -I$(WOLFSSL) -std=c99 -Wall -Wextra -Wconversion -Wshadow

LDFLAGS = -L$(WOLFSSL)/src/.libs \
          -Wl,-rpath,$(WOLFSSL)/src/.libs

LIBS = -lwolfssl

all: 01_HMAC_SHA256 02_GMAC 03_CMAC 04_HMAC_SHA256_file

01_HMAC_SHA256: 01_HMAC_SHA256.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

02_GMAC: 02_GMAC.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

03_CMAC: 03_CMAC.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

04_HMAC_SHA256_file: 04_HMAC_SHA256_file.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

clean:
	rm -f 01_HMAC_SHA256 02_GMAC 03_CMAC 04_HMAC_SHA256_file \
	      week3_hmac_plain.dat week3_hmac_tag.dat
