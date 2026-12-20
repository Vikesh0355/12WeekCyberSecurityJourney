CC = gcc

WOLFSSL = /home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2

CFLAGS = -I$(WOLFSSL)

LDFLAGS = -L$(WOLFSSL)/src/.libs \
          -Wl,-rpath,$(WOLFSSL)/src/.libs

LIBS = -lwolfssl

all: 01_HMAC_SHA256 02_GMAC 03_CMAC

01_HMAC_SHA256: 01_HMAC_SHA256.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

02_GMAC: 02_GMAC.c
	$(CC) $(CFLAGS) -std=c99 -Wall -Wextra -Wconversion -Wshadow $< $(LDFLAGS) $(LIBS) -o $@

03_CMAC: 03_CMAC.c
	$(CC) $(CFLAGS) -std=c99 -Wall -Wextra -Wconversion -Wshadow $< $(LDFLAGS) $(LIBS) -o $@

clean:
	rm -f 01_HMAC_SHA256 02_GMAC 03_CMAC


