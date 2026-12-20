CC = gcc

WOLFSSL = /home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2

CFLAGS = -I$(WOLFSSL) -std=c99 -Wall -Wextra -Wconversion -Wshadow

LDFLAGS = -L$(WOLFSSL)/src/.libs \
          -Wl,-rpath,$(WOLFSSL)/src/.libs

LIBS = -lwolfssl

all: 01_AES_GCM 02_AES_CCM 03_ChaCha20_Poly1305

01_AES_GCM: 01_AES_GCM.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

02_AES_CCM: 02_AES_CCM.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

03_ChaCha20_Poly1305: 03_ChaCha20_Poly1305.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

clean:
	rm -f 01_AES_GCM 02_AES_CCM 03_ChaCha20_Poly1305
