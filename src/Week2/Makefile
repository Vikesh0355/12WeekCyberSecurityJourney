CC = gcc

WOLFSSL = /home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2

CFLAGS = -I$(WOLFSSL)

LDFLAGS = -L$(WOLFSSL)/src/.libs \
          -Wl,-rpath,$(WOLFSSL)/src/.libs

LIBS = -lwolfssl

all: 01_AES_ECB 02_AES_CBC 03_AES_CTR 04_ChaCha20

01_AES_ECB: 01_AES_ECB.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

02_AES_CBC: 02_AES_CBC.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

03_AES_CTR: 03_AES_CTR.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

04_ChaCha20: 04_ChaCha20.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

clean:
	rm -f 01_AES_ECB 02_AES_CBC 03_AES_CTR 04_ChaCha20 Chacha20 ChaCha20
