CC = gcc

WOLFSSL = /home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2

CFLAGS = -I$(WOLFSSL)

LDFLAGS = -L$(WOLFSSL)/src/.libs \
          -Wl,-rpath,$(WOLFSSL)/src/.libs

LIBS = -lwolfssl

all: 01_AES_ECB 02_AES_CBC 03_AES_CTR 04_AES_GCM 05_AES_CCM Chacha20 ChaCha20_Poly1305 07_HMAC_SHA256

01_AES_ECB: 01_AES_ECB.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

02_AES_CBC: 02_AES_CBC.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

03_AES_CTR: 03_AES_CTR.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

04_AES_GCM: 04_AES_GCM.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

05_AES_CCM: 05_AES_CCM.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@


Chacha20: ChaCha20.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

ChaCha20_Poly1305: ChaCha20_Poly1305.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@


07_HMAC_SHA256: 07_HMAC_SHA256.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

clean:
	rm -f 01_AES_ECB 02_AES_CBC 03_AES_CTR 04_AES_GCM 05_AES_CCM Chacha20 ChaCha20_Poly1305 07_HMAC_SHA256