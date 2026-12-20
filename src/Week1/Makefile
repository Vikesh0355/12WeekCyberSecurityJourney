CC = gcc

WOLFSSL = /home/vikesh/12WeekCybersecurityprogramme/12WeekCyberSecurityJourney/thirdparty/wolfssl-5.9.2

CFLAGS = -I$(WOLFSSL) -std=c99 -Wall -Wextra -Wconversion -Wshadow

LDFLAGS = -L$(WOLFSSL)/src/.libs \
          -Wl,-rpath,$(WOLFSSL)/src/.libs

LIBS = -lwolfssl

all: 01_SHA256_hello 02_SHA256_file 03_SHA256_compare 04_SHA384_hello 05_SHA512_hello 06_SHA1_hello

01_SHA256_hello: 01_SHA256_hello.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

02_SHA256_file: 02_SHA256_file.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

03_SHA256_compare: 03_SHA256_compare.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

04_SHA384_hello: 04_SHA384_hello.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

05_SHA512_hello: 05_SHA512_hello.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

06_SHA1_hello: 06_SHA1_hello.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) $(LIBS) -o $@

clean:
	rm -f 01_SHA256_hello 02_SHA256_file 03_SHA256_compare \
	      04_SHA384_hello 05_SHA512_hello 06_SHA1_hello \
	      sha256_hello week1_sample.dat week1_compare.dat
