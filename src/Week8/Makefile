# Week 8 uses OpenSSL, not wolfSSL C programs.
# Generate first, then inspect. Chain verify comes later.

.PHONY: all generate inspect clean

all: generate inspect

generate:
	./01_generate_certs.sh

inspect:
	./02_inspect_certs.sh

clean:
	rm -rf lab
