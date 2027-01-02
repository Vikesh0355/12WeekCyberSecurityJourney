# Week 8 uses OpenSSL, not wolfSSL C programs.
# Generate first, then inspect, then verify the chain.

.PHONY: all generate inspect verify clean

all: generate inspect verify

generate:
	./01_generate_certs.sh

inspect:
	./02_inspect_certs.sh

verify:
	./03_verify_chain.sh

clean:
	rm -rf lab
