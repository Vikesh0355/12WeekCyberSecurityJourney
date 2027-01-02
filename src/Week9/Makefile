# Week 9 uses OpenSSL, not wolfSSL C programs.
# Start the server in one terminal, then run handshake or HTTP in another.
# Wireshark capture is a later final project, after the weekly labs.

.PHONY: all server handshake http clean

all: handshake

server:
	./01_tls12_server.sh

handshake:
	./02_tls12_handshake.sh

http:
	./03_tls12_http.sh

clean:
	rm -rf lab
