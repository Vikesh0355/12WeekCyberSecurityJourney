# Week 10 uses OpenSSL, not wolfSSL C programs.
# Start the server in one terminal, then run handshake or HTTP in another.
# Wireshark capture is a later final project, after the weekly labs.

.PHONY: all server handshake http clean

all: handshake

server:
	./01_tls13_server.sh

handshake:
	./02_tls13_handshake.sh

http:
	./03_tls13_http.sh

clean:
	rm -rf lab
