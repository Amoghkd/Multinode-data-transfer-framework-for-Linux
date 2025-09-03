# =======================
# TLS Cert Generation Makefile
# =======================

CA_KEY = ca.key
CA_CERT = ca.crt
CA_SERIAL = ca.srl

SERVER_KEY = server.key
SERVER_CSR = server.csr
SERVER_CERT = server.crt

# Default client name if none specified
CLIENT ?= client1
CLIENT_KEY = $(CLIENT).key
CLIENT_CSR = $(CLIENT).csr
CLIENT_CERT = $(CLIENT).crt

.PHONY: all ca server client clean

# =======================
# Rules
# =======================

all: ca server client

# ---- Create CA ----
ca:
	openssl genrsa -out $(CA_KEY) 4096
	openssl req -x509 -new -nodes -key $(CA_KEY) -sha256 -days 3650 \
		-out $(CA_CERT) -subj "/C=IN/ST=KA/L=BLR/O=MyOrg/OU=CA/CN=MyTestCA"

# ---- Server cert ----
server: $(SERVER_CERT)

$(SERVER_CERT): $(SERVER_KEY) $(SERVER_CSR) $(CA_CERT) $(CA_KEY)
	openssl x509 -req -in $(SERVER_CSR) -CA $(CA_CERT) -CAkey $(CA_KEY) \
		-CAcreateserial -out $(SERVER_CERT) -days 365 -sha256

$(SERVER_KEY):
	openssl genrsa -out $(SERVER_KEY) 2048

$(SERVER_CSR): $(SERVER_KEY)
	openssl req -new -key $(SERVER_KEY) -out $(SERVER_CSR) \
		-subj "/C=IN/ST=KA/L=BLR/O=MyOrg/OU=Server/CN=server.local"

# ---- Client cert ----
client: $(CLIENT_CERT)

$(CLIENT_CERT): $(CLIENT_KEY) $(CLIENT_CSR) $(CA_CERT) $(CA_KEY)
	openssl x509 -req -in $(CLIENT_CSR) -CA $(CA_CERT) -CAkey $(CA_KEY) \
		-CAcreateserial -out $(CLIENT_CERT) -days 365 -sha256

$(CLIENT_KEY):
	openssl genrsa -out $(CLIENT_KEY) 2048

$(CLIENT_CSR): $(CLIENT_KEY)
	openssl req -new -key $(CLIENT_KEY) -out $(CLIENT_CSR) \
		-subj "/C=IN/ST=KA/L=BLR/O=MyOrg/OU=Client/CN=$(CLIENT)"

# ---- Cleanup ----
clean:
	rm -f *.key *.crt *.csr *.srl

