#ifndef TLS_H
#define TLS_H

#include <openssl/ssl.h>

SSL_CTX* create_server_ctx(const char *ca_cert, const char *cert, const char *key);
SSL_CTX* create_client_ctx(const char *ca_cert, const char *cert, const char *key);

#endif
