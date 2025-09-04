#ifndef TLS_H
#define TLS_H

#include <openssl/ssl.h>
#include <openssl/err.h>

/* Initialize / cleanup OpenSSL (used by server/client mains) */
void init_openssl(void);
void cleanup_openssl(void);

SSL_CTX* create_server_ctx(const char *ca_cert, const char *cert, const char *key);
SSL_CTX* create_client_ctx(const char *ca_cert, const char *cert, const char *key);

#endif
