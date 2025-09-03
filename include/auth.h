#ifndef AUTH_H
#define AUTH_H

#include <openssl/ssl.h>

// Authenticate a client by extracting CN from cert.
// Returns newly allocated string (username = CN).
// Caller must free().
char* authenticate_client(SSL *ssl);

#endif
