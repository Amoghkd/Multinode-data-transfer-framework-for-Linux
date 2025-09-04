#ifndef AUTH_H
#define AUTH_H

#include <openssl/x509.h>
#include <openssl/ssl.h>
#include <stdbool.h>

/* Authenticate username/password over an established SSL connection.
 * Returns 1 on success and fills username_out (max_len).
 */
int authenticate_client(SSL *ssl, char *username_out, size_t max_len);

/* Extract CN from client cert */
bool get_client_cn(X509 *cert, char *buf, size_t buflen);

/* Map CN -> directory path under server_storage/ */
bool map_client_dir(const char *cn, char *out, size_t outlen);

#endif
