#include "auth.h"
#include <openssl/x509.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

char* authenticate_client(SSL *ssl) {
    X509 *cert = SSL_get_peer_certificate(ssl);
    if (!cert) {
        fprintf(stderr, "No client certificate provided\n");
        return NULL;
    }

    X509_NAME *subj = X509_get_subject_name(cert);
    char cn[256];
    X509_NAME_get_text_by_NID(subj, NID_commonName, cn, sizeof(cn));

    X509_free(cert);

    if (strlen(cn) == 0) {
        fprintf(stderr, "Client cert has no CN\n");
        return NULL;
    }

    return strdup(cn); // username
}
