// src/auth_cert.c
#include "auth.h"
#include <openssl/x509.h>
#include <string.h>
#include <stdio.h>
#include <stdbool.h>

bool get_client_cn(X509 *cert, char *buf, size_t buflen) {
    X509_NAME *subj = X509_get_subject_name(cert);
    if (!subj) return false;
    int idx = X509_NAME_get_index_by_NID(subj, NID_commonName, -1);
    if (idx < 0) return false;
    X509_NAME_ENTRY *entry = X509_NAME_get_entry(subj, idx);
    ASN1_STRING *cn_asn1 = X509_NAME_ENTRY_get_data(entry);
    unsigned char *utf8 = NULL;
    int len = ASN1_STRING_to_UTF8(&utf8, cn_asn1);
    if (len < 0) return false;
    strncpy(buf, (char*)utf8, buflen-1);
    buf[buflen-1] = '\0';
    OPENSSL_free(utf8);
    return true;
}

bool map_client_dir(const char *cn, char *out, size_t outlen) {
    if (!cn || !*cn) return false;
    // Map CN to a directory under server_storage/
    snprintf(out, outlen, "server_storage/%s", cn);
    return true;
}
