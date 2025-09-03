#include "tls.h"
#include <arpa/inet.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

#define PORT 4443

int main() {
    SSL_library_init();
    SSL_load_error_strings();

    SSL_CTX *ctx = create_client_ctx("../certs/ca.crt", "../certs/client1.crt", "../certs/client1.key");
    if (!ctx) { fprintf(stderr, "Client ctx failed\n"); return 1; }

    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    connect(sockfd, (struct sockaddr*)&addr, sizeof(addr));

    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, sockfd);

    if (SSL_connect(ssl) <= 0) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    printf("Connected with TLS.\n");

    char buf[2048];
    int n = SSL_read(ssl, buf, sizeof(buf)-1);
    buf[n] = '\0';
    printf("Server says:\n%s\n", buf);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sockfd);
    SSL_CTX_free(ctx);
    return 0;
}
