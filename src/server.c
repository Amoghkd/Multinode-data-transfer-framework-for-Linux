#include "tls.h"
#include "auth.h"
#include "fs.h"
#include <arpa/inet.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PORT 4443

int main() {
    SSL_library_init();
    SSL_load_error_strings();

    SSL_CTX *ctx = create_server_ctx("../certs/ca.crt", "../certs/server.crt", "../certs/server.key");
    if (!ctx) { fprintf(stderr, "Server ctx failed\n"); return 1; }

    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = INADDR_ANY;
    bind(sockfd, (struct sockaddr*)&addr, sizeof(addr));
    listen(sockfd, 5);

    printf("Server listening on %d...\n", PORT);

    int clientfd = accept(sockfd, NULL, NULL);
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, clientfd);

    if (SSL_accept(ssl) <= 0) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    printf("TLS handshake done.\n");

    char *username = authenticate_client(ssl);
    if (!username) {
        printf("Auth failed.\n");
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(clientfd);
        close(sockfd);
        SSL_CTX_free(ctx);
        return 1;
    }
    printf("Authenticated user: %s\n", username);

    // For demo: list files
    char buf[2048];
    list_files(username, buf, sizeof(buf));
    SSL_write(ssl, buf, strlen(buf));

    free(username);
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(clientfd);
    close(sockfd);
    SSL_CTX_free(ctx);
    return 0;
}
