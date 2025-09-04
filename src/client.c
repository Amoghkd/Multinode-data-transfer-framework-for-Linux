#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <ctype.h>
#include "tls.h"

#define PORT 4443
#define SERVER_IP "127.0.0.1"
#define BUF_SIZE 4096

static int ssl_readline(SSL *ssl, char *buf, size_t buflen) {
    size_t pos = 0;
    while (pos + 1 < buflen) {
        char c;
        int r = SSL_read(ssl, &c, 1);
        if (r <= 0) return -1;
        buf[pos++] = c;
        if (c == '\n') break;
    }
    buf[pos] = '\0';
    return (int)pos;
}

static int ssl_readn(SSL *ssl, void *out, size_t n) {
    size_t received = 0;
    while (received < n) {
        int r = SSL_read(ssl, (char*)out + received, n - received);
        if (r <= 0) return -1;
        received += r;
    }
    return (int)received;
}

// validate remote filename: disallow '/', absolute paths and '..' to prevent traversal
static int is_safe_remote(const char *name) {
    if (!name || !name[0]) return 0;
    if (name[0] == '/') return 0; // absolute path
    if (strstr(name, "..")) return 0; // simple traversal check
    if (strchr(name, '/')) return 0; // no slashes allowed
    return 1;
}

int main() {
    int sock;
    struct sockaddr_in server_addr;
    char buffer[BUF_SIZE];
    SSL_CTX *ctx;
    SSL *ssl;

    init_openssl();
    ctx = create_client_ctx("certs/ca.crt", "certs/client1.crt", "certs/client1.key");

    // Create TCP socket
    if ((sock = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        perror("socket");
        exit(EXIT_FAILURE);
    }

    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(PORT);

    if (inet_pton(AF_INET, SERVER_IP, &server_addr.sin_addr) <= 0) {
        perror("inet_pton");
        exit(EXIT_FAILURE);
    }

    if (connect(sock, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        perror("connect");
        exit(EXIT_FAILURE);
    }

    ssl = SSL_new(ctx);
    SSL_set_fd(ssl, sock);

    if (SSL_connect(ssl) <= 0) {
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        close(sock);
        SSL_CTX_free(ctx);
        return 1;
    }

    printf("Connected with %s encryption\n", SSL_get_cipher(ssl));

    // Authentication sequence (server prompts)
    if (ssl_readline(ssl, buffer, sizeof(buffer)) <= 0) goto cleanup;
    printf("%s", buffer); // Username: 
    if (!fgets(buffer, sizeof(buffer), stdin)) goto cleanup;
    SSL_write(ssl, buffer, strlen(buffer));

    if (ssl_readline(ssl, buffer, sizeof(buffer)) <= 0) goto cleanup;
    printf("%s", buffer); // Password: 
    if (!fgets(buffer, sizeof(buffer), stdin)) goto cleanup;
    SSL_write(ssl, buffer, strlen(buffer));

    // final auth response
    if (ssl_readline(ssl, buffer, sizeof(buffer)) <= 0) goto cleanup;
    printf("%s", buffer);
    if (strncmp(buffer, "Authentication successful", 25) != 0) goto cleanup;

    // Enter interactive command loop
    printf("Enter commands: LIST, UPLOAD <localpath> [remotename], DOWNLOAD <remote> [local], VIEW <remote>, DELETE <remote>, QUIT\n");
    while (1) {
        printf("> ");
        if (!fgets(buffer, sizeof(buffer), stdin)) break;
        // trim newline
        size_t L = strlen(buffer);
        if (L && buffer[L-1] == '\n') buffer[L-1] = '\0';
        if (strlen(buffer) == 0) continue;

        // parse command
        char cmd[32];
        char arg1[512];
        char arg2[512];
        arg1[0]=arg2[0]='\0';
        int n = sscanf(buffer, "%31s %511s %511s", cmd, arg1, arg2);
        for (char *p = cmd; *p; ++p) *p = toupper((unsigned char)*p);

        if (strcmp(cmd, "QUIT") == 0) {
            SSL_write(ssl, "QUIT\n", 5);
            break;
        }

        if (strcmp(cmd, "LIST") == 0) {
            SSL_write(ssl, "LIST\n", 5);
            if (ssl_readline(ssl, buffer, sizeof(buffer)) <= 0) break;
            if (strncmp(buffer, "OK ", 3) == 0) {
                size_t len = strtoul(buffer + 3, NULL, 10);
                if (len > 0) {
                    char *data = malloc(len+1);
                    if (!data) { printf("memory\n"); break; }
                    if (ssl_readn(ssl, data, len) != (int)len) { free(data); break; }
                    data[len] = '\0';
                    printf("%s", data);
                    free(data);
                } else printf("(no files)\n");
            } else printf("%s", buffer);
            continue;
        }

        if (strcmp(cmd, "UPLOAD") == 0) {
            if (n < 2) { printf("Usage: UPLOAD <localpath> [remotename]\n"); continue; }
            const char *local = arg1;
            const char *remote = (n >= 3 && arg2[0]) ? arg2 : arg1;
            if (!is_safe_remote(remote)) { printf("Invalid remote filename\n"); continue; }
            FILE *f = fopen(local, "rb");
            if (!f) { perror("fopen"); continue; }
            fseek(f, 0, SEEK_END);
            size_t total = ftell(f);
            rewind(f);

            char hdr[1024]; snprintf(hdr, sizeof(hdr), "UPLOAD %s %zu\n", remote, total);
            if (SSL_write(ssl, hdr, strlen(hdr)) <= 0) { fclose(f); break; }

            char chunk[BUF_SIZE];
            size_t sent = 0;
            while (sent < total) {
                size_t toread = (total - sent) > sizeof(chunk) ? sizeof(chunk) : (total - sent);
                size_t r = fread(chunk, 1, toread, f);
                if (r == 0) break;
                int w = SSL_write(ssl, chunk, r);
                if (w <= 0) { perror("SSL_write"); break; }
                sent += r;
            }
            fclose(f);

            if (ssl_readline(ssl, buffer, sizeof(buffer)) <= 0) break;
            printf("%s", buffer);
            continue;
        }

        if (strcmp(cmd, "DOWNLOAD") == 0) {
            if (n < 2) { printf("Usage: DOWNLOAD <remotefile> [localpath]\n"); continue; }
            const char *remote = arg1;
            if (!is_safe_remote(remote)) { printf("Invalid remote filename\n"); continue; }
            const char *local = (n >=3 && arg2[0]) ? arg2 : arg1;
            char hdr[512]; snprintf(hdr, sizeof(hdr), "DOWNLOAD %s\n", remote);
            SSL_write(ssl, hdr, strlen(hdr));
            if (ssl_readline(ssl, buffer, sizeof(buffer)) <= 0) break;
            if (strncmp(buffer, "OK ", 3) == 0) {
                size_t len = strtoul(buffer + 3, NULL, 10);
                FILE *outf = fopen(local, "wb");
                if (!outf) { perror("fopen"); // drain
                    size_t toread = len; char tmp[BUF_SIZE];
                    while (toread) {
                        size_t tr = toread > sizeof(tmp) ? sizeof(tmp) : toread;
                        if (ssl_readn(ssl, tmp, tr) <= 0) break;
                        toread -= tr;
                    }
                    continue;
                }
                size_t remaining = len;
                char buf[BUF_SIZE];
                while (remaining) {
                    size_t tr = remaining > sizeof(buf) ? sizeof(buf) : remaining;
                    if (ssl_readn(ssl, buf, tr) != (int)tr) { fclose(outf); remove(local); break; }
                    fwrite(buf,1,tr,outf);
                    remaining -= tr;
                }
                fclose(outf);
                printf("Downloaded %zu bytes to %s\n", len, local);
            } else printf("%s", buffer);
            continue;
        }

        if (strcmp(cmd, "VIEW") == 0) {
            if (n < 2) { printf("Usage: VIEW <remotefile>\n"); continue; }
            if (!is_safe_remote(arg1)) { printf("Invalid remote filename\n"); continue; }
            char hdr[512]; snprintf(hdr, sizeof(hdr), "VIEW %s\n", arg1);
            SSL_write(ssl, hdr, strlen(hdr));
            if (ssl_readline(ssl, buffer, sizeof(buffer)) <= 0) break;
            if (strncmp(buffer, "OK ", 3) == 0) {
                size_t len = strtoul(buffer + 3, NULL, 10);
                size_t remaining = len;
                char tmp[BUF_SIZE];
                while (remaining) {
                    size_t tr = remaining > sizeof(tmp) ? sizeof(tmp) : remaining;
                    if (ssl_readn(ssl, tmp, tr) != (int)tr) break;
                    fwrite(tmp,1,tr,stdout);
                    remaining -= tr;
                }
                printf("\n");
            } else printf("%s", buffer);
            continue;
        }

        if (strcmp(cmd, "DELETE") == 0) {
            if (n < 2) { printf("Usage: DELETE <remotefile>\n"); continue; }
            if (!is_safe_remote(arg1)) { printf("Invalid remote filename\n"); continue; }
            char hdr[512]; snprintf(hdr, sizeof(hdr), "DELETE %s\n", arg1);
            SSL_write(ssl, hdr, strlen(hdr));
            if (ssl_readline(ssl, buffer, sizeof(buffer)) <= 0) break;
            printf("%s", buffer);
            continue;
        }

        printf("Unknown command\n");
    }

cleanup:
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sock);
    SSL_CTX_free(ctx);
    return 0;
}
