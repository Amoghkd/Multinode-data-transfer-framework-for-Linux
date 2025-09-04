#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include "auth.h"
#include "tls.h"
#include <dirent.h>
#include <fcntl.h>
#ifndef DT_REG
#define DT_REG 8
#endif

#define MAX_TRANSFER_SIZE (1UL << 30) /* 1 GiB max per transfer */

/* SSL helpers */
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

// validate remote filename on server: disallow '/', absolute paths and '..' to prevent traversal
static int is_safe_remote(const char *name) {
    if (!name || !name[0]) return 0;
    if (name[0] == '/') return 0; // absolute path
    if (strstr(name, "..")) return 0; // simple traversal check
    if (strchr(name, '/') || strchr(name, '\\')) return 0; // no slashes allowed
    if (strlen(name) > 255) return 0;
    return 1;
}

#define PORT 4443

int main() {
    int sockfd, clientfd;
    struct sockaddr_in addr;
    socklen_t addrlen = sizeof(addr);

    /* Initialize OpenSSL */
    init_openssl();

    /* Create server SSL context: (ca_cert, cert, key) */
    SSL_CTX *ctx = create_server_ctx("certs/ca.crt", "certs/server.crt", "certs/server.key");
    if (!ctx) {
        fprintf(stderr, "Failed to create server SSL_CTX\n");
        cleanup_openssl();
        return EXIT_FAILURE;
    }

    /* --- setup TCP socket --- */
    if ((sockfd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        perror("socket");
        SSL_CTX_free(ctx);
        cleanup_openssl();
        return EXIT_FAILURE;
    }
    int opt = 1;
    setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(sockfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(sockfd);
        SSL_CTX_free(ctx);
        cleanup_openssl();
        return EXIT_FAILURE;
    }

    if (listen(sockfd, 5) < 0) {
        perror("listen");
        close(sockfd);
        SSL_CTX_free(ctx);
        cleanup_openssl();
        return EXIT_FAILURE;
    }

    printf("Server listening on port %d...\n", PORT);

    while (1) {
        clientfd = accept(sockfd, (struct sockaddr *)&addr, &addrlen);
        if (clientfd < 0) {
            perror("accept");
            continue;
        }

        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, clientfd);

        if (SSL_accept(ssl) <= 0) {
            ERR_print_errors_fp(stderr);
            SSL_free(ssl);
            close(clientfd);
            continue;
        }

        /* TLS handshake completed */
        fprintf(stderr, "TLS handshake completed with client_fd=%d\n", clientfd);

        /* Authenticate using username/password over SSL */
        char username[128];
        if (!authenticate_client(ssl, username, sizeof(username))) {
            fprintf(stderr, "Authentication failed for connection, closing\n");
            SSL_shutdown(ssl);
            SSL_free(ssl);
            close(clientfd);
            continue;
        }

        /* Command loop over this SSL connection */
        while (1) {
            char line[2048];
            if (ssl_readline(ssl, line, sizeof(line)) <= 0) break;
            // remove trailing newline
            size_t L = strlen(line);
            if (L && line[L-1] == '\n') line[L-1] = '\0';

            if (strcmp(line, "QUIT") == 0) break;

            if (strcmp(line, "LIST") == 0) {
                char listing[8192];
                size_t used = 0;
                char dirpath[512];
                snprintf(dirpath, sizeof(dirpath), "server_storage/%s", username);
                DIR *d = opendir(dirpath);
                if (!d) {
                    SSL_write(ssl, "ERR no dir\n", 12);
                    continue;
                }
                struct dirent *ent;
                listing[0] = '\0';
                while ((ent = readdir(d)) != NULL) {
                    if (ent->d_type == DT_REG) {
                        used += snprintf(listing + used, sizeof(listing) - used, "%s\n", ent->d_name);
                        if (used >= sizeof(listing)) break;
                    }
                }
                closedir(d);
                size_t len = strlen(listing);
                char hdr[64]; snprintf(hdr, sizeof(hdr), "OK %zu\n", len);
                SSL_write(ssl, hdr, strlen(hdr));
                if (len) SSL_write(ssl, listing, len);
                continue;
            }

            // UPLOAD filename length -> then raw bytes
            if (strncmp(line, "UPLOAD ", 7) == 0) {
                char fname[256];
                size_t len;
                if (sscanf(line + 7, "%255s %zu", fname, &len) != 2) {
                    SSL_write(ssl, "ERR bad upload header\n", 22);
                    continue;
                }
                if (len > MAX_TRANSFER_SIZE) {
                    SSL_write(ssl, "ERR size too large\n", 20);
                    /* drain incoming data to keep protocol in sync */
                    char drain[4096]; size_t toread = len;
                    while (toread) {
                        size_t chunk = toread > sizeof(drain) ? sizeof(drain) : toread;
                        int r = ssl_readn(ssl, drain, chunk);
                        if (r <= 0) break;
                        toread -= r;
                    }
                    continue;
                }
                if (!is_safe_remote(fname)) { SSL_write(ssl, "ERR invalid filename\n", 22); /* drain incoming */
                    char drain[4096]; size_t toread = len;
                    while (toread) {
                        size_t chunk = toread > sizeof(drain) ? sizeof(drain) : toread;
                        int r = ssl_readn(ssl, drain, chunk);
                        if (r <= 0) break;
                        toread -= r;
                    }
                    continue;
                }
                char path[512];
                snprintf(path, sizeof(path), "server_storage/%s/%s", username, fname);
                FILE *outf = fopen(path, "wb");
                if (!outf) {
                    SSL_write(ssl, "ERR open target\n", 17);
                    /* drain incoming data */
                    char drain[4096]; size_t toread = len;
                    while (toread) {
                        size_t chunk = toread > sizeof(drain) ? sizeof(drain) : toread;
                        int r = ssl_readn(ssl, drain, chunk);
                        if (r <= 0) break;
                        toread -= r;
                    }
                    continue;
                }
                size_t remaining = len;
                char buf[4096];
                int error = 0;
                size_t received_total = 0;
                while (remaining) {
                    size_t chunk = remaining > sizeof(buf) ? sizeof(buf) : remaining;
                    int r = ssl_readn(ssl, buf, chunk);
                    if (r <= 0) { error = 1; break; }
                    size_t wrote = fwrite(buf, 1, r, outf);
                    if (wrote != (size_t)r) { error = 1; break; }
                    remaining -= r;
                    received_total += r;
                    /* progress every ~64KB or at completion */
                    if ((received_total % (64*1024) == 0) || remaining == 0) {
                        fprintf(stderr, "[server] upload %s: %zu/%zu bytes\n", fname, received_total, len);
                        fflush(stderr);
                    }
                }
                fclose(outf);
                if (error) {
                    remove(path);
                    SSL_write(ssl, "ERR transfer failed\n", 21);
                } else {
                    SSL_write(ssl, "OK\n", 3);
                }
                continue;
            }

            // DOWNLOAD filename
            if (strncmp(line, "DOWNLOAD ", 9) == 0) {
                char fname[256];
                if (sscanf(line + 9, "%255s", fname) != 1) { SSL_write(ssl, "ERR bad header\n", 16); continue; }
                if (!is_safe_remote(fname)) { SSL_write(ssl, "ERR invalid filename\n", 22); continue; }
                char path[512]; snprintf(path, sizeof(path), "server_storage/%s/%s", username, fname);
                FILE *f = fopen(path, "rb");
                if (!f) { SSL_write(ssl, "ERR not found\n", 14); continue; }
                if (fseek(f, 0, SEEK_END) != 0) { fclose(f); SSL_write(ssl, "ERR stat\n", 9); continue; }
                long ft = ftell(f);
                if (ft < 0) { fclose(f); SSL_write(ssl, "ERR stat\n", 9); continue; }
                size_t fsize = (size_t)ft;
                if (fsize > MAX_TRANSFER_SIZE) { fclose(f); SSL_write(ssl, "ERR too large\n", 14); continue; }
                rewind(f);
                char hdr[64]; snprintf(hdr, sizeof(hdr), "OK %zu\n", fsize);
                if (SSL_write(ssl, hdr, strlen(hdr)) <= 0) { fclose(f); continue; }
                char buf[4096]; size_t r;
                size_t sent_total = 0;
                while ((r = fread(buf,1,sizeof(buf),f)) > 0) {
                    int w = SSL_write(ssl, buf, r);
                    if (w != (int)r) { fprintf(stderr, "[server] error sending %s, wrote %d expected %zu\n", fname, w, r); break; }
                    sent_total += r;
                    if ((sent_total % (64*1024) == 0) || sent_total == fsize) {
                        fprintf(stderr, "[server] download %s: %zu/%zu bytes\n", fname, sent_total, fsize);
                        fflush(stderr);
                    }
                }
                fclose(f);
                continue;
            }

            // VIEW filename
            if (strncmp(line, "VIEW ", 5) == 0) {
                char fname[256];
                if (sscanf(line + 5, "%255s", fname) != 1) { SSL_write(ssl, "ERR bad header\n", 16); continue; }
                if (!is_safe_remote(fname)) { SSL_write(ssl, "ERR invalid filename\n", 22); continue; }
                char path[512]; snprintf(path, sizeof(path), "server_storage/%s/%s", username, fname);
                FILE *f = fopen(path, "rb");
                if (!f) { SSL_write(ssl, "ERR not found\n", 14); continue; }
                char out[1024]; size_t n = fread(out, 1, sizeof(out), f);
                fclose(f);
                char hdr[64]; snprintf(hdr, sizeof(hdr), "OK %zu\n", n);
                SSL_write(ssl, hdr, strlen(hdr));
                if (n) SSL_write(ssl, out, n);
                continue;
            }

            // DELETE filename
            if (strncmp(line, "DELETE ", 7) == 0) {
                char fname[256];
                if (sscanf(line + 7, "%255s", fname) != 1) { SSL_write(ssl, "ERR bad header\n", 16); continue; }
                if (!is_safe_remote(fname)) { SSL_write(ssl, "ERR invalid filename\n", 22); continue; }
                char path[512]; snprintf(path, sizeof(path), "server_storage/%s/%s", username, fname);
                if (remove(path) == 0) SSL_write(ssl, "OK\n", 3);
                else SSL_write(ssl, "ERR\n", 4);
                continue;
            }

            SSL_write(ssl, "ERR unknown command\n", 21);
        }

        /* end of command loop */

        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(clientfd);
    }

    close(sockfd);
    SSL_CTX_free(ctx);
    cleanup_openssl();
    return 0;
}
