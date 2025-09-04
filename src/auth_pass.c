#include "auth.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

#define PASSWD_FILE "src/id_passwd.txt"

// helper: trim newline
static void trim_newline(char *s) {
    size_t len = strlen(s);
    if (len > 0 && s[len-1] == '\n')
        s[len-1] = '\0';
}

// create directory for user if not exists
static void ensure_user_dir(const char *username) {
    char path[256];
    snprintf(path, sizeof(path), "server_storage/%s", username);
    struct stat st;
    if (stat("server_storage", &st) != 0) {
        if (mkdir("server_storage", 0700) == 0) {
            fprintf(stderr, "Created base dir server_storage\n");
        } else {
            perror("mkdir server_storage");
        }
    }
    if (stat(path, &st) != 0) {
        if (mkdir(path, 0700) == 0) {
            fprintf(stderr, "Created user dir %s\n", path);
        } else {
            perror("mkdir user dir");
        }
    }
}

int authenticate_client(SSL *ssl, char *username_out, size_t max_len) {
    char buf[256];
    char username[128], password[128];

    // ask username
    const char *ask_user = "Username: \n";
    SSL_write(ssl, ask_user, strlen(ask_user));
    int len = SSL_read(ssl, buf, sizeof(buf)-1);
    if (len <= 0) return 0;
    buf[len] = '\0';
    trim_newline(buf);
    strncpy(username, buf, sizeof(username)-1);
    username[sizeof(username)-1] = '\0';

    // ask password
    const char *ask_pass = "Password: \n";
    SSL_write(ssl, ask_pass, strlen(ask_pass));
    len = SSL_read(ssl, buf, sizeof(buf)-1);
    if (len <= 0) return 0;
    buf[len] = '\0';
    trim_newline(buf);
    strncpy(password, buf, sizeof(password)-1);
    password[sizeof(password)-1] = '\0';

    // check against id_passwd.txt
    FILE *f = fopen(PASSWD_FILE, "r");
    if (!f) {
        perror("fopen id_passwd.txt");
        return 0;
    }

    char line[256], file_user[128], file_pass[128];
    int auth_ok = 0;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%127[^:]:%127s", file_user, file_pass) == 2) {
            if (strcmp(username, file_user) == 0 &&
                strcmp(password, file_pass) == 0) {
                auth_ok = 1;
                break;
            }
        }
    }
    fclose(f);

    if (auth_ok) {
        const char *ok = "Authentication successful.\n";
        SSL_write(ssl, ok, strlen(ok));
        strncpy(username_out, username, max_len-1);
        username_out[max_len-1] = '\0';
        ensure_user_dir(username_out);
        fprintf(stderr, "User '%s' authenticated and dir ensured.\n", username_out);
        return 1;
    } else {
        const char *fail = "Authentication failed.\n";
        SSL_write(ssl, fail, strlen(fail));
        return 0;
    }
}
