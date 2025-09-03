#include "fs.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>

#define BASE_DIR "../server_storage/"

static void build_path(const char *username, const char *filename, char *out, size_t outsize) {
    if (filename)
        snprintf(out, outsize, "%s%s/%s", BASE_DIR, username, filename);
    else
        snprintf(out, outsize, "%s%s", BASE_DIR, username);
}

void list_files(const char *username, char *outbuf, size_t outsize) {
    char path[512];
    build_path(username, NULL, path, sizeof(path));
    DIR *dir = opendir(path);
    if (!dir) {
        snprintf(outbuf, outsize, "Error opening directory\n");
        return;
    }

    struct dirent *entry;
    size_t used = 0;
    outbuf[0] = '\0';
    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_type == DT_REG) {
            used += snprintf(outbuf + used, outsize - used, "%s\n", entry->d_name);
            if (used >= outsize) break;
        }
    }
    closedir(dir);
}

int upload_file(const char *username, const char *filename, const char *data, size_t len) {
    char path[512];
    build_path(username, filename, path, sizeof(path));
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    fwrite(data, 1, len, f);
    fclose(f);
    return 0;
}

int download_file(const char *username, const char *filename, char **outdata, size_t *outlen) {
    char path[512];
    build_path(username, filename, path, sizeof(path));
    FILE *f = fopen(path, "rb");
    if (!f) return -1;

    fseek(f, 0, SEEK_END);
    *outlen = ftell(f);
    rewind(f);

    *outdata = malloc(*outlen);
    if (!*outdata) {
        fclose(f);
        return -1;
    }
    fread(*outdata, 1, *outlen, f);
    fclose(f);
    return 0;
}

int delete_file(const char *username, const char *filename) {
    char path[512];
    build_path(username, filename, path, sizeof(path));
    return remove(path);
}

int view_file(const char *username, const char *filename, char *outbuf, size_t outsize) {
    char path[512];
    build_path(username, filename, path, sizeof(path));
    FILE *f = fopen(path, "rb");
    if (!f) return -1;

    size_t n = fread(outbuf, 1, outsize, f);
    outbuf[n] = '\0';
    fclose(f);
    return 0;
}
