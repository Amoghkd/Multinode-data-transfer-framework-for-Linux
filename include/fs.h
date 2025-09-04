#ifndef FS_H
#define FS_H

#include <stddef.h>

// List files in user directory
void list_files(const char *username, char *outbuf, size_t outsize);

// Upload a file from buffer to user directory
int upload_file(const char *username, const char *filename, const char *data, size_t len);

// Download a file (caller must free buffer)
int download_file(const char *username, const char *filename, char **outdata, size_t *outlen);

// Delete file
int delete_file(const char *username, const char *filename);

// View first 1024 bytes of file
int view_file(const char *username, const char *filename, char *outbuf, size_t outsize);

#endif
