#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../pwn4cd.h"

#define VALID_A \
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define VALID_B \
    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
#define VALID_UPPER \
    "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"

static int write_temp(char *path, size_t cap, const char *content)
{
    int     fd;
    ssize_t n;
    size_t  len = strlen(content);

    (void)snprintf(path, cap, "/tmp/pwn4c-fw-hash-XXXXXX");
    fd = mkstemp(path);
    if (fd < 0) {
        return -1;
    }
    n = write(fd, content, len);
    (void)close(fd);
    if (n < 0 || (size_t)n != len) {
        (void)unlink(path);
        return -1;
    }
    return 0;
}

static void test_valid_file(void)
{
    daemon_t d;
    char     path[64];

    memset(&d, 0, sizeof(d));
    assert(write_temp(path, sizeof(path), VALID_A "\n") == 0);
    fw_hash_load(&d, path);
    (void)unlink(path);
    assert(strcmp(d.fw_tree_hash, VALID_A) == 0);
    printf("PASS: valid file\n");
}

static void test_symlink_rejected(void)
{
    daemon_t d;
    char     target[64];
    char     link[64];

    memset(&d, 0, sizeof(d));
    assert(write_temp(target, sizeof(target), VALID_A "\n") == 0);
    (void)snprintf(link, sizeof(link), "/tmp/pwn4c-fw-hash-link-%ld",
                   (long)getpid());
    (void)unlink(link);
    assert(symlink(target, link) == 0);
    fw_hash_load(&d, link);
    (void)unlink(link);
    (void)unlink(target);
    assert(strcmp(d.fw_tree_hash, "unknown") == 0);
    printf("PASS: symlink rejected\n");
}

static void test_missing_file(void)
{
    daemon_t d;

    memset(&d, 0, sizeof(d));
    fw_hash_load(&d, "/tmp/pwn4c-fw-hash-does-not-exist");
    assert(strcmp(d.fw_tree_hash, "unknown") == 0);
    printf("PASS: missing file\n");
}

static void test_malformed_content(void)
{
    daemon_t d;
    char     path[64];
    char     non_hex[66];

    memset(non_hex, 'g', 64);
    non_hex[64] = '\n';
    non_hex[65] = '\0';

    memset(&d, 0, sizeof(d));
    assert(write_temp(path, sizeof(path), "abc\n") == 0);
    fw_hash_load(&d, path);
    (void)unlink(path);
    assert(strcmp(d.fw_tree_hash, "unknown") == 0);

    memset(&d, 0, sizeof(d));
    assert(write_temp(path, sizeof(path), VALID_UPPER "\n") == 0);
    fw_hash_load(&d, path);
    (void)unlink(path);
    assert(strcmp(d.fw_tree_hash, "unknown") == 0);

    memset(&d, 0, sizeof(d));
    assert(write_temp(path, sizeof(path), non_hex) == 0);
    fw_hash_load(&d, path);
    (void)unlink(path);
    assert(strcmp(d.fw_tree_hash, "unknown") == 0);

    printf("PASS: malformed content\n");
}

static void test_env_override(void)
{
    daemon_t d;
    char     path[64];

    memset(&d, 0, sizeof(d));
    assert(write_temp(path, sizeof(path), VALID_B "\n") == 0);
    assert(setenv("PWN4C_FW_HASH", path, 1) == 0);
    assert(strcmp(fw_hash_resolve_path(NULL), path) == 0);
    fw_hash_load(&d, fw_hash_resolve_path(NULL));
    assert(strcmp(d.fw_tree_hash, VALID_B) == 0);
    (void)unsetenv("PWN4C_FW_HASH");
    (void)unlink(path);
    printf("PASS: env override\n");
}

static void test_cli_override_precedence(void)
{
    daemon_t d;
    char     env_path[64];
    char     cli_path[64];

    memset(&d, 0, sizeof(d));
    assert(write_temp(env_path, sizeof(env_path), VALID_A "\n") == 0);
    assert(write_temp(cli_path, sizeof(cli_path), VALID_B "\n") == 0);
    assert(setenv("PWN4C_FW_HASH", env_path, 1) == 0);
    assert(strcmp(fw_hash_resolve_path(cli_path), cli_path) == 0);
    fw_hash_load(&d, fw_hash_resolve_path(cli_path));
    assert(strcmp(d.fw_tree_hash, VALID_B) == 0);
    (void)unsetenv("PWN4C_FW_HASH");
    (void)unlink(env_path);
    (void)unlink(cli_path);
    printf("PASS: cli override precedence\n");
}

int main(void)
{
    printf("--- test_fw_hash ---\n");
    test_valid_file();
    test_symlink_rejected();
    test_missing_file();
    test_malformed_content();
    test_env_override();
    test_cli_override_precedence();
    printf("All tests passed.\n");
    return 0;
}
