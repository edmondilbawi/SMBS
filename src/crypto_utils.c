#include "crypto_utils.h"

/*
 * OpenSSL-backed cryptographic utilities.
 *
 * Password hashing and encrypted account storage are kept in this file so the
 * server/account logic can focus on synchronization. Account files are never
 * stored as plaintext; they are serialized as a small balance string, encrypted
 * with AES-256-CBC, and written with a fresh random IV each time.
 *
 * This is encryption at rest prevents someone from opening an account file
 * and directly reading "1000.00". It does not try
 * to be a full production banking storage layer.
 */

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/*
 * Account file format:
 *   "SMBSACCT1\n" || 16-byte IV || AES-256-CBC ciphertext
 *
 * The header helps detect a wrong or corrupted file before decryption. The IV
 * is stored with the file because it is needed for decryption but is not secret.
 */
#define ACCOUNT_FILE_MAGIC "SMBSACCT1\n"
#define ACCOUNT_FILE_MAGIC_LEN (sizeof(ACCOUNT_FILE_MAGIC) - 1u)

/*
 * Account plaintext is only a small balance string, so a 4 KiB upper limit is
 * more than enough and protects the stack buffers from unexpectedly large
 * files.
 */
#define ACCOUNT_FILE_MAX_BYTES 4096

/* Store a crypto/storage error message in the caller's buffer. */
static void set_error(char *err, size_t err_len, const char *fmt, ...)
{
    if (err == NULL || err_len == 0u) {
        return;
    }

    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(err, err_len, fmt, ap);
    va_end(ap);
}

/*
 * Read an exact byte count from a regular file unless EOF or error occurs.
 *
 * Regular-file reads can still be interrupted by signals or return fewer bytes
 * than requested, so this helper loops until the requested count is satisfied.
 */
static ssize_t read_full_fd(int fd, void *buf, size_t count)
{
    unsigned char *cursor = (unsigned char *)buf;
    size_t total = 0;

    while (total < count) {
        ssize_t n = read(fd, cursor + total, count - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }

    return (ssize_t)total;
}

/*
 * Write an exact byte count to a regular file unless an error occurs.
 *
 * This is used for keys and encrypted account files so a short write cannot be
 * mistaken for a successful save.
 */
static ssize_t write_full_fd(int fd, const void *buf, size_t count)
{
    const unsigned char *cursor = (const unsigned char *)buf;
    size_t total = 0;

    while (total < count) {
        ssize_t n = write(fd, cursor + total, count - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }

    return (ssize_t)total;
}

/* Convert one hexadecimal character to its numeric value. */
static int hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/* Generate cryptographically secure random bytes with OpenSSL RAND_bytes. */
int generate_random_bytes(unsigned char *buf, size_t len)
{
    if (buf == NULL || len > (size_t)INT_MAX) {
        return -1;
    }

    return RAND_bytes(buf, (int)len) == 1 ? 0 : -1;
}

/* Convert binary bytes to lowercase hexadecimal text. */
int bytes_to_hex(const unsigned char *bytes, size_t len, char *hex, size_t hex_len)
{
    static const char digits[] = "0123456789abcdef";

    if (bytes == NULL || hex == NULL || hex_len < (len * 2u) + 1u) {
        return -1;
    }

    for (size_t i = 0; i < len; i++) {
        hex[i * 2u] = digits[(bytes[i] >> 4) & 0x0Fu];
        hex[(i * 2u) + 1u] = digits[bytes[i] & 0x0Fu];
    }
    hex[len * 2u] = '\0';
    return 0;
}

/* Convert hexadecimal text to binary bytes. */
int hex_to_bytes(const char *hex, unsigned char *bytes, size_t bytes_cap, size_t *bytes_len)
{
    size_t hex_len;

    if (hex == NULL || bytes == NULL) {
        return -1;
    }

    hex_len = strlen(hex);
    if ((hex_len % 2u) != 0u || (hex_len / 2u) > bytes_cap) {
        return -1;
    }

    for (size_t i = 0; i < hex_len; i += 2u) {
        int hi = hex_value(hex[i]);
        int lo = hex_value(hex[i + 1u]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        bytes[i / 2u] = (unsigned char)((hi << 4) | lo);
    }

    if (bytes_len != NULL) {
        *bytes_len = hex_len / 2u;
    }
    return 0;
}

/*
 * Hash a password with its per-user binary salt and return the digest as hex.
 *
 * The hash is one-way: during login we recompute and compare it, but we never
 * recover the original password from users.auth.
 */
int sha256_salt_password_hex(const char *salt_hex,
                             const char *password,
                             char *hash_hex,
                             size_t hash_hex_len)
{
    unsigned char salt[SMBS_SALT_BYTES];
    unsigned char hash[SMBS_SHA256_BYTES];
    size_t salt_len = 0;
    unsigned int digest_len = 0;
    EVP_MD_CTX *ctx;
    int rc = -1;

    if (salt_hex == NULL || password == NULL || hash_hex == NULL) {
        return -1;
    }
    if (hex_to_bytes(salt_hex, salt, sizeof(salt), &salt_len) != 0 ||
        salt_len != sizeof(salt)) {
        return -1;
    }

    ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        return -1;
    }

    /*
     * Password hashing: SHA-256 over binary salt followed by password bytes.
     * The salt is prepended so the same password hashes differently for each
     * user record.
     */
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
        EVP_DigestUpdate(ctx, salt, salt_len) == 1 &&
        EVP_DigestUpdate(ctx, password, strlen(password)) == 1 &&
        EVP_DigestFinal_ex(ctx, hash, &digest_len) == 1 &&
        digest_len == SMBS_SHA256_BYTES &&
        bytes_to_hex(hash, sizeof(hash), hash_hex, hash_hex_len) == 0) {
        rc = 0;
    }

    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(hash, sizeof(hash));
    EVP_MD_CTX_free(ctx);
    return rc;
}

/*
 * Create the random AES-256 master key used for account file encryption.
 *
 * The key is generated once by init_data and stored with 0600 permissions. The
 * server later loads this same key to decrypt and update account balances.
 */
int create_master_key(const char *path)
{
    unsigned char key[SMBS_AES_KEY_BYTES];
    int fd;
    int rc = -1;

    if (path == NULL || generate_random_bytes(key, sizeof(key)) != 0) {
        return -1;
    }

    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        OPENSSL_cleanse(key, sizeof(key));
        return -1;
    }
    if (fchmod(fd, 0600) != 0) {
        (void)close(fd);
        OPENSSL_cleanse(key, sizeof(key));
        return -1;
    }

    if (write_full_fd(fd, key, sizeof(key)) == (ssize_t)sizeof(key) && fsync(fd) == 0) {
        rc = 0;
    }

    if (close(fd) != 0) {
        rc = -1;
    }

    OPENSSL_cleanse(key, sizeof(key));
    return rc;
}

/*
 * Load the AES-256 master key and reject files with the wrong length.
 *
 * Reading an extra byte after the expected key length checks that the key file
 * contains exactly 32 bytes, not a truncated or accidentally extended value.
 */
int load_master_key(const char *path, unsigned char key[SMBS_AES_KEY_BYTES])
{
    unsigned char extra = 0;
    ssize_t n;
    int fd;
    int rc = -1;

    if (path == NULL || key == NULL) {
        return -1;
    }

    /* master.key loading: the AES-256 key is read from the init-generated file. */
    fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }

    if (read_full_fd(fd, key, SMBS_AES_KEY_BYTES) != (ssize_t)SMBS_AES_KEY_BYTES) {
        goto cleanup;
    }

    do {
        n = read(fd, &extra, 1u);
    } while (n < 0 && errno == EINTR);

    if (n == 0) {
        rc = 0;
    }

cleanup:
    if (close(fd) != 0) {
        rc = -1;
    }
    if (rc != 0) {
        OPENSSL_cleanse(key, SMBS_AES_KEY_BYTES);
    }
    return rc;
}

/*
 * Parse decrypted balance text and enforce valid balance limits.
 *
 * Decryption only proves that bytes came out of AES. The plaintext still needs
 * normal input validation before account.c trusts it as a balance.
 */
static int parse_balance_text(const char *text, double *balance, char *err, size_t err_len)
{
    char *end = NULL;
    double value;

    errno = 0;
    value = strtod(text, &end);
    if (end == text || errno == ERANGE) {
        set_error(err, err_len, "invalid balance text in encrypted account file");
        return -1;
    }

    while (end != NULL && *end != '\0') {
        if (!isspace((unsigned char)*end)) {
            set_error(err, err_len, "unexpected trailing balance data");
            return -1;
        }
        end++;
    }

    if (!(value >= 0.0) || value > SMBS_MAX_BALANCE) {
        set_error(err, err_len, "decrypted balance is outside valid range");
        return -1;
    }

    *balance = value;
    return 0;
}

/*
 * Encrypt one balance and replace its account file.
 *
 * The caller must already hold the correct account mutex. This function only
 * handles the storage step: format the balance, encrypt it, write a temporary
 * file, fsync it, and rename it over the old account file.
 */
int encrypt_balance_to_file(const char *path,
                            double balance,
                            const unsigned char key[SMBS_AES_KEY_BYTES],
                            char *err,
                            size_t err_len)
{
    unsigned char iv[SMBS_AES_IV_BYTES];
    unsigned char ciphertext[128];
    char plaintext[64];
    char tmp_path[SMBS_MAX_PATH];
    EVP_CIPHER_CTX *ctx = NULL;
    int len = 0;
    int total_len = 0;
    int fd = -1;
    int n;
    int rc = -1;

    if (path == NULL || key == NULL) {
        set_error(err, err_len, "missing encryption argument");
        return -1;
    }
    if (!(balance >= 0.0) || balance > SMBS_MAX_BALANCE) {
        set_error(err, err_len, "balance is outside valid range");
        return -1;
    }
    /*
     * The plaintext is intentionally tiny and predictable. Confidentiality
     * comes from encrypting it before writing to disk, not from hiding the file
     * format.
     */
    n = snprintf(plaintext, sizeof(plaintext), "%.2f\n", balance);
    if (n < 0 || (size_t)n >= sizeof(plaintext)) {
        set_error(err, err_len, "balance text is too large");
        return -1;
    }
    n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", path, (long)getpid());
    if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
        set_error(err, err_len, "temporary account path is too long");
        return -1;
    }
    if (generate_random_bytes(iv, sizeof(iv)) != 0) {
        set_error(err, err_len, "failed to generate account IV");
        return -1;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        set_error(err, err_len, "failed to allocate cipher context");
        goto cleanup;
    }

    /*
     * AES encryption: balance plaintext is encrypted with AES-256-CBC.
     * A new IV is stored beside the ciphertext on every write. The IV is not
     * secret, but it must be unpredictable to prevent repeated plaintext from
     * producing repeated ciphertext.
     */
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) != 1 ||
        EVP_EncryptUpdate(ctx,
                          ciphertext,
                          &len,
                          (const unsigned char *)plaintext,
                          (int)strlen(plaintext)) != 1) {
        set_error(err, err_len, "AES encryption failed");
        goto cleanup;
    }
    total_len = len;

    if (EVP_EncryptFinal_ex(ctx, ciphertext + total_len, &len) != 1) {
        set_error(err, err_len, "AES encryption finalization failed");
        goto cleanup;
    }
    total_len += len;

    /*
     * Write to a temporary file first. If encryption or writing fails, the old
     * account file remains in place.
     */
    fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        set_error(err, err_len, "failed to open temporary account file: %s", strerror(errno));
        goto cleanup;
    }

    if (write_full_fd(fd, ACCOUNT_FILE_MAGIC, ACCOUNT_FILE_MAGIC_LEN) !=
            (ssize_t)ACCOUNT_FILE_MAGIC_LEN ||
        write_full_fd(fd, iv, sizeof(iv)) != (ssize_t)sizeof(iv) ||
        write_full_fd(fd, ciphertext, (size_t)total_len) != (ssize_t)total_len ||
        fsync(fd) != 0) {
        set_error(err, err_len, "failed to write encrypted account file: %s", strerror(errno));
        goto cleanup;
    }

    if (close(fd) != 0) {
        fd = -1;
        set_error(err, err_len, "failed to close temporary account file: %s", strerror(errno));
        goto cleanup;
    }
    fd = -1;

    /*
     * Replace the old account file with rename after the temporary file has
     * been fully written and fsynced. This makes each single-account file
     * replacement atomic at the filesystem namespace level.
     */
    if (rename(tmp_path, path) != 0) {
        set_error(err, err_len, "failed to replace account file: %s", strerror(errno));
        goto cleanup;
    }

    rc = 0;

cleanup:
    if (fd >= 0) {
        (void)close(fd);
    }
    if (rc != 0) {
        (void)unlink(tmp_path);
    }
    OPENSSL_cleanse(plaintext, sizeof(plaintext));
    OPENSSL_cleanse(ciphertext, sizeof(ciphertext));
    OPENSSL_cleanse(iv, sizeof(iv));
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}

/*
 * Decrypt one account file and return its balance as a double.
 *
 * The decrypted plaintext is kept only in local memory and cleansed before the
 * function returns. account.c calls this inside the account mutex, so readers
 * and writers do not race with file replacement.
 */
int decrypt_balance_from_file(const char *path,
                              const unsigned char key[SMBS_AES_KEY_BYTES],
                              double *balance,
                              char *err,
                              size_t err_len)
{
    unsigned char filebuf[ACCOUNT_FILE_MAX_BYTES];
    unsigned char plaintext[ACCOUNT_FILE_MAX_BYTES];
    const unsigned char *iv;
    const unsigned char *ciphertext;
    size_t cipher_len;
    size_t file_size;
    struct stat st;
    EVP_CIPHER_CTX *ctx = NULL;
    int fd = -1;
    int len = 0;
    int total_len = 0;
    int rc = -1;

    if (path == NULL || key == NULL || balance == NULL) {
        set_error(err, err_len, "missing decryption argument");
        return -1;
    }

    fd = open(path, O_RDONLY);
    if (fd < 0) {
        set_error(err, err_len, "failed to open account file: %s", strerror(errno));
        return -1;
    }
    if (fstat(fd, &st) != 0) {
        set_error(err, err_len, "failed to stat account file: %s", strerror(errno));
        goto cleanup;
    }
    if (st.st_size <= (off_t)(ACCOUNT_FILE_MAGIC_LEN + SMBS_AES_IV_BYTES) ||
        st.st_size > (off_t)sizeof(filebuf)) {
        set_error(err, err_len, "encrypted account file has invalid size");
        goto cleanup;
    }
    file_size = (size_t)st.st_size;
    if (read_full_fd(fd, filebuf, file_size) != (ssize_t)file_size) {
        set_error(err, err_len, "failed to read encrypted account file");
        goto cleanup;
    }
    if (memcmp(filebuf, ACCOUNT_FILE_MAGIC, ACCOUNT_FILE_MAGIC_LEN) != 0) {
        set_error(err, err_len, "encrypted account file header is invalid");
        goto cleanup;
    }

    iv = filebuf + ACCOUNT_FILE_MAGIC_LEN;
    ciphertext = iv + SMBS_AES_IV_BYTES;
    cipher_len = file_size - ACCOUNT_FILE_MAGIC_LEN - SMBS_AES_IV_BYTES;

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        set_error(err, err_len, "failed to allocate cipher context");
        goto cleanup;
    }

    /*
     * AES decryption: callers in account.c perform this while account locks are
     * held, so no worker can read a file while another worker is replacing it.
     */
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) != 1 ||
        EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, (int)cipher_len) != 1) {
        set_error(err, err_len, "AES decryption failed");
        goto cleanup;
    }
    total_len = len;

    if (EVP_DecryptFinal_ex(ctx, plaintext + total_len, &len) != 1) {
        set_error(err, err_len, "AES decryption finalization failed; file may be corrupted");
        goto cleanup;
    }
    total_len += len;
    if (total_len >= (int)sizeof(plaintext)) {
        set_error(err, err_len, "decrypted account data is too large");
        goto cleanup;
    }
    plaintext[total_len] = '\0';

    if (parse_balance_text((const char *)plaintext, balance, err, err_len) != 0) {
        goto cleanup;
    }

    rc = 0;

cleanup:
    if (fd >= 0) {
        (void)close(fd);
    }
    OPENSSL_cleanse(filebuf, sizeof(filebuf));
    OPENSSL_cleanse(plaintext, sizeof(plaintext));
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}
