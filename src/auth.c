#include "auth.h"

#include "crypto_utils.h"

/*
 * Authentication file parser and password verifier.
 *
 * users.auth is intentionally simple for this project: it is loaded once at
 * server startup, then treated as read-only by worker threads. Each record
 * stores username, salt, SHA-256 digest, and account ID. The running server
 * never needs plaintext default passwords; those are only used by init_data to
 * create demo records.
 *
 * Authentication flow:
 *   1. Find the user record by username.
 *   2. Convert that user's stored salt from hex to bytes.
 *   3. Hash the supplied password with the same salt.
 *   4. Compare the computed hash with the stored hash.
 *   5. Return the account ID only on a successful match.
 */

#include <errno.h>
#include <openssl/crypto.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Store a parser/authentication error message in the caller's buffer. */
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

/* Copy a parsed users.auth field without truncation. */
static int copy_field(char *dst, size_t dst_len, const char *src)
{
    int n;

    if (dst == NULL || src == NULL || dst_len == 0u) {
        return -1;
    }

    n = snprintf(dst, dst_len, "%s", src);
    if (n < 0 || (size_t)n >= dst_len) {
        return -1;
    }
    return 0;
}

/* Remove CR/LF line endings before parsing a users.auth row. */
static void strip_newline(char *line)
{
    size_t len = strlen(line);

    while (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r')) {
        line[len - 1u] = '\0';
        len--;
    }
}

/*
 * Load users.auth into memory and validate every field before use.
 *
 * The server fails at startup if the authentication file is malformed. That is
 * safer than accepting requests with partially loaded or invalid credentials.
 */
int load_users(user_db_t *db, const char *path, char *err, size_t err_len)
{
    FILE *fp;
    char line[512];
    unsigned long line_no = 0;

    if (db == NULL || path == NULL) {
        set_error(err, err_len, "invalid user database argument");
        return -1;
    }

    memset(db, 0, sizeof(*db));
    fp = fopen(path, "r");
    if (fp == NULL) {
        set_error(err, err_len, "failed to open %s: %s", path, strerror(errno));
        return -1;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char *saveptr = NULL;
        char *username;
        char *salt_hex;
        char *hash_hex;
        char *account_text;
        char *extra;
        char *end = NULL;
        long account_id;
        unsigned char scratch[SMBS_SHA256_BYTES];
        size_t scratch_len = 0;

        line_no++;
        if (strchr(line, '\n') == NULL && !feof(fp)) {
            set_error(err, err_len, "line %lu in %s is too long", line_no, path);
            (void)fclose(fp);
            return -1;
        }

        strip_newline(line);
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        if (db->count >= SMBS_MAX_USERS) {
            set_error(err, err_len, "too many users in %s", path);
            (void)fclose(fp);
            return -1;
        }

        /*
         * Expected format:
         * username:salt_hex:sha256_hash_hex:account_id
         *
         * strtok_r is used instead of strtok because it keeps parsing state in
         * a local variable. That makes the parser easier to reason about if the
         * code is later reused around threads.
         */
        username = strtok_r(line, ":", &saveptr);
        salt_hex = strtok_r(NULL, ":", &saveptr);
        hash_hex = strtok_r(NULL, ":", &saveptr);
        account_text = strtok_r(NULL, ":", &saveptr);
        extra = strtok_r(NULL, ":", &saveptr);
        if (username == NULL || salt_hex == NULL || hash_hex == NULL ||
            account_text == NULL || extra != NULL) {
            set_error(err, err_len, "line %lu in %s has invalid format", line_no, path);
            (void)fclose(fp);
            return -1;
        }

        /*
         * Validate the salt and hash as real hexadecimal data. The scratch
         * buffer is only used to prove the hex text decodes to the expected
         * number of bytes; the table keeps the original hex strings.
         */
        if (strlen(salt_hex) != SMBS_SALT_HEX_LEN - 1u ||
            hex_to_bytes(salt_hex, scratch, sizeof(scratch), &scratch_len) != 0 ||
            scratch_len != SMBS_SALT_BYTES ||
            strlen(hash_hex) != SMBS_SHA256_HEX_LEN - 1u ||
            hex_to_bytes(hash_hex, scratch, sizeof(scratch), &scratch_len) != 0 ||
            scratch_len != SMBS_SHA256_BYTES) {
            set_error(err, err_len, "line %lu in %s has invalid hex data", line_no, path);
            (void)fclose(fp);
            return -1;
        }

        errno = 0;
        account_id = strtol(account_text, &end, 10);
        if (errno != 0 || end == account_text || *end != '\0' || account_id <= 0 ||
            account_id > 999999999L) {
            set_error(err, err_len, "line %lu in %s has invalid account id", line_no, path);
            (void)fclose(fp);
            return -1;
        }

        if (copy_field(db->users[db->count].username,
                       sizeof(db->users[db->count].username),
                       username) != 0 ||
            copy_field(db->users[db->count].salt_hex,
                       sizeof(db->users[db->count].salt_hex),
                       salt_hex) != 0 ||
            copy_field(db->users[db->count].hash_hex,
                       sizeof(db->users[db->count].hash_hex),
                       hash_hex) != 0) {
            set_error(err, err_len, "line %lu in %s contains an oversized field", line_no, path);
            (void)fclose(fp);
            return -1;
        }
        db->users[db->count].account_id = (int)account_id;
        db->count++;
    }

    if (ferror(fp)) {
        set_error(err, err_len, "failed while reading %s", path);
        (void)fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0) {
        set_error(err, err_len, "failed to close %s", path);
        return -1;
    }
    if (db->count == 0u) {
        set_error(err, err_len, "%s contains no users", path);
        return -1;
    }
    return 0;
}

/*
 * Verify credentials and return the account mapped to the username.
 *
 * The server calls this for login and for every banking operation. Returning
 * the account ID from the stored user record is important because the client is
 * not trusted to choose its own source account.
 */
int authenticate_user(const user_db_t *db,
                      const char *username,
                      const char *password,
                      int *account_id)
{
    char candidate_hash[SMBS_SHA256_HEX_LEN];

    if (db == NULL || username == NULL || password == NULL || account_id == NULL) {
        return 0;
    }

    for (size_t i = 0; i < db->count; i++) {
        const user_record_t *user = &db->users[i];

        if (strncmp(user->username, username, SMBS_MAX_USERNAME) != 0) {
            continue;
        }
        /*
         * Authentication: recompute SHA-256(salt || supplied_password). The
         * salt is stored as hex in users.auth but converted back to binary by
         * sha256_salt_password_hex before hashing.
         */
        if (sha256_salt_password_hex(user->salt_hex,
                                     password,
                                     candidate_hash,
                                     sizeof(candidate_hash)) != 0) {
            return 0;
        }
        /* Constant-time digest comparison avoids early-exit string matching. */
        if (CRYPTO_memcmp(candidate_hash, user->hash_hex, SMBS_SHA256_HEX_LEN - 1u) == 0) {
            *account_id = user->account_id;
            OPENSSL_cleanse(candidate_hash, sizeof(candidate_hash));
            return 1;
        }
        OPENSSL_cleanse(candidate_hash, sizeof(candidate_hash));
        return 0;
    }

    return 0;
}

/*
 * Generate and write one salted SHA-256 user record during initialization.
 *
 * The plaintext password appears only in init_data's default account table and
 * in this function's argument while the demo data is being generated. The file
 * written to disk receives only the salt and the hash.
 */
int write_user_record(FILE *fp,
                      const char *username,
                      const char *password,
                      int account_id,
                      char *err,
                      size_t err_len)
{
    unsigned char salt[SMBS_SALT_BYTES];
    char salt_hex[SMBS_SALT_HEX_LEN];
    char hash_hex[SMBS_SHA256_HEX_LEN];
    int rc = -1;

    if (fp == NULL || username == NULL || password == NULL || account_id <= 0) {
        set_error(err, err_len, "invalid user record argument");
        return -1;
    }
    if (strlen(username) == 0u || strlen(username) >= SMBS_MAX_USERNAME ||
        strlen(password) == 0u || strlen(password) >= SMBS_MAX_PASSWORD) {
        set_error(err, err_len, "username or password is outside supported length");
        return -1;
    }
    /*
     * Initialization: each user receives a fresh random salt before hashing.
     * This means two users with the same password would still have different
     * stored hash values.
     */
    if (generate_random_bytes(salt, sizeof(salt)) != 0 ||
        bytes_to_hex(salt, sizeof(salt), salt_hex, sizeof(salt_hex)) != 0 ||
        sha256_salt_password_hex(salt_hex, password, hash_hex, sizeof(hash_hex)) != 0) {
        set_error(err, err_len, "failed to generate salted password hash");
        goto cleanup;
    }
    if (fprintf(fp, "%s:%s:%s:%d\n", username, salt_hex, hash_hex, account_id) < 0) {
        set_error(err, err_len, "failed to write user record");
        goto cleanup;
    }

    rc = 0;

cleanup:
    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(salt_hex, sizeof(salt_hex));
    OPENSSL_cleanse(hash_hex, sizeof(hash_hex));
    return rc;
}
