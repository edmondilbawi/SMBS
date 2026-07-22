#include "auth.h"
#include "crypto_utils.h"
#include "main.h"

/*
 * Demo data initializer.
 *
 * init_data creates the local files needed by the server:
 * - data/master.key: random AES-256 key used for encrypted account files.
 * - data/users.auth: usernames, per-user salts, password hashes, account IDs.
 * - data/accounts/ACCOUNT_ID.acct: AES-encrypted starting balances.
 *
 * This program is intentionally separate from the server. The server loads
 * already-created credentials and account files, which makes the normal runtime
 * path clearer for the operating-systems demo.
 *
 * Important presentation point:
 * The default passwords are visible here only so the demo can be repeated.
 * They are not written to users.auth as plaintext. users.auth stores a random
 * salt and a SHA-256 hash for each password.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

typedef struct {
    const char *username;
    const char *password;
    int account_id;
    double balance;
} default_account_t;

/* Default demo accounts used by make init and make demo. */
static const default_account_t DEFAULT_ACCOUNTS[] = {
    {"alice", "alice123", 1001, 1000.00},
    {"bob", "bob123", 1002, 1000.00},
    {"charlie", "charlie123", 1003, 1000.00},
    {"diana", "diana123", 1004, 1000.00},
    {"eric", "eric123", 1005, 1000.00},
};

/*
 * Create a private directory if it does not already exist.
 *
 * data/ and data/accounts/ contain sensitive demo files, so the initializer
 * creates them with owner-only permissions where the platform supports it.
 */
static int ensure_directory(const char *path)
{
    struct stat st;

    if (mkdir(path, 0700) == 0) {
        return 0;
    }
    if (errno != EEXIST) {
        fprintf(stderr, "Failed to create directory %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "%s exists but is not a directory.\n", path);
        return -1;
    }
    return 0;
}

/* Open a text file with 0600 permissions for sensitive generated data. */
static FILE *open_private_text_file(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    FILE *fp;

    if (fd < 0) {
        fprintf(stderr, "Failed to open %s: %s\n", path, strerror(errno));
        return NULL;
    }
    if (fchmod(fd, 0600) != 0) {
        fprintf(stderr, "Failed to secure permissions for %s: %s\n", path, strerror(errno));
        (void)close(fd);
        return NULL;
    }

    fp = fdopen(fd, "w");
    if (fp == NULL) {
        fprintf(stderr, "Failed to fdopen %s: %s\n", path, strerror(errno));
        (void)close(fd);
        return NULL;
    }
    return fp;
}

/*
 * Generate all persistent demo state required before the server starts.
 *
 * Steps:
 * 1. Create data/ and data/accounts/.
 * 2. Generate the AES master key.
 * 3. Write salted password-hash records to users.auth.
 * 4. Create one encrypted account file per default account.
 */
int main(void)
{
    unsigned char key[SMBS_AES_KEY_BYTES];
    FILE *users_fp = NULL;
    char err[SMBS_MAX_MESSAGE];
    int rc = EXIT_FAILURE;

    if (ensure_directory(SMBS_DATA_DIR) != 0 || ensure_directory(SMBS_ACCOUNTS_DIR) != 0) {
        return EXIT_FAILURE;
    }
    if (create_master_key(SMBS_MASTER_KEY_FILE) != 0) {
        fprintf(stderr, "Failed to create %s\n", SMBS_MASTER_KEY_FILE);
        return EXIT_FAILURE;
    }
    if (load_master_key(SMBS_MASTER_KEY_FILE, key) != 0) {
        fprintf(stderr, "Failed to reload %s\n", SMBS_MASTER_KEY_FILE);
        return EXIT_FAILURE;
    }

    users_fp = open_private_text_file(SMBS_USERS_FILE);
    if (users_fp == NULL) {
        goto cleanup;
    }

    for (size_t i = 0; i < sizeof(DEFAULT_ACCOUNTS) / sizeof(DEFAULT_ACCOUNTS[0]); i++) {
        char account_path[SMBS_MAX_PATH];
        const default_account_t *acct = &DEFAULT_ACCOUNTS[i];
        int n;

        /*
         * write_user_record generates a fresh salt and stores only the salted
         * hash. The plaintext demo password is not written to users.auth.
         */
        if (write_user_record(users_fp,
                              acct->username,
                              acct->password,
                              acct->account_id,
                              err,
                              sizeof(err)) != 0) {
            fprintf(stderr, "Failed to write user %s: %s\n", acct->username, err);
            goto cleanup;
        }

        n = snprintf(account_path,
                     sizeof(account_path),
                     "%s/%d.acct",
                     SMBS_ACCOUNTS_DIR,
                     acct->account_id);
        if (n < 0 || (size_t)n >= sizeof(account_path)) {
            fprintf(stderr, "Account path is too long for %d\n", acct->account_id);
            goto cleanup;
        }
        /*
         * Starting balances are encrypted immediately. Opening an account file
         * directly should not show a readable value such as 1000.00.
         */
        if (encrypt_balance_to_file(account_path, acct->balance, key, err, sizeof(err)) != 0) {
            fprintf(stderr, "Failed to create account %d: %s\n", acct->account_id, err);
            goto cleanup;
        }
    }

    if (fclose(users_fp) != 0) {
        users_fp = NULL;
        fprintf(stderr, "Failed to close %s\n", SMBS_USERS_FILE);
        goto cleanup;
    }
    users_fp = NULL;

    printf("Initialized SMBS data.\n");
    printf("Users file: %s\n", SMBS_USERS_FILE);
    printf("Master key: %s\n", SMBS_MASTER_KEY_FILE);
    printf("Encrypted accounts directory: %s\n\n", SMBS_ACCOUNTS_DIR);
    printf("Default test users:\n");
    for (size_t i = 0; i < sizeof(DEFAULT_ACCOUNTS) / sizeof(DEFAULT_ACCOUNTS[0]); i++) {
        printf("  %-7s password=%-10s account=%d balance=%.2f\n",
               DEFAULT_ACCOUNTS[i].username,
               DEFAULT_ACCOUNTS[i].password,
               DEFAULT_ACCOUNTS[i].account_id,
               DEFAULT_ACCOUNTS[i].balance);
    }

    rc = EXIT_SUCCESS;

cleanup:
    if (users_fp != NULL) {
        (void)fclose(users_fp);
    }
    return rc;
}
