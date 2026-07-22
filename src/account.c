#include "account.h"

#include "crypto_utils.h"

/*
 * Account transaction implementation.
 *
 * This module contains the critical sections for the project. Account files are
 * encrypted on disk, but encryption alone does not protect correctness under
 * concurrency. Each operation must lock the relevant account mutex before it
 * decrypts, reads, validates, modifies, re-encrypts, and writes the account
 * file.
 *
 * Why the lock covers the whole file sequence:
 *   If two withdrawals from Alice both read the old balance before either one
 *   writes, both can incorrectly approve. The mutex prevents that by making the
 *   second worker wait until the first worker has finished saving the new
 *   encrypted balance.
 *
 * Synchronization rules:
 * - One mutex protects one account file and its logical balance.
 * - Balance checks use the same mutex as writers so readers cannot starve
 *   writers through a reader-priority policy.
 * - Transfers lock both accounts in ascending account_id order. This resource
 *   ordering removes circular wait, preventing opposite-direction transfers
 *   from deadlocking.
 */

#include <errno.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/*
 * Logging is not part of the banking critical section, but concurrent workers
 * can print at the same time. This mutex keeps the demo log readable.
 */
static pthread_mutex_t g_account_log_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Store an operation-specific error message in the caller's buffer. */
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

/* Serialize account log lines emitted by concurrent server workers. */
static void account_log(const char *fmt, ...)
{
    va_list ap;

    (void)pthread_mutex_lock(&g_account_log_mutex);
    va_start(ap, fmt);
    (void)vfprintf(stdout, fmt, ap);
    va_end(ap);
    (void)fputc('\n', stdout);
    (void)fflush(stdout);
    (void)pthread_mutex_unlock(&g_account_log_mutex);
}

/* Find a mutable account record by account ID. */
static account_t *find_account(account_store_t *store, int account_id)
{
    if (store == NULL) {
        return NULL;
    }

    for (size_t i = 0; i < store->count; i++) {
        if (store->accounts[i].account_id == account_id) {
            return &store->accounts[i];
        }
    }
    return NULL;
}

/* Find a read-only account record by account ID. */
static const account_t *find_account_const(const account_store_t *store, int account_id)
{
    if (store == NULL) {
        return NULL;
    }

    for (size_t i = 0; i < store->count; i++) {
        if (store->accounts[i].account_id == account_id) {
            return &store->accounts[i];
        }
    }
    return NULL;
}

/* Validate money input before any account lock is acquired. */
static int valid_amount(double amount)
{
    double cents;

    /*
     * Balances are persisted with exactly two decimal places, so accepting
     * fractions of a cent would make the in-memory result differ from the
     * value read back from disk. Keep every transaction on the same cent grid.
     */
    if (!isfinite(amount) || amount <= 0.0 || amount > SMBS_MAX_AMOUNT) {
        return 0;
    }

    cents = amount * 100.0;
    return fabs(cents - round(cents)) < 1e-7;
}

/*
 * Load account metadata and initialize one mutex per account.
 *
 * The server calls this once at startup after loading users.auth. Each unique
 * account ID gets a path and a pthread mutex. The encrypted account file must
 * already exist because init_data is responsible for creating demo state before
 * the server starts.
 */
int account_store_init(account_store_t *store,
                       const int *account_ids,
                       size_t account_count,
                       const char *accounts_dir,
                       const char *master_key_path,
                       char *err,
                       size_t err_len)
{
    if (store == NULL || account_ids == NULL || accounts_dir == NULL || master_key_path == NULL) {
        set_error(err, err_len, "invalid account store argument");
        return -1;
    }
    if (account_count == 0u || account_count > SMBS_MAX_ACCOUNTS) {
        set_error(err, err_len, "invalid account count");
        return -1;
    }

    memset(store, 0, sizeof(*store));
    if (load_master_key(master_key_path, store->master_key) != 0) {
        set_error(err, err_len, "failed to load %s; run make init first", master_key_path);
        return -1;
    }

    for (size_t i = 0; i < account_count; i++) {
        int n;

        /*
         * Account IDs are collected from authenticated user records. This loop
         * still validates duplicates and invalid IDs so the server fails closed
         * if users.auth is malformed.
         */
        if (account_ids[i] <= 0 || find_account(store, account_ids[i]) != NULL) {
            set_error(err, err_len, "invalid or duplicate account id %d", account_ids[i]);
            account_store_destroy(store);
            return -1;
        }

        store->accounts[store->count].account_id = account_ids[i];
        n = snprintf(store->accounts[store->count].path,
                     sizeof(store->accounts[store->count].path),
                     "%s/%d.acct",
                     accounts_dir,
                     account_ids[i]);
        if (n < 0 || (size_t)n >= sizeof(store->accounts[store->count].path)) {
            set_error(err, err_len, "account path is too long for %d", account_ids[i]);
            account_store_destroy(store);
            return -1;
        }
        if (access(store->accounts[store->count].path, R_OK | W_OK) != 0) {
            set_error(err,
                      err_len,
                      "account file %s is not readable and writable: %s",
                      store->accounts[store->count].path,
                      strerror(errno));
            account_store_destroy(store);
            return -1;
        }
        /*
         * This is the per-account mutex required by the project. It protects
         * the logical balance and the encrypted file for this one account.
         */
        if (pthread_mutex_init(&store->accounts[store->count].mutex, NULL) != 0) {
            set_error(err, err_len, "failed to initialize mutex for account %d", account_ids[i]);
            account_store_destroy(store);
            return -1;
        }
        store->count++;
    }

    return 0;
}

/* Destroy account mutexes during server shutdown. */
void account_store_destroy(account_store_t *store)
{
    if (store == NULL) {
        return;
    }

    for (size_t i = 0; i < store->count; i++) {
        (void)pthread_mutex_destroy(&store->accounts[i].mutex);
    }
    memset(store, 0, sizeof(*store));
}

/* Return whether an account ID is present in the store. */
int account_exists(const account_store_t *store, int account_id)
{
    return find_account_const(store, account_id) != NULL;
}

/*
 * Read a balance while holding the account mutex.
 *
 * Even a balance check enters the critical section. Without this, a reader
 * could try to decrypt an account file while a writer is replacing it, or it
 * could observe a value in the middle of a transaction.
 */
int account_get_balance(account_store_t *store,
                        int account_id,
                        double *balance,
                        char *err,
                        size_t err_len)
{
    account_t *account = find_account(store, account_id);
    int rc = -1;

    if (account == NULL || balance == NULL) {
        set_error(err, err_len, "account %d does not exist", account_id);
        return -1;
    }

    /*
     * The encrypted account file is decrypted and read while the account
     * mutex is held, so no writer can race with the balance check.
     */
    if (pthread_mutex_lock(&account->mutex) != 0) {
        set_error(err, err_len, "failed to lock account %d", account_id);
        return -1;
    }
    account_log("[lock] account %d acquired for balance check", account_id);

    if (decrypt_balance_from_file(account->path, store->master_key, balance, err, err_len) == 0) {
        rc = 0;
    }

    account_log("[unlock] account %d released after balance check", account_id);
    if (pthread_mutex_unlock(&account->mutex) != 0) {
        set_error(err, err_len, "failed to unlock account %d", account_id);
        return -1;
    }
    return rc;
}

/*
 * Deposit money through an encrypted read-modify-write critical section.
 *
 * Deposit is simpler than withdrawal because it does not check available
 * funds, but it still needs the same mutex protection to avoid lost updates.
 * Two deposits to the same account must happen one after the other.
 */
int account_deposit(account_store_t *store,
                    int account_id,
                    double amount,
                    double *new_balance,
                    char *err,
                    size_t err_len)
{
    account_t *account = find_account(store, account_id);
    double balance = 0.0;
    int rc = -1;

    if (account == NULL || new_balance == NULL) {
        set_error(err, err_len, "account %d does not exist", account_id);
        return -1;
    }
    if (!valid_amount(amount)) {
        set_error(err,
                  err_len,
                  "amount must be positive, no more than %.2f, and use at most two decimals",
                  SMBS_MAX_AMOUNT);
        return -1;
    }

    /*
     * The account file is decrypted, read, modified, re-encrypted, and saved
     * while the account mutex is held to prevent race conditions.
     */
    if (pthread_mutex_lock(&account->mutex) != 0) {
        set_error(err, err_len, "failed to lock account %d", account_id);
        return -1;
    }
    account_log("[lock] account %d acquired for deposit %.2f", account_id, amount);

    if (decrypt_balance_from_file(account->path, store->master_key, &balance, err, err_len) != 0) {
        goto cleanup;
    }
    if (balance + amount > SMBS_MAX_BALANCE) {
        set_error(err, err_len, "deposit would exceed the maximum supported balance");
        goto cleanup;
    }
    balance += amount;
    if (encrypt_balance_to_file(account->path, balance, store->master_key, err, err_len) != 0) {
        goto cleanup;
    }
    *new_balance = balance;
    rc = 0;

cleanup:
    account_log("[unlock] account %d released after deposit", account_id);
    if (pthread_mutex_unlock(&account->mutex) != 0) {
        set_error(err, err_len, "failed to unlock account %d", account_id);
        return -1;
    }
    return rc;
}

/*
 * Withdraw money through an encrypted read-validate-write critical section.
 *
 * The important rule is that the insufficient-funds check and the balance
 * update happen while holding the same lock. That makes the withdrawal atomic:
 * it either sees enough money and saves the new encrypted balance, or it fails
 * without modifying the file.
 */
int account_withdraw(account_store_t *store,
                     int account_id,
                     double amount,
                     double *new_balance,
                     char *err,
                     size_t err_len)
{
    account_t *account = find_account(store, account_id);
    double balance = 0.0;
    int rc = -1;

    if (account == NULL || new_balance == NULL) {
        set_error(err, err_len, "account %d does not exist", account_id);
        return -1;
    }
    if (!valid_amount(amount)) {
        set_error(err,
                  err_len,
                  "amount must be positive, no more than %.2f, and use at most two decimals",
                  SMBS_MAX_AMOUNT);
        return -1;
    }

    /*
     * The account file is decrypted, read, validated, modified, re-encrypted,
     * and saved while the account mutex is held.
     */
    if (pthread_mutex_lock(&account->mutex) != 0) {
        set_error(err, err_len, "failed to lock account %d", account_id);
        return -1;
    }
    account_log("[lock] account %d acquired for withdrawal %.2f", account_id, amount);

    if (decrypt_balance_from_file(account->path, store->master_key, &balance, err, err_len) != 0) {
        goto cleanup;
    }
    if (balance < amount) {
        set_error(err,
                  err_len,
                  "insufficient funds: balance %.2f, requested %.2f",
                  balance,
                  amount);
        goto cleanup;
    }
    balance -= amount;
    if (encrypt_balance_to_file(account->path, balance, store->master_key, err, err_len) != 0) {
        goto cleanup;
    }
    *new_balance = balance;
    rc = 0;

cleanup:
    account_log("[unlock] account %d released after withdrawal", account_id);
    if (pthread_mutex_unlock(&account->mutex) != 0) {
        set_error(err, err_len, "failed to unlock account %d", account_id);
        return -1;
    }
    return rc;
}

/*
 * Transfer money while holding both account locks in global account-ID order.
 *
 * Transfers are the only operations that need two account mutexes. If each
 * worker locked "source first, target second", opposite transfers could
 * deadlock. This function avoids that by locking the lower account ID first,
 * no matter which direction the money is moving.
 */
int account_transfer(account_store_t *store,
                     int from_account_id,
                     int to_account_id,
                     double amount,
                     double *from_balance,
                     double *to_balance,
                     char *err,
                     size_t err_len)
{
    account_t *from_account;
    account_t *to_account;
    account_t *first;
    account_t *second;
    double old_from = 0.0;
    double old_to = 0.0;
    double new_from = 0.0;
    double new_to = 0.0;
    int first_locked = 0;
    int second_locked = 0;
    int rc = -1;

    if (from_balance == NULL || to_balance == NULL) {
        set_error(err, err_len, "invalid transfer result argument");
        return -1;
    }
    if (from_account_id == to_account_id) {
        set_error(err, err_len, "cannot transfer to the same account");
        return -1;
    }
    if (!valid_amount(amount)) {
        set_error(err,
                  err_len,
                  "amount must be positive, no more than %.2f, and use at most two decimals",
                  SMBS_MAX_AMOUNT);
        return -1;
    }

    from_account = find_account(store, from_account_id);
    to_account = find_account(store, to_account_id);
    if (from_account == NULL) {
        set_error(err, err_len, "source account %d does not exist", from_account_id);
        return -1;
    }
    if (to_account == NULL) {
        set_error(err, err_len, "target account %d does not exist", to_account_id);
        return -1;
    }

    /*
     * Select the global lock order independently from money direction.
     * A transfer 1001->1002 and a transfer 1002->1001 both lock 1001 first,
     * so one waits before holding the second lock instead of both waiting on
     * each other.
     */
    if (from_account->account_id < to_account->account_id) {
        first = from_account;
        second = to_account;
    } else {
        first = to_account;
        second = from_account;
    }

    account_log("[transfer] %.2f from %d to %d; lock order: %d then %d",
                amount,
                from_account_id,
                to_account_id,
                first->account_id,
                second->account_id);

    /*
     * Deadlock prevention:
     * All transfers acquire account locks in ascending account_id order.
     * This removes circular wait because every thread follows the same
     * global lock order.
     */
    if (pthread_mutex_lock(&first->mutex) != 0) {
        set_error(err, err_len, "failed to lock account %d", first->account_id);
        return -1;
    }
    first_locked = 1;
    account_log("[lock] account %d acquired for transfer", first->account_id);

    if (pthread_mutex_lock(&second->mutex) != 0) {
        set_error(err, err_len, "failed to lock account %d", second->account_id);
        goto cleanup;
    }
    second_locked = 1;
    account_log("[lock] account %d acquired for transfer", second->account_id);

    /*
     * Transfer critical section:
     * Both encrypted account files are decrypted, checked, modified,
     * re-encrypted, and saved while both account mutexes are held.
     */
    if (decrypt_balance_from_file(from_account->path, store->master_key, &old_from, err, err_len) !=
            0 ||
        decrypt_balance_from_file(to_account->path, store->master_key, &old_to, err, err_len) != 0) {
        goto cleanup;
    }
    if (old_from < amount) {
        set_error(err,
                  err_len,
                  "insufficient funds: balance %.2f, requested %.2f",
                  old_from,
                  amount);
        goto cleanup;
    }
    if (old_to + amount > SMBS_MAX_BALANCE) {
        set_error(err, err_len, "transfer would exceed target account balance limit");
        goto cleanup;
    }

    /*
     * Both balances are calculated before either final result is reported. The
     * locks stay held until both encrypted files have been saved or the error
     * path has finished cleanup.
     */
    new_from = old_from - amount;
    new_to = old_to + amount;
    if (encrypt_balance_to_file(from_account->path, new_from, store->master_key, err, err_len) !=
        0) {
        goto cleanup;
    }
    if (encrypt_balance_to_file(to_account->path, new_to, store->master_key, err, err_len) != 0) {
        char rollback_err[SMBS_MAX_MESSAGE];

        /*
         * A transfer touches two separate files. If the source file was saved
         * but the target save fails, try to restore the source balance before
         * returning an error. This is a best-effort rollback for the
         * file-based design; crash-proof journaling is outside the project.
         */
        if (encrypt_balance_to_file(from_account->path,
                                    old_from,
                                    store->master_key,
                                    rollback_err,
                                    sizeof(rollback_err)) != 0) {
            set_error(err,
                      err_len,
                      "target save failed and rollback failed: %s",
                      rollback_err);
        }
        goto cleanup;
    }

    *from_balance = new_from;
    *to_balance = new_to;
    rc = 0;

cleanup:
    if (second_locked) {
        account_log("[unlock] account %d released after transfer", second->account_id);
        if (pthread_mutex_unlock(&second->mutex) != 0) {
            set_error(err, err_len, "failed to unlock account %d", second->account_id);
            rc = -1;
        }
    }
    if (first_locked) {
        account_log("[unlock] account %d released after transfer", first->account_id);
        if (pthread_mutex_unlock(&first->mutex) != 0) {
            set_error(err, err_len, "failed to unlock account %d", first->account_id);
            rc = -1;
        }
    }
    return rc;
}
