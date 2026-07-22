#ifndef SMBS_ACCOUNT_H
#define SMBS_ACCOUNT_H

/*
 * Account synchronization and transaction API.
 *
 * This module is where the main operating-systems synchronization requirement
 * is enforced. The server owns one account_store_t, and all worker threads use
 * that same store. Each account has its own pthread mutex, which gives better
 * concurrency than one global bank mutex:
 * - operations on different accounts can run at the same time;
 * - operations on the same account must wait for each other.
 *
 * The protected critical section is the full account-file transaction:
 * decrypt, read, validate, modify, encrypt, and write. Locking only the
 * arithmetic or only the final write would still allow stale reads and lost
 * updates. Holding the mutex across the whole sequence keeps the encrypted
 * file and the logical balance consistent.
 *
 * Transfers require two account locks. account_transfer always locks the lower
 * account ID first and the higher account ID second, then unlocks in reverse.
 * That resource-ordering rule removes circular wait and prevents thread deadlock.
 */

#include <pthread.h>
#include <stddef.h>

#include "main.h"

/*
 * One protected account file and its mutex.
 *
 * The path points to data/accounts/ACCOUNT_ID.acct. The mutex protects both
 * the file contents and the logical balance represented by that file.
 */
typedef struct {
    int account_id;
    pthread_mutex_t mutex;
    char path[SMBS_MAX_PATH];
} account_t;

/*
 * Server-side account table.
 *
 * master_key is loaded once from data/master.key when the server starts. It is
 * passed to the crypto helpers while account mutexes are held.
 */
typedef struct {
    account_t accounts[SMBS_MAX_ACCOUNTS];
    size_t count;
    unsigned char master_key[SMBS_AES_KEY_BYTES];
} account_store_t;

/*
 * Initialize the account table from known account IDs.
 *
 * This validates that every account file exists and is readable/writable,
 * loads the AES master key, and initializes one mutex per account.
 */
int account_store_init(account_store_t *store,
                       const int *account_ids,
                       size_t account_count,
                       const char *accounts_dir,
                       const char *master_key_path,
                       char *err,
                       size_t err_len);

/*
 * Destroy all account mutexes and clear the store structure.
 *
 * The server calls this only after it has stopped accepting requests and
 * waited for active worker threads to finish.
 */
void account_store_destroy(account_store_t *store);

/* Return nonzero when account_id is present in the initialized store. */
int account_exists(const account_store_t *store, int account_id);

/*
 * Read an account balance safely.
 *
 * Even though this is a read-only operation, it takes the same account mutex as
 * writers. That avoids reader-priority starvation and prevents a balance check
 * from observing a partially updated encrypted file.
 */
int account_get_balance(account_store_t *store,
                        int account_id,
                        double *balance,
                        char *err,
                        size_t err_len);

/*
 * Atomically add amount to an account after validating range limits.
 *
 * The returned new_balance is the balance after the encrypted file has been
 * successfully rewritten.
 */
int account_deposit(account_store_t *store,
                    int account_id,
                    double amount,
                    double *new_balance,
                    char *err,
                    size_t err_len);

/*
 * Atomically subtract amount from an account.
 *
 * The insufficient-funds check happens while the account mutex is held, so two
 * simultaneous withdrawals cannot both approve against the same old balance.
 */
int account_withdraw(account_store_t *store,
                     int account_id,
                     double amount,
                     double *new_balance,
                     char *err,
                     size_t err_len);

/*
 * Atomically move amount from one account to another.
 *
 * Both account locks are held while both encrypted balances are decrypted,
 * validated, updated, and saved. This means no other worker can observe or
 * modify either account in the middle of the transfer. The function attempts to
 * roll back the source account if saving the target account fails after the
 * source save succeeds. Full crash recovery is outside the project scope.
 */
int account_transfer(account_store_t *store,
                     int from_account_id,
                     int to_account_id,
                     double amount,
                     double *from_balance,
                     double *to_balance,
                     char *err,
                     size_t err_len);

#endif
