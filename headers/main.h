#ifndef SMBS_MAIN_H
#define SMBS_MAIN_H

/*
 * Main shared header for SMBS.
 *
 * This file is the protocol contract between the client, server, initializer,
 * and helper modules. Keeping these values in one shared header prevents a
 * common IPC bug: the client sending one layout while the server reads another.
 *
 * The project intentionally uses fixed-size request and response structures.
 * This is simpler to validate than free-form strings in a FIFO, and it makes
 * the OS concepts clearer during presentation:
 * - one public FIFO receives all fixed-size requests;
 * - each request carries the client's private FIFO path;
 * - the server replies with one fixed-size response to that private FIFO.
 */

#include <stdint.h>
#include <stddef.h>

/*
 * FIFO paths used for client/server communication.
 *
 * SMBS_PUBLIC_FIFO is created once by the server. Every client writes requests
 * there. SMBS_CLIENT_FIFO_TEMPLATE is used by each client to create a private
 * FIFO based on its process ID, so responses do not get mixed between clients.
 */
#define SMBS_PUBLIC_FIFO "/tmp/smbs_public_fifo"
#define SMBS_CLIENT_FIFO_TEMPLATE "/tmp/smbs_client_%ld.fifo"

/*
 * Files created by init_data.
 *
 * data/users.auth stores username, salt, password hash, and account ID.
 * data/master.key stores the AES key used for encrypted account balances.
 * data/accounts/ stores one encrypted account file per account ID.
 */
#define SMBS_DATA_DIR "data"
#define SMBS_ACCOUNTS_DIR "data/accounts"
#define SMBS_USERS_FILE "data/users.auth"
#define SMBS_MASTER_KEY_FILE "data/master.key"

/*
 * Basic message validation values.
 *
 * The magic and version fields let the receiver reject data that is not an
 * SMBS request/response or data produced by an incompatible protocol version.
 */
#define SMBS_MAGIC 0x534D4253u
#define SMBS_VERSION 1u

/*
 * Maximum sizes for names, paths, messages, and in-memory tables.
 *
 * These fixed limits keep every protocol message bounded and avoid dynamic
 * allocation inside the request/response structures.
 */
#define SMBS_MAX_USERNAME 32
#define SMBS_MAX_PASSWORD 128
#define SMBS_MAX_FIFO_PATH 128
#define SMBS_MAX_MESSAGE 256
#define SMBS_MAX_USERS 64
#define SMBS_MAX_ACCOUNTS 64
#define SMBS_MAX_PATH 256

/*
 * Crypto sizes used by hashing and encryption.
 *
 * The salt and SHA-256 digest are stored as hex text in users.auth, so the hex
 * lengths include space for the terminating null byte.
 */
#define SMBS_SALT_BYTES 16
#define SMBS_SHA256_BYTES 32
#define SMBS_AES_KEY_BYTES 32
#define SMBS_AES_IV_BYTES 16

#define SMBS_SALT_HEX_LEN ((SMBS_SALT_BYTES * 2) + 1)
#define SMBS_SHA256_HEX_LEN ((SMBS_SHA256_BYTES * 2) + 1)

#define SMBS_MAX_AMOUNT 1000000.00
#define SMBS_MAX_BALANCE 1000000000.00

/*
 * Operations supported by the banking server.
 *
 * OP_LOGIN is used by the interactive client before showing the menu. The
 * server still authenticates every later banking request, so command-mode
 * clients cannot skip login and directly modify accounts.
 */
typedef enum {
    OP_LOGIN = 1,
    OP_BALANCE = 2,
    OP_DEPOSIT = 3,
    OP_WITHDRAW = 4,
    OP_TRANSFER = 5,
    OP_EXIT = 6
} smbs_operation_t;

/* Server reply status used by smbs_response_t. */
typedef enum {
    SMBS_STATUS_OK = 0,
    SMBS_STATUS_ERROR = 1
} smbs_status_t;

/*
 * Request sent by a client.
 *
 * Important fields:
 * - username/password: credentials checked by the server before each operation.
 * - account_id: included for menu/session context, but the server does not
 *   trust it as the source account. The authenticated user record decides that.
 * - target_account_id: used only for transfers.
 * - client_fifo: private FIFO path where the server sends the response.
 *
 * The struct is zero-initialized before use so unused fields are predictable.
 */
typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t operation;
    char username[SMBS_MAX_USERNAME];
    char password[SMBS_MAX_PASSWORD];
    int account_id;
    int target_account_id;
    double amount;
    char client_fifo[SMBS_MAX_FIFO_PATH];
} smbs_request_t;

/*
 * Response sent by the server.
 *
 * message is the human-readable result printed by the client. The numeric
 * fields are kept too, so the client can tell success from failure and receive
 * the authenticated account ID after login.
 */
typedef struct {
    uint32_t magic;
    uint32_t version;
    int status;
    int account_id;
    double balance;
    char message[SMBS_MAX_MESSAGE];
} smbs_response_t;

/*
 * Keep FIFO messages small enough to be written atomically.
 *
 * POSIX guarantees PIPE_BUF is at least 512 bytes. When a request or response
 * is no larger than that, a single write from one process will not be
 * interleaved with another process's write to the same FIFO. The read/write
 * helpers still handle short transfers, but this size rule protects message
 * boundaries between concurrent clients.
 */
_Static_assert(sizeof(smbs_request_t) <= 512,
               "SMBS request must stay below POSIX PIPE_BUF minimum");
_Static_assert(sizeof(smbs_response_t) <= 512,
               "SMBS response must stay below POSIX PIPE_BUF minimum");

#endif
