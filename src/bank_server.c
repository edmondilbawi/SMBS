#include "account.h"
#include "auth.h"
#include "ipc.h"
#include "main.h"

/*
 * SMBS server process.
 *
 * The server is the synchronization owner for the banking system. It creates a
 * public FIFO, reads fixed-size client requests, and dispatches each valid
 * request to a detached pthread worker. The worker authenticates the request,
 * performs the account operation, and writes exactly one response to the
 * client's private FIFO.
 *
 * Request flow:
 *   1. The main thread waits for a full smbs_request_t on the public FIFO.
 *   2. The request is checked for the expected magic value and version.
 *   3. A detached worker thread is created for that request.
 *   4. The worker authenticates the username/password.
 *   5. The worker calls account.c for the requested banking operation.
 *   6. The response is written to the private FIFO named by the client.
 *
 * Important OS behavior:
 * - The public FIFO is the shared IPC endpoint for all clients.
 * - Worker threads allow multiple requests to be served concurrently.
 * - The design is worker thread per request, not persistent thread per client.
 * - Account correctness is delegated to account.c, where per-account mutexes
 *   protect encrypted account files and ordered transfer locking prevents
 *   deadlock.
 * - Shutdown uses a condition variable to wait until all active workers finish
 *   before removing the public FIFO and destroying account mutexes.
 */

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

typedef struct {
    /*
     * The main thread allocates this small object before pthread_create.
     * The worker owns it after the thread starts and frees it immediately after
     * copying out the request and shared pointers.
     */
    smbs_request_t request;
    const user_db_t *users;
    account_store_t *accounts;
} worker_arg_t;

#define SERVER_POLL_TIMEOUT_MS 250

/*
 * g_running is changed by the signal handler and read by the main loop.
 * sig_atomic_t is used because it is safe to assign inside a signal handler.
 */
static volatile sig_atomic_t g_running = 1;

/*
 * The server keeps the public FIFO read descriptor open for polling. It also
 * keeps a dummy write descriptor open so the read side does not see EOF every
 * time there is a moment with no clients connected.
 */
static int g_public_fd = -1;
static int g_dummy_fd = -1;

/*
 * g_log_mutex serializes server log lines so concurrent worker threads do not
 * mix text on stdout. g_worker_mutex/g_worker_cond track detached worker
 * lifetime so shutdown can wait for in-flight requests to finish.
 */
static pthread_mutex_t g_log_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_worker_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_worker_cond = PTHREAD_COND_INITIALIZER;
static unsigned int g_active_workers = 0;

/* Signal handler only flips a sig_atomic_t flag, which is signal-safe. */
static void handle_signal(int signo)
{
    (void)signo;
    g_running = 0;
}

/* Thread-safe logging helper used by the main server and worker threads. */
static void server_log(const char *fmt, ...)
{
    va_list ap;

    (void)pthread_mutex_lock(&g_log_mutex);
    va_start(ap, fmt);
    (void)vfprintf(stdout, fmt, ap);
    va_end(ap);
    (void)fputc('\n', stdout);
    (void)fflush(stdout);
    (void)pthread_mutex_unlock(&g_log_mutex);
}

/* Fill a fixed-size response struct and format its human-readable message. */
static void make_response(smbs_response_t *resp,
                          int status,
                          int account_id,
                          double balance,
                          const char *fmt,
                          ...)
{
    va_list ap;

    memset(resp, 0, sizeof(*resp));
    resp->magic = SMBS_MAGIC;
    resp->version = SMBS_VERSION;
    resp->status = status;
    resp->account_id = account_id;
    resp->balance = balance;

    va_start(ap, fmt);
    (void)vsnprintf(resp->message, sizeof(resp->message), fmt, ap);
    va_end(ap);
}

/*
 * Validate the client-supplied private FIFO path before opening it.
 *
 * The server has to trust the path enough to open it for writing, so it accepts
 * only the expected /tmp/smbs_client_<pid>.fifo pattern and rejects traversal.
 * This is a local demo, but the check shows the right habit: never
 * blindly open a path received from another process.
 */
static int client_fifo_is_safe(const char *path)
{
    const char prefix[] = "/tmp/smbs_client_";
    size_t len;

    if (path == NULL) {
        return 0;
    }
    len = strnlen(path, SMBS_MAX_FIFO_PATH);
    if (len == 0u || len >= SMBS_MAX_FIFO_PATH) {
        return 0;
    }
    if (strncmp(path, prefix, sizeof(prefix) - 1u) != 0) {
        return 0;
    }
    return strstr(path, "..") == NULL;
}

/*
 * Send the server response only to the private FIFO supplied in the request.
 *
 * The path check is deliberately conservative because a malicious or malformed
 * request should not be able to make the server open an arbitrary path for
 * writing.
 */
static void send_response_to_fifo(const char *client_fifo, const smbs_response_t *resp)
{
    int fd;

    if (!client_fifo_is_safe(client_fifo)) {
        server_log("[server] refusing unsafe client FIFO path");
        return;
    }

    fd = open(client_fifo, O_WRONLY | O_NONBLOCK);
    if (fd < 0) {
        server_log("[server] failed to open client FIFO %s: %s", client_fifo, strerror(errno));
        return;
    }

    if (smbs_write_full(fd, resp, sizeof(*resp)) != (ssize_t)sizeof(*resp)) {
        server_log("[server] failed to write response to %s: %s", client_fifo, strerror(errno));
    }

    if (close(fd) != 0) {
        server_log("[server] failed to close client FIFO %s: %s", client_fifo, strerror(errno));
    }
}

/* Record that a detached worker is now active. */
static void worker_started(void)
{
    (void)pthread_mutex_lock(&g_worker_mutex);
    g_active_workers++;
    (void)pthread_mutex_unlock(&g_worker_mutex);
}

/* Decrement active worker count and wake shutdown if this was the last one. */
static void worker_finished(void)
{
    (void)pthread_mutex_lock(&g_worker_mutex);
    if (g_active_workers > 0u) {
        g_active_workers--;
    }
    if (g_active_workers == 0u) {
        (void)pthread_cond_signal(&g_worker_cond);
    }
    (void)pthread_mutex_unlock(&g_worker_mutex);
}

/* Used during shutdown so the server does not destroy account mutexes early. */
static void wait_for_workers(void)
{
    (void)pthread_mutex_lock(&g_worker_mutex);
    while (g_active_workers > 0u) {
        (void)pthread_cond_wait(&g_worker_cond, &g_worker_mutex);
    }
    (void)pthread_mutex_unlock(&g_worker_mutex);
}

/*
 * Authenticate and execute one request.
 *
 * The client may include an account_id, but banking operations use the account
 * returned by authenticate_user. That prevents a client from changing the
 * source account by editing the request struct.
 *
 * The server re-authenticates every non-login operation. This is intentionally
 * simple for the project: each command-mode request is self-contained, and an
 * attacker cannot skip login by sending an operation directly to the FIFO.
 */
static void process_request(const smbs_request_t *req,
                            const user_db_t *users,
                            account_store_t *accounts)
{
    smbs_response_t resp;
    char err[SMBS_MAX_MESSAGE];
    int authenticated_account = 0;
    double balance = 0.0;
    double target_balance = 0.0;

    err[0] = '\0';

    /*
     * Login is the first operation an interactive client performs. The same
     * authenticate_user path is also used below for every banking operation so
     * command-mode requests cannot bypass authentication.
     */
    if (req->operation == OP_LOGIN) {
        if (authenticate_user(users, req->username, req->password, &authenticated_account)) {
            server_log("[auth] login success user=%s account=%d",
                       req->username,
                       authenticated_account);
            make_response(&resp,
                          SMBS_STATUS_OK,
                          authenticated_account,
                          0.0,
                          "Login successful. Account %d authenticated.",
                          authenticated_account);
        } else {
            server_log("[auth] login failure user=%s", req->username);
            make_response(&resp,
                          SMBS_STATUS_ERROR,
                          0,
                          0.0,
                          "Login failed: invalid username or password.");
        }
        send_response_to_fifo(req->client_fifo, &resp);
        return;
    }

    if (!authenticate_user(users, req->username, req->password, &authenticated_account)) {
        server_log("[auth] request rejected for user=%s op=%u",
                   req->username,
                   (unsigned int)req->operation);
        make_response(&resp,
                      SMBS_STATUS_ERROR,
                      0,
                      0.0,
                      "Authentication failed for operation request.");
        send_response_to_fifo(req->client_fifo, &resp);
        return;
    }

    /*
     * Only the dispatch decision happens here. The actual balance critical
     * sections are inside account.c, so all operations use the same locking and
     * encrypted-file update rules.
     */
    switch ((smbs_operation_t)req->operation) {
    case OP_BALANCE:
        server_log("[op] balance user=%s account=%d", req->username, authenticated_account);
        if (account_get_balance(accounts, authenticated_account, &balance, err, sizeof(err)) == 0) {
            make_response(&resp,
                          SMBS_STATUS_OK,
                          authenticated_account,
                          balance,
                          "Balance for account %d: %.2f",
                          authenticated_account,
                          balance);
        } else {
            make_response(&resp, SMBS_STATUS_ERROR, authenticated_account, 0.0, "%s", err);
        }
        break;

    case OP_DEPOSIT:
        server_log("[op] deposit user=%s account=%d amount=%.2f",
                   req->username,
                   authenticated_account,
                   req->amount);
        if (account_deposit(accounts,
                            authenticated_account,
                            req->amount,
                            &balance,
                            err,
                            sizeof(err)) == 0) {
            make_response(&resp,
                          SMBS_STATUS_OK,
                          authenticated_account,
                          balance,
                          "Deposit successful. New balance: %.2f",
                          balance);
        } else {
            make_response(&resp, SMBS_STATUS_ERROR, authenticated_account, 0.0, "%s", err);
        }
        break;

    case OP_WITHDRAW:
        server_log("[op] withdraw user=%s account=%d amount=%.2f",
                   req->username,
                   authenticated_account,
                   req->amount);
        if (account_withdraw(accounts,
                             authenticated_account,
                             req->amount,
                             &balance,
                             err,
                             sizeof(err)) == 0) {
            make_response(&resp,
                          SMBS_STATUS_OK,
                          authenticated_account,
                          balance,
                          "Withdrawal successful. New balance: %.2f",
                          balance);
        } else {
            make_response(&resp, SMBS_STATUS_ERROR, authenticated_account, 0.0, "%s", err);
        }
        break;

    case OP_TRANSFER:
        server_log("[op] transfer user=%s from=%d to=%d amount=%.2f",
                   req->username,
                   authenticated_account,
                   req->target_account_id,
                   req->amount);
        if (account_transfer(accounts,
                             authenticated_account,
                             req->target_account_id,
                             req->amount,
                             &balance,
                             &target_balance,
                             err,
                             sizeof(err)) == 0) {
            make_response(&resp,
                          SMBS_STATUS_OK,
                          authenticated_account,
                          balance,
                          "Transfer successful. Source balance: %.2f, target balance: %.2f",
                          balance,
                          target_balance);
        } else {
            make_response(&resp, SMBS_STATUS_ERROR, authenticated_account, 0.0, "%s", err);
        }
        break;

    case OP_EXIT:
        server_log("[op] exit user=%s account=%d", req->username, authenticated_account);
        make_response(&resp,
                      SMBS_STATUS_OK,
                      authenticated_account,
                      0.0,
                      "Session closed for account %d.",
                      authenticated_account);
        break;

    default:
        server_log("[op] invalid operation %u from user=%s",
                   (unsigned int)req->operation,
                   req->username);
        make_response(&resp, SMBS_STATUS_ERROR, authenticated_account, 0.0, "Invalid operation.");
        break;
    }

    send_response_to_fifo(req->client_fifo, &resp);
}

static void *worker_main(void *arg)
{
    worker_arg_t *worker = (worker_arg_t *)arg;
    smbs_request_t req = worker->request;
    const user_db_t *users = worker->users;
    account_store_t *accounts = worker->accounts;

    free(worker);

    /*
     * Worker thread entry point.
     *
     * Each request gets its own detached pthread. The fixed-size strings are
     * forced to be null-terminated before use so malformed client data cannot
     * make logging or authentication read past the struct fields.
     */
    req.username[SMBS_MAX_USERNAME - 1u] = '\0';
    req.password[SMBS_MAX_PASSWORD - 1u] = '\0';
    req.client_fifo[SMBS_MAX_FIFO_PATH - 1u] = '\0';

    process_request(&req, users, accounts);
    worker_finished();
    return NULL;
}

/*
 * Allocate worker state and start one detached pthread.
 *
 * The worker gets a copy of the request so the main loop can reuse its stack
 * buffer immediately after dispatch.
 */
static void dispatch_request(const smbs_request_t *req,
                             const user_db_t *users,
                             account_store_t *accounts)
{
    worker_arg_t *arg;
    pthread_t tid;
    int rc;

    arg = malloc(sizeof(*arg));
    if (arg == NULL) {
        smbs_response_t resp;

        make_response(&resp, SMBS_STATUS_ERROR, 0, 0.0, "Server is out of memory.");
        send_response_to_fifo(req->client_fifo, &resp);
        return;
    }

    arg->request = *req;
    arg->users = users;
    arg->accounts = accounts;

    worker_started();
    /*
     * Main concurrency point.
     *
     * This FIFO design is message-oriented, so the server creates one pthread
     * worker per request. The worker authenticates before executing the
     * requested banking operation. Multiple workers may run at once, but shared
     * account state remains protected by account.c mutexes.
     */
    rc = pthread_create(&tid, NULL, worker_main, arg);
    if (rc != 0) {
        smbs_response_t resp;

        worker_finished();
        free(arg);
        make_response(&resp, SMBS_STATUS_ERROR, 0, 0.0, "Server failed to create worker thread.");
        send_response_to_fifo(req->client_fifo, &resp);
        server_log("[server] pthread_create failed: %s", strerror(rc));
        return;
    }
    rc = pthread_detach(tid);
    if (rc != 0) {
        server_log("[server] pthread_detach failed: %s", strerror(rc));
    }
}

/*
 * Install SIGINT/SIGTERM handlers for graceful shutdown.
 *
 * The handler only flips g_running. The main loop notices the flag, stops
 * accepting requests, waits for active workers, then removes the public FIFO.
 */
static int install_signal_handlers(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);

    if (sigaction(SIGINT, &sa, NULL) != 0 || sigaction(SIGTERM, &sa, NULL) != 0) {
        return -1;
    }
    return 0;
}

/*
 * Create the public FIFO if needed and reject path conflicts.
 *
 * The public FIFO is the single well-known entry point for all clients. If a
 * normal file or directory already exists at that path, the server refuses to
 * start because using the wrong file type would break the IPC design.
 */
static int ensure_public_fifo(void)
{
    struct stat st;

    if (lstat(SMBS_PUBLIC_FIFO, &st) == 0) {
        if (!S_ISFIFO(st.st_mode)) {
            server_log("[server] %s exists but is not a FIFO", SMBS_PUBLIC_FIFO);
            return -1;
        }
        return 0;
    }

    if (errno != ENOENT) {
        server_log("[server] failed to inspect %s: %s", SMBS_PUBLIC_FIFO, strerror(errno));
        return -1;
    }
    /*
     * IPC setup.
     *
     * Clients send all requests through this public FIFO. The mode is 0600 so
     * only the current user can read/write it in the local demo environment.
     */
    if (mkfifo(SMBS_PUBLIC_FIFO, 0600) != 0) {
        server_log("[server] failed to create %s: %s", SMBS_PUBLIC_FIFO, strerror(errno));
        return -1;
    }
    return 0;
}

/*
 * Open the public FIFO for nonblocking polling in the main event loop.
 *
 * Nonblocking mode lets the server wake up periodically, notice shutdown
 * signals, and avoid hanging forever inside read when no clients are active.
 */
static int open_public_fifo(void)
{
    g_public_fd = open(SMBS_PUBLIC_FIFO, O_RDONLY | O_NONBLOCK);
    if (g_public_fd < 0) {
        server_log("[server] failed to open public FIFO for reading: %s", strerror(errno));
        return -1;
    }
    /*
     * Keep a dummy writer open so the read side does not constantly see EOF
     * when no clients are connected.
     */
    g_dummy_fd = open(SMBS_PUBLIC_FIFO, O_WRONLY | O_NONBLOCK);
    if (g_dummy_fd < 0) {
        server_log("[server] failed to open public FIFO dummy writer: %s", strerror(errno));
        return -1;
    }
    return 0;
}

/*
 * Build the account list from authenticated user records.
 *
 * Each user maps to exactly one source account. The account store only needs
 * one entry per distinct account ID, so duplicates are skipped here before
 * account_store_init creates the per-account mutexes.
 */
static size_t collect_account_ids(const user_db_t *users, int *ids, size_t ids_cap)
{
    size_t count = 0;

    for (size_t i = 0; i < users->count; i++) {
        int id = users->users[i].account_id;
        int seen = 0;

        for (size_t j = 0; j < count; j++) {
            if (ids[j] == id) {
                seen = 1;
                break;
            }
        }
        if (!seen && count < ids_cap) {
            ids[count++] = id;
        }
    }
    return count;
}

int main(void)
{
    user_db_t users;
    account_store_t accounts;
    int account_ids[SMBS_MAX_ACCOUNTS];
    size_t account_count;
    char err[SMBS_MAX_MESSAGE];
    int exit_code = EXIT_FAILURE;

    setvbuf(stdout, NULL, _IOLBF, 0);

    /*
     * Startup order:
     * 1. install signal handlers;
     * 2. load users and account IDs;
     * 3. initialize account mutexes and encrypted account paths;
     * 4. create/open the public FIFO;
     * 5. enter the request dispatch loop.
     */
    if (install_signal_handlers() != 0) {
        perror("sigaction");
        return EXIT_FAILURE;
    }
    if (load_users(&users, SMBS_USERS_FILE, err, sizeof(err)) != 0) {
        fprintf(stderr, "Failed to load users: %s\n", err);
        return EXIT_FAILURE;
    }
    account_count = collect_account_ids(&users, account_ids, SMBS_MAX_ACCOUNTS);
    if (account_store_init(&accounts,
                           account_ids,
                           account_count,
                           SMBS_ACCOUNTS_DIR,
                           SMBS_MASTER_KEY_FILE,
                           err,
                           sizeof(err)) != 0) {
        fprintf(stderr, "Failed to initialize accounts: %s\n", err);
        return EXIT_FAILURE;
    }
    if (ensure_public_fifo() != 0 || open_public_fifo() != 0) {
        goto cleanup_accounts;
    }

    server_log("[server] SMBS server started on %s", SMBS_PUBLIC_FIFO);
    server_log("[server] loaded %zu users and %zu accounts", users.count, accounts.count);

    /*
     * Main server loop.
     *
     * The main thread does not perform account work itself. It only reads a
     * complete request, validates the protocol header, and dispatches the work
     * to a pthread. This keeps request acceptance separate from transaction
     * execution.
     */
    while (g_running) {
        struct pollfd pfd;
        smbs_request_t req;
        ssize_t n;
        int poll_rc;

        pfd.fd = g_public_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        poll_rc = poll(&pfd, 1u, SERVER_POLL_TIMEOUT_MS);
        if (poll_rc < 0) {
            if (errno == EINTR) {
                if (!g_running) {
                    break;
                }
                continue;
            }
            server_log("[server] poll error on public FIFO: %s", strerror(errno));
            continue;
        }
        if (poll_rc == 0) {
            continue;
        }
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0) {
            server_log("[server] public FIFO poll failure: revents=0x%x",
                       (unsigned int)pfd.revents);
            break;
        }
        if ((pfd.revents & (POLLIN | POLLHUP)) == 0) {
            continue;
        }

        memset(&req, 0, sizeof(req));
        /*
         * Request dispatch path.
         *
         * Each successful read must produce exactly one full smbs_request_t.
         * Partial or malformed requests are discarded before a worker is
         * created.
         */
        n = smbs_read_full(g_public_fd, &req, sizeof(req));
        if (n < 0) {
            if (errno == EINTR && !g_running) {
                break;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            server_log("[server] read error on public FIFO: %s", strerror(errno));
            continue;
        }
        if (n == 0) {
            continue;
        }
        if ((size_t)n != sizeof(req)) {
            server_log("[server] discarded partial request of %zd bytes", n);
            continue;
        }
        if (req.magic != SMBS_MAGIC || req.version != SMBS_VERSION) {
            server_log("[server] discarded malformed request");
            continue;
        }
        dispatch_request(&req, &users, &accounts);
    }

    server_log("[server] shutdown requested; waiting for workers");
    wait_for_workers();
    exit_code = EXIT_SUCCESS;

    if (g_public_fd >= 0 && close(g_public_fd) != 0) {
        server_log("[server] failed to close public FIFO: %s", strerror(errno));
        exit_code = EXIT_FAILURE;
    }
    g_public_fd = -1;
    if (g_dummy_fd >= 0 && close(g_dummy_fd) != 0) {
        server_log("[server] failed to close dummy FIFO fd: %s", strerror(errno));
        exit_code = EXIT_FAILURE;
    }
    g_dummy_fd = -1;
    if (unlink(SMBS_PUBLIC_FIFO) != 0 && errno != ENOENT) {
        server_log("[server] failed to unlink public FIFO: %s", strerror(errno));
        exit_code = EXIT_FAILURE;
    }
    server_log("[server] shutdown complete");

cleanup_accounts:
    if (g_public_fd >= 0) {
        (void)close(g_public_fd);
    }
    if (g_dummy_fd >= 0) {
        (void)close(g_dummy_fd);
    }
    account_store_destroy(&accounts);
    return exit_code;
}
