#include "ipc.h"
#include "main.h"

/*
 * SMBS client process.
 *
 * The client supports two modes:
 * - Interactive mode prompts for login and shows a banking menu.
 * - Command mode accepts --user/--pass/--op arguments for automated demos.
 *
 * IPC design:
 * - Every client creates a private FIFO named with its process ID.
 * - Requests are written to the server's public FIFO.
 * - Responses are read from the client's private FIFO.
 * - Each request is a fixed-size smbs_request_t, not a text command.
 *
 * Input safety:
 * - User-facing strings are copied with bounded snprintf-based helpers.
 * - Amounts and account IDs are parsed with strtod/strtol and range checks.
 * - The private FIFO is unlinked during normal cleanup and signal handling.
 *
 * The client does not perform banking logic. It collects input, builds a
 * request, sends it to the server, and prints the server response.
 */

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define RESPONSE_TIMEOUT_MS 10000

typedef struct {
    /*
     * Parsed command-mode options. Interactive mode collects the same logical
     * values from prompts instead of argv.
     */
    char username[SMBS_MAX_USERNAME];
    char password[SMBS_MAX_PASSWORD];
    smbs_operation_t operation;
    int has_operation;
    int target_account_id;
    int has_target;
    double amount;
    int has_amount;
} client_options_t;

/*
 * One private FIFO belongs to this client process.
 *
 * The path is global so the signal handler can unlink it if the user presses
 * Ctrl+C. That prevents stale FIFO files from affecting the next run.
 */
static char g_private_fifo[SMBS_MAX_FIFO_PATH];
static int g_private_fd = -1;
static volatile sig_atomic_t g_interrupted = 0;

/* Interrupt handler removes the private FIFO so stale IPC paths are not left. */
static void handle_signal(int signo)
{
    (void)signo;
    g_interrupted = 1;
    if (g_private_fifo[0] != '\0') {
        (void)unlink(g_private_fifo);
    }
}

/* Bounded string copy. Returns an error instead of silently truncating. */
static int copy_string(char *dst, size_t dst_len, const char *src)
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

/* Remove trailing newline characters from user input. */
static void strip_newline(char *line)
{
    size_t len = strlen(line);

    while (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r')) {
        line[len - 1u] = '\0';
        len--;
    }
}

/*
 * Read one non-empty line from stdin.
 *
 * If input exceeds the buffer, the rest of the line is discarded and the
 * function returns an error instead of keeping a truncated value.
 */
static int prompt_line(const char *prompt, char *buf, size_t buf_len)
{
    if (prompt != NULL) {
        fputs(prompt, stdout);
        fflush(stdout);
    }
    if (fgets(buf, buf_len, stdin) == NULL) {
        return -1;
    }
    if (strchr(buf, '\n') == NULL && !feof(stdin)) {
        int ch;

        while ((ch = getchar()) != '\n' && ch != EOF) {
        }
        return -1;
    }
    strip_newline(buf);
    return buf[0] == '\0' ? -1 : 0;
}

/* Parse and validate a positive money amount from CLI text. */
static int parse_amount(const char *text, double *amount)
{
    char *end = NULL;
    double cents;
    double value;

    if (text == NULL || amount == NULL) {
        return -1;
    }
    errno = 0;
    value = strtod(text, &end);
    if (end == text || errno == ERANGE) {
        return -1;
    }
    while (*end != '\0') {
        if (*end != ' ' && *end != '\t') {
            return -1;
        }
        end++;
    }
    if (!isfinite(value) || !(value > 0.0) || value > SMBS_MAX_AMOUNT) {
        return -1;
    }
    cents = value * 100.0;
    if (fabs(cents - round(cents)) >= 1e-7) {
        return -1;
    }
    *amount = value;
    return 0;
}

/* Parse a positive account ID from CLI text. */
static int parse_account_id(const char *text, int *account_id)
{
    char *end = NULL;
    long value;

    if (text == NULL || account_id == NULL) {
        return -1;
    }
    errno = 0;
    value = strtol(text, &end, 10);
    if (end == text || errno != 0 || *end != '\0' || value <= 0 || value > 999999999L) {
        return -1;
    }
    *account_id = (int)value;
    return 0;
}

/* Install cleanup-aware signal handlers for interactive and command modes. */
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
 * Create and open this client's private response FIFO.
 *
 * The FIFO name includes the process ID, making it unique for concurrent
 * clients. Opening it O_RDWR keeps the FIFO open without requiring the server
 * to connect immediately, which makes command-mode clients simpler.
 */
static int setup_private_fifo(void)
{
    int n;

    n = snprintf(g_private_fifo,
                 sizeof(g_private_fifo),
                 SMBS_CLIENT_FIFO_TEMPLATE,
                 (long)getpid());
    if (n < 0 || (size_t)n >= sizeof(g_private_fifo)) {
        fprintf(stderr, "Private FIFO path is too long.\n");
        return -1;
    }

    /*
     * A stale FIFO from an interrupted previous run should not block the next
     * client session, so remove it before creating the new private FIFO.
     */
    (void)unlink(g_private_fifo);
    if (mkfifo(g_private_fifo, 0600) != 0) {
        fprintf(stderr, "Failed to create private FIFO %s: %s\n", g_private_fifo, strerror(errno));
        return -1;
    }

    g_private_fd = open(g_private_fifo, O_RDWR);
    if (g_private_fd < 0) {
        fprintf(stderr, "Failed to open private FIFO %s: %s\n", g_private_fifo, strerror(errno));
        (void)unlink(g_private_fifo);
        return -1;
    }
    return 0;
}

/* Close and unlink the private FIFO for this client process. */
static void cleanup_private_fifo(void)
{
    if (g_private_fd >= 0) {
        (void)close(g_private_fd);
        g_private_fd = -1;
    }
    if (g_private_fifo[0] != '\0') {
        (void)unlink(g_private_fifo);
        g_private_fifo[0] = '\0';
    }
}

/*
 * Wait for exactly one server response on the private FIFO.
 *
 * poll gives a timeout instead of blocking forever if the server exits or a
 * request is lost. After data is available, smbs_read_full receives the whole
 * fixed-size response before the client validates magic/version.
 */
static int wait_for_response(smbs_response_t *resp)
{
    struct pollfd pfd;
    int prc;

    memset(resp, 0, sizeof(*resp));
    pfd.fd = g_private_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;

    do {
        prc = poll(&pfd, 1u, RESPONSE_TIMEOUT_MS);
    } while (prc < 0 && errno == EINTR && !g_interrupted);

    if (g_interrupted) {
        fprintf(stderr, "Interrupted.\n");
        return -1;
    }
    if (prc == 0) {
        fprintf(stderr, "Timed out waiting for server response.\n");
        return -1;
    }
    if (prc < 0) {
        fprintf(stderr, "Failed while waiting for response: %s\n", strerror(errno));
        return -1;
    }
    if ((pfd.revents & POLLIN) == 0) {
        fprintf(stderr, "Private FIFO closed unexpectedly.\n");
        return -1;
    }
    if (smbs_read_full(g_private_fd, resp, sizeof(*resp)) != (ssize_t)sizeof(*resp)) {
        fprintf(stderr, "Failed to read complete server response.\n");
        return -1;
    }
    if (resp->magic != SMBS_MAGIC || resp->version != SMBS_VERSION) {
        fprintf(stderr, "Received malformed server response.\n");
        return -1;
    }
    return 0;
}

/*
 * Send one fixed-size request to the public server FIFO.
 *
 * The public FIFO is opened only for the duration of one request. That matches
 * the project flow: clients are short-lived processes in the demo, and the
 * server's public FIFO remains the stable meeting point.
 */
static int send_request(const smbs_request_t *req)
{
    int fd;
    int rc = -1;

    /*
     * Open the public FIFO only when sending a request. This keeps the client
     * simple and lets command-mode clients exit immediately after one operation.
     */
    fd = open(SMBS_PUBLIC_FIFO, O_WRONLY | O_NONBLOCK);
    if (fd < 0) {
        if (errno == ENOENT || errno == ENXIO) {
            fprintf(stderr, "Server is not running. Start it with make run-server.\n");
        } else {
            fprintf(stderr, "Failed to open public FIFO: %s\n", strerror(errno));
        }
        return -1;
    }

    if (smbs_write_full(fd, req, sizeof(*req)) == (ssize_t)sizeof(*req)) {
        rc = 0;
    } else {
        fprintf(stderr, "Failed to write request to server: %s\n", strerror(errno));
    }

    if (close(fd) != 0) {
        fprintf(stderr, "Failed to close public FIFO: %s\n", strerror(errno));
        rc = -1;
    }
    return rc;
}

/*
 * Convenience wrapper for request/response client operations.
 *
 * Every client operation follows the same pattern: write one request to the
 * public FIFO, then wait for one response on the private FIFO.
 */
static int send_request_wait(const smbs_request_t *req, smbs_response_t *resp)
{
    if (send_request(req) != 0) {
        return -1;
    }
    return wait_for_response(resp);
}

/*
 * Build one protocol request with bounded fields and protocol metadata.
 *
 * The client includes account_id for session context, but the server still
 * derives the real source account from the authenticated user record. This is
 * an important trust-boundary point for the presentation.
 */
static int build_request(smbs_request_t *req,
                         smbs_operation_t op,
                         const char *username,
                         const char *password,
                         int account_id,
                         int target_account_id,
                         double amount)
{
    memset(req, 0, sizeof(*req));
    req->magic = SMBS_MAGIC;
    req->version = SMBS_VERSION;
    req->operation = (uint32_t)op;
    req->account_id = account_id;
    req->target_account_id = target_account_id;
    req->amount = amount;

    /*
     * The protocol uses bounded fixed-size fields. copy_string rejects values
     * that would be truncated, which prevents malformed partial credentials or
     * FIFO paths from being sent.
     */
    if (copy_string(req->username, sizeof(req->username), username) != 0 ||
        copy_string(req->password, sizeof(req->password), password) != 0 ||
        copy_string(req->client_fifo, sizeof(req->client_fifo), g_private_fifo) != 0) {
        return -1;
    }
    return 0;
}

/* Print the human-readable server response for the CLI. */
static void print_response(const smbs_response_t *resp)
{
    if (resp->status == SMBS_STATUS_OK) {
        printf("OK: %s\n", resp->message);
    } else {
        printf("ERROR: %s\n", resp->message);
    }
}

/* Map command-mode operation names to protocol operation codes. */
static smbs_operation_t parse_operation_name(const char *name)
{
    if (strcmp(name, "balance") == 0) {
        return OP_BALANCE;
    }
    if (strcmp(name, "deposit") == 0) {
        return OP_DEPOSIT;
    }
    if (strcmp(name, "withdraw") == 0) {
        return OP_WITHDRAW;
    }
    if (strcmp(name, "transfer") == 0) {
        return OP_TRANSFER;
    }
    if (strcmp(name, "exit") == 0) {
        return OP_EXIT;
    }
    return 0;
}

/* Show command-mode usage. */
static void print_usage(const char *prog)
{
    printf("Usage:\n");
    printf("  %s\n", prog);
    printf("  %s --user USER --pass PASS --op balance\n", prog);
    printf("  %s --user USER --pass PASS --op deposit --amount N\n", prog);
    printf("  %s --user USER --pass PASS --op withdraw --amount N\n", prog);
    printf("  %s --user USER --pass PASS --op transfer --to ACCOUNT --amount N\n", prog);
}

/* Parse non-interactive command-mode arguments. */
static int parse_options(int argc, char **argv, client_options_t *opts)
{
    memset(opts, 0, sizeof(*opts));

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--user") == 0 && i + 1 < argc) {
            if (copy_string(opts->username, sizeof(opts->username), argv[++i]) != 0) {
                fprintf(stderr, "Username is too long.\n");
                return -1;
            }
        } else if (strcmp(argv[i], "--pass") == 0 && i + 1 < argc) {
            if (copy_string(opts->password, sizeof(opts->password), argv[++i]) != 0) {
                fprintf(stderr, "Password is too long.\n");
                return -1;
            }
        } else if (strcmp(argv[i], "--op") == 0 && i + 1 < argc) {
            opts->operation = parse_operation_name(argv[++i]);
            if (opts->operation == 0) {
                fprintf(stderr, "Unsupported operation.\n");
                return -1;
            }
            opts->has_operation = 1;
        } else if (strcmp(argv[i], "--amount") == 0 && i + 1 < argc) {
            if (parse_amount(argv[++i], &opts->amount) != 0) {
                fprintf(stderr,
                        "Invalid amount. Use a positive value up to %.2f with at most two decimals.\n",
                        SMBS_MAX_AMOUNT);
                return -1;
            }
            opts->has_amount = 1;
        } else if (strcmp(argv[i], "--to") == 0 && i + 1 < argc) {
            if (parse_account_id(argv[++i], &opts->target_account_id) != 0) {
                fprintf(stderr, "Invalid target account id.\n");
                return -1;
            }
            opts->has_target = 1;
        } else if (strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            exit(EXIT_SUCCESS);
        } else {
            fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]);
            return -1;
        }
    }

    if (opts->username[0] == '\0' || opts->password[0] == '\0' || !opts->has_operation) {
        fprintf(stderr, "Command mode requires --user, --pass, and --op.\n");
        return -1;
    }
    if ((opts->operation == OP_DEPOSIT || opts->operation == OP_WITHDRAW ||
         opts->operation == OP_TRANSFER) &&
        !opts->has_amount) {
        fprintf(stderr, "This operation requires --amount.\n");
        return -1;
    }
    if (opts->operation == OP_TRANSFER && !opts->has_target) {
        fprintf(stderr, "Transfer requires --to ACCOUNT.\n");
        return -1;
    }
    return 0;
}

/* Perform login and return the authenticated account ID. */
static int perform_login(const char *username,
                         const char *password,
                         int *account_id,
                         int show_response)
{
    smbs_request_t req;
    smbs_response_t resp;

    /*
     * Login returns the authenticated account ID. Later operation requests also
     * include credentials, and the server re-authenticates them before touching
     * account state.
     */
    if (build_request(&req, OP_LOGIN, username, password, 0, 0, 0.0) != 0) {
        fprintf(stderr, "Failed to build login request.\n");
        return -1;
    }
    if (send_request_wait(&req, &resp) != 0) {
        return -1;
    }
    if (show_response) {
        print_response(&resp);
    }
    if (resp.status != SMBS_STATUS_OK) {
        return -1;
    }
    *account_id = resp.account_id;
    return 0;
}

/*
 * Execute one operation from command-line arguments.
 *
 * Command mode is mainly used by scripts/demo.sh so several client processes
 * can be launched concurrently. It still performs a login request first, then
 * sends the requested banking operation.
 */
static int run_command_mode(int argc, char **argv)
{
    client_options_t opts;
    smbs_request_t req;
    smbs_response_t resp;
    int account_id = 0;

    if (parse_options(argc, argv, &opts) != 0) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }
    if (setup_private_fifo() != 0) {
        return EXIT_FAILURE;
    }

    if (perform_login(opts.username, opts.password, &account_id, 1) != 0) {
        cleanup_private_fifo();
        return EXIT_FAILURE;
    }

    if (build_request(&req,
                      opts.operation,
                      opts.username,
                      opts.password,
                      account_id,
                      opts.target_account_id,
                      opts.amount) != 0 ||
        send_request_wait(&req, &resp) != 0) {
        cleanup_private_fifo();
        return EXIT_FAILURE;
    }

    print_response(&resp);
    cleanup_private_fifo();
    return resp.status == SMBS_STATUS_OK ? EXIT_SUCCESS : EXIT_FAILURE;
}

/* Read the interactive menu selection. */
static int read_menu_choice(void)
{
    char line[32];
    char *end = NULL;
    long choice;

    if (prompt_line("\nMenu:\n1. Balance Check\n2. Deposit\n3. Withdraw\n4. Transfer\n5. Exit\nChoice: ",
                    line,
                    sizeof(line)) != 0) {
        return -1;
    }
    errno = 0;
    choice = strtol(line, &end, 10);
    if (errno != 0 || end == line || *end != '\0' || choice < 1 || choice > 5) {
        return -1;
    }
    return (int)choice;
}

/* Prompt for a transaction amount in interactive mode. */
static int prompt_amount(double *amount)
{
    char line[64];

    if (prompt_line("Amount: ", line, sizeof(line)) != 0 || parse_amount(line, amount) != 0) {
        printf("Invalid amount. Use a positive value up to %.2f with at most two decimals.\n",
               SMBS_MAX_AMOUNT);
        return -1;
    }
    return 0;
}

/*
 * Run the username/password prompt and repeated banking menu.
 *
 * Interactive mode keeps the same private FIFO for the whole session. Each menu
 * choice still becomes a separate request, so the server handles it with a
 * worker thread just like command-mode requests.
 */
static int run_interactive_mode(void)
{
    char username[SMBS_MAX_USERNAME];
    char password[SMBS_MAX_PASSWORD];
    int account_id = 0;

    if (setup_private_fifo() != 0) {
        return EXIT_FAILURE;
    }
    if (prompt_line("Username: ", username, sizeof(username)) != 0 ||
        prompt_line("Password: ", password, sizeof(password)) != 0) {
        fprintf(stderr, "Invalid login input.\n");
        cleanup_private_fifo();
        return EXIT_FAILURE;
    }
    if (perform_login(username, password, &account_id, 1) != 0) {
        cleanup_private_fifo();
        return EXIT_FAILURE;
    }

    while (!g_interrupted) {
        smbs_request_t req;
        smbs_response_t resp;
        smbs_operation_t op;
        int target_account_id = 0;
        double amount = 0.0;
        int choice = read_menu_choice();

        if (choice < 0) {
            printf("Invalid choice.\n");
            continue;
        }

        if (choice == 1) {
            op = OP_BALANCE;
        } else if (choice == 2) {
            op = OP_DEPOSIT;
            if (prompt_amount(&amount) != 0) {
                continue;
            }
        } else if (choice == 3) {
            op = OP_WITHDRAW;
            if (prompt_amount(&amount) != 0) {
                continue;
            }
        } else if (choice == 4) {
            char line[32];

            op = OP_TRANSFER;
            if (prompt_line("Target account ID: ", line, sizeof(line)) != 0 ||
                parse_account_id(line, &target_account_id) != 0) {
                printf("Invalid target account ID.\n");
                continue;
            }
            if (prompt_amount(&amount) != 0) {
                continue;
            }
        } else {
            op = OP_EXIT;
        }

        if (build_request(&req, op, username, password, account_id, target_account_id, amount) !=
                0 ||
            send_request_wait(&req, &resp) != 0) {
            cleanup_private_fifo();
            return EXIT_FAILURE;
        }
        print_response(&resp);
        if (op == OP_EXIT) {
            break;
        }
    }

    cleanup_private_fifo();
    return EXIT_SUCCESS;
}

int main(int argc, char **argv)
{
    int rc;

    if (install_signal_handlers() != 0) {
        perror("sigaction");
        return EXIT_FAILURE;
    }

    /*
     * No arguments means an interactive menu. Any command-line arguments mean
     * command mode, which is useful for scripted concurrent demos.
     */
    if (argc > 1) {
        rc = run_command_mode(argc, argv);
    } else {
        rc = run_interactive_mode();
    }

    cleanup_private_fifo();
    return rc;
}
