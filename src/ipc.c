#include "ipc.h"

/*
 * Fixed-size FIFO transfer helpers.
 *
 * The protocol sends whole smbs_request_t and smbs_response_t objects through
 * FIFOs. A single read or write syscall may transfer fewer bytes than requested
 * even when the message is below PIPE_BUF, so the client and server use these
 * helpers to finish the full buffer before interpreting it.
 *
 * These helpers keep the IPC code out of bank_client.c and bank_server.c. That
 * makes the higher-level files easier to read during presentation: they show
 * the banking flow while this file handles the repeated system-call pattern.
 */

#include <errno.h>
#include <unistd.h>

/*
 * Loop around read until the caller's fixed-size buffer is filled or EOF hits.
 *
 * A short successful read is not an error by itself. The caller checks whether
 * the returned byte count equals sizeof(request) or sizeof(response).
 */
ssize_t smbs_read_full(int fd, void *buf, size_t count)
{
    unsigned char *cursor = (unsigned char *)buf;
    size_t total = 0;

    while (total < count) {
        ssize_t n = read(fd, cursor + total, count - total);
        if (n < 0) {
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
 * Loop around write until the caller's fixed-size buffer is fully sent.
 *
 * EINTR is retried because a signal can interrupt write before any bytes are
 * transferred. Other errors are returned so the caller can log/report them.
 */
ssize_t smbs_write_full(int fd, const void *buf, size_t count)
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
