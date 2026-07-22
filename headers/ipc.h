#ifndef SMBS_IPC_H
#define SMBS_IPC_H

/*
 * FIFO read/write helpers.
 *
 * The client and server exchange fixed-size structs through named pipes. Even
 * when a message is small enough for atomic FIFO writes, a read or write system
 * call can still return after transferring only part of the buffer. These
 * helpers hide that low-level detail by looping until the full request/response
 * buffer has moved, EOF happens, or a real error occurs.
 */

#include <stddef.h>
#include <sys/types.h>

/*
 * Read up to count bytes into buf.
 *
 * Return value:
 * - count when the full fixed-size message was received;
 * - a smaller non-negative value on EOF before the full message;
 * - -1 on error, with errno left for the caller.
 */
ssize_t smbs_read_full(int fd, void *buf, size_t count);

/*
 * Write exactly count bytes from buf unless an error occurs.
 *
 * EINTR is retried because signals can interrupt blocking system calls. Other
 * errors are returned to the caller so the client/server can report failure.
 */
ssize_t smbs_write_full(int fd, const void *buf, size_t count);

#endif
