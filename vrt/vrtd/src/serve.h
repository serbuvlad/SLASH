/**
 * The MIT License (MIT)
 * Copyright (c) 2025 Advanced Micro Devices, Inc. All rights reserved.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of this software
 * and associated documentation files (the "Software"), to deal in the Software without restriction,
 * including without limitation the rights to use, copy, modify, merge, publish, distribute,
 * sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all copies or
 * substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
 * NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
 * DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */

/**
 * @file serve.h
 * @brief Client connection state and I/O handling for the vrtd daemon.
 *
 * Each connected userspace application is represented by a @c struct @c client.
 * The daemon communicates with clients over AF_UNIX sockets using a simple
 * request/response protocol defined in vrtd/wire.h.  File descriptors (e.g.
 * BAR mmap regions, QDMA queue-pair fds) are passed out-of-band via
 * SCM_RIGHTS ancillary data.
 *
 * The client I/O state machine is driven by the systemd sd-event loop:
 *   1. A complete request is read into @c inb.
 *   2. The request is dispatched (validated and authorized per the request
 *      table, then executed; see request.h).
 *   3. The response is written from @c outb.
 */

#ifndef VRTD_SERVE_H
#define VRTD_SERVE_H

#include <stdbool.h>
#include <stdint.h>

#include <vrtd/wire.h>
#include <systemd/sd-event.h>

#include "array.h"

struct device;
struct vrtd;

/**
 * Interval of the deferred-work timer, which polls for completion of
 * asynchronous design writes and device operations.  20 ms keeps clients'
 * latency well below a frame without busy-spinning.
 */
#define VRTD_DEFERRED_WORK_INTERVAL_USEC (20ULL * 1000ULL)

/** @brief Maximum number of descriptors sent with one response. */
#define CLIENT_MAX_OUT_FDS 2

/**
 * @brief Per-client connection state for the vrtd daemon.
 *
 * One instance exists for every connected userspace application.  The struct
 * owns the socket fd, the message buffers, and holds the credentials and
 * role resolved at connection time.
 */
struct client {
    /** @brief Inbound message buffer (request from client).
     *  Sized to VRTD_MSG_MAX_SIZE bytes. */
    uint8_t inb[VRTD_MSG_MAX_SIZE];
    /** @brief Outbound message buffer (response to client).
     *  Sized to VRTD_MSG_MAX_SIZE bytes. */
    uint8_t outb[VRTD_MSG_MAX_SIZE];

    /** @brief Client AF_UNIX socket file descriptor (owning). */
    int fd;

    /** @brief Descriptor received via SCM_RIGHTS with the current request, or -1 (owning). */
    int in_fd;

    /** @brief Descriptors to send with the response via SCM_RIGHTS. */
    int out_fds[CLIENT_MAX_OUT_FDS];
    /** @brief Whether each of @c out_fds is closed once sent (or dropped). */
    bool out_fd_owned[CLIENT_MAX_OUT_FDS];
    /** @brief Number of valid entries in @c out_fds. */
    uint32_t out_fd_count;

    /** @brief True when a complete request has been read into @c inb and is awaiting dispatch. */
    bool have_request;
    /** @brief True when a response in @c outb is ready (or partially written) for the client. */
    bool have_response;
    /** @brief True when a new response has just been prepared and needs initial write. */
    bool have_new_response;
    /** @brief True while an asynchronous bitstream design write is in progress for this client. */
    bool pending_design_write;
    /** @brief The device on which the pending asynchronous design write is running (non-owning). */
    struct device *pending_design_write_device;
    /** @brief True when the HBM strip was quiesced cleanly for the pending design write, so it
     *  may be released once the write succeeds. */
    bool pending_design_write_strip_release;
    /** @brief True while an asynchronous device operation is in progress for this client. */
    bool pending_async_device_op;

    /** @brief Bitmask of epoll events currently requested for this client's fd. */
    uint32_t wanted_epoll_events;

    /** @brief UID of the connected client process, obtained via SO_PEERCRED. */
    uid_t uid;
    /** @brief Unique monotonically increasing connection identifier assigned at accept time. */
    uint64_t conn_id;
    /** @brief Supplementary group IDs of the connected client process, obtained via SO_PEERCRED. */
    struct gid_t_array gids;

    /** @brief Back-pointer to the global daemon state (non-owning). */
    struct vrtd *state;
    /** @brief Merged role, built on the first authorized request (owning, may be NULL). */
    struct role *role;

    /** @brief Systemd event source registration for this client's socket I/O. */
    sd_event_source *event_source;
    /** @brief True while this connection keeps a root-port link disabled (LINK_DISABLE). */
    bool link_disabled;
    /** @brief PF0 BDF whose upstream bridge has its link disabled while @c link_disabled. */
    char link_disable_bdf[VRTD_PCI_BDF_LEN];
};

/**
 * @brief Cast the inbound buffer of client @p C to a request header pointer.
 * @param C A @c struct @c client (by value or lvalue).
 */
#define CLIENT_IN_HEADER(C) ((struct vrtd_req_header *) (C).inb)
/**
 * @brief Cast the outbound buffer of client @p C to a response header pointer.
 * @param C A @c struct @c client (by value or lvalue).
 */
#define CLIENT_OUT_HEADER(C) ((struct vrtd_resp_header *) (C).outb)

/**
 * @brief Cast the inbound buffer of client @p C to a request body of type @p T.
 * @param C A @c struct @c client (by value or lvalue).
 * @param T The struct type name of the request body (without "struct" prefix in the macro argument).
 */
#define CLIENT_IN_BODY(C, T) ((struct T *) ((C).inb + sizeof(struct vrtd_req_header)))
/**
 * @brief Cast the outbound buffer of client @p C to a response body of type @p T.
 * @param C A @c struct @c client (by value or lvalue).
 * @param T The struct type name of the response body (without "struct" prefix in the macro argument).
 */
#define CLIENT_OUT_BODY(C, T) ((struct T *) ((C).outb + sizeof(struct vrtd_resp_header)))

/**
 * @brief Take ownership of the descriptor received with the current request.
 * @return The descriptor (the caller must close it), or -1 if none was sent.
 */
int client_take_in_fd(struct client *client);

/**
 * @brief Queue @p fd to be sent with the response via SCM_RIGHTS.
 *
 * @param owned  If true the client takes ownership and closes @p fd once it
 *               has been sent, or when the response is dropped; if false
 *               @p fd stays owned by the caller and must outlive the send.
 * @return 0 on success, -1 (errno EOVERFLOW) if CLIENT_MAX_OUT_FDS are queued
 *         already, in which case an owned @p fd is closed.
 */
int client_queue_out_fd(struct client *client, int fd, bool owned);

/** @brief Drop all queued outbound descriptors, closing the owned ones. */
void client_release_out_fds(struct client *client);

/**
 * @brief Check that an async device operation (cfgmem program, reset) may start.
 *
 * Such an operation takes exclusive control of the device list, so it must not
 * overlap another one or a design write.
 *
 * @param operation  Operation name for the log message.
 * @return VRTD_RET_OK, VRTD_RET_BUSY, or VRTD_RET_INTERNAL_ERROR if there is
 *         no flash worker.
 */
uint16_t async_device_op_check_idle(struct vrtd *state, const char *operation);

/**
 * @brief Record that @p client started an async device operation.
 *
 * Every other request is deferred until it completes.  If @p client_waits the
 * client's response is deferred too and is delivered on completion.
 */
void async_device_op_started(struct client *client, bool client_waits);

/**
 * @brief Release all resources owned by a client (socket, event source, buffers).
 * @param client Pointer to the client to clean up. Fields are zeroed after release.
 */
void cleanup_client(struct client *client);

/** Restore a link disabled by the connection, then rescan when the worker is idle. */
uint16_t client_link_enable(struct client *client, const char *reason);
void hotplug_drain_rescan(struct vrtd *state);

/**
 * @brief Re-enable every root-port link still disabled by a connected client.
 *
 * For daemon shutdown: call after the event loop has stopped and before the
 * hotplug handle is closed, so a restart never leaves a root port in reset.
 *
 * @param state Daemon state whose clients are inspected.
 */
void serve_enable_disabled_links(struct vrtd *state);

/**
 * @brief Cleanup helper for use with __attribute__((cleanup)).
 *
 * Calls cleanup_client on the pointed-to client pointer, then NULLs it.
 *
 * @param clientp Address of a @c struct @c client pointer.
 */
static inline
void cleanup_clientp(struct client **clientp)
{
    if (clientp == NULL) {
        return;
    }

    cleanup_client(*clientp);

    *clientp = NULL;
}

DECLARE_OWNING_PTR_ARRAY(client_ptr_array, struct client *, cleanup_client)

/**
 * @brief Callback invoked by the systemd event loop when a client socket is ready for I/O.
 *
 * Drives the per-client state machine: reads requests, dispatches them through
 * the auth and handler layers, and writes responses.  File descriptors are
 * exchanged via SCM_RIGHTS ancillary messages.
 *
 * @param s      The event source that fired.
 * @param fd     The client socket file descriptor.
 * @param revents The epoll event mask (EPOLLIN, EPOLLOUT, ...).
 * @param user   Opaque pointer to the owning @c struct @c client.
 * @return 0 on success, or -1 on a fatal error, which makes sd-event disable
 *         the client's event source.
 */
int on_client_io(sd_event_source *s, int fd, uint32_t revents, void *user);

/**
 * @brief Deferred-work timer callback for completing asynchronous operations.
 *
 * Invoked by the systemd event loop every VRTD_DEFERRED_WORK_INTERVAL_USEC to
 * poll for completion of asynchronous design writes and device operations
 * and finalize the deferred responses.
 *
 * @param s    The timer event source that fired.
 * @param usec The scheduled wakeup time in microseconds.
 * @param user Opaque pointer to the global @c struct @c vrtd state.
 * @return 0 on success, or -1 on error.
 */
int on_event_deferred_work(sd_event_source *s, uint64_t usec, void *user);

#endif // VRTD_SERVE_H
