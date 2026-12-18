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
 * @file serve.c
 * @brief Event-driven client I/O engine for vrtd.
 *
 * vrtd multiplexes access to SLASH FPGA devices on behalf of multiple
 * unprivileged clients.  Clients connect over AF_UNIX SOCK_SEQPACKET sockets
 * and exchange record-oriented messages defined in wire.h.  This file moves
 * those messages; what a request does is defined by the request table
 * (request.c) and the handlers (req_*.c).
 *
 * ## Architecture
 *
 * The daemon runs a single-threaded sd_event loop (systemd event loop).  Each
 * connected client is represented by a `struct client` whose socket fd is
 * registered as an sd_event I/O source.  The main callback, on_client_io(),
 * is invoked whenever a client socket becomes readable or writable, and drives
 * the per-client state machine described below.
 *
 * ## Client state machine
 *
 * Each client processes one request at a time.  These flags track the
 * progress of that single in-flight request:
 *
 *   have_request             -- A complete request message has been received
 *                               into client->inb and is ready for dispatch.
 *   have_response            -- A response message has been serialized into
 *                               client->outb and is ready to be sent.
 *   have_new_response        -- Set together with have_response so that we
 *                               attempt an immediate send in the same event
 *                               callback rather than waiting for the next
 *                               EPOLLOUT wakeup.
 *   pending_design_write     -- The DESIGN_WRITE request has been submitted
 *                               asynchronously and the client is blocked until
 *                               the transfer completes.  While this flag is
 *                               set, have_request remains true and no new
 *                               EPOLLIN events are armed, so the client cannot
 *                               send another request.  Completion is polled by
 *                               on_event_deferred_work() every 20 ms.
 *   pending_async_device_op  -- Likewise for a blocking cfgmem program or
 *                               reset running on the flash worker.
 *
 * Typical synchronous request lifecycle:
 *
 *   1. EPOLLIN fires  -> client_handle_in()   -> have_request = true
 *   2. (same callback) -> client_handle_request() -> request_dispatch()
 *                        -> have_response = true, have_request = false
 *   3. EPOLLOUT fires -> client_handle_out()  -> have_response = false
 *      (or immediately via have_new_response in the same callback)
 *
 * Asynchronous DESIGN_WRITE lifecycle:
 *
 *   1. EPOLLIN fires  -> client_handle_in()   -> have_request = true
 *   2. client_handle_request() dispatches; the handler submits the write
 *      -> pending_design_write = true, response deferred
 *   3. on_event_deferred_work() polls completion every 20 ms
 *      -> on completion: have_response = true, have_request = false,
 *         pending_design_write = false
 *   4. EPOLLOUT fires -> client_handle_out()  -> have_response = false
 *
 * While an async device operation (cfgmem program, reset) runs on the flash
 * worker it owns the device list, so every other client's request stays
 * queued (have_request set, EPOLLIN disarmed) until it completes; only
 * requests flagged REQUEST_F_DURING_ASYNC_OP are dispatched meanwhile.
 *
 * ## FD passing via SCM_RIGHTS
 *
 * Inbound (client -> daemon): client_handle_in() accepts at most one fd per
 * message into client->in_fd (DESIGN_WRITE, CFGMEM_PROGRAM); a handler takes
 * it with client_take_in_fd(), and an untaken one is closed once the request
 * completes.
 *
 * Outbound (daemon -> client): a handler queues fds with
 * client_queue_out_fd(); client_handle_out() attaches them to the response.
 * An fd queued as owned is closed once it has been sent, or when the
 * response is dropped.
 */

#define _GNU_SOURCE

#include "serve.h"

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/syslog.h>
#include <sys/uio.h>
#include <unistd.h>

#include <systemd/sd-event.h>

#include "array.h"
#include "design_writer.h"
#include "device.h"
#include "flash_worker.h"
#include "request.h"
#include "state.h"
#include "utils.h"
#include "vrtd/wire.h"

static int client_update_wanted_epoll_events(struct client *client, sd_event_source *s);
static int client_handle_in(struct client *client);
static int client_handle_out(struct client *client);
static int client_handle_request(struct client *client);
static bool client_request_allowed_during_async_op(struct client *client);
static int process_async_device_op_completion(struct vrtd *state);
static int drain_deferred_requests(struct vrtd *state);

/* ---- Descriptor passing -------------------------------------------------- */

int client_take_in_fd(struct client *client)
{
    int fd = client->in_fd;
    client->in_fd = -1;

    return fd;
}

int client_queue_out_fd(struct client *client, int fd, bool owned)
{
    if (client->out_fd_count >= CLIENT_MAX_OUT_FDS) {
        if (owned) {
            (void) close(fd);
        }
        LOG(LOG_ERR, "More than %d outbound descriptors queued", CLIENT_MAX_OUT_FDS);
        errno = EOVERFLOW;
        return -1;
    }

    client->out_fds[client->out_fd_count] = fd;
    client->out_fd_owned[client->out_fd_count] = owned;
    client->out_fd_count++;

    return 0;
}

void client_release_out_fds(struct client *client)
{
    for (uint32_t i = 0; i < client->out_fd_count; i++) {
        if (client->out_fd_owned[i]) {
            (void) close(client->out_fds[i]);
        }
        client->out_fds[i] = -1;
        client->out_fd_owned[i] = false;
    }

    client->out_fd_count = 0;
}

/* ---- Client cleanup ----------------------------------------------------- */

/* Buffer cleanup can be deferred while an async device op owns the device list. */
static bool buffer_cleanup_is_deferred(struct vrtd *state, uint64_t conn_id)
{
    for (size_t i = 0; i < state->deferred_buffer_cleanup_conn_ids.len; i++) {
        if (state->deferred_buffer_cleanup_conn_ids.d[i] == conn_id) {
            return true;
        }
    }

    return false;
}

static int defer_buffer_cleanup(struct vrtd *state, uint64_t conn_id)
{
    if (buffer_cleanup_is_deferred(state, conn_id)) {
        return 0;
    }

    return uint64_array_push(&state->deferred_buffer_cleanup_conn_ids, conn_id);
}

static void cleanup_buffers_for_conn_id(struct vrtd *state, uint64_t conn_id)
{
    for (size_t dev_idx = 0; dev_idx < state->devices.len; ++dev_idx) {
        struct device *d = state->devices.d[dev_idx];
        if (d == NULL) {
            continue;
        }

        size_t i = 0;
        while (i < d->buffers.len) {
            struct buffer *buf = d->buffers.d[i];
            if (buf == NULL || buf->client_id != conn_id) {
                i++;
                continue;
            }

            /*
             * buffer_ptr_array_rm_by_reference() frees the buffer and
             * shrinks the array, so we do not increment i -- the next
             * element slides into position i.
             */
            buffer_ptr_array_rm_by_reference(&d->buffers, buf);
        }
    }
}

static void cleanup_client_buffers(struct client *client)
{
    if (client->state == NULL || client->conn_id == 0) {
        return;
    }

    LOG(LOG_DEBUG, "Cleaning up buffers for disconnecting client uid=%u conn_id=%llu",
        (unsigned int)client->uid, (unsigned long long)client->conn_id);

    if (client->state->async_device_op_in_progress) {
        int ret = defer_buffer_cleanup(client->state, client->conn_id);
        if (ret == -1) {
            LOG(LOG_ERR, "Failed to defer buffer cleanup for conn_id=%llu while async device op is active",
                (unsigned long long)client->conn_id);
        }
        return;
    }

    cleanup_buffers_for_conn_id(client->state, client->conn_id);
}

static void drain_deferred_buffer_cleanups(struct vrtd *state)
{
    for (size_t i = 0; i < state->deferred_buffer_cleanup_conn_ids.len; i++) {
        uint64_t conn_id = state->deferred_buffer_cleanup_conn_ids.d[i];
        LOG(LOG_DEBUG, "Draining deferred buffer cleanup for conn_id=%llu",
            (unsigned long long)conn_id);
        cleanup_buffers_for_conn_id(state, conn_id);
    }

    state->deferred_buffer_cleanup_conn_ids.len = 0;
}

/**
 * Tears down a client: releases buffers, closes fds, unregisters the event
 * source, and frees memory.
 *
 * Called when the client disconnects (EPOLLHUP / EPOLLRDHUP / EPOLLERR) or
 * when the daemon shuts down.  Safe to call with a NULL pointer.
 *
 * @param client  The client to destroy.
 */
void cleanup_client(struct client *client)
{
    if (client == NULL) {
        return;
    }

    cleanup_client_buffers(client);

    gid_t_array_free(&client->gids);
    cleanup_rolep(&client->role);

    /*
     * Never leave a root-port link disabled because the client died mid-way
     * (e.g. v80-smi killed while xsdb was programming the board).
     */
    if (client->link_disabled) {
        LOG(LOG_WARNING,
            "client conn_id=%llu disconnected while the root-port link of %s is disabled; "
            "re-enabling, rescanning and re-discovering devices",
            (unsigned long long)client->conn_id, client->link_disable_bdf);
        (void) client_link_enable(client, "link enable on disconnect");
    }

    /* Close descriptors received or queued but never handed over. */
    cleanup_fd(&client->in_fd);
    client_release_out_fds(client);

    /* Close the client's SOCK_SEQPACKET connection fd. */
    cleanup_fd(&client->fd);

    (void) sd_event_source_disable_unrefp(&client->event_source);

    free(client);
}

/* ---- sd_event I/O callback ---------------------------------------------- */

/**
 * Main sd_event I/O callback for a connected client.
 *
 * This function is registered with sd_event_add_io() for each client socket
 * and is invoked whenever the socket has pending I/O events.  It drives the
 * client state machine:
 *
 *   1. If the socket has error/hangup events, the client is disconnected
 *      and removed from the client list (which frees it via the owning
 *      array destructor).
 *   2. If EPOLLIN is set and we have no pending request, we receive the
 *      next message (client_handle_in).
 *   3. If a request is pending and no response has been prepared yet,
 *      we dispatch it (client_handle_request).
 *   4. If a response is ready and EPOLLOUT is set (or the response was
 *      just prepared in step 3, flagged by have_new_response), we send
 *      the response (client_handle_out).
 *   5. Update the epoll event mask so that we only wake up for events
 *      relevant to the current state.
 *
 * @param s       The sd_event_source for this client's fd.
 * @param fd      The client's socket fd.
 * @param revents The epoll event bitmask that triggered this callback.
 * @param user    Pointer to the `struct client`.
 * @return 0 on success, negative errno on fatal error.
 */
int on_client_io(sd_event_source *s, int fd, uint32_t revents, void *user)
{
    struct client *client = user;

    assert(client->fd == fd);

    int ret;

    /* Disconnect on error / hangup / remote close. */
    if (revents & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) {
        LOG(LOG_DEBUG, "Client disconnected uid=%u conn_id=%llu fd=%d",
            (unsigned int)client->uid, (unsigned long long)client->conn_id, client->fd);
        client_ptr_array_rm_by_reference(&client->state->clients, client);
        return 0;
    }

    /* Step 1: Receive a new request if the slot is free. */
    if (!client->have_request && (revents & EPOLLIN)) {
        ret = client_handle_in(client);
        PROPAGATE_ERROR_LOG(ret, LOG_ERR, "Failed to handle client input");
    }

    /*
     * Step 2: Dispatch the request synchronously (unless an async job is active).
     *
     * While a cfgmem program or standalone reset is running on the flash worker,
     * it mutates the shared device list, so we must not run any other handler
     * that touches device state.  Leave the request queued (have_request stays
     * set, EPOLLIN disarmed); on_event_deferred_work() drains it once the
     * operation completes.
     */
    if (client->have_request && !client->have_response &&
        (!client->state->async_device_op_in_progress ||
         client_request_allowed_during_async_op(client))) {
        ret = client_handle_request(client);
        PROPAGATE_ERROR_LOG(ret, LOG_ERR, "Failed to handle client request");
    }

    /*
     * Step 3: Send the response.
     * have_new_response allows an immediate send attempt even if EPOLLOUT
     * was not in revents -- this avoids a round-trip through the event loop
     * when the socket is writable and we just prepared the response above.
     */
    if ((client->have_response && (revents & EPOLLOUT)) ||
         client->have_new_response) {
        client->have_new_response = false;

        ret = client_handle_out(client);
        PROPAGATE_ERROR_LOG(ret, LOG_ERR, "Failed to handle client output");
    }

    /* Step 4: Adjust EPOLLIN/EPOLLOUT based on current state. */
    ret = client_update_wanted_epoll_events(client, s);
    PROPAGATE_ERROR_LOG(ret, LOG_ERR, "Failed to update epoll events");

    return 0;
}

/* ---- Deferred work timer ------------------------------------------------ */

/**
 * Timer callback that polls for completion of asynchronous work.
 *
 * Registered as a monotonic sd_event timer source.  Fires every
 * VRTD_DEFERRED_WORK_INTERVAL_USEC (20 ms).  While an async device operation
 * runs it only polls for its completion; otherwise it checks each client with
 * a pending design write via design_write_finalize(), which prepares the
 * response when the write has finished.
 *
 * @param s     The sd_event_source for this timer.
 * @param usec  The monotonic timestamp at which this callback was scheduled.
 * @param user  Pointer to the global `struct vrtd` daemon state.
 * @return 0 on success, negative errno on fatal error.
 */
int on_event_deferred_work(sd_event_source *s, uint64_t usec, void *user)
{
    struct vrtd *state = user;
    FAIL_IF(state == NULL);

    /* Re-arm the timer for the next interval. */
    uint64_t next_usec = usec + VRTD_DEFERRED_WORK_INTERVAL_USEC;
    int ret = sd_event_source_set_time(s, next_usec);
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Failed to set deferred work timer");

    ret = sd_event_source_set_enabled(s, SD_EVENT_ON);
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Failed to re-enable deferred work timer");

    /*
     * Async device operations hold the device list exclusively.  While one runs,
     * poll only for its completion and keep every other client request deferred.
     * When it finishes, drain the requests that queued up in the meantime.
     * (Design-write finalization is skipped here because a design write can
     * never be in flight alongside an async device operation -- see
     * async_device_op_check_idle().)
     */
    if (state->async_device_op_in_progress) {
        ret = process_async_device_op_completion(state);
        PROPAGATE_ERROR_LOG(ret, LOG_ERR, "Failed to process async device op completion");

        if (state->async_device_op_in_progress) {
            return 0;
        }

        hotplug_drain_rescan(state);
        ret = drain_deferred_requests(state);
        PROPAGATE_ERROR_LOG(ret, LOG_ERR, "Failed to drain deferred requests after async device op");

        return 0;
    }

    /* Check each client for a completed async design write. */
    for (size_t i = 0; i < state->clients.len; i++) {
        struct client *client = state->clients.d[i];
        if (client == NULL) {
            continue;
        }

        /*
         * design_write_finalize() returns 1 when the write finished and the
         * response was prepared.  In that case, re-arm the client's epoll
         * events so that EPOLLOUT triggers a send.
         */
        if (design_write_finalize(client) == 1) {
            ret = client_update_wanted_epoll_events(client, client->event_source);
            PROPAGATE_ERROR_LOG(ret, LOG_ERR, "Failed to update epoll events for deferred response");
        }
    }

    return 0;
}

/* ---- Epoll event management --------------------------------------------- */

/**
 * Recalculates and applies the set of epoll events we want for a client.
 *
 * The desired event set depends on the client's state machine position:
 *   - EPOLLRDHUP is always armed so we detect remote close.
 *   - EPOLLIN is armed only when we have no pending request (ready to
 *     receive the next one).
 *   - EPOLLOUT is armed only when we have a response to send.
 *
 * To avoid unnecessary sd_event_source_set_io_events() syscalls, the
 * previously applied mask is cached in client->wanted_epoll_events and
 * the call is skipped when nothing changed.
 *
 * @param client  The client whose epoll mask should be updated.
 * @param s       The client's sd_event I/O source.
 * @return 0 on success, -1 on failure.
 */
static int client_update_wanted_epoll_events(struct client *client, sd_event_source *s)
{
    uint32_t events =
        EPOLLRDHUP |
        (!client->have_request ? EPOLLIN : 0) |
        (client->have_response ? EPOLLOUT : 0)
    ;

    if (events == client->wanted_epoll_events) {
        return 0;
    }
    client->wanted_epoll_events = events;

    int ret = sd_event_source_set_io_events(s, events);
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Failed to set io source io events");

    return 0;
}

/* ---- Inbound message reception (SCM_RIGHTS extraction) ------------------ */

/* Close every descriptor carried by an SCM_RIGHTS control message. */
static void close_cmsg_fds(struct cmsghdr *cmsg, size_t count)
{
    int *fds = (int *) CMSG_DATA(cmsg);

    for (size_t i = 0; i < count; ++i) {
        (void) close(fds[i]);
    }
}

/**
 * Receives the next request message from a client's socket.
 *
 * Uses recvmsg() to read both the message payload (into client->inb) and any
 * ancillary data carrying SCM_RIGHTS file descriptors (into client->in_fd).
 *
 * ## SCM_RIGHTS handling
 *
 * The daemon expects at most one inbound fd per message.  If the ancillary
 * data is malformed (fractional fd size), carries more than one fd, or holds
 * a second SCM_RIGHTS header, all received fds are closed and the function
 * returns -1.  On success the single fd is stored in client->in_fd.
 *
 * ## Message validation
 *
 * After a successful recvmsg(), the function validates the framing:
 *   - The received byte count must be at least sizeof(vrtd_req_header).
 *   - header->size + sizeof(header) must equal the byte count.
 *   - header->size must not overflow the buffer.
 *
 * On success, client->have_request is set to true and the caller (on_client_io)
 * proceeds to dispatch.
 *
 * @param client  The client to receive from.
 * @return 0 on success (including EAGAIN -- no data ready yet),
 *        -1 on protocol error or I/O error.
 */
static int client_handle_in(struct client *client)
{
    assert(!client->have_request);

    /* Close any leftover inbound fd from a previous request cycle. */
    cleanup_fd(&client->in_fd);

    /* Set up the iovec to receive the message payload. */
    struct iovec iovec[1] = {
        { .iov_base = client->inb, .iov_len = VRTD_MSG_MAX_SIZE },
    };

    /*
     * The cmsg buffer has room for two fds so that a client sending one too
     * many is detected (and its fds closed) rather than silently truncated.
     * CMSG_SPACE includes alignment padding required by the kernel.
     */
    char cbuf[CMSG_SPACE(2 * sizeof(int))];
    struct msghdr msg = {
        .msg_name       = NULL,
        .msg_namelen    = 0,
        .msg_iov        = iovec,
        .msg_iovlen     = SIZEOF_ARRAY(iovec),
        .msg_control    = cbuf,
        .msg_controllen = sizeof(cbuf),
        .msg_flags      = 0,
    };

    ssize_t n;
    do {
        n = recvmsg(client->fd, &msg, MSG_DONTWAIT);
    } while (n == -1 && errno == EINTR);

    if (n == -1) {
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -1;
    }

    /* Reject truncated messages -- this should not happen with SEQPACKET. */
    bool reject = (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0;

    /*
     * Walk the cmsg chain to extract any SCM_RIGHTS file descriptors.
     * We expect at most one fd; anything else is a protocol violation.  On
     * rejection keep walking, so every descriptor received is closed.
     */
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
         cmsg != NULL;
         cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) {
            continue;
        }

        size_t data_len = cmsg->cmsg_len - CMSG_LEN(0);
        size_t count = data_len / sizeof(int);

        /* Reject malformed ancillary data (fractional fd), multiple fds,
         * or multiple SCM_RIGHTS headers. */
        if (reject || data_len % sizeof(int) != 0 || count != 1 || client->in_fd >= 0) {
            close_cmsg_fds(cmsg, count);
            reject = true;
            continue;
        }

        memcpy(&client->in_fd, CMSG_DATA(cmsg), sizeof(int));
    }

    if (reject) {
        cleanup_fd(&client->in_fd);
        return -1;
    }

    /* Validate request framing. */
    struct vrtd_req_header *header = CLIENT_IN_HEADER(*client);
    FAIL_IF((size_t) n < sizeof(*header) ||
            header->size + sizeof(*header) != (size_t) n ||
            header->size > VRTD_MSG_MAX_SIZE - sizeof(*header));

    client->have_request = true;

    return 0;
}

/* ---- Outbound message transmission (SCM_RIGHTS attachment) -------------- */

/**
 * Sends the prepared response message to a client.
 *
 * Uses sendmsg() to transmit the response from client->outb, attaching the
 * descriptors queued in client->out_fds as SCM_RIGHTS ancillary data.  After a
 * successful send, have_response is cleared (allowing the client to send a new
 * request) and owned descriptors are closed.
 *
 * @param client  The client to send to.
 * @return 0 on success (including EAGAIN), -1 on error.
 */
static int client_handle_out(struct client *client)
{
    assert(client->have_response);
    assert(client->out_fd_count <= CLIENT_MAX_OUT_FDS);

    size_t size = sizeof(struct vrtd_resp_header) + CLIENT_OUT_HEADER(*client)->size;

    struct iovec iovec[1] = {
        { .iov_base = client->outb, .iov_len = size },
    };

    struct msghdr msg = {
        .msg_name       = NULL,
        .msg_namelen    = 0,
        .msg_iov        = iovec,
        .msg_iovlen     = SIZEOF_ARRAY(iovec),
        .msg_control    = NULL,
        .msg_controllen = 0,
        .msg_flags      = 0,
    };

    /* Zeroed to satisfy kernel expectations about padding. */
    char cbuf[CMSG_SPACE(CLIENT_MAX_OUT_FDS * sizeof(int))] = {0};

    if (client->out_fd_count > 0) {
        size_t fds_len = client->out_fd_count * sizeof(int);

        msg.msg_control = cbuf;
        msg.msg_controllen = CMSG_SPACE(fds_len);

        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type  = SCM_RIGHTS;
        cmsg->cmsg_len   = CMSG_LEN(fds_len);

        memcpy(CMSG_DATA(cmsg), client->out_fds, fds_len);
    }

    ssize_t n;
    do {
        n = sendmsg(client->fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
    } while (n == -1 && errno == EINTR);

    if (n == -1) {
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -1;
    }

    /*
     * SOCK_SEQPACKET guarantees atomic delivery; a short write means
     * something went wrong.
     */
    FAIL_IF_LOG((size_t) n != size, LOG_ERR, "Message truncated");

    /* Response sent -- clear state so the client can send a new request.
     * The kernel duplicated the descriptors into the message, so the owned
     * ones can be closed now. */
    client->have_response = false;
    client_release_out_fds(client);

    return 0;
}

/* ---- Request dispatch --------------------------------------------------- */

/**
 * Dispatches a received request and, unless its response is deferred,
 * transitions the state machine so the response is sent.
 *
 * DESIGN_WRITE and async device operations hand their work to a background
 * worker and set the corresponding pending flag.  Their response is prepared
 * later (by design_write_finalize() or process_async_device_op_completion()),
 * so the state machine is not transitioned here.
 *
 * For all other requests:
 *   - Any unconsumed inbound fd is closed
 *   - have_request is cleared
 *   - have_response and have_new_response are set
 *
 * @param client  The client whose request should be dispatched.
 * @return 0 on success.
 */
static int client_handle_request(struct client *client)
{
    assert(client->have_request);
    assert(!client->have_response);

    request_dispatch(client);

    if (client->pending_design_write || client->pending_async_device_op) {
        return 0;
    }

    /* Close the inbound fd if the handler did not take it. */
    cleanup_fd(&client->in_fd);

    /*
     * Mark the request as consumed and the response as ready.
     * have_new_response triggers an immediate send attempt in the same
     * on_client_io() invocation.
     */
    client->have_request = false;
    client->have_response = true;
    client->have_new_response = true;

    return 0;
}

/* ---- Async device operations -------------------------------------------- */

/**
 * Reports whether any bitstream design write is currently active.
 *
 * A design write is considered active if a writer thread is busy on any device
 * or if any client is still awaiting an async design-write result.
 */
static bool any_design_write_active(struct vrtd *state)
{
    for (size_t i = 0; i < state->devices.len; i++) {
        struct device *d = state->devices.d[i];
        if (d != NULL && design_writer_is_busy(d->design_writer)) {
            return true;
        }
    }

    for (size_t i = 0; i < state->clients.len; i++) {
        struct client *c = state->clients.d[i];
        if (c != NULL && c->pending_design_write) {
            return true;
        }
    }

    return false;
}

uint16_t async_device_op_check_idle(struct vrtd *state, const char *operation)
{
    FAIL_REQUEST_IF(state->async_device_op_in_progress, VRTD_RET_BUSY, LOG_NOTICE,
                    "%s: another async device op is already in progress", operation);
    FAIL_REQUEST_IF(any_design_write_active(state), VRTD_RET_BUSY, LOG_NOTICE,
                    "%s: a design write is in progress", operation);
    FAIL_REQUEST_IF(state->flash_worker == NULL, VRTD_RET_INTERNAL_ERROR, LOG_ERR,
                    "%s: flash worker unavailable", operation);

    return VRTD_RET_OK;
}

void async_device_op_started(struct client *client, bool client_waits)
{
    client->state->async_device_op_in_progress = true;
    client->pending_async_device_op = client_waits;
}

static bool client_request_allowed_during_async_op(struct client *client)
{
    const struct request_handler *h = request_handler_find(CLIENT_IN_HEADER(*client)->opcode);

    return h != NULL && (h->flags & REQUEST_F_DURING_ASYNC_OP);
}

/**
 * Prepares a deferred async-device-operation response for a client and
 * transitions its state machine so the response can be sent on the next I/O
 * event.
 *
 * @param client  The client awaiting the async operation result.
 * @param result  The VRTD_RET_* code produced by the flash worker.
 */
static void client_deliver_async_device_op_result(struct client *client, uint16_t result)
{
    struct vrtd_req_header *req_header = CLIENT_IN_HEADER(*client);
    struct vrtd_resp_header *resp_header = CLIENT_OUT_HEADER(*client);
    const struct request_handler *h = request_handler_find(req_header->opcode);
    uint16_t resp_size = (result == VRTD_RET_OK && h != NULL) ? h->resp_size : 0;

    resp_header->seqno = req_header->seqno;
    resp_header->ret = result;
    resp_header->size = resp_size;
    memset(client->outb + sizeof(*resp_header), 0, resp_size);

    client->pending_async_device_op = false;
    client->have_request = false;
    client->have_response = true;
    client->have_new_response = true;

    LOG(LOG_INFO, "Async device op opcode=%u(%s) completed ret=%u uid=%u conn_id=%llu",
        (unsigned int)req_header->opcode, h != NULL ? h->name : "unknown", (unsigned int)result,
        (unsigned int)client->uid, (unsigned long long)client->conn_id);

    request_notify_complete(client);
}

/**
 * Polls the flash worker for completion of an in-progress async device op.
 *
 * If the worker is still running, this is a no-op and
 * async_device_op_in_progress remains set.  On completion it clears the guard,
 * delivers the response to the waiting client (if still connected), and
 * re-arms that client's epoll events.  The worker result is delivered
 * regardless of client presence so the guard is always cleared -- e.g. if the
 * requesting client disconnected mid-operation.
 *
 * @param state  The daemon state.
 * @return 0 on success, -1 on fatal error.
 */
static int process_async_device_op_completion(struct vrtd *state)
{
    if (state->flash_worker == NULL) {
        state->async_device_op_in_progress = false;
        return 0;
    }

    bool done = false;
    uint16_t result = 0;
    int ret = flash_worker_poll_result(state->flash_worker, &done, &result);
    if (ret == -1) {
        done = true;
        result = VRTD_RET_INTERNAL_ERROR;
    }

    if (!done) {
        return 0;
    }

    state->async_device_op_in_progress = false;
    drain_deferred_buffer_cleanups(state);

    for (size_t i = 0; i < state->clients.len; i++) {
        struct client *client = state->clients.d[i];
        if (client == NULL || !client->pending_async_device_op) {
            continue;
        }

        client_deliver_async_device_op_result(client, result);

        ret = client_update_wanted_epoll_events(client, client->event_source);
        PROPAGATE_ERROR_LOG(ret, LOG_ERR, "Failed to update epoll after async device op completion");
    }

    return 0;
}

/**
 * Dispatches requests that were queued while an async device op held the device
 * list exclusively.
 *
 * For each client with a fully-received request awaiting dispatch (and no async
 * operation pending), runs the handler and re-arms its epoll events so the
 * response is sent.  If a drained request starts a new async device op,
 * draining stops so the remaining requests stay queued until that operation
 * completes.
 *
 * @param state  The daemon state.
 * @return 0 on success, -1 on fatal error.
 */
static int drain_deferred_requests(struct vrtd *state)
{
    for (size_t i = 0; i < state->clients.len; i++) {
        struct client *client = state->clients.d[i];
        if (client == NULL) {
            continue;
        }
        if (!client->have_request || client->have_response) {
            continue;
        }
        if (client->pending_design_write || client->pending_async_device_op) {
            continue;
        }

        int ret = client_handle_request(client);
        PROPAGATE_ERROR_LOG(ret, LOG_ERR, "Failed to dispatch deferred request");

        ret = client_update_wanted_epoll_events(client, client->event_source);
        PROPAGATE_ERROR_LOG(ret, LOG_ERR, "Failed to update epoll for deferred dispatch");

        if (state->async_device_op_in_progress) {
            break;
        }
    }

    return 0;
}

/**
 * Re-enable every root-port link still disabled by a connected client.
 *
 * Called from main() once the event loop has stopped, while the hotplug
 * handle is still open.  Clients are not torn down individually at shutdown,
 * so without this a daemon restart (systemd stop, watchdog, SIGTERM) during a
 * JTAG shell load would leave the link disabled with nobody left who knows
 * about it.
 *
 * @param state  Daemon state.
 */
void serve_enable_disabled_links(struct vrtd *state)
{
    for (size_t i = 0; i < state->clients.len; i++) {
        struct client *client = state->clients.d[i];
        if (client == NULL || !client->link_disabled) {
            continue;
        }

        LOG(LOG_WARNING,
            "shutting down while client conn_id=%llu keeps the root-port link of %s disabled; "
            "re-enabling, rescanning and re-discovering devices",
            (unsigned long long)client->conn_id, client->link_disable_bdf);
        (void) client_link_enable(client, "link enable on shutdown");
    }
}
