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
 * @file accept.c
 * @brief New client connection handling for the vrtd daemon.
 *
 * When a client connects to vrtd's Unix domain socket (AF_UNIX / SOCK_SEQPACKET),
 * this module accepts the connection, extracts the peer's credentials (UID/GIDs),
 * and initialises a struct client that represents the connection for the lifetime
 * of the session.
 *
 * Credential extraction is security-critical: the UID comes from SO_PEERCRED
 * (kernel-verified, unforgeable), and the full set of supplementary GIDs is
 * obtained via getgrouplist() so that role-based access control in the config
 * layer can match against any group the connecting user belongs to.
 */

#define _GNU_SOURCE

#include "accept.h"

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <grp.h>
#include <pwd.h>
#include <syslog.h>
#include <systemd/sd-event.h>
#include <systemd/sd-journal.h>

#include "utils.h"
#include "serve.h"
#include "state.h"

static int create_client_event(sd_event_source *listener_event_source, int cfd, struct vrtd *state, struct client **clientp);
static int populate_uid_gid(const struct ucred *cred, struct client *client);
/**
 * sd_event I/O callback invoked when a new client connects to the listening socket.
 *
 * Because the listening socket is non-blocking and edge-triggered events are
 * possible, we loop calling accept4() until EAGAIN/EWOULDBLOCK to drain all
 * pending connections in a single callback invocation.  Each accepted
 * connection is wrapped in a struct client, registered with the event loop
 * for further I/O, and appended to state->clients.
 */
int on_event_new_connection(sd_event_source *s, int fd, uint32_t revents, void *userdata)
{
    struct vrtd *state = userdata;

    assert(state != NULL);

    if (!(revents & EPOLLIN)) {
        return 0;
    }

    /* Drain all pending connections from the accept queue. */
    for (;;) {
        struct sockaddr_un peer;
        socklen_t peerlen = sizeof(peer);
        int cfd = accept4(fd, (struct sockaddr*)&peer, &peerlen, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd == -1 && errno == EINTR) {
            continue;
        }
        if (cfd == -1 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;  /* all pending connections accepted */
        }
        PROPAGATE_ERROR_STDC_LOG(cfd, LOG_ERR, "accept4() failed");

        _cleanup_(cleanup_clientp)
        struct client *client = NULL;
        int ret = create_client_event(s, cfd, state, &client);
        if (ret == -1) {
            (void) close(cfd);
            continue;
        }

        assert(client != NULL);

        /* On failure the client (and with it cfd) is freed by _cleanup_. */
        ret = client_ptr_array_push_move(&state->clients, &client);
        if (ret == -1) {
            LOG(LOG_ERR, "Failed to allocate memory when adding new client");
        }
    }

    return 0;
}


/**
 * Allocate a struct client for an accepted connection and register it with
 * the sd_event loop for read/hangup events.
 *
 * On success, *clientp is set to the new client, which owns @p cfd.  On
 * failure *clientp is left untouched, everything allocated here is released
 * (the _cleanup_ on @client disables and unrefs the event source too), and
 * @p cfd stays owned by the caller.
 *
 * Initialisation steps:
 *  1. Allocate and zero-initialise the client struct.
 *  2. Extract peer credentials (UID + supplementary GIDs) for later
 *     role-based access checks.
 *  3. Register the client fd with EPOLLIN|EPOLLRDHUP so we are notified
 *     of incoming messages and peer disconnections.
 *  4. Assign a monotonically increasing connection ID (conn_id) used as
 *     the client_id for buffer/allocator ownership tracking.
 */
static int create_client_event(sd_event_source *listener_event_source, int cfd, struct vrtd *state, struct client **clientp)
{
    _cleanup_(cleanup_clientp)
    struct client *client = calloc(1, sizeof(*client));
    PROPAGATE_ERROR_NULL_STDC_LOG(client, LOG_ERR, "Out of memory allocating client data");

    /* No descriptor is owned yet, so a failure below closes none. */
    client->fd = -1;
    client->in_fd = -1;

    /* The UID comes from SO_PEERCRED: kernel-verified and unforgeable. */
    struct ucred cred = {0};
    socklen_t clen = sizeof(cred);
    int ret = getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen);
    PROPAGATE_ERROR_STDC_LOG(ret, LOG_ERR, "SO_PEERCRED failed");

    ret = populate_uid_gid(&cred, client);
    PROPAGATE_ERROR_LOG(ret, LOG_ERR, "Failed to obtain user/group information for client");

    sd_event *ev = sd_event_source_get_event(listener_event_source);
    PROPAGATE_ERROR_NULL_LOG(ev, LOG_ERR, "Failed to get event for source");

    ret = sd_event_add_io(ev, &client->event_source, cfd, EPOLLIN | EPOLLRDHUP, on_client_io, client);
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Failed to add client as event source");

    /* A human-readable description for sd_event debugging/logging. */
    _cleanup_(cleanup_free)
    char *description = NULL;
    ret = asprintf(&description, "client fd=%d pid=%d uid=%d gid=%d",
                   cfd, (int)cred.pid, (int)cred.uid, (int)cred.gid);
    PROPAGATE_ERROR_STDC_LOG(ret, LOG_ERR, "Failed to allocate description for client");

    ret = sd_event_source_set_description(client->event_source, description);
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Could not set description for client fd");

    /* Assign a unique, non-zero connection ID.  IDs are monotonically
     * increasing; on overflow we wrap to 1 (0 is reserved as "no owner"
     * in the allocator's client_id tracking). */
    state->next_conn_id++;
    if (state->next_conn_id == 0) {
        state->next_conn_id = 1;
    }

    /* Finish initialising the client struct fields. */
    client->fd = cfd;
    client->conn_id = state->next_conn_id;
    client->state = state;
    LOG(LOG_DEBUG, "New client connection uid=%u conn_id=%llu fd=%d",
        (unsigned int)client->uid, (unsigned long long)client->conn_id, cfd);

    /* Nothing went wrong: hand the client over instead of freeing it. */
    *clientp = client;
    client = NULL;

    return 0;
}

/**
 * Record the connecting client's UID and full set of supplementary GIDs.
 *
 * @p cred holds the UID and primary GID the kernel reported via SO_PEERCRED.
 * We resolve the username through getpwuid_r() and call getgrouplist() to
 * retrieve all supplementary groups the user belongs to.  The complete GID
 * list is stored in client->gids so the config/role layer can grant
 * permissions based on any group membership, not just the primary GID.
 *
 * The client is freshly allocated: on failure the caller discards it, so a
 * partially filled gids array is never used.
 */
static int populate_uid_gid(const struct ucred *cred, struct client *client)
{
    client->uid = cred->uid;

    /* Resolve the UID to a username so we can call getgrouplist().
     * _SC_GETPW_R_SIZE_MAX may return -1 on some systems; we clamp to a
     * sensible default of 16 KiB in that case. */
    long buflen = sysconf(_SC_GETPW_R_SIZE_MAX);
    if (buflen <= 0 || buflen > (1 << 20)) {
        buflen = 16384;
    }

    _cleanup_(cleanup_free)
    char *pwbuf = malloc((size_t)buflen);
    PROPAGATE_ERROR_NULL_STDC_LOG(pwbuf, LOG_ERR, "malloc pwbuf");

    struct passwd pwent, *pw = NULL;
    int pr = getpwuid_r(cred->uid, &pwent, pwbuf, (size_t)buflen, &pw);
    FAIL_IF_LOG(pr != 0 || pw == NULL, LOG_ERR, "getpwuid_r(%u) failed: %s",
                (unsigned)cred->uid, pr ? strerrordesc_np(pr) : "not found");

    /* Retrieve all supplementary GIDs.  We call getgrouplist() twice: once
     * with a NULL buffer to learn the required count (it will return -1 and
     * set ngroups), then again with a properly sized buffer.  This two-pass
     * approach avoids hard-coding NGROUPS_MAX. */
    int ngroups = 0;
    (void)getgrouplist(pw->pw_name, cred->gid, NULL, &ngroups); /* expected to return -1 */
    FAIL_IF_LOG(ngroups <= 0, LOG_ERR,
                "getgrouplist probe returned non-positive size for user %s", pw->pw_name);

    _cleanup_(cleanup_free)
    gid_t *groups = malloc((size_t)ngroups * sizeof(gid_t));
    PROPAGATE_ERROR_NULL_STDC_LOG(groups, LOG_ERR, "malloc groups[%d]", ngroups);

    int gl = getgrouplist(pw->pw_name, cred->gid, groups, &ngroups);
    FAIL_IF_LOG(gl < 0 || ngroups <= 0, LOG_ERR, "getgrouplist fetch failed for user %s", pw->pw_name);

    for (int i = 0; i < ngroups; ++i) {
        int ret = gid_t_array_push(&client->gids, groups[i]);
        PROPAGATE_ERROR_LOG(ret, LOG_ERR, "gid_t_array_push failed at index %d", i);
    }

    return 0;
}
