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

#define _GNU_SOURCE

#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <systemd/sd-daemon.h>
#include <systemd/sd-event.h>
#include <systemd/sd-journal.h>

#include "config.h"
#include "array.h"
#include "utils.h"
#include "state.h"
#include "accept.h"
#include "device.h"
#include "flash_worker.h"
#include "signals.h"
#include "serve.h"
#include "hotplug.h"
#include "plugin_set.h"

static void log_startup(void);
static int setup(struct vrtd *state, sd_event **evp);
static int configure_watchdog(sd_event *ev);
static int configure_signals(sd_event *ev, struct vrtd *state);
static int configure_sockets(sd_event *ev, struct vrtd *state);
static int configure_background_tasks(sd_event *ev, struct vrtd *state);
static int block_signals(const int *signals, size_t n);
static int create_listening_unix_socket(const char *path);
static int register_listening_socket(sd_event *ev, struct vrtd *state, int fd, const char *name);
static void globals_init(void);
static void globals_destroy(void);

static char *created_socket_path = NULL;

/* Signals the event loop handles (see on_event_signal()). */
static const int handled_signals[] = {SIGINT, SIGTERM, SIGQUIT, SIGHUP};

int main(void)
{
    struct vrtd state = {0};

    log_startup();

    globals_init();

    _cleanup_(sd_event_unrefp)
    sd_event *ev = NULL;
    int ret = setup(&state, &ev);
    if (ret == -1) {
        cleanup_plugin_setp(&state.plugins);
        return EXIT_FAILURE;
    }

    ret = sd_event_loop(ev);
    if (ret < 0) {
        LOG(LOG_CRIT, "Critical error: %s", strerrordesc_np(-ret));
        return EXIT_FAILURE;
    }

    (void) sd_notify(0, "STOPPING=1");
    if (created_socket_path != NULL) {
        (void) unlink(created_socket_path);
        free(created_socket_path);
        created_socket_path = NULL;
    }

    cleanup_flash_workerp(&state.flash_worker);
    state.async_device_op_in_progress = false;
    hotplug_drain_rescan(&state);
    serve_enable_disabled_links(&state);
    uint64_array_free(&state.deferred_buffer_cleanup_conn_ids);

    /* Before the log closes, so plugins can log while they finalize. */
    cleanup_plugin_setp(&state.plugins);

    globals_destroy();
    vrtd_log_close();

    return ret;
}

/**
 * Bring the daemon up: load the configuration, open the devices, start the
 * flash worker, and wire everything into a new event loop (*evp), then tell
 * systemd we are ready.
 *
 * @return 0 on success, -1 on failure (logged at LOG_CRIT).
 */
static int setup(struct vrtd *state, sd_event **evp)
{
    /*
     * Block the handled signals before any thread exists: threads inherit
     * the mask, and a worker thread that left them unblocked would receive
     * SIGHUP/SIGTERM itself and be killed by the default action, taking the
     * daemon down without a reload or a clean shutdown.
     */
    int ret = block_signals(handled_signals, SIZEOF_ARRAY(handled_signals));
    PROPAGATE_ERROR_LOG(ret, LOG_CRIT, "Failed to block signals");

    ret = config_load(&state->config);
    PROPAGATE_ERROR_LOG(ret, LOG_CRIT, "Failed to load config");

    /* A plugin may enforce policy, so vrtd does not run without all of them. */
    ret = plugin_set_load(state->config, &state->plugins);
    PROPAGATE_ERROR_LOG(ret, LOG_CRIT, "Failed to load plugins");

    ret = devices_discover_and_open(&state->devices);
    PROPAGATE_ERROR_LOG(ret, LOG_CRIT, "Failed to load devices");

    LOG(LOG_INFO, "Discovered %zu device(s)", state->devices.len);

    /*
     * The flash worker runs long cfgmem programming jobs (AMI PDI download +
     * reset) off the event-loop thread so the loop stays responsive enough to
     * feed the systemd watchdog while a device is being reprogrammed.
     */
    state->flash_worker = flash_worker_create();
    PROPAGATE_ERROR_NULL_LOG(state->flash_worker, LOG_CRIT, "Failed to create flash worker");

    ret = sd_event_default(evp);
    PROPAGATE_ERROR_SD_LOG(ret, LOG_CRIT, "Failed to allocate event loop");

    sd_event *ev = *evp;

    /*
     * Enable the systemd watchdog so that systemd can detect if vrtd
     * becomes unresponsive (e.g. blocked on a stuck QDMA ioctl or
     * deadlocked).  sd_event_set_watchdog() automatically sends
     * keepalive pings at half the interval configured in the unit file
     * (WatchdogSec=); if we stop pinging, systemd will restart us.
     */
    ret = configure_watchdog(ev);
    PROPAGATE_ERROR_LOG(ret, LOG_CRIT, "Failed to configure watchdog");

    ret = configure_signals(ev, state);
    PROPAGATE_ERROR_LOG(ret, LOG_CRIT, "Failed to configure signals");

    ret = configure_sockets(ev, state);
    PROPAGATE_ERROR_LOG(ret, LOG_CRIT, "Failed to configure sockets");

    ret = configure_background_tasks(ev, state);
    PROPAGATE_ERROR_LOG(ret, LOG_CRIT, "Failed to configure background tasks");

    ret = sd_notify(0, "READY=1");
    PROPAGATE_ERROR_SD_LOG(ret, LOG_CRIT, "Failed to notify ready");
    if (ret == 0) {
        LOG(LOG_INFO, "No notification socket");
    }

    return 0;
}

/**
 * Initialize the logging backend once and emit the startup banner.
 *
 * By default, vrtd logs to the system journal.  For direct test runs outside a
 * systemd service, setting VRTD_LOG=<path> switches all LOG() output to that
 * file.  Startup fails if the requested log file cannot be opened.
 */
static void log_startup(void)
{
    if (vrtd_log_init() == -1) {
        exit(EXIT_FAILURE);
    }

    LOG(LOG_INFO, "Starting vrtd...");
}

static int configure_signals(sd_event *ev, struct vrtd *state)
{
    struct sigaction sa_ignore = { .sa_handler = SIG_IGN };
    int ret = sigemptyset(&sa_ignore.sa_mask);
    PROPAGATE_ERROR_STDC_LOG(ret, LOG_ERR, "Error manipulating signal set");

    ret = sigaction(SIGPIPE, &sa_ignore, NULL);
    PROPAGATE_ERROR_STDC_LOG(ret, LOG_ERR, "Failed to ignore SIGPIPE");

    /* handled_signals are already blocked (see setup()); the event loop
     * receives them through a signalfd. */
    for (size_t i = 0; i < SIZEOF_ARRAY(handled_signals); i++) {
        ret = sd_event_add_signal(ev, NULL, handled_signals[i], on_event_signal, state);
        PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Failed to add event source: %s", sigabbrev_np(handled_signals[i]));
    }

    return 0;
}

static int block_signals(const int *signals, size_t n)
{
    sigset_t set;
    sigemptyset(&set);
    for (size_t i = 0; i < n; i++) {
        sigaddset(&set, signals[i]);
    }

    int ret = pthread_sigmask(SIG_BLOCK, &set, NULL);
    if (ret != 0) {
        errno = ret;
        ret = -1;
    }
    PROPAGATE_ERROR_STDC_LOG(ret, LOG_CRIT, "Failed to mask signals");

    return 0;
}

static int configure_sockets(sd_event *ev, struct vrtd *state)
{
    _cleanup_(cleanup_argv)
    char **names = NULL;

    int ret = sd_listen_fds_with_names(1, &names);
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Could not list listen fds");
    int n_fds = ret;

    for (int i = 0; i < n_fds; i++) {
        int fd = SD_LISTEN_FDS_START + i;
        const char *name = (names != NULL && names[i] != NULL) ? names[i] : "systemd";

        ret = sd_is_socket(fd, AF_UNIX, SOCK_SEQPACKET, 1);
        PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Failed to get state of socket %s", name);
        FAIL_IF_LOG(ret == 0, LOG_ERR, "Bad socket type %s", name);

        ret = register_listening_socket(ev, state, fd, name);
        PROPAGATE_ERROR(ret);
    }

    const char *env_socket_path = getenv("VRTD_SOCKET");
    if (env_socket_path == NULL || env_socket_path[0] == '\0') {
        FAIL_IF_LOG(n_fds == 0, LOG_ERR, "No socket provided");
        return 0;
    }

    int fd = create_listening_unix_socket(env_socket_path);
    PROPAGATE_ERROR(fd);

    ret = register_listening_socket(ev, state, fd, env_socket_path);
    if (ret == -1) {
        (void) close(fd);
        (void) unlink(env_socket_path);
        return -1;
    }

    return 0;
}

/* Remove a bound socket file again, unless ownership was handed off (NULL). */
static void cleanup_unlinkp(const char **pathp)
{
    if (*pathp != NULL) {
        (void) unlink(*pathp);
    }

    *pathp = NULL;
}

static int create_listening_unix_socket(const char *path)
{
    FAIL_ERRNO_IF_LOG(path == NULL || path[0] == '\0', EINVAL, LOG_ERR, "VRTD_SOCKET must not be empty");

    struct sockaddr_un addr = {0};
    size_t path_len = strlen(path);
    FAIL_ERRNO_IF_LOG(path_len >= sizeof(addr.sun_path), ENAMETOOLONG, LOG_ERR,
                      "VRTD_SOCKET path is too long: %s", path);

    _cleanup_(cleanup_fd)
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    PROPAGATE_ERROR_STDC_LOG(fd, LOG_ERR, "Failed to create VRTD_SOCKET listener %s", path);

    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, path_len + 1);

    (void) unlink(path);

    int ret = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    PROPAGATE_ERROR_STDC_LOG(ret, LOG_ERR, "Failed to bind VRTD_SOCKET listener %s", path);

    _cleanup_(cleanup_unlinkp)
    const char *bound_path = path;

    ret = chmod(path, 0666);
    PROPAGATE_ERROR_STDC_LOG(ret, LOG_ERR, "Failed to chmod VRTD_SOCKET listener %s", path);

    ret = listen(fd, SOMAXCONN);
    PROPAGATE_ERROR_STDC_LOG(ret, LOG_ERR, "Failed to listen on VRTD_SOCKET listener %s", path);

    free(created_socket_path);
    created_socket_path = strdup(path);
    PROPAGATE_ERROR_NULL_STDC_LOG(created_socket_path, LOG_ERR, "Failed to remember VRTD_SOCKET path %s", path);

    /* Success: keep the socket file and hand the descriptor to the caller. */
    bound_path = NULL;
    ret = fd;
    fd = -1;

    return ret;
}

static int register_listening_socket(sd_event *ev, struct vrtd *state, int fd, const char *name)
{
    int flags = fcntl(fd, F_GETFL, 0);
    PROPAGATE_ERROR_STDC_LOG(flags, LOG_ERR, "Failed to get fcntl for fd=%d (%s)", fd, name);

    int ret = fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    PROPAGATE_ERROR_STDC_LOG(ret, LOG_ERR, "Failed to set fcntl for fd=%d (%s)", fd, name);

    _cleanup_(sd_event_source_unrefp)
    sd_event_source *source = NULL;
    ret = sd_event_add_io(ev, &source, fd, EPOLLIN, on_event_new_connection, state);
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Failed to set up listening for socket %s", name);

    _cleanup_(cleanup_free)
    char *description = NULL;

    ret = asprintf(&description, "Unix socket %s", name);
    PROPAGATE_ERROR_LOG(ret, LOG_ERR, "Could not allocate description for socket %s", name);

    ret = sd_event_source_set_description(source, description);
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Could not set description for socket %s", name);

    ret = sd_event_source_set_io_fd_own(source, 1);
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Failed to set up fd ownership for socket %s", name);

    ret = sd_event_source_set_floating(source, 1);
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Failed to set up floating source for socket %s", name);

    ret = sd_event_source_set_exit_on_failure(source, 1);
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Failed to set up exit on failure for socket %s", name);

    LOG(LOG_INFO, "Listening on unix socket %s", name);

    return 0;
}

static int configure_watchdog(sd_event *ev)
{
    int ret = sd_event_set_watchdog(ev, 1);
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Failed to enable watchdog");

    return 0;
}

static int configure_background_tasks(sd_event *ev, struct vrtd *state)
{
    uint64_t now = 0;
    int ret = sd_event_now(ev, CLOCK_MONOTONIC, &now);
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Failed to read event loop clock");

    _cleanup_(sd_event_source_unrefp)
    sd_event_source *source = NULL;
    ret = sd_event_add_time(
        ev,
        &source,
        CLOCK_MONOTONIC,
        now + VRTD_DEFERRED_WORK_INTERVAL_USEC,
        VRTD_DEFERRED_WORK_INTERVAL_USEC / 2,
        on_event_deferred_work,
        state
    );
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Failed to add deferred work timer");

    ret = sd_event_source_set_description(source, "Deferred request poll");
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Failed to set deferred work timer description");

    ret = sd_event_source_set_floating(source, 1);
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Failed to float deferred work timer source");

    ret = sd_event_source_set_exit_on_failure(source, 1);
    PROPAGATE_ERROR_SD_LOG(ret, LOG_ERR, "Failed to set exit-on-failure for deferred work timer");

    return 0;
}

static void globals_init(void)
{
    hotplug_global_init();
}

static void globals_destroy(void)
{
    hotplug_global_destroy();
}
