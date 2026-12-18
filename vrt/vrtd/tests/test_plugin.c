/**
 * The MIT License (MIT)
 * Copyright (c) 2025-2026 Advanced Micro Devices, Inc. All rights reserved.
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
 * @file test_plugin.c
 * @brief A vrtd plugin driven by its options, for plugin_test.
 *
 * Every event is appended as one line to the file named by the @c record
 * option, so the test can check what the daemon called and in which order.
 *
 * Options:
 *   record = PATH          append event lines to PATH
 *   color = VALUE          echoed in the "init" line (tests get_option)
 *   hook-any = yes         record every request (pre and post, all opcodes)
 *   deny-opcode = N        reject opcode N in a pre callback ...
 *   deny-status = S        ... with status S (default VRTD_RET_AUTH_ERROR)
 *   fail-init = yes        make init fail
 *   probe-register = yes   attempt invalid registrations during init
 *   late-register = yes    attempt a registration from a callback
 *   post-detail = yes      also record the request fields in post callbacks
 *
 * Built with TEST_PLUGIN_API_VERSION it claims that API version; built with
 * TEST_PLUGIN_NO_INFO it exports no vrtd_plugin_info.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <vrtd/plugin.h>

struct test_plugin {
    struct vrtd_plugin_host *host;
    int fd;
    uint16_t deny_status;
    bool late_register;
    bool post_detail;
};

static bool option_is_yes(const struct vrtd_plugin_host *host, const char *key)
{
    const char *value = host->get_option(host, key);
    return value != NULL && strcmp(value, "yes") == 0;
}

static void record(const struct test_plugin *tp, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

static void record(const struct test_plugin *tp, const char *fmt, ...)
{
    if (tp->fd < 0) {
        return;
    }

    va_list args;
    va_start(args, fmt);
    (void) vdprintf(tp->fd, fmt, args);
    va_end(args);
    if (write(tp->fd, "\n", 1) != 1) {
        /* Nothing to do: the test notices the missing line. */
    }
}

static void record_request(const struct test_plugin *tp, const char *what,
                           const struct vrtd_plugin_request *req)
{
    char dev[16] = "-";
    if (req->dev_number != VRTD_PLUGIN_NO_DEVICE) {
        snprintf(dev, sizeof(dev), "%u", (unsigned int) req->dev_number);
    }

    record(tp, "%s %s %s dev=%s bdf=%s uid=%u size=%u", what, tp->host->name, req->name, dev,
           req->bdf != NULL ? req->bdf : "-", (unsigned int) req->uid, (unsigned int) req->body_size);
}

static uint16_t pre_any(void *user, const struct vrtd_plugin_request *req)
{
    struct test_plugin *tp = user;

    record_request(tp, "pre", req);

    if (tp->late_register) {
        errno = 0;
        int ret = tp->host->register_hook(tp->host, VRTD_PLUGIN_ANY_OPCODE, pre_any, NULL, tp);
        record(tp, "late-register ret=%d errno=%d", ret, errno);
    }

    return VRTD_RET_OK;
}

static void post_any(void *user, const struct vrtd_plugin_request *req,
                     uint16_t status, const void *resp, uint16_t resp_size)
{
    struct test_plugin *tp = user;

    record(tp, "post %s %s status=%u resp_size=%u resp=%s", tp->host->name, req->name,
           (unsigned int) status, (unsigned int) resp_size, resp != NULL ? "set" : "null");

    if (tp->post_detail) {
        record_request(tp, "post-detail", req);
    }
}

static uint16_t pre_deny(void *user, const struct vrtd_plugin_request *req)
{
    struct test_plugin *tp = user;

    record(tp, "deny %s %s", tp->host->name, req->name);

    return tp->deny_status;
}

static uint16_t inspect_pdi(void *user, const struct vrtd_plugin_request *req,
                            const uint8_t *data, size_t size)
{
    struct test_plugin *tp = user;
    record(tp, "inspect %s %s size=%zu", tp->host->name, req->name, size);
    return size == 4 && memcmp(data, "P\0DI", 4) == 0 ? VRTD_RET_OK : VRTD_RET_AUTH_ERROR;
}

static void probe_register(struct test_plugin *tp)
{
    errno = 0;
    int ret = tp->host->register_hook(tp->host, UINT16_MAX, pre_any, NULL, tp);
    record(tp, "register unknown-opcode ret=%d errno=%d", ret, errno);

    errno = 0;
    ret = tp->host->register_hook(tp->host, VRTD_PLUGIN_ANY_OPCODE, NULL, NULL, tp);
    record(tp, "register no-callbacks ret=%d errno=%d", ret, errno);
}

static void test_plugin_free(struct test_plugin *tp)
{
    if (tp->fd >= 0) {
        close(tp->fd);
    }
    free(tp);
}

static void test_plugin_fini(void *plugin_data)
{
    struct test_plugin *tp = plugin_data;

    record(tp, "fini %s", tp->host->name);
    test_plugin_free(tp);
}

static int test_plugin_init(struct vrtd_plugin_host *host, void **plugin_data)
{
    struct test_plugin *tp = calloc(1, sizeof(*tp));
    if (tp == NULL) {
        return -1;
    }

    tp->host = host;
    tp->fd = -1;
    tp->deny_status = VRTD_RET_AUTH_ERROR;
    tp->late_register = option_is_yes(host, "late-register");
    tp->post_detail = option_is_yes(host, "post-detail");

    const char *path = host->get_option(host, "record");
    if (path != NULL) {
        tp->fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    }

    const char *color = host->get_option(host, "color");
    record(tp, "init %s api=%u color=%s", host->name, (unsigned int) host->api_version,
           color != NULL ? color : "-");
    host->log(host, LOG_DEBUG, "initialized, recording to %s", path != NULL ? path : "nothing");

    if (option_is_yes(host, "fail-init")) {
        record(tp, "init-failed %s", host->name);
        test_plugin_free(tp);
        return -1;
    }

    if (option_is_yes(host, "probe-register")) {
        probe_register(tp);
    }

    if (option_is_yes(host, "hook-any") || tp->late_register) {
        if (host->register_hook(host, VRTD_PLUGIN_ANY_OPCODE, pre_any, post_any, tp) != 0) {
            test_plugin_free(tp);
            return -1;
        }
    }

    const char *deny_opcode = host->get_option(host, "deny-opcode");
    if (deny_opcode != NULL) {
        const char *deny_status = host->get_option(host, "deny-status");
        if (deny_status != NULL) {
            tp->deny_status = (uint16_t) strtoul(deny_status, NULL, 0);
        }

        uint32_t opcode = (uint32_t) strtoul(deny_opcode, NULL, 0);
        if (host->register_hook(host, opcode, pre_deny, NULL, tp) != 0) {
            test_plugin_free(tp);
            return -1;
        }
    }

    const char *inspect_opcode = host->get_option(host, "inspect-opcode");
    if (inspect_opcode != NULL) {
        uint32_t opcode = (uint32_t) strtoul(inspect_opcode, NULL, 0);
        const char *limit = host->get_option(host, "max-bytes");
        size_t max_bytes = limit != NULL ? strtoul(limit, NULL, 0) : 1024;
        if (host->register_pdi_inspector(host, opcode, max_bytes, inspect_pdi, tp) != 0) {
            test_plugin_free(tp);
            return -1;
        }
    }

    *plugin_data = tp;
    return 0;
}

#if defined(TEST_PLUGIN_NO_INFO)
/* Exports something, just not vrtd_plugin_info. */
__attribute__((visibility("default"))) int vrtd_not_a_plugin = 1;
#elif defined(TEST_PLUGIN_API_VERSION)
__attribute__((visibility("default")))
const struct vrtd_plugin_info vrtd_plugin_info = {
    TEST_PLUGIN_API_VERSION, "vrtd-test-plugin", test_plugin_init, test_plugin_fini
};
#else
VRTD_PLUGIN_DEFINE("vrtd-test-plugin", test_plugin_init, test_plugin_fini);
#endif
