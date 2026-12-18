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
 * @file req_clock.c
 * @brief CLOCK_OP: get or set the clock rate of a device region.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <string.h>
#include <stdbool.h>
#include <sys/syslog.h>

#include "clock.h"
#include "device.h"
#include "design_writer.h"
#include "hbm_strip.h"
#include "request.h"
#include "serve.h"
#include "utils.h"

REQUEST_HANDLER(region_op)
{
    struct device *d = req->device;
    if (d->clock_driver == NULL) {
        return VRTD_RET_NOEXIST;
    }
    const struct slash_bar_file *bar = d->clock_driver->bar;

    if (body->op == VRTD_REGION_OP_RESET) {
        if (!hbm_strip_present(bar)) {
            LOG(LOG_NOTICE, "region_op: device %u has no HBM strip to reset the region with",
                (unsigned int)body->dev_number);
            return VRTD_RET_NOEXIST;
        }
        if (d->design_writer != NULL && design_writer_is_busy(d->design_writer)) {
            return VRTD_RET_BUSY;
        }
        if (d->hbm_region_untrusted) {
            LOG(LOG_NOTICE, "region_op: the user region of device %u is from a design write that "
                "did not complete; it is reset but the HBM strip stays forced",
                (unsigned int)body->dev_number);
        }
        if (hbm_strip_region_reset(bar, HBM_STRIP_DRAIN_TIMEOUT_MS, !d->hbm_region_untrusted) != 0) {
            int e = errno;
            LOG(LOG_ERR, "region_op: user region reset of device %u failed: %s",
                (unsigned int)body->dev_number, strerror(e));
            return e == ENOTSUP ? VRTD_RET_INVALID_ARGUMENT : VRTD_RET_INTERNAL_ERROR;
        }
        LOG(LOG_INFO, "region_op: user region of device %u reset", (unsigned int)body->dev_number);
    } else if (body->op != VRTD_REGION_OP_STATUS) {
        return VRTD_RET_INVALID_ARGUMENT;
    }

    struct hbm_strip_status st = {0};
    memset(resp, 0, sizeof(*resp));
    if (hbm_strip_read_status(bar, &st) == 0) {
        resp->ctrl = st.ctrl;
        resp->status = st.status;
        resp->config = st.config;
        resp->stalled = st.stalled;
    }
    *resp_size = sizeof(*resp);
    return VRTD_RET_OK;
}

/* ---- CLOCK_OP ----------------------------------------------------------- */

/*
 * Retuning a clock disturbs the HBM path: the boundary clock (the compute shell's service clock
 * wizard) runs the HBM strip's boundary side, and the user clock runs the user region's clock
 * crossings towards it. Keep the HBM NMUs isolated while the wizard relocks. No-op without a strip.
 */
static bool clock_op_strip_quiesce(struct device *d)
{
    if (hbm_strip_quiesce(d->clock_driver->bar, HBM_STRIP_DRAIN_TIMEOUT_MS) == 0) {
        return true;
    }
    LOG(LOG_ERR, "clock_op: HBM strip quiesce failed: %m; the strip stays forced");
    return false;
}

static void clock_op_strip_release(struct device *d, bool quiesced)
{
    /* A region a design write did not complete stays off the NMUs; only a successful write
     * reconnects it. */
    if (!quiesced) {
        return;
    }
    if (d->hbm_region_untrusted && hbm_strip_present(d->clock_driver->bar)) {
        LOG(LOG_NOTICE, "clock_op: the user region is from a design write that did not "
            "complete; the HBM strip stays forced");
    }
    if (hbm_strip_release_if_trusted(d->clock_driver->bar, d->hbm_region_untrusted) != 0) {
        LOG(LOG_ERR, "clock_op: failed to release the HBM strip: %m");
    }
}

REQUEST_HANDLER(clock_op)
{
    struct clock_driver *clk = req->device->clock_driver;
    FAIL_REQUEST_IF(clk == NULL, VRTD_RET_NOEXIST, LOG_NOTICE,
                    "clock_op: device %u has no clock driver", (unsigned int)req->dev_number);

    struct device *d = req->device;
    FAIL_REQUEST_IF(body->op != VRTD_CLOCK_OP_GET && d->design_writer != NULL &&
                    design_writer_is_busy(d->design_writer), VRTD_RET_BUSY, LOG_NOTICE,
                    "clock_op: design write in progress on device %u", (unsigned int)req->dev_number);

    int (*get_rate)(struct clock_driver *, uint32_t *);
    int (*set_rate)(struct clock_driver *, uint32_t *, bool);
    switch (body->region) {
    case VRTD_CLOCK_REGION_USER:
        get_rate = clock_driver_get_user_region_rate_hz;
        set_rate = clock_driver_set_user_region_rate_hz;
        break;
    case VRTD_CLOCK_REGION_SERVICE:
        get_rate = clock_driver_get_service_region_rate_hz;
        set_rate = clock_driver_set_service_region_rate_hz;
        break;
    case VRTD_CLOCK_REGION_BOUNDARY:
        get_rate = clock_driver_get_boundary_rate_hz;
        set_rate = clock_driver_set_boundary_rate_hz;
        break;
    default:
        return VRTD_RET_INVALID_ARGUMENT;
    }

    uint32_t rate = body->rate_hz;
    int ret;
    if (body->op == VRTD_CLOCK_OP_GET) {
        ret = get_rate(clk, &rate);
    } else if (body->op == VRTD_CLOCK_OP_SET || body->op == VRTD_CLOCK_OP_SET_ROUND_DOWN) {
        FAIL_REQUEST_IF(rate == 0, VRTD_RET_INVALID_ARGUMENT, LOG_WARNING,
                        "clock_op: received set frequency request with zero rate");
        bool quiesced = clock_op_strip_quiesce(d);
        ret = set_rate(clk, &rate, body->op == VRTD_CLOCK_OP_SET_ROUND_DOWN);
        int saved_errno = errno;
        clock_op_strip_release(d, quiesced);
        errno = saved_errno;
    } else {
        return VRTD_RET_INVALID_ARGUMENT;
    }
    if (ret != 0) {
        int err = errno;
        LOG(LOG_WARNING, "clock_op: op=%u region=%u dev=%u failed: %m",
            (unsigned int)body->op, (unsigned int)body->region, (unsigned int)req->dev_number);
        return body->region == VRTD_CLOCK_REGION_BOUNDARY && err == ENODEV
            ? VRTD_RET_NOEXIST : VRTD_RET_INTERNAL_ERROR;
    }

    resp->rate_hz = rate;

    LOG(LOG_INFO, "clock_op: op=%u region=%u rate_hz=%u dev=%u uid=%u conn_id=%llu",
        (unsigned int)body->op, (unsigned int)body->region, rate,
        (unsigned int)req->dev_number,
        (unsigned int)req->client->uid, (unsigned long long)req->client->conn_id);

    return VRTD_RET_OK;
}
