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
 * @file req_hotplug.c
 * @brief DEVICE_HOTPLUG_OP: PCIe topology operations and the reset sequence.
 *
 *   RESCAN         -- Triggers a PCI bus rescan (all devices) and refreshes
 *                     vrtd's discovered device list.  Device-independent and
 *                     open to every client.
 *   REMOVE         -- Removes one PF, or all V80 PFs when function is
 *                     VRTD_DEVICE_HOTPLUG_FUNCTION_ALL, then removes the
 *                     board from vrtd's tracked device list.
 *   TOGGLE_SBR     -- Toggles Secondary Bus Reset on the device's upstream
 *                     bridge (one PF only).
 *   HOTPLUG        -- Performs a hotplug cycle (remove + rescan) for one PF,
 *                     or all V80 PFs when function is
 *                     VRTD_DEVICE_HOTPLUG_FUNCTION_ALL.
 *   RESET_SEQUENCE -- Submits an asynchronous reset using the AMI-based reset
 *                     flow (SBR, device removal, rescan, re-enumeration) on
 *                     the flash worker.
 *
 * LINK_ENABLE restores the link disabled by this connection.
 * All operations but RESCAN and LINK_ENABLE require the pcie-hotplug permission on the target
 * device, as they can disrupt other users.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <string.h>
#include <sys/syslog.h>
#include <unistd.h>

#include <slash/hotplug.h>

#include "config.h"
#include "device.h"
#include "flash_worker.h"
#include "hotplug.h"
#include "request.h"
#include "reset.h"
#include "serve.h"
#include "state.h"
#include "utils.h"

/* PFs of a V80 board removed by an all-functions operation. */
#define V80_PF_COUNT 3

/* Highest PCI function number. */
#define PCI_FUNCTION_MAX 7

/* Device nodes appear asynchronously after a PCI rescan. */
#define RESCAN_SETTLE_USEC 5000000

/**
 * Returns the human-readable name of a hotplug operation.
 *
 * @param op  One of the VRTD_DEVICE_HOTPLUG_OP_* constants from wire.h.
 * @return Static string; "unknown" for unrecognized values.
 */
static const char *hotplug_op_name(uint32_t op)
{
    switch (op) {
    case VRTD_DEVICE_HOTPLUG_OP_RESCAN:         return "rescan";
    case VRTD_DEVICE_HOTPLUG_OP_REMOVE:         return "remove";
    case VRTD_DEVICE_HOTPLUG_OP_TOGGLE_SBR:     return "toggle_sbr";
    case VRTD_DEVICE_HOTPLUG_OP_HOTPLUG:        return "hotplug";
    case VRTD_DEVICE_HOTPLUG_OP_RESET_SEQUENCE: return "reset_sequence";
    case VRTD_DEVICE_HOTPLUG_OP_LINK_DISABLE:       return "link_disable";
    case VRTD_DEVICE_HOTPLUG_OP_LINK_ENABLE:    return "link_enable";
    default:                                    return "unknown";
    }
}

/* Rescan the PCI bus, wait for device nodes, and rediscover vrtd's devices. */
static uint16_t rescan_and_rediscover(struct vrtd *state, const char *what)
{
    int ret = slash_hotplug_rescan(g_hotplug);
    if (ret != 0) {
        int err = errno;
        LOG(LOG_WARNING, "hotplug_op: %s failed: %m", what);
        return hotplug_errno_to_vrtd_ret(err);
    }

    usleep(RESCAN_SETTLE_USEC);
    if (devices_discover_and_open(&state->devices) != 0) {
        LOG(LOG_WARNING, "hotplug_op: failed to refresh devices after %s", what);
    }

    return VRTD_RET_OK;
}

uint16_t client_link_enable(struct client *client, const char *reason)
{
    if (!client->link_disabled) {
        return VRTD_RET_OK;
    }

    client->link_disabled = false;
    if (slash_hotplug_link_enable(g_hotplug, client->link_disable_bdf) != 0) {
        int err = errno;
        LOG(LOG_ERR, "%s: link enable failed for %s: %m", reason, client->link_disable_bdf);
        return hotplug_errno_to_vrtd_ret(err);
    }

    /* A disconnect can occur while the flash worker owns the device list. */
    if (client->state->async_device_op_in_progress) {
        client->state->rescan_pending = true;
        return VRTD_RET_OK;
    }
    return rescan_and_rediscover(client->state, reason);
}

void hotplug_drain_rescan(struct vrtd *state)
{
    if (state->rescan_pending) {
        state->rescan_pending = false;
        (void) rescan_and_rediscover(state, "deferred link enable");
    }
}

static uint16_t disable_link(struct client *client, const char *board_bdf)
{
    char pf0_bdf[VRTD_PCI_BDF_LEN];
    if (pci_bdf_set_function(board_bdf, 0, pf0_bdf) != 0) {
        LOG(LOG_ERR, "hotplug_op: link_disable: failed to construct PF0 BDF from %s",
            board_bdf);
        return VRTD_RET_INTERNAL_ERROR;
    }
    if (client->link_disabled) {
        LOG(LOG_WARNING, "hotplug_op: link_disable: connection already has the link of %s "
            "disabled; re-enabling it first", client->link_disable_bdf);
        (void) slash_hotplug_link_enable(g_hotplug, client->link_disable_bdf);
        client->link_disabled = false;
    }
    int ret = slash_hotplug_link_disable(g_hotplug, pf0_bdf);
    if (ret != 0) {
        int err = errno;
        LOG(LOG_WARNING, "hotplug_op: link_disable: disabling the link failed for %s: %m; "
            "rescanning so the removed functions come back", pf0_bdf);
        /* PF0..PF2 are already gone; without this the board would
         * stay absent until somebody issues a RESCAN by hand. */
        (void) rescan_and_rediscover(client->state, "hotplug_op: link_disable");
        return hotplug_errno_to_vrtd_ret(err);
    }
    strncpy(client->link_disable_bdf, pf0_bdf, sizeof(client->link_disable_bdf) - 1);
    client->link_disable_bdf[sizeof(client->link_disable_bdf) - 1] = '\0';
    client->link_disabled = true;
    LOG(LOG_INFO, "hotplug_op: link_disable: PF0-PF2 of %s removed, root-port link "
        "disabled until link_enable", board_bdf);
    return VRTD_RET_OK;
}

/* Close vrtd's handles before PCI removal tears down the character devices. */
static uint16_t remove_all_functions(struct request *req, const char *op_name, bool disable)
{
    char board_bdf[VRTD_PCI_BDF_LEN];
    memcpy(board_bdf, req->device->pci_info.bdf, sizeof(board_bdf));
    device_ptr_array_rm_by_reference(&req->client->state->devices, req->device);
    req->device = NULL;

    for (uint8_t func = 0; func < V80_PF_COUNT; func++) {
        char pf_bdf[VRTD_PCI_BDF_LEN];
        int ret = pci_bdf_set_function(board_bdf, func, pf_bdf);
        FAIL_REQUEST_IF(ret != 0, VRTD_RET_INTERNAL_ERROR, LOG_ERR,
                        "hotplug_op: %s: failed to construct PF%u BDF from %s",
                        op_name, (unsigned int)func, board_bdf);

        ret = slash_hotplug_remove(g_hotplug, pf_bdf);
        if (ret != 0 && errno != ENODEV) {
            int err = errno;
            LOG(LOG_WARNING, "hotplug_op: %s failed removing PF%u bdf=%s: %m",
                op_name, (unsigned int)func, pf_bdf);
            return hotplug_errno_to_vrtd_ret(err);
        }
    }

    return disable ? disable_link(req->client, board_bdf) : VRTD_RET_OK;
}

/* Run a REMOVE, TOGGLE_SBR or HOTPLUG operation on one PF of the board. */
static uint16_t hotplug_one_function(struct request *req, uint8_t op, uint8_t function)
{
    const char *op_name = hotplug_op_name(op);
    struct device *d = req->device;

    /* Hotplug operations are PCI-function-level (the hotplug interface is
     * SLASH-agnostic), so build a full DDDD:BB:DD.F address from the board
     * address and the requested function. */
    FAIL_REQUEST_IF(function > PCI_FUNCTION_MAX, VRTD_RET_INVALID_ARGUMENT, LOG_ERR,
                    "hotplug_op: %s: invalid function number %u", op_name, (unsigned int)function);

    char pf_bdf[VRTD_PCI_BDF_LEN];
    int ret = pci_bdf_set_function(d->pci_info.bdf, function, pf_bdf);
    FAIL_REQUEST_IF(ret != 0, VRTD_RET_INTERNAL_ERROR, LOG_ERR,
                    "hotplug_op: %s: failed to construct PF%u BDF from %s",
                    op_name, (unsigned int)function, d->pci_info.bdf);

    switch (op) {
    case VRTD_DEVICE_HOTPLUG_OP_REMOVE:
        device_ptr_array_rm_by_reference(&req->client->state->devices, d);
        req->device = NULL;
        ret = slash_hotplug_remove(g_hotplug, pf_bdf);
        if (ret != 0) {
            int err = errno;
            (void) devices_discover_and_open(&req->client->state->devices);
            errno = err;
        }
        break;
    case VRTD_DEVICE_HOTPLUG_OP_TOGGLE_SBR:
        ret = slash_hotplug_toggle_sbr(g_hotplug, pf_bdf);
        break;
    default:
        ret = slash_hotplug_hotplug(g_hotplug, pf_bdf);
        break;
    }

    FAIL_REQUEST_IF(ret != 0, hotplug_errno_to_vrtd_ret(errno), LOG_WARNING,
                    "hotplug_op: %s failed for device %u bdf=%s: %m",
                    op_name, (unsigned int)req->dev_number, pf_bdf);

    return VRTD_RET_OK;
}

/* Submit the AMI reset sequence to the flash worker; the client waits for it. */
static uint16_t submit_device_reset(struct request *req, uint32_t partition)
{
    struct client *client = req->client;

    PROPAGATE_STATUS(async_device_op_check_idle(client->state, "reset_sequence"));

    uint64_t job_id = 0;
    int ret = flash_worker_submit_reset_async(
        client->state->flash_worker,
        req->device,
        &client->state->devices,
        partition,
        client->conn_id,
        &job_id
    );
    FAIL_REQUEST_IF(ret == -1, VRTD_RET_BUSY, LOG_NOTICE, "reset_sequence: flash worker busy");

    LOG(LOG_INFO, "Reset sequence submitted dev=%u bdf=%s uid=%u conn_id=%llu",
        (unsigned int)req->dev_number,
        req->device->pci_info.bdf,
        (unsigned int)client->uid,
        (unsigned long long)client->conn_id);

    async_device_op_started(client, true);

    return VRTD_RET_OK;
}

REQUEST_HANDLER(device_hotplug_op)
{
    const char *op_name = hotplug_op_name(body->op);

    if (body->op == VRTD_DEVICE_HOTPLUG_OP_RESCAN) {
        LOG(LOG_INFO, "Hotplug op=rescan(%u) uid=%u conn_id=%llu",
            (unsigned int)body->op,
            (unsigned int)req->client->uid, (unsigned long long)req->client->conn_id);

        return rescan_and_rediscover(req->client->state, "rescan");
    }

    if (body->op == VRTD_DEVICE_HOTPLUG_OP_LINK_ENABLE) {
        FAIL_REQUEST_IF(!req->client->link_disabled, VRTD_RET_INVALID_ARGUMENT, LOG_NOTICE,
                        "hotplug_op: link_enable without a disabled link");
        return client_link_enable(req->client, "hotplug_op: link_enable");
    }

    PROPAGATE_STATUS(request_authorize_device(req, body->dev_number, PERMISSION_PCIE_HOTPLUG));

    LOG(LOG_INFO, "Hotplug op=%s(%u) bdf=%s dev=%u uid=%u conn_id=%llu",
        op_name, (unsigned int)body->op,
        req->device->pci_info.bdf, (unsigned int)req->dev_number,
        (unsigned int)req->client->uid, (unsigned long long)req->client->conn_id);

    switch (body->op) {
    case VRTD_DEVICE_HOTPLUG_OP_REMOVE:
    case VRTD_DEVICE_HOTPLUG_OP_TOGGLE_SBR:
    case VRTD_DEVICE_HOTPLUG_OP_HOTPLUG:
    case VRTD_DEVICE_HOTPLUG_OP_LINK_DISABLE:
        if (body->function != VRTD_DEVICE_HOTPLUG_FUNCTION_ALL) {
            FAIL_REQUEST_IF(body->op == VRTD_DEVICE_HOTPLUG_OP_LINK_DISABLE,
                            VRTD_RET_INVALID_ARGUMENT, LOG_ERR, "link_disable requires function ALL");
            return hotplug_one_function(req, body->op, body->function);
        }

        FAIL_REQUEST_IF(body->op == VRTD_DEVICE_HOTPLUG_OP_TOGGLE_SBR, VRTD_RET_INVALID_ARGUMENT, LOG_ERR,
                        "hotplug_op: toggle_sbr requires a specific function number");

        PROPAGATE_STATUS(remove_all_functions(req, op_name, body->op == VRTD_DEVICE_HOTPLUG_OP_LINK_DISABLE));

        if (body->op == VRTD_DEVICE_HOTPLUG_OP_HOTPLUG) {
            return rescan_and_rediscover(req->client->state, "hotplug rescan");
        }

        return VRTD_RET_OK;

    case VRTD_DEVICE_HOTPLUG_OP_RESET_SEQUENCE: {
        uint32_t boot_partition = 0;
        int ret = shell_boot_partition((enum vrtd_shell_type)body->shell_type, &boot_partition);
        FAIL_REQUEST_IF(ret != 0, VRTD_RET_INVALID_ARGUMENT, LOG_WARNING,
                        "reset_sequence: invalid shell type %u", (unsigned int)body->shell_type);

        return submit_device_reset(req, boot_partition);
    }

    default:
        LOG(LOG_WARNING, "hotplug_op: invalid op %u for device %u",
            (unsigned int)body->op, (unsigned int)req->dev_number);
        return VRTD_RET_INVALID_ARGUMENT;
    }
}
