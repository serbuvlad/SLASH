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
 * @file req_design.c
 * @brief DESIGN_WRITE: asynchronous design (PDI) programming of a device.
 *
 * The client passes the design file's fd via SCM_RIGHTS.  The handler hands
 * it to the device's design writer, which streams it to the device on its own
 * thread, and leaves the client's request pending.  The deferred-work timer
 * calls design_write_finalize(), which, once the transfer is done, refreshes
 * PF2 and sends the deferred response.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/syslog.h>
#include <unistd.h>

#include <slash/ctldev.h>
#include <slash/hotplug.h>

#include "clock.h"
#include "design_writer.h"
#include "device.h"
#include "hbm_strip.h"
#include "hotplug.h"
#include "request.h"
#include "reset.h"
#include "serve.h"
#include "shell_build_id.h"
#include "state.h"
#include "utils.h"

/*
 * After a hotplug rescan the kernel creates the device node immediately but
 * udev sets its ownership (vrtd:vrtd) asynchronously, so opening it too early
 * fails with EACCES.  Retry for up to CTL_OPEN_RETRIES * CTL_OPEN_RETRY_US.
 */
#define CTL_OPEN_RETRIES  10
#define CTL_OPEN_RETRY_US 500000 /* 500 ms per attempt, 5 s total */

static void cleanup_slash_hotplugp(struct slash_hotplug **hotplugp)
{
    if (*hotplugp != NULL) {
        (void) slash_hotplug_close(*hotplugp);
    }

    *hotplugp = NULL;
}

static struct device *device_ptr_array_find_by_bdf(struct device_ptr_array *devices, const char *bdf)
{
    for (size_t i = 0; i < devices->len; i++) {
        struct device *d = devices->d[i];
        if (d != NULL && strcmp(d->pci_info.bdf, bdf) == 0) {
            return d;
        }
    }

    return NULL;
}

/* ---- Post-design-write device refresh ----------------------------------- */

/**
 * Refreshes PCI function 2 (PF2) after a design write completes.
 *
 * After a new design is loaded, the PF2 device may have changed identity or
 * capabilities.  This removes the old PF2 from the PCI bus, rescans so the
 * kernel re-enumerates it, and reopens every handle vrtd holds on it.
 *
 * @param d  The device whose PF2 should be refreshed.
 * @return   VRTD_RET_OK on success, or an appropriate VRTD_RET_* error code.
 */
static uint16_t device_refresh_pf2_after_design_write(struct device *d)
{
    char pf2_bdf[VRTD_PCI_BDF_LEN] = {0};
    int ret = pci_bdf_set_function(d->pci_info.bdf, 2, pf2_bdf);
    FAIL_REQUEST_IF(ret != 0, VRTD_RET_INTERNAL_ERROR, LOG_ERR,
                    "device_refresh_pf2: failed to construct PF2 BDF from %s", d->pci_info.bdf);

    /* hotplug_errno_to_vrtd_ret(errno) below is evaluated before the cleanup
     * closes the handle, so it sees the failing call's errno. */
    _cleanup_(cleanup_slash_hotplugp)
    struct slash_hotplug *hotplug = slash_hotplug_open(NULL);
    if (hotplug == NULL) {
        return hotplug_errno_to_vrtd_ret(errno);
    }

    /* Remove the old PF2 device; ENODEV is tolerated (already absent). */
    ret = slash_hotplug_remove(hotplug, pf2_bdf);
    if (ret != 0 && errno != ENODEV) {
        return hotplug_errno_to_vrtd_ret(errno);
    }

    /* Rescan the PCI bus so the kernel discovers the new PF2. */
    ret = slash_hotplug_rescan(hotplug);
    if (ret != 0) {
        return hotplug_errno_to_vrtd_ret(errno);
    }

    ret = slash_hotplug_close(hotplug);
    hotplug = NULL;
    FAIL_REQUEST_IF(ret != 0, VRTD_RET_INTERNAL_ERROR, LOG_ERR,
                    "device_refresh_pf2: failed to close hotplug handle: %m");

    /*
     * The BAR dma-buf fds in d->bar_files[] were opened against the pre-PDI
     * PF2.  After partial reconfiguration the AXI fabric behind PF2's BAR
     * has changed; clients that mmap the old fd will hit an unresponsive AXI
     * slave and trigger a fatal PCIe completion timeout.  Close the stale
     * fds and reopen them against the freshly-probed PF2 so that subsequent
     * GET_BAR_FD requests return a valid mapping.
     */
    for (size_t i = 0; i < SIZEOF_ARRAY(d->bar_files); i++) {
        if (d->bar_files[i] != NULL) {
            (void) slash_bar_file_close(d->bar_files[i]);
            d->bar_files[i] = NULL;
        }
        if (d->bar_info[i] != NULL) {
            slash_bar_info_free(d->bar_info[i]);
            d->bar_info[i] = NULL;
        }
    }

    /*
     * The clock driver borrows d->ctl and holds its own mmap of the BAR window
     * carrying the clock wizard registers. Both were established against the
     * pre-PDI PF2 and are invalidated by the remove/rescan above. Tear the
     * driver down before the handle it borrows, matching the order used by
     * device_destroy().
     */
    cleanup_clock_driverp(&d->clock_driver);

    /*
     * The stable character-device path survives PF2 remove+rescan, but the
     * existing handle still refers to the pre-PDI device. Close it and reopen
     * the same path so subsequent BAR operations use the freshly-probed PF2.
     */
    (void) slash_ctldev_close(d->ctl);
    d->ctl = NULL;

    for (int attempt = 1; attempt <= CTL_OPEN_RETRIES; attempt++) {
        d->ctl = slash_ctldev_open(d->path);
        if (d->ctl != NULL) {
            break;
        }
        FAIL_REQUEST_IF(errno != EACCES, VRTD_RET_INTERNAL_ERROR, LOG_ERR,
                        "device_refresh_pf2: failed to reopen ctl device %s: %m", d->path);

        LOG(LOG_INFO, "device_refresh_pf2: waiting for udev to set permissions on %s "
            "(attempt %d/%d)", d->path, attempt, CTL_OPEN_RETRIES);
        usleep(CTL_OPEN_RETRY_US);
    }
    FAIL_REQUEST_IF(d->ctl == NULL, VRTD_RET_INTERNAL_ERROR, LOG_ERR,
                    "device_refresh_pf2: timed out waiting for permissions on %s: %m", d->path);

    for (size_t i = 0; i < SIZEOF_ARRAY(d->bar_info); i++) {
        d->bar_info[i] = slash_bar_info_read(d->ctl, i);
        if (d->bar_info[i] != NULL && d->bar_info[i]->usable) {
            d->bar_files[i] = slash_bar_file_open(d->ctl, i, O_CLOEXEC);
            if (d->bar_files[i] == NULL) {
                LOG(LOG_ERR, "device_refresh_pf2: failed to reopen bar_file %zu on %s: %m",
                    i, d->path);
            }
        }
    }

    /*
     * A design write reconfigures the user region only; it cannot change the
     * shell. If the device now reports a different shell than the one vrtd
     * believes is loaded, the BAR window is not addressing the static shell we
     * think it is, and every subsequent register access — starting with the
     * clock driver recreated below — would be aimed at the wrong fabric.
     */
    ret = build_id_check_shell(d->bar_files[BUILD_ID_BAR_NUMBER], d->current_shell, "device_refresh_pf2");
    if (ret != 0) {
        return VRTD_RET_INTERNAL_ERROR;
    }

    /* Re-establish the clock driver against the freshly-probed PF2. */
    d->clock_driver = clock_driver_create(d->ctl);
    FAIL_REQUEST_IF(d->clock_driver == NULL, VRTD_RET_INTERNAL_ERROR, LOG_ERR,
                    "device_refresh_pf2: failed to recreate clock driver on %s: %m", d->path);

    return VRTD_RET_OK;
}

/* ---- DESIGN_WRITE ------------------------------------------------------- */

/**
 * Submits the design in the client's fd to the device's design writer.
 *
 * If the design needs a different shell than the device runs, the device is
 * reset into that shell first (refused with VRTD_RET_SHELL_LOCKED for a
 * JTAG-booted device).  On success the response is deferred until
 * design_write_finalize() sees the transfer complete; while it is pending the
 * client cannot send further requests (EPOLLIN is disarmed).
 *
 * @return VRTD_RET_OK if the write was submitted, VRTD_RET_BUSY if the design
 *         writer is already active, or another VRTD_RET_* code on error.
 */
REQUEST_HANDLER(design_write)
{
    struct client *client = req->client;
    struct device *d = req->device;

    FAIL_REQUEST_IF(d->design_writer == NULL, VRTD_RET_NOEXIST, LOG_NOTICE,
                    "design_write: device %u has no design writer", (unsigned int)req->dev_number);

    /* Closed on every error return; handed to the design writer on success. */
    _cleanup_(cleanup_fd)
    int fd = client_take_in_fd(client);
    FAIL_REQUEST_IF(fd < 0, VRTD_RET_BAD_REQUEST, LOG_WARNING, "design_write: no input fd provided");

    enum vrtd_shell_type required_shell = (enum vrtd_shell_type)body->required_shell;
    uint32_t boot_partition = 0;
    int ret = shell_boot_partition(required_shell, &boot_partition);
    FAIL_REQUEST_IF(ret != 0, VRTD_RET_INVALID_ARGUMENT, LOG_WARNING,
                    "design_write: invalid required shell %u", (unsigned int)body->required_shell);

    FAIL_REQUEST_IF(design_writer_is_busy(d->design_writer), VRTD_RET_BUSY, LOG_NOTICE,
                    "design_write: writer busy for device %u", (unsigned int)req->dev_number);

    FAIL_REQUEST_IF(shell_switch_blocked_by_jtag(d->current_shell, required_shell, d->jtag),
                    VRTD_RET_SHELL_LOCKED, LOG_NOTICE,
                    "design_write: refusing automatic shell reset for JTAG-booted device dev=%u bdf=%s current=%u required=%u",
                    (unsigned int)req->dev_number, d->pci_info.bdf,
                    (unsigned int)d->current_shell, (unsigned int)required_shell);

    if (shell_reset_required(d->current_shell, required_shell)) {
        /* The reset replaces the device object; find it again by address. */
        char target_bdf[VRTD_PCI_BDF_LEN] = {0};
        strncpy(target_bdf, d->pci_info.bdf, sizeof(target_bdf) - 1);

        LOG(LOG_INFO,
            "design_write: shell switch required for dev=%u bdf=%s current=%u required=%u partition=%u",
            (unsigned int)req->dev_number, target_bdf,
            (unsigned int)d->current_shell, (unsigned int)required_shell,
            boot_partition);

        PROPAGATE_STATUS(reset_with_ami(d, &client->state->devices, required_shell));

        d = device_ptr_array_find_by_bdf(&client->state->devices, target_bdf);
        FAIL_REQUEST_IF(d == NULL || d->design_writer == NULL, VRTD_RET_NOEXIST, LOG_ERR,
                        "design_write: device %s missing after shell reset", target_bdf);
    }

    /*
     * Isolate the user region from the HBM NMUs before it is replaced (compute shell; a no-op
     * without a strip). If the NMUs do not drain, the load still goes ahead: the strip stays
     * forced, so the new region stays disconnected until a later quiesce succeeds.
     */
    bool strip_release = true;
    if (d->clock_driver != NULL &&
        hbm_strip_quiesce(d->clock_driver->bar, HBM_STRIP_DRAIN_TIMEOUT_MS) != 0) {
        LOG(LOG_ERR, "design_write: HBM strip quiesce failed for device %u: %m",
            (unsigned int)req->dev_number);
        strip_release = false;
    }

    ret = design_writer_submit_fd_async(d->design_writer, fd);
    if (ret == -1) {
        /* Nothing was loaded: the old region is as it was and can be reconnected, unless an
         * earlier write already left it untrusted. */
        if (strip_release && d->clock_driver != NULL) {
            (void) hbm_strip_release_if_trusted(d->clock_driver->bar, d->hbm_region_untrusted);
        }
        FAIL_REQUEST_IF(design_writer_is_busy(d->design_writer), VRTD_RET_BUSY, LOG_NOTICE,
                        "design_write: writer busy for device %u", (unsigned int)req->dev_number);

        LOG(LOG_WARNING, "design_write: failed to submit async write for device %u",
            (unsigned int)req->dev_number);
        return VRTD_RET_INTERNAL_ERROR;
    }

    /* The design writer now owns the fd. */
    fd = -1;

    /*
     * Enter the async-waiting state.  client_handle_request() sees
     * pending_design_write and leaves the response to design_write_finalize().
     */
    d->hbm_region_untrusted = true;
    client->pending_design_write_strip_release = strip_release;
    client->pending_design_write = true;
    client->pending_design_write_device = d;
    *resp_size = 0;

    LOG(LOG_INFO, "Design write submitted dev=%u uid=%u conn_id=%llu",
        (unsigned int)req->dev_number,
        (unsigned int)client->uid, (unsigned long long)client->conn_id);

    return VRTD_RET_OK;
}

/* ---- Async design-write completion -------------------------------------- */

int design_write_finalize(struct client *client)
{
    if (client == NULL || !client->pending_design_write) {
        return 0;
    }

    struct device *d = client->pending_design_write_device;
    bool done = false;
    int transfer_error = 0;
    if (d == NULL || d->design_writer == NULL) {
        done = true;
        transfer_error = EIO;
    } else if (design_writer_poll_result(d->design_writer, &done, &transfer_error) == -1) {
        done = true;
        transfer_error = (errno != 0) ? errno : EIO;
    }

    if (!done) {
        return 0;
    }

    /* Build the deferred response now that the async write has finished. */
    uint16_t design_write_ret;
    if (transfer_error == 0) {
        design_write_ret = device_refresh_pf2_after_design_write(d);
        if (design_write_ret == VRTD_RET_OK) {
            LOG(LOG_INFO, "Design write completed successfully for uid=%u conn_id=%llu",
                (unsigned int)client->uid, (unsigned long long)client->conn_id);
            /* The new user region is in place: reconnect it to the HBM NMUs. After a failed or
             * partial load the strip stays forced, keeping whatever was loaded off the NMUs. */
            d->hbm_region_untrusted = false;
            if (client->pending_design_write_strip_release && d->clock_driver != NULL &&
                hbm_strip_release(d->clock_driver->bar) != 0) {
                LOG(LOG_ERR, "Design write: failed to release the HBM strip: %m");
                design_write_ret = VRTD_RET_INTERNAL_ERROR;
            }
        } else {
            LOG(LOG_ERR, "Design write transferred but PF2 refresh failed (ret=%u) for "
                "uid=%u conn_id=%llu", (unsigned int)design_write_ret,
                (unsigned int)client->uid, (unsigned long long)client->conn_id);
        }
    } else {
        LOG(LOG_WARNING, "Design write failed (error=%d) for uid=%u conn_id=%llu",
            transfer_error, (unsigned int)client->uid, (unsigned long long)client->conn_id);
        design_write_ret = VRTD_RET_INTERNAL_ERROR;
    }

    struct vrtd_req_header *req_header = CLIENT_IN_HEADER(*client);
    struct vrtd_resp_header *resp_header = CLIENT_OUT_HEADER(*client);
    struct vrtd_resp_design_write *resp_body = CLIENT_OUT_BODY(*client, vrtd_resp_design_write);

    resp_header->seqno = req_header->seqno;
    resp_header->ret = design_write_ret;
    resp_header->size = design_write_ret == VRTD_RET_OK ? sizeof(*resp_body) : 0;
    memset(resp_body, 0, sizeof(*resp_body));

    /*
     * Transition the state machine: the async operation is done, so clear
     * the blocking flag and allow the response to be sent.
     */
    client->pending_design_write_strip_release = false;
    client->pending_design_write = false;
    client->pending_design_write_device = NULL;
    client->have_request = false;
    client->have_response = true;
    client->have_new_response = true;

    request_notify_complete(client);

    return 1;
}
