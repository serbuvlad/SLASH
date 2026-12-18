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
 * @file req_cfgmem.c
 * @brief Cfgmem (flash) programming request handlers.
 *
 * Programming runs on the flash worker thread (AMI PDI download followed by
 * the vrtd-managed reset), so the event loop stays responsive enough to feed
 * the systemd watchdog.  While it runs it owns the device list, and every
 * other request is deferred; see async_device_op_check_idle().
 *
 * CFGMEM_PROGRAM blocks the client until the job completes.
 * CFGMEM_PROGRAM_START returns a job id at once, which the client polls with
 * CFGMEM_PROGRAM_STATUS.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <sys/syslog.h>

#include <ami.h>

#include "device.h"
#include "flash_worker.h"
#include "request.h"
#include "serve.h"
#include "state.h"
#include "utils.h"

#define VRTD_CFGMEM_MAX_PARTITION 15

/*
 * Validate a program request and submit it to the flash worker.  The two
 * program requests share their layout up to the fields passed here.
 */
static uint16_t submit_cfgmem_program(
    struct request *req,
    uint8_t boot_device,
    const uint8_t reserved[3],
    uint32_t partition,
    uint64_t *job_id_out
)
{
    struct client *client = req->client;
    struct device *d = req->device;

    /* Closed on every error return; handed to the flash worker on success. */
    _cleanup_(cleanup_fd)
    int fd = client_take_in_fd(client);
    FAIL_REQUEST_IF(fd < 0, VRTD_RET_BAD_REQUEST, LOG_WARNING, "cfgmem_program: no input fd provided");

    FAIL_REQUEST_IF(boot_device >= AMI_BOOT_DEVICES_MAX, VRTD_RET_INVALID_ARGUMENT, LOG_WARNING,
                    "cfgmem_program: invalid boot device %u", (unsigned int)boot_device);
    FAIL_REQUEST_IF(partition > VRTD_CFGMEM_MAX_PARTITION, VRTD_RET_INVALID_ARGUMENT, LOG_WARNING,
                    "cfgmem_program: invalid partition %u", (unsigned int)partition);
    FAIL_REQUEST_IF(reserved[0] != 0 || reserved[1] != 0 || reserved[2] != 0,
                    VRTD_RET_INVALID_ARGUMENT, LOG_WARNING,
                    "cfgmem_program: reserved fields must be zero");

    PROPAGATE_STATUS(async_device_op_check_idle(client->state, "cfgmem_program"));

    LOG(LOG_INFO, "Cfgmem program submitted dev=%u bdf=%s boot_device=%u partition=%u uid=%u conn_id=%llu",
        (unsigned int)req->dev_number,
        d->pci_info.bdf,
        (unsigned int)boot_device,
        (unsigned int)partition,
        (unsigned int)client->uid,
        (unsigned long long)client->conn_id);

    int ret = flash_worker_submit_async(
        client->state->flash_worker,
        d,
        &client->state->devices,
        fd,
        boot_device,
        partition,
        client->conn_id,
        job_id_out
    );
    FAIL_REQUEST_IF(ret == -1, VRTD_RET_BUSY, LOG_NOTICE, "cfgmem_program: flash worker busy");

    /* The worker now owns the fd and closes it when done. */
    fd = -1;

    return VRTD_RET_OK;
}

/**
 * Programs cfgmem through AMI and blocks the client until the job completes:
 * the response is delivered by the deferred-work timer.
 */
REQUEST_HANDLER(cfgmem_program)
{
    uint64_t job_id = 0;
    PROPAGATE_STATUS(submit_cfgmem_program(req, body->boot_device, body->reserved, body->partition, &job_id));

    async_device_op_started(req->client, true);
    *resp_size = 0;

    return VRTD_RET_OK;
}

/**
 * Starts a cfgmem program job and returns its id immediately.
 */
REQUEST_HANDLER(cfgmem_program_start)
{
    uint64_t job_id = 0;
    PROPAGATE_STATUS(submit_cfgmem_program(req, body->boot_device, body->reserved, body->partition, &job_id));

    async_device_op_started(req->client, false);
    resp->job_id = job_id;

    return VRTD_RET_OK;
}

/**
 * Reports the progress of a cfgmem program job.  Only the connection that
 * started the job may poll it.  This request runs while the job holds the
 * device list (REQUEST_F_DURING_ASYNC_OP); it only reads the worker's state.
 */
REQUEST_HANDLER(cfgmem_program_status)
{
    struct client *client = req->client;

    FAIL_REQUEST_IF(client->state->flash_worker == NULL, VRTD_RET_INTERNAL_ERROR, LOG_ERR,
                    "cfgmem_program_status: flash worker unavailable");

    /* resp is packed; poll into an aligned copy. */
    struct vrtd_cfgmem_program_status status;
    errno = 0;
    int ret = flash_worker_poll_status_for_owner(
        client->state->flash_worker,
        body->job_id,
        client->conn_id,
        &status
    );
    if (ret == -1) {
        switch (errno) {
        case ENOENT:
            return VRTD_RET_NOEXIST;
        case EACCES:
            return VRTD_RET_AUTH_ERROR;
        default:
            return VRTD_RET_INTERNAL_ERROR;
        }
    }

    resp->status = status;

    return VRTD_RET_OK;
}
