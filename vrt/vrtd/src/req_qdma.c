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
 * @file req_qdma.c
 * @brief QDMA request handlers: capability query and queue-pair management.
 */

#define _GNU_SOURCE

#include <string.h>
#include <sys/syslog.h>

#include <slash/qdma.h>

#include "device.h"
#include "request.h"
#include "serve.h"
#include "utils.h"

/* Every QDMA request needs the device's QDMA subsystem. */
static uint16_t require_qdma(const struct request *req)
{
    FAIL_REQUEST_IF(req->device->qdma == NULL, VRTD_RET_NOEXIST, LOG_NOTICE,
                    "%s: device %u has no QDMA", req->handler->name, (unsigned int)req->dev_number);

    return VRTD_RET_OK;
}

/**
 * Reads the QDMA information structure (slash_qdma_info) of the device.
 */
REQUEST_HANDLER(qdma_get_info)
{
    PROPAGATE_STATUS(require_qdma(req));

    /* resp is packed; libslash expects a normally-aligned pointer. */
    struct slash_qdma_info info;
    int ret = slash_qdma_info_read(req->device->qdma, &info);
    FAIL_REQUEST_IF(ret != 0, VRTD_RET_INTERNAL_ERROR, LOG_WARNING,
                    "qdma_get_info: failed to read info for device %u: %m", (unsigned int)req->dev_number);
    memcpy(&resp->info, &info, sizeof(info));

    LOG(LOG_DEBUG, "qdma_get_info: dev=%u uid=%u conn_id=%llu",
        (unsigned int)req->dev_number,
        (unsigned int)req->client->uid, (unsigned long long)req->client->conn_id);

    return VRTD_RET_OK;
}

/**
 * Creates a queue pair with the parameters in the request.  The kernel
 * allocates a queue ID (qid), returned in the response.  The caller can then
 * start the queue pair and obtain its fd.
 */
REQUEST_HANDLER(qdma_qpair_add)
{
    PROPAGATE_STATUS(require_qdma(req));

    /* resp is packed; libslash expects a normally-aligned pointer. */
    struct slash_qdma_qpair_add add = body->add;
    int ret = slash_qdma_qpair_add(req->device->qdma, &add);
    FAIL_REQUEST_IF(ret != 0, VRTD_RET_INTERNAL_ERROR, LOG_WARNING,
                    "qdma_qpair_add: failed for device %u: %m", (unsigned int)req->dev_number);
    memcpy(&resp->add, &add, sizeof(add));

    LOG(LOG_DEBUG, "qdma_qpair_add: dev=%u qid=%u uid=%u conn_id=%llu",
        (unsigned int)req->dev_number, (unsigned int)add.qid,
        (unsigned int)req->client->uid, (unsigned long long)req->client->conn_id);

    return VRTD_RET_OK;
}

/**
 * Starts, stops, or deletes a queue pair (SLASH_QDMA_QUEUE_OP_*).
 */
REQUEST_HANDLER(qdma_qpair_op)
{
    PROPAGATE_STATUS(require_qdma(req));

    struct slash_qdma *qdma = req->device->qdma;
    int ret;

    switch (body->op) {
    case SLASH_QDMA_QUEUE_OP_START:
        ret = slash_qdma_qpair_start(qdma, body->qid);
        break;
    case SLASH_QDMA_QUEUE_OP_STOP:
        ret = slash_qdma_qpair_stop(qdma, body->qid);
        break;
    case SLASH_QDMA_QUEUE_OP_DEL:
        ret = slash_qdma_qpair_del(qdma, body->qid);
        break;
    default:
        LOG(LOG_WARNING, "qdma_qpair_op: invalid op %u for device %u qid=%u",
            (unsigned int)body->op, (unsigned int)req->dev_number, (unsigned int)body->qid);
        return VRTD_RET_INVALID_ARGUMENT;
    }

    FAIL_REQUEST_IF(ret != 0, VRTD_RET_INTERNAL_ERROR, LOG_WARNING,
                    "qdma_qpair_op: op %u failed for device %u qid=%u: %m",
                    (unsigned int)body->op, (unsigned int)req->dev_number, (unsigned int)body->qid);

    LOG(LOG_DEBUG, "qdma_qpair_op: dev=%u qid=%u op=%u uid=%u conn_id=%llu",
        (unsigned int)req->dev_number, (unsigned int)body->qid, (unsigned int)body->op,
        (unsigned int)req->client->uid, (unsigned long long)req->client->conn_id);

    return VRTD_RET_OK;
}

/**
 * Returns a read/write fd for a queue pair via SCM_RIGHTS.  libslash opens a
 * new descriptor for every call; it is closed once sent.
 */
REQUEST_HANDLER(qdma_qpair_get_fd)
{
    PROPAGATE_STATUS(require_qdma(req));

    int fd = slash_qdma_qpair_get_fd(req->device->qdma, body->qid, (int)body->flags);
    FAIL_REQUEST_IF(fd < 0, VRTD_RET_INTERNAL_ERROR, LOG_WARNING,
                    "qdma_qpair_get_fd: failed for device %u qid=%u: %m",
                    (unsigned int)req->dev_number, (unsigned int)body->qid);

    int ret = client_queue_out_fd(req->client, fd, true);
    FAIL_REQUEST_IF(ret == -1, VRTD_RET_INTERNAL_ERROR, LOG_ERR, "qdma_qpair_get_fd: failed to queue fd");

    LOG(LOG_DEBUG, "qdma_qpair_get_fd: dev=%u qid=%u uid=%u conn_id=%llu",
        (unsigned int)req->dev_number, (unsigned int)body->qid,
        (unsigned int)req->client->uid, (unsigned long long)req->client->conn_id);

    return VRTD_RET_OK;
}
