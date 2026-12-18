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
 * @file req_buffer.c
 * @brief DMA buffer request handlers.
 *
 * A buffer is a device-memory range plus the QDMA queue pair(s) that move
 * data to and from it.  Its single transfer fd is returned to the client via
 * SCM_RIGHTS.  The buffer is tracked in the device's buffer list with the
 * client's conn_id, so it is freed automatically if the client disconnects
 * without closing it.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <sys/syslog.h>

#include <slash/qdma.h>

#include "buffer.h"
#include "device.h"
#include "request.h"
#include "serve.h"
#include "utils.h"

/* Checks shared by both open requests. */
static uint16_t check_buffer_open_args(const struct request *req, uint64_t size, uint32_t mm_channel)
{
    const char *name = req->handler->name;

    FAIL_REQUEST_IF(size == 0, VRTD_RET_INVALID_ARGUMENT, LOG_WARNING, "%s: zero size", name);
    FAIL_REQUEST_IF(mm_channel > SLASH_QDMA_MM_CHANNEL_1, VRTD_RET_INVALID_ARGUMENT, LOG_WARNING,
                    "%s: invalid mm_channel %u", name, (unsigned int)mm_channel);
    FAIL_REQUEST_IF(req->device->qdma == NULL, VRTD_RET_NOEXIST, LOG_WARNING,
                    "%s: device %u has no QDMA", name, (unsigned int)req->dev_number);
    FAIL_REQUEST_IF(req->client->conn_id == 0, VRTD_RET_INTERNAL_ERROR, LOG_ERR,
                    "%s: invalid client connection id", name);

    return VRTD_RET_OK;
}

/*
 * Move a freshly created buffer into the device's buffer list and queue its
 * transfer fd for the response.  The buffer keeps owning the fd.
 */
static uint16_t adopt_buffer(struct request *req, struct buffer **bufp)
{
    const char *name = req->handler->name;
    struct buffer *buf = *bufp;

    FAIL_REQUEST_IF(buf->qpair_count == 0 || buf->qpair_count > VRTD_BUFFER_MAX_QPAIR_FDS || buf->fd < 0,
                    VRTD_RET_INTERNAL_ERROR, LOG_ERR, "%s: buffer created without valid qpair fd", name);

    int fd = buf->fd;

    /* buffer_ptr_array_push_move() NULLs *bufp, so the caller's _cleanup_
     * becomes a no-op. */
    int ret = buffer_ptr_array_push_move(&req->device->buffers, bufp);
    FAIL_REQUEST_IF(ret == -1, VRTD_RET_INTERNAL_ERROR, LOG_ERR,
                    "%s: failed to add buffer to device buffer list", name);

    /* A single transfer fd owns all qpairs; the client selects channels by
     * qpair_index per sub-transfer. */
    ret = client_queue_out_fd(req->client, fd, false);
    FAIL_REQUEST_IF(ret == -1, VRTD_RET_INTERNAL_ERROR, LOG_ERR, "%s: failed to queue buffer fd", name);

    return VRTD_RET_OK;
}

/**
 * Allocates a buffer of the requested type (DDR, HBM, HBM_VNOC), direction
 * and size, and returns its transfer fd.
 *
 * @return VRTD_RET_OK, VRTD_RET_BUSY if device memory is exhausted, or
 *         VRTD_RET_INVALID_ARGUMENT for bad allocation parameters.
 */
REQUEST_HANDLER(buffer_open)
{
    PROPAGATE_STATUS(check_buffer_open_args(req, body->size, body->mm_channel));

    struct device *d = req->device;
    FAIL_REQUEST_IF(d->memory_map == NULL, VRTD_RET_NOEXIST, LOG_WARNING,
                    "buffer_open: device %u has no memory map", (unsigned int)req->dev_number);

    _cleanup_(cleanup_bufferp)
    struct buffer *buf = buffer_create(
        d->qdma,
        d->memory_map,
        (enum allocation_type) body->alloc_type,
        (enum vrtd_alloc_dir) body->alloc_dir,
        body->size,
        body->alloc_arg,
        req->client->conn_id,
        body->mm_channel,
        NULL
    );
    if (buf == NULL) {
        FAIL_REQUEST_IF(errno == EINVAL, VRTD_RET_INVALID_ARGUMENT, LOG_WARNING,
                        "buffer_open: invalid allocation arguments for device %u",
                        (unsigned int)req->dev_number);
        FAIL_REQUEST_IF(errno == ENOMEM, VRTD_RET_BUSY, LOG_NOTICE,
                        "buffer_open: out of memory for device %u size=%llu",
                        (unsigned int)req->dev_number, (unsigned long long)body->size);

        LOG(LOG_ERR, "buffer_open: failed to create buffer: %m");
        return VRTD_RET_INTERNAL_ERROR;
    }

    resp->size = buf->size;
    resp->phys_addr = buf->addr;
    resp->qpair_count = buf->qpair_count;

    PROPAGATE_STATUS(adopt_buffer(req, &buf));

    LOG(LOG_INFO, "Buffer opened size=%llu phys_addr=0x%llx dev=%u uid=%u conn_id=%llu",
        (unsigned long long)resp->size, (unsigned long long)resp->phys_addr,
        (unsigned int)req->dev_number,
        (unsigned int)req->client->uid, (unsigned long long)req->client->conn_id);

    return VRTD_RET_OK;
}

/**
 * Creates a QDMA qpair at a caller-specified device address, bypassing the
 * allocator entirely.  The caller is responsible for ensuring the address is
 * valid and not in use; hence the raw-mem-access permission.
 */
REQUEST_HANDLER(buffer_open_raw)
{
    PROPAGATE_STATUS(check_buffer_open_args(req, body->size, body->mm_channel));

    _cleanup_(cleanup_bufferp)
    struct buffer *buf = buffer_create_raw(
        req->device->qdma,
        body->phys_addr,
        body->size,
        (enum vrtd_alloc_dir) body->alloc_dir,
        req->client->conn_id,
        body->mm_channel
    );
    if (buf == NULL) {
        FAIL_REQUEST_IF(errno == EINVAL, VRTD_RET_INVALID_ARGUMENT, LOG_WARNING,
                        "buffer_open_raw: invalid arguments for device %u", (unsigned int)req->dev_number);

        LOG(LOG_ERR, "buffer_open_raw: failed to create raw buffer: %m");
        return VRTD_RET_INTERNAL_ERROR;
    }

    resp->qpair_count = buf->qpair_count;

    PROPAGATE_STATUS(adopt_buffer(req, &buf));

    LOG(LOG_WARNING, "Raw buffer opened phys_addr=0x%llx size=%llu dev=%u uid=%u conn_id=%llu",
        (unsigned long long)body->phys_addr, (unsigned long long)body->size,
        (unsigned int)req->dev_number,
        (unsigned int)req->client->uid, (unsigned long long)req->client->conn_id);

    return VRTD_RET_OK;
}

/**
 * Releases a buffer the client opened, identified by its physical address and
 * size.  Only the owning connection may close it.
 *
 * @return VRTD_RET_OK, VRTD_RET_AUTH_ERROR if another connection owns the
 *         buffer, VRTD_RET_INVALID_ARGUMENT on a size mismatch, or
 *         VRTD_RET_NOEXIST if no buffer was found at that address.
 */
REQUEST_HANDLER(buffer_close)
{
    struct device *d = req->device;

    FAIL_REQUEST_IF(body->size == 0, VRTD_RET_INVALID_ARGUMENT, LOG_WARNING, "buffer_close: zero size");

    /*
     * Search for the caller's buffer by physical address.  Raw buffers bypass
     * the allocator and use caller-specified addresses, so distinct clients can
     * hold buffers at the same address; scan all matches and pick the one owned
     * by this connection rather than rejecting on the first address match.
     */
    struct buffer *found = NULL;
    bool addr_size_match_foreign = false; /* same addr+size, owned by another conn */
    bool addr_match_size_mismatch = false; /* same addr, different size */
    for (size_t i = 0; i < d->buffers.len; ++i) {
        struct buffer *buf = d->buffers.d[i];
        if (buf == NULL || buf->addr != body->phys_addr) {
            continue;
        }
        if (buf->size != body->size) {
            addr_match_size_mismatch = true;
            continue;
        }
        if (buf->client_id != req->client->conn_id) {
            addr_size_match_foreign = true;
            continue;
        }
        found = buf;
        break;
    }

    if (found == NULL) {
        if (addr_size_match_foreign) {
            char pwbuf[1024];
            LOG(LOG_WARNING,
                "Permission denied for uid %u(%s): 'buffer_close' requires buffer ownership",
                (unsigned int) req->client->uid,
                uid_to_username(req->client->uid, pwbuf, sizeof(pwbuf)));
            return VRTD_RET_AUTH_ERROR;
        }

        FAIL_REQUEST_IF(addr_match_size_mismatch, VRTD_RET_INVALID_ARGUMENT, LOG_WARNING,
                        "buffer_close: size mismatch at addr=0x%llx (got %llu)",
                        (unsigned long long)body->phys_addr, (unsigned long long)body->size);

        LOG(LOG_NOTICE, "buffer_close: no buffer at addr=0x%llx on device %u",
            (unsigned long long)body->phys_addr, (unsigned int)req->dev_number);
        return VRTD_RET_NOEXIST;
    }

    LOG(LOG_INFO, "Buffer closed addr=0x%llx size=%llu dev=%u uid=%u conn_id=%llu",
        (unsigned long long)found->addr, (unsigned long long)found->size,
        (unsigned int)req->dev_number,
        (unsigned int)req->client->uid, (unsigned long long)req->client->conn_id);

    /* Remove and free the buffer (owning array destructor handles cleanup). */
    buffer_ptr_array_rm_by_reference(&d->buffers, found);

    return VRTD_RET_OK;
}
