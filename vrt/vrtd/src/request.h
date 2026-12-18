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
 * @file request.h
 * @brief Request handler table and dispatch for the vrtd daemon.
 *
 * Every wire opcode is described by one @c struct @c request_handler entry
 * in the table in request.c.  The entry states, as data, everything the
 * daemon checks before the handler runs:
 *
 *   1. The request body is at least @c req_size bytes   (else BAD_REQUEST).
 *   2. The client is authorized per @c auth             (else AUTH_ERROR).
 *   3. For @c REQUEST_F_DEVICE requests, the body's @c dev_number names an
 *      existing device, resolved into @c request::device  (else NOEXIST).
 *
 * The handler then only performs the operation.  It returns a VRTD_RET_*
 * status; on VRTD_RET_OK the response body is the @p resp it filled in (the
 * body is pre-zeroed and @p resp_size preset to the entry's @c resp_size).
 * On any other status the response body is empty and queued outbound fds are
 * dropped, so a handler can return an error from anywhere.
 *
 * Handlers are defined with REQUEST_HANDLER(name), which gives them a typed
 * body (@c struct @c vrtd_req_\<name\>) and response (@c struct
 * @c vrtd_resp_\<name\>), and they fail with FAIL_REQUEST_IF() and
 * PROPAGATE_STATUS(), the request-status counterparts of the
 * PROPAGATE_ERROR family.
 */

#ifndef VRTD_REQUEST_H
#define VRTD_REQUEST_H

#include <stdbool.h>
#include <stdint.h>

#include <vrtd/wire.h>

#include "config.h"
#include "utils.h"

struct client;
struct device;

/** @brief Largest response body that fits in one message. */
#define VRTD_RESP_BODY_MAX (VRTD_MSG_MAX_SIZE - sizeof(struct vrtd_resp_header))

/** @brief How a request is authorized before its handler runs. */
enum request_auth {
    /** No check before the handler; the handler authorizes, if needed. */
    REQUEST_AUTH_NONE,
    /** The client's role must grant query-devices. */
    REQUEST_AUTH_QUERY,
    /** query-devices plus request_handler::permission on the target device. */
    REQUEST_AUTH_DEVICE,
    /** Region status requires query, other operations also require design-write. */
    REQUEST_AUTH_REGION,
};

/** @brief The body holds a @c uint32_t @c dev_number; resolve it to request::device. */
#define REQUEST_F_DEVICE (1u << 0)
/**
 * @brief May run while an async device operation owns the device list.
 *
 * Every other request stays queued until the operation finishes, because the
 * flash worker mutates the device list meanwhile.  A handler with this flag
 * must not touch device state.
 */
#define REQUEST_F_DURING_ASYNC_OP (1u << 1)

/**
 * @brief Context of one request, valid for the duration of the handler call.
 */
struct request {
    /** @brief The requesting client (non-owning). */
    struct client *client;
    /** @brief The table entry being run. */
    const struct request_handler *handler;
    /** @brief Target device of a REQUEST_F_DEVICE request (non-owning), else NULL. */
    struct device *device;
    /** @brief Index of @c device in the daemon's device list. */
    uint32_t dev_number;
    /** @brief Size of the request body in bytes (>= request_handler::req_size). */
    uint16_t size;
};

/**
 * @brief Handler entry point.
 *
 * @param req        Request context.
 * @param body       Request body (at least request_handler::req_size bytes).
 * @param resp       Response body buffer (VRTD_RESP_BODY_MAX bytes, the
 *                   first request_handler::resp_size of them zeroed).
 * @param resp_size  Response body size; preset to request_handler::resp_size.
 * @return A VRTD_RET_* status.
 */
typedef uint16_t (*request_handler_fn)(
    struct request *req,
    const void *body,
    void *resp,
    uint16_t *resp_size
);

/** @brief Description of one wire opcode. */
struct request_handler {
    /** @brief Operation name for logs, e.g. "get_bar_fd". */
    const char *name;
    /** @brief Minimum request body size. */
    uint16_t req_size;
    /** @brief Response body size on success (a handler may change it). */
    uint16_t resp_size;
    /** @brief REQUEST_F_* flags. */
    uint32_t flags;
    /** @brief Offset of @c dev_number in the body (REQUEST_F_DEVICE only). */
    uint16_t dev_offset;
    /** @brief Authorization performed before the handler runs. */
    enum request_auth auth;
    /** @brief Permission required on the target device (REQUEST_AUTH_DEVICE only). */
    enum permission permission;
    /** @brief The handler. */
    request_handler_fn fn;
};

/**
 * @brief Look up the table entry of a wire opcode.
 * @return The entry, or NULL for an unknown opcode.
 */
const struct request_handler *request_handler_find(uint16_t opcode);

/**
 * @brief Run the request in @p client's inbound buffer.
 *
 * Validates and authorizes the request per its table entry, runs the plugin
 * pre hooks and the handler, and fills in the response header and body in the
 * client's outbound buffer.
 * A handler that defers its response (design write, async device operations)
 * marks the client pending; the caller checks for that before sending.
 */
void request_dispatch(struct client *client);

/**
 * @brief Run the plugin post hooks for the response in @p client's outbound buffer.
 *
 * request_dispatch() calls this for an immediate response; whoever completes
 * a deferred response (design_write_finalize(), the async device operation
 * completion) calls it once the response header and body are final.
 */
void request_notify_complete(struct client *client);

/**
 * @brief Perform the checks of steps 1-3 above for @p body.
 *
 * Exposed for request_dispatch() and the unit tests.
 *
 * @return VRTD_RET_OK if the handler may run, else the status to reply with.
 */
uint16_t request_prepare(struct request *req, const void *body);

/**
 * @brief Resolve @p dev_number and authorize @p permission on that device.
 *
 * For handlers whose authorization depends on the request contents (and whose
 * table entry is therefore REQUEST_AUTH_NONE).  On success request::device and
 * request::dev_number are set.
 *
 * @return VRTD_RET_OK, VRTD_RET_AUTH_ERROR, VRTD_RET_NOEXIST or
 *         VRTD_RET_INTERNAL_ERROR.
 */
uint16_t request_authorize_device(struct request *req, uint32_t dev_number, enum permission permission);

/**
 * @brief Return a VRTD_RET_* @p STATUS from a request handler if @p COND holds,
 *        after logging @p FMT at @p LOGLEVEL.
 */
#define FAIL_REQUEST_IF(COND, STATUS, LOGLEVEL, FMT, ...) \
    ({ if (unlikely(COND)) { LOG(LOGLEVEL, FMT, ##__VA_ARGS__); return (STATUS); } })

/** @brief Return the VRTD_RET_* status @p EXPR evaluates to unless it is VRTD_RET_OK. */
#define PROPAGATE_STATUS(EXPR) \
    ({ uint16_t _status = (EXPR); if (_status != VRTD_RET_OK) { return _status; } })

/**
 * @brief Define the handler of the wire request @c vrtd_req_\<NAME\>.
 *
 * Expands to the exported request_handle_\<NAME\>() the table refers to and
 * opens the body of a static function that receives the typed arguments:
 *
 * @code
 *   REQUEST_HANDLER(get_bar_fd)
 *   {
 *       // req:       struct request *
 *       // body:      const struct vrtd_req_get_bar_fd *
 *       // resp:      struct vrtd_resp_get_bar_fd *
 *       // resp_size: uint16_t *
 *   }
 * @endcode
 */
#define REQUEST_HANDLER(NAME)                                                    \
    static uint16_t handle_##NAME(                                               \
        struct request *req __attribute__((unused)),                             \
        const struct vrtd_req_##NAME *body __attribute__((unused)),              \
        struct vrtd_resp_##NAME *resp __attribute__((unused)),                   \
        uint16_t *resp_size __attribute__((unused)));                            \
    uint16_t request_handle_##NAME(struct request *req, const void *body,        \
                                   void *resp, uint16_t *resp_size)              \
    {                                                                            \
        return handle_##NAME(req, body, resp, resp_size);                        \
    }                                                                            \
    static uint16_t handle_##NAME(                                               \
        struct request *req __attribute__((unused)),                             \
        const struct vrtd_req_##NAME *body __attribute__((unused)),              \
        struct vrtd_resp_##NAME *resp __attribute__((unused)),                   \
        uint16_t *resp_size __attribute__((unused)))

/** @brief Declare the entry point REQUEST_HANDLER(NAME) defines. */
#define REQUEST_HANDLER_DECLARE(NAME) \
    uint16_t request_handle_##NAME(struct request *req, const void *body, void *resp, uint16_t *resp_size)

/* req_device.c */
REQUEST_HANDLER_DECLARE(get_num_devices);
REQUEST_HANDLER_DECLARE(get_device_info);
REQUEST_HANDLER_DECLARE(get_device_by_bdf);
REQUEST_HANDLER_DECLARE(get_bar_info);
REQUEST_HANDLER_DECLARE(get_bar_fd);
REQUEST_HANDLER_DECLARE(get_sensor_info);
REQUEST_HANDLER_DECLARE(set_shell_state);

/* req_qdma.c */
REQUEST_HANDLER_DECLARE(qdma_get_info);
REQUEST_HANDLER_DECLARE(qdma_qpair_add);
REQUEST_HANDLER_DECLARE(qdma_qpair_op);
REQUEST_HANDLER_DECLARE(qdma_qpair_get_fd);

/* req_buffer.c */
REQUEST_HANDLER_DECLARE(buffer_open);
REQUEST_HANDLER_DECLARE(buffer_open_raw);
REQUEST_HANDLER_DECLARE(buffer_close);

/* req_design.c */
REQUEST_HANDLER_DECLARE(design_write);

/* req_cfgmem.c */
REQUEST_HANDLER_DECLARE(cfgmem_program);
REQUEST_HANDLER_DECLARE(cfgmem_program_start);
REQUEST_HANDLER_DECLARE(cfgmem_program_status);

/* req_hotplug.c */
REQUEST_HANDLER_DECLARE(device_hotplug_op);

/* req_clock.c */
REQUEST_HANDLER_DECLARE(clock_op);
REQUEST_HANDLER_DECLARE(region_op);

/**
 * @brief Complete @p client's pending design write if it has finished.
 *
 * Called by the deferred-work timer.  When the write is done this refreshes
 * PF2, prepares the deferred response and clears the pending state.
 *
 * @return 1 if the response was prepared, 0 if still running or not pending.
 */
int design_write_finalize(struct client *client);

#endif // VRTD_REQUEST_H
