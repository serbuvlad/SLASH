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
 * @file request.c
 * @brief The request handler table and the single path every request takes.
 *
 * The table below is the complete request policy of the daemon: for each
 * opcode, its minimum body size, how it is authorized, and whether it targets
 * a device.  request_dispatch() enforces it uniformly, so a handler starts
 * with an authorized client and, where applicable, a resolved device.
 *
 * Plugin hooks (see <vrtd/plugin.h>) wrap the handler: pre callbacks run
 * once the table's checks have passed and may reject the request; post
 * callbacks run once the response is final, which for a deferred response
 * is when request_notify_complete() is called.
 */

#define _GNU_SOURCE

#include "request.h"

#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>

#include "auth.h"
#include "device.h"
#include "plugin_set.h"
#include "serve.h"
#include "state.h"
#include "utils.h"

/* ---- The table ----------------------------------------------------------- */

/*
 * HANDLER(OPCODE, NAME, AUTH, ...)
 *   NAME selects the wire structs vrtd_req_NAME / vrtd_resp_NAME (their
 *   sizes become req_size / resp_size) and the handler request_handle_NAME.
 * DEVICE_HANDLER(...)
 *   As HANDLER, for a request whose body holds dev_number (a compile error if
 *   vrtd_req_NAME has no such field).
 * AUTH is AUTH_NONE, AUTH_QUERY or AUTH_DEVICE(permission).
 */
#define AUTH_NONE       .auth = REQUEST_AUTH_NONE
#define AUTH_QUERY      .auth = REQUEST_AUTH_QUERY
#define AUTH_DEVICE(P)  .auth = REQUEST_AUTH_DEVICE, .permission = (P)

#define HANDLER(OPCODE, NAME, AUTH, ...)                    \
    [OPCODE] = {                                            \
        .name = #NAME,                                      \
        .req_size = sizeof(struct vrtd_req_##NAME),         \
        .resp_size = sizeof(struct vrtd_resp_##NAME),       \
        .fn = request_handle_##NAME,                        \
        AUTH,                                               \
        ##__VA_ARGS__                                       \
    }

#define DEVICE_HANDLER(OPCODE, NAME, AUTH)                  \
    HANDLER(OPCODE, NAME, AUTH,                             \
            .flags = REQUEST_F_DEVICE,                      \
            .dev_offset = offsetof(struct vrtd_req_##NAME, dev_number))

static const struct request_handler request_handlers[] = {
    /* Device enumeration and queries */
    HANDLER(VRTD_REQ_GET_NUM_DEVICES,         get_num_devices,      AUTH_QUERY),
    HANDLER(VRTD_REQ_GET_DEVICE_BY_BDF,       get_device_by_bdf,    AUTH_QUERY),
    DEVICE_HANDLER(VRTD_REQ_GET_DEVICE_INFO,  get_device_info,      AUTH_QUERY),
    DEVICE_HANDLER(VRTD_REQ_GET_BAR_INFO,     get_bar_info,         AUTH_QUERY),
    DEVICE_HANDLER(VRTD_REQ_GET_SENSOR_INFO,  get_sensor_info,      AUTH_QUERY),
    DEVICE_HANDLER(VRTD_REQ_QDMA_GET_INFO,    qdma_get_info,        AUTH_QUERY),

    /* Device access */
    DEVICE_HANDLER(VRTD_REQ_GET_BAR_FD,       get_bar_fd,           AUTH_DEVICE(PERMISSION_BAR_ACCESS)),
    DEVICE_HANDLER(VRTD_REQ_QDMA_QPAIR_ADD,   qdma_qpair_add,       AUTH_DEVICE(PERMISSION_QDMA)),
    DEVICE_HANDLER(VRTD_REQ_QDMA_QPAIR_OP,    qdma_qpair_op,        AUTH_DEVICE(PERMISSION_QDMA)),
    DEVICE_HANDLER(VRTD_REQ_QDMA_QPAIR_GET_FD, qdma_qpair_get_fd,   AUTH_DEVICE(PERMISSION_QDMA)),
    DEVICE_HANDLER(VRTD_REQ_BUFFER_OPEN,      buffer_open,          AUTH_DEVICE(PERMISSION_BUFFER)),
    DEVICE_HANDLER(VRTD_REQ_BUFFER_CLOSE,     buffer_close,         AUTH_DEVICE(PERMISSION_BUFFER)),
    DEVICE_HANDLER(VRTD_REQ_BUFFER_OPEN_RAW,  buffer_open_raw,      AUTH_DEVICE(PERMISSION_RAW_MEM_ACCESS)),
    DEVICE_HANDLER(VRTD_REQ_CLOCK_OP,         clock_op,             AUTH_DEVICE(PERMISSION_CLOCK)),

    DEVICE_HANDLER(VRTD_REQ_REGION_OP,        region_op,            .auth = REQUEST_AUTH_REGION),

    /* Programming */
    DEVICE_HANDLER(VRTD_REQ_DESIGN_WRITE,     design_write,         AUTH_DEVICE(PERMISSION_DESIGN_WRITE)),
    DEVICE_HANDLER(VRTD_REQ_CFGMEM_PROGRAM,   cfgmem_program,       AUTH_DEVICE(PERMISSION_CFGMEM_PROGRAM)),
    DEVICE_HANDLER(VRTD_REQ_CFGMEM_PROGRAM_START, cfgmem_program_start, AUTH_DEVICE(PERMISSION_CFGMEM_PROGRAM)),
    /* Owner-checked against the connection that started the job. */
    HANDLER(VRTD_REQ_CFGMEM_PROGRAM_STATUS,   cfgmem_program_status, AUTH_NONE, .flags = REQUEST_F_DURING_ASYNC_OP),

    /* PCIe and shell state */
    DEVICE_HANDLER(VRTD_REQ_SET_SHELL_STATE,  set_shell_state,      AUTH_DEVICE(PERMISSION_PCIE_HOTPLUG)),
    /* Authorized per operation: RESCAN is open, LINK_ENABLE is connection-owned, others need pcie-hotplug. */
    HANDLER(VRTD_REQ_DEVICE_HOTPLUG_OP,       device_hotplug_op,    AUTH_NONE),
};

#undef DEVICE_HANDLER
#undef HANDLER
#undef AUTH_DEVICE
#undef AUTH_QUERY
#undef AUTH_NONE

const struct request_handler *request_handler_find(uint16_t opcode)
{
    if (opcode >= SIZEOF_ARRAY(request_handlers) || request_handlers[opcode].fn == NULL) {
        return NULL;
    }

    return &request_handlers[opcode];
}

/* ---- Authorization and device resolution --------------------------------- */

/* Resolve the client's role and require the query permission. */
static uint16_t request_authorize_query(struct request *req)
{
    int ret = auth_ensure_role(req->client);
    FAIL_REQUEST_IF(ret == -1, VRTD_RET_INTERNAL_ERROR, LOG_ERR,
                    "%s: failed to resolve the role of uid %u: %m",
                    req->handler->name, (unsigned int) req->client->uid);

    if (!auth_allows_query(req->client, req->handler->name)) {
        return VRTD_RET_AUTH_ERROR;
    }

    return VRTD_RET_OK;
}

static uint16_t request_resolve_device(struct request *req, uint32_t dev_number)
{
    struct device_ptr_array *devices = &req->client->state->devices;

    FAIL_REQUEST_IF(dev_number >= devices->len || devices->d[dev_number] == NULL,
                    VRTD_RET_NOEXIST, LOG_NOTICE, "%s: device %u does not exist",
                    req->handler->name, (unsigned int) dev_number);

    req->dev_number = dev_number;
    req->device = devices->d[dev_number];

    return VRTD_RET_OK;
}

static uint16_t request_authorize_permission(struct request *req, enum permission permission)
{
    if (!auth_allows_device(req->client, req->device, permission, req->handler->name)) {
        return VRTD_RET_AUTH_ERROR;
    }

    return VRTD_RET_OK;
}

uint16_t request_authorize_device(struct request *req, uint32_t dev_number, enum permission permission)
{
    PROPAGATE_STATUS(request_authorize_query(req));
    PROPAGATE_STATUS(request_resolve_device(req, dev_number));
    PROPAGATE_STATUS(request_authorize_permission(req, permission));

    return VRTD_RET_OK;
}

uint16_t request_prepare(struct request *req, const void *body)
{
    const struct request_handler *h = req->handler;

    FAIL_REQUEST_IF(req->size < h->req_size, VRTD_RET_BAD_REQUEST, LOG_WARNING,
                    "%s: malformed request (%u bytes, expected at least %u)",
                    h->name, (unsigned int) req->size, (unsigned int) h->req_size);

    /* The query check comes first so a client without query-devices cannot
     * probe which device numbers exist. */
    if (h->auth != REQUEST_AUTH_NONE) {
        PROPAGATE_STATUS(request_authorize_query(req));
    }

    if (h->flags & REQUEST_F_DEVICE) {
        uint32_t dev_number;
        memcpy(&dev_number, (const uint8_t *) body + h->dev_offset, sizeof(dev_number));

        PROPAGATE_STATUS(request_resolve_device(req, dev_number));
    }

    if (h->auth == REQUEST_AUTH_REGION) {
        const struct vrtd_req_region_op *region = body;
        if (region->op != VRTD_REGION_OP_STATUS) {
            PROPAGATE_STATUS(request_authorize_permission(req, PERMISSION_DESIGN_WRITE));
        }
    }

    if (h->auth == REQUEST_AUTH_DEVICE) {
        assert(h->flags & REQUEST_F_DEVICE);
        PROPAGATE_STATUS(request_authorize_permission(req, h->permission));
    }

    return VRTD_RET_OK;
}

/* ---- Plugin hooks -------------------------------------------------------- */

/* A request as the plugin hooks see it, with its own copy of the device BDF. */
struct request_hook_view {
    struct vrtd_plugin_request req;
    char bdf[VRTD_PCI_BDF_LEN];
};

/*
 * Describe the request in @p client's inbound buffer for the plugin hooks.
 *
 * The device list is read only while no async device operation runs: the
 * flash worker mutates it meanwhile.  The BDF is copied, so the view stays
 * valid if the device goes away later in the request.
 */
static void request_hook_view_init(struct request_hook_view *view, struct client *client,
                                   const struct request_handler *h)
{
    const struct vrtd_req_header *req_header = CLIENT_IN_HEADER(*client);
    const uint8_t *body = client->inb + sizeof(struct vrtd_req_header);

    view->req = (struct vrtd_plugin_request) {
        .opcode = req_header->opcode,
        .name = h->name,
        .body = body,
        .body_size = req_header->size,
        .conn_id = client->conn_id,
        .uid = client->uid,
        .gids = client->gids.d,
        .num_gids = client->gids.len,
        .dev_number = VRTD_PLUGIN_NO_DEVICE,
        .bdf = NULL,
    };

    if (!(h->flags & REQUEST_F_DEVICE) || req_header->size < h->dev_offset + sizeof(uint32_t)) {
        return;
    }

    uint32_t dev_number;
    memcpy(&dev_number, body + h->dev_offset, sizeof(dev_number));
    view->req.dev_number = dev_number;

    const struct vrtd *state = client->state;
    if (state->async_device_op_in_progress) {
        return;
    }

    const struct device_ptr_array *devices = &state->devices;
    if (dev_number < devices->len && devices->d[dev_number] != NULL) {
        snprintf(view->bdf, sizeof(view->bdf), "%s", devices->d[dev_number]->pci_info.bdf);
        view->req.bdf = view->bdf;
    }
}

static void request_run_post_hooks(struct client *client, const struct request_hook_view *view)
{
    const struct vrtd_resp_header *resp_header = CLIENT_OUT_HEADER(*client);

    plugin_set_post_request(client->state->plugins, &view->req, resp_header->ret,
                            client->outb + sizeof(struct vrtd_resp_header), resp_header->size);
}

void request_notify_complete(struct client *client)
{
    if (client->state->plugins == NULL) {
        return;
    }

    const struct request_handler *h = request_handler_find(CLIENT_IN_HEADER(*client)->opcode);
    if (h == NULL) {
        return;
    }

    struct request_hook_view view;
    request_hook_view_init(&view, client, h);
    request_run_post_hooks(client, &view);
}

/* ---- Dispatch ------------------------------------------------------------ */

void request_dispatch(struct client *client)
{
    struct vrtd_req_header *req_header = CLIENT_IN_HEADER(*client);
    struct vrtd_resp_header *resp_header = CLIENT_OUT_HEADER(*client);
    const void *body = client->inb + sizeof(struct vrtd_req_header);
    void *resp = client->outb + sizeof(struct vrtd_resp_header);

    /* Echo the client's sequence number back in the response. */
    resp_header->seqno = req_header->seqno;
    resp_header->size = 0;

    const struct request_handler *h = request_handler_find(req_header->opcode);
    if (h == NULL) {
        LOG(LOG_WARNING, "Unknown opcode=%u from uid=%u conn_id=%llu",
            (unsigned int) req_header->opcode,
            (unsigned int) client->uid, (unsigned long long) client->conn_id);
        resp_header->ret = VRTD_RET_BAD_REQUEST;
        return;
    }

    LOG(LOG_DEBUG, "Request opcode=%u(%s) uid=%u conn_id=%llu",
        (unsigned int) req_header->opcode, h->name,
        (unsigned int) client->uid, (unsigned long long) client->conn_id);

    struct request req = {
        .client = client,
        .handler = h,
        .size = req_header->size,
    };

    uint16_t resp_size = h->resp_size;
    memset(resp, 0, resp_size);

    /*
     * Describe the request for the plugins before the handler runs: a handler
     * that starts an async device operation hands the device list to the
     * flash worker, and the post hooks below still need the view.
     */
    const struct plugin_set *plugins = client->state->plugins;
    struct request_hook_view view;
    if (plugins != NULL) {
        request_hook_view_init(&view, client, h);
    }

    uint16_t ret = request_prepare(&req, body);
    if (ret == VRTD_RET_OK && plugins != NULL) {
        ret = plugin_set_pre_request(plugins, &view.req);
        if (ret == VRTD_RET_OK) {
            ret = plugin_set_inspect_pdi(plugins, &view.req, &client->in_fd);
        }
    }
    if (ret == VRTD_RET_OK) {
        ret = h->fn(&req, body, resp, &resp_size);
    }

    if (ret == VRTD_RET_OK && resp_size > VRTD_RESP_BODY_MAX) {
        LOG(LOG_ERR, "%s: response body of %u bytes exceeds the message size",
            h->name, (unsigned int) resp_size);
        ret = VRTD_RET_INTERNAL_ERROR;
    }

    if (ret != VRTD_RET_OK) {
        LOG(LOG_DEBUG, "Request opcode=%u(%s) failed ret=%u uid=%u conn_id=%llu",
            (unsigned int) req_header->opcode, h->name, (unsigned int) ret,
            (unsigned int) client->uid, (unsigned long long) client->conn_id);

        /* An error reply carries no body and no descriptors. */
        resp_size = 0;
        client_release_out_fds(client);
    }

    resp_header->ret = ret;
    resp_header->size = resp_size;

    /* A deferred response reaches the post hooks once it is completed. */
    if (plugins != NULL && !client->pending_design_write && !client->pending_async_device_op) {
        request_run_post_hooks(client, &view);
    }
}
