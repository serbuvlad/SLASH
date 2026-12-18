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
 * @file plugin.h
 * @brief The vrtd plugin interface.
 *
 * A plugin is a shared object that vrtd loads at startup, named by a
 * @c [plugin:\<name\>] section of the daemon configuration:
 *
 * @code{.ini}
 *   [plugin:audit]
 *   path = /usr/lib/vrt/plugins/audit.so   ; required, absolute
 *   log-file = /var/log/vrtd-audit.log     ; any other key is a plugin option
 * @endcode
 *
 * The object must be a regular file owned by root (or by the user vrtd runs
 * as) and must not be writable by its group or by others; vrtd refuses to
 * load it otherwise.  If any plugin fails to load or initialize, vrtd does
 * not start, and a configuration reload (SIGHUP) that names such a plugin is
 * rejected as a whole.
 *
 * The object exports one symbol, @c vrtd_plugin_info, best defined with
 * VRTD_PLUGIN_DEFINE().  vrtd calls its @c init with a host handle, through
 * which the plugin reads its options and registers request hooks:
 *
 * @code
 *   #include <vrtd/plugin.h>
 *
 *   static uint16_t deny_raw(void *user, const struct vrtd_plugin_request *req)
 *   {
 *       return req->uid == 0 ? VRTD_RET_OK : VRTD_RET_AUTH_ERROR;
 *   }
 *
 *   static int init(struct vrtd_plugin_host *host, void **plugin_data)
 *   {
 *       return host->register_hook(host, VRTD_REQ_BUFFER_OPEN_RAW, deny_raw, NULL, NULL);
 *   }
 *
 *   VRTD_PLUGIN_DEFINE("root-only-raw", init, NULL);
 * @endcode
 *
 * ## Hooks
 *
 * A hook is a pair of callbacks for one opcode, or for every opcode
 * (VRTD_PLUGIN_ANY_OPCODE):
 *
 *   - The @b pre callback runs after vrtd has validated and authorized the
 *     request (body size, role, target device) and before the request is
 *     carried out.  Returning anything but VRTD_RET_OK rejects the request:
 *     the client receives that status and the request is not run.  A plugin
 *     can therefore only narrow what the configuration allows, never widen
 *     it.  For requests whose table entry authorizes inside the handler
 *     (DEVICE_HOTPLUG_OP, CFGMEM_PROGRAM_STATUS) the pre callback runs before
 *     that check.
 *   - The @b post callback runs once the response to the request is final,
 *     with its status and body.  It runs for every request with a known
 *     opcode, including ones vrtd or a pre callback rejected.  For requests
 *     whose response is deferred (DESIGN_WRITE, CFGMEM_PROGRAM, a blocking
 *     reset) it runs when the operation completes; it does not run if the
 *     client disconnects first.  Requests with an unknown opcode reach no
 *     hook.
 *
 * Pre callbacks run in plugin load order (the order the @c [plugin:*]
 * sections first appear) and, within a plugin, in registration order; the
 * first rejection stops the chain.  Post callbacks run in the same order.
 *
 * PDI inspectors run after all pre callbacks approve a programming request,
 * before any shell switch or programming. They share one sealed RAM snapshot
 * and run in registration order, stopping at the first rejection. Copying
 * and inspection are synchronous and delay other clients on the event loop.
 *
 * ## Rules for callbacks
 *
 *   - Every callback runs on the daemon's event-loop thread, which serves all
 *     clients.  It must not block; hand slow work to a thread of your own.
 *   - A callback must not unload the plugin or call back into the host,
 *     except for @c log.
 *   - Pointers in @c struct @c vrtd_plugin_request and the response body are
 *     valid only for the duration of the call.
 *   - A plugin runs inside the daemon, with its privileges and its device
 *     access; a crash in a plugin takes the daemon down.
 *
 * ## Lifecycle and reload
 *
 * Hooks can be registered only during @c init.  On SIGHUP vrtd loads the new
 * configuration's plugins (calling their @c init) and, only once all of them
 * succeeded, calls @c fini on the previous set.  A plugin listed in both
 * configurations is therefore initialized again before its previous instance
 * is finalized, in the same process image: keep per-instance state in
 * @p plugin_data, not in global variables.  A deferred request that is in
 * flight across a reload reaches the post callbacks of the new set.
 *
 * @c fini is called for every instance whose @c init succeeded: on shutdown,
 * when a reload retires it, or when a later plugin of the same set fails to
 * load.  It is not called for an instance whose @c init failed, so @c init
 * cleans up after itself before returning -1.
 *
 * ## Compatibility
 *
 * vrtd loads only plugins built against its own VRTD_PLUGIN_API_VERSION.
 * The version changes whenever this interface or the wire structures in
 * <vrtd/wire.h> change incompatibly.
 */

#ifndef VRTD_PLUGIN_H
#define VRTD_PLUGIN_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include <vrtd/wire.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Version of this interface; a plugin must match the daemon's. */
#define VRTD_PLUGIN_API_VERSION 2u

/** @brief Name of the symbol a plugin exports. */
#define VRTD_PLUGIN_INFO_SYMBOL "vrtd_plugin_info"

/** @brief Opcode argument of @c register_hook that matches every opcode. */
#define VRTD_PLUGIN_ANY_OPCODE UINT32_MAX

/** @brief vrtd_plugin_request::dev_number of a request that names no device. */
#define VRTD_PLUGIN_NO_DEVICE UINT32_MAX

/**
 * @brief A client request, as presented to hooks.
 */
struct vrtd_plugin_request {
    /** @brief Wire opcode (VRTD_REQ_*). */
    uint16_t opcode;
    /** @brief Operation name, e.g. "get_bar_fd". */
    const char *name;

    /**
     * @brief Request body as received: a @c struct @c vrtd_req_\<name\>.
     *
     * Check @c body_size before reading it; a post callback also sees
     * requests that were rejected for being too short.
     */
    const void *body;
    /** @brief Size of @c body in bytes. */
    uint16_t body_size;

    /** @brief Identifier of the client connection, unique for the daemon's lifetime. */
    uint64_t conn_id;
    /** @brief Client UID, from SO_PEERCRED. */
    uid_t uid;
    /** @brief Client group IDs: primary and supplementary. */
    const gid_t *gids;
    /** @brief Number of entries in @c gids. */
    size_t num_gids;

    /**
     * @brief Target device number, for a request that names a device in its
     *        body and is long enough to hold it; else VRTD_PLUGIN_NO_DEVICE.
     */
    uint32_t dev_number;
    /**
     * @brief PCI address of the target device, or NULL if @c dev_number names
     *        no device (it is VRTD_PLUGIN_NO_DEVICE or does not exist).
     */
    const char *bdf;
};

/**
 * @brief Pre callback.
 * @param user  The pointer given to @c register_hook.
 * @return VRTD_RET_OK to let the request proceed, or another VRTD_RET_*
 *         status to reject it with.  A value that is not a wire status
 *         (VRTD_RET_BAD_LIB_CALL, VRTD_RET_BAD_CONN, out of range) is
 *         replaced by VRTD_RET_INTERNAL_ERROR.
 */
typedef uint16_t (*vrtd_plugin_pre_fn)(void *user, const struct vrtd_plugin_request *req);

/**
 * @brief Inspect the exact bytes that will be programmed. The read-only
 * mapping is valid only during the call. Return a status as for a pre hook.
 */
typedef uint16_t (*vrtd_plugin_pdi_fn)(void *user, const struct vrtd_plugin_request *req,
                                       const uint8_t *data, size_t size);

/**
 * @brief Post callback.
 * @param user       The pointer given to @c register_hook.
 * @param status     Final VRTD_RET_* status of the response.
 * @param resp       Response body (a @c struct @c vrtd_resp_\<name\>), or
 *                   NULL if @p resp_size is 0.
 * @param resp_size  Size of the response body; 0 unless @p status is VRTD_RET_OK.
 */
typedef void (*vrtd_plugin_post_fn)(void *user, const struct vrtd_plugin_request *req,
                                    uint16_t status, const void *resp, uint16_t resp_size);

/**
 * @brief The daemon's side of the interface, passed to the plugin's @c init.
 *
 * Valid until the plugin's @c fini returns.
 */
struct vrtd_plugin_host {
    /** @brief The daemon's VRTD_PLUGIN_API_VERSION. */
    uint32_t api_version;
    /** @brief The plugin's name: the \<name\> of its @c [plugin:\<name\>] section. */
    const char *name;

    /**
     * @brief Register a hook.  Only valid during @c init.
     *
     * @param opcode  A VRTD_REQ_* opcode vrtd implements, or VRTD_PLUGIN_ANY_OPCODE.
     * @param pre     Pre callback, or NULL.
     * @param post    Post callback, or NULL.
     * @param user    Passed to both callbacks.
     * @return 0 on success; -1 with errno EINVAL (unknown opcode, or both
     *         callbacks NULL), EBUSY (called outside @c init) or ENOMEM.
     */
    int (*register_hook)(struct vrtd_plugin_host *host, uint32_t opcode,
                         vrtd_plugin_pre_fn pre, vrtd_plugin_post_fn post, void *user);

    /**
     * @brief Look up a plugin option: a key of the plugin's config section
     *        other than @c path.
     * @return The value (of the last occurrence of @p key), or NULL if the
     *         section does not set it.  Valid until @c fini returns.
     */
    const char *(*get_option)(const struct vrtd_plugin_host *host, const char *key);

    /**
     * @brief Write to the daemon's log, prefixed with the plugin's name.
     * @param priority  A syslog priority (LOG_ERR, LOG_INFO, ...).
     */
    void (*log)(const struct vrtd_plugin_host *host, int priority, const char *fmt, ...)
        __attribute__((format(printf, 3, 4)));

    /**
     * @brief During init, opt into inspection for one of VRTD_REQ_DESIGN_WRITE,
     * VRTD_REQ_CFGMEM_PROGRAM or VRTD_REQ_CFGMEM_PROGRAM_START.
     * The smallest registered max_bytes applies before copying. Inspected
     * inputs must be nonempty regular files (including memfds). Design writes
     * start at the current offset, flash programming at the start of the file.
     * @return 0 on success, -1 for an invalid opcode, zero limit or NULL
     * callback (EINVAL), outside init (EBUSY), or allocation failure (ENOMEM).
     */
    int (*register_pdi_inspector)(struct vrtd_plugin_host *host, uint32_t opcode,
                                  size_t max_bytes, vrtd_plugin_pdi_fn inspect, void *user);
};

/**
 * @brief What a plugin exports as @c vrtd_plugin_info.
 */
struct vrtd_plugin_info {
    /** @brief VRTD_PLUGIN_API_VERSION the plugin was built against. */
    uint32_t api_version;
    /** @brief Informational name of the plugin implementation. */
    const char *name;

    /**
     * @brief Initialize an instance of the plugin.
     *
     * @param host              The host handle; keep it to log later.
     * @param[out] plugin_data  Per-instance state, passed to @c fini.
     * @return 0 on success, -1 on failure (vrtd then does not start, or
     *         rejects the reload).
     */
    int (*init)(struct vrtd_plugin_host *host, void **plugin_data);

    /**
     * @brief Finalize an instance; may be NULL.  No callback of the instance
     *        runs after it returns.
     */
    void (*fini)(void *plugin_data);
};

#ifdef __cplusplus
#define VRTD_PLUGIN_EXTERN_ extern "C"
#else
#define VRTD_PLUGIN_EXTERN_
#endif

/**
 * @brief Define the @c vrtd_plugin_info symbol of a plugin.
 * @param NAME  Informational name (a string).
 * @param INIT  The @c init function.
 * @param FINI  The @c fini function, or NULL.
 */
#define VRTD_PLUGIN_DEFINE(NAME, INIT, FINI)                                   \
    VRTD_PLUGIN_EXTERN_ __attribute__((visibility("default")))                 \
    const struct vrtd_plugin_info vrtd_plugin_info = {                         \
        VRTD_PLUGIN_API_VERSION, (NAME), (INIT), (FINI)                        \
    }

#ifdef __cplusplus
}
#endif

#endif // VRTD_PLUGIN_H
