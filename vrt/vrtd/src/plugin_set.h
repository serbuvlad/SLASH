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
 * @file plugin_set.h
 * @brief Loading plugins and running their request hooks.
 *
 * A plugin set holds the plugins of one configuration, loaded and
 * initialized, and the hooks they registered.  The daemon keeps the set of
 * its current configuration in @c vrtd::plugins; request.c runs its hooks.
 * The plugin interface itself is <vrtd/plugin.h>.
 *
 * Every function here runs on the event-loop thread.
 */

#ifndef VRTD_PLUGIN_SET_H
#define VRTD_PLUGIN_SET_H

#include <stdint.h>

#include <vrtd/plugin.h>

#include "config.h"

struct plugin_set;

/**
 * @brief Load and initialize the plugins of @p config.
 *
 * Each plugin's shared object is checked (see plugin_path_is_trusted()),
 * loaded, and initialized in configuration order.  If any step fails for any
 * plugin, the plugins initialized so far are finalized and unloaded again.
 *
 * @param      config  Configuration whose @c plugins to load.
 * @param[out] out     Receives the set, or NULL if @p config names no plugin.
 * @return 0 on success, -1 on failure (logged).
 */
int plugin_set_load(const struct config *config, struct plugin_set **out);

/**
 * @brief Finalize and unload every plugin of @p set, in reverse load order,
 *        and free the set.  NULL is a no-op.
 */
void cleanup_plugin_set(struct plugin_set *set);

/** @brief Cleanup helper for use with __attribute__((cleanup)). */
static inline
void cleanup_plugin_setp(struct plugin_set **setp)
{
    if (setp == NULL) {
        return;
    }

    cleanup_plugin_set(*setp);

    *setp = NULL;
}

/** @brief Number of plugins in @p set (0 for NULL). */
size_t plugin_set_count(const struct plugin_set *set);

/**
 * @brief Run the pre callbacks registered for @p req's opcode.
 *
 * @param set  The plugin set, or NULL.
 * @return VRTD_RET_OK if every pre callback let the request proceed, else
 *         the status the first rejecting callback returned (invalid ones
 *         replaced by VRTD_RET_INTERNAL_ERROR).
 */
uint16_t plugin_set_pre_request(const struct plugin_set *set, const struct vrtd_plugin_request *req);

/** Run matching inspectors and replace *fd with the approved sealed copy.
 * Without inspectors or on failure, leave *fd untouched. */
uint16_t plugin_set_inspect_pdi(const struct plugin_set *set, const struct vrtd_plugin_request *req,
                                int *fd);

/**
 * @brief Run the post callbacks registered for @p req's opcode.
 *
 * @param set        The plugin set, or NULL.
 * @param status     Final status of the response.
 * @param resp       Response body.
 * @param resp_size  Size of the response body.
 */
void plugin_set_post_request(const struct plugin_set *set, const struct vrtd_plugin_request *req,
                             uint16_t status, const void *resp, uint16_t resp_size);

/**
 * @brief Check that the shared object at @p path is safe to load.
 *
 * @p path must already be canonical (realpath()).  The file must be a
 * regular file; it and every directory above it must be owned by root or by
 * the daemon's effective UID, and must not be writable by group or others.
 * A group- or world-writable directory is accepted only if it is sticky
 * (like /tmp), where nobody else can replace an entry they do not own.
 *
 * Exposed for the unit tests.
 *
 * @return 0 if trusted; -1 (logged, errno EPERM, ENOTDIR or from stat())
 *         otherwise.
 */
int plugin_path_is_trusted(const char *plugin_name, const char *path);

#endif // VRTD_PLUGIN_SET_H
