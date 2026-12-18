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
 * @file auth.h
 * @brief Role-based authorization checks for vrtd client requests.
 *
 * The permission model works as follows:
 *   - Each client is assigned a merged role on its first authorized request
 *     (based on UID/GID lookups against the daemon configuration) and keeps
 *     it until it disconnects or the configuration is reloaded.
 *   - The role grants:
 *       - @c query (query-devices): enumerate and inspect devices.  Every
 *         authorized request requires it.
 *       - Per-device permissions (@c enum @c permission), looked up by the
 *         device's board-level BDF with an "any" wildcard fallback.
 *
 * Which check each request needs is stated in the request table (request.c);
 * these functions only answer the question and log denials.
 */

#ifndef VRTD_AUTH_H
#define VRTD_AUTH_H

#include <stdbool.h>

#include "config.h"

struct client;
struct device;

/**
 * @brief Build and cache @p client's merged role if it has none yet.
 *
 * The role is the union of the default user's roles, the roles of user
 * entries matching the client's UID, and the roles of group entries matching
 * any of its GIDs.  It is owned by the client.
 *
 * @return 0 on success, -1 on allocation failure.
 */
int auth_ensure_role(struct client *client);

/**
 * @brief Check that @p client's role grants query-devices.
 *
 * @pre auth_ensure_role() succeeded for @p client.
 * @param operation  Operation name for the denial log message.
 * @return true if permitted; false (after logging the denial) otherwise.
 */
bool auth_allows_query(struct client *client, const char *operation);

/**
 * @brief Check that @p client's role grants query-devices and @p permission
 *        on @p device.
 *
 * The device policy is the one whose BDF matches the device's, falling back
 * to the "any" policy.
 *
 * @pre auth_ensure_role() succeeded for @p client.
 * @param operation  Operation name for the denial log message.
 * @return true if permitted; false (after logging the denial) otherwise.
 */
bool auth_allows_device(
    struct client *client,
    const struct device *device,
    enum permission permission,
    const char *operation
);

#endif // VRTD_AUTH_H
