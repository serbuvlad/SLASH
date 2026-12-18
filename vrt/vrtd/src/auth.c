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
 * @file auth.c
 * @brief Authorization checks for vrtd client requests.
 *
 * Permission model:
 *   - A connected client carries a UID and a set of GIDs (obtained from the
 *     Unix domain socket credentials at connection time).
 *   - On the first authorization check, auth_ensure_role() lazily constructs
 *     the client's effective (merged) role by combining:
 *       1. The **default user** roles (applied to every client).
 *       2. Any **user-specific** roles whose UID matches the client's UID.
 *       3. Any **group-specific** roles whose GID matches one of the client's
 *          supplementary GIDs.
 *     Merging uses logical OR for each permission, so the client receives
 *     the union (most permissive) of all applicable roles.
 *   - The merged role is cached on the client struct until the client
 *     disconnects or the configuration is reloaded.
 *
 * The request table (request.c) decides which check a request needs:
 *   - query-only requests call auth_allows_query();
 *   - device-access requests call auth_allows_device() with the permission
 *     of their subsystem (bar-access, qdma, buffer, ...).
 */

#define _GNU_SOURCE

#include "auth.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/syslog.h>

#include "config.h"
#include "device.h"
#include "serve.h"
#include "state.h"
#include "utils.h"

/* ========================================================================
 * Roles matching a client
 * ======================================================================== */

typedef int (*role_array_visitor)(const struct role_ref_array *roles, void *ctx);

/**
 * @brief Call @p visit for every role array of the configuration that applies
 *        to @p client: the default user's, then those of user entries matching
 *        its UID, then those of group entries matching any of its GIDs.
 *
 * @return 0 on success, or -1 as soon as @p visit returns -1.
 */
static int auth_visit_client_roles(const struct client *client, role_array_visitor visit, void *ctx)
{
    assert(client->state != NULL);
    assert(client->state->config != NULL);

    const struct config *config = client->state->config;

    assert(config->default_user != NULL);
    int ret = visit(&config->default_user->roles, ctx);
    PROPAGATE_ERROR(ret);

    for (size_t i = 0; i < config->users.len; i++) {
        const struct user_config *user = config->users.d[i];
        assert(user != NULL);

        if (user->uid == client->uid) {
            ret = visit(&user->roles, ctx);
            PROPAGATE_ERROR(ret);
        }
    }

    for (size_t i = 0; i < config->groups.len; i++) {
        const struct group_config *group = config->groups.d[i];
        assert(group != NULL);

        for (size_t j = 0; j < client->gids.len; j++) {
            if (group->gid == client->gids.d[j]) {
                ret = visit(&group->roles, ctx);
                PROPAGATE_ERROR(ret);
                break;
            }
        }
    }

    return 0;
}

static int merge_role_array(const struct role_ref_array *roles, void *ctx)
{
    return role_merge_add_array(ctx, roles);
}

int auth_ensure_role(struct client *client)
{
    assert(client != NULL);

    /* If a role has already been computed for this client, use the cached one. */
    if (client->role != NULL) {
        return 0;
    }

    _cleanup_(cleanup_free)
    char *role_name = NULL;
    int ret = asprintf(&role_name, "Internal role for user: %u", (unsigned int) client->uid);
    PROPAGATE_ERROR_STDC_LOG(ret, LOG_ERR, "Allocation error when creating internal role for user");

    _cleanup_(cleanup_rolep)
    struct role *role = NULL;
    ret = role_merge_new(&role, role_name);
    PROPAGATE_ERROR(ret);

    ret = auth_visit_client_roles(client, merge_role_array, role);
    PROPAGATE_ERROR(ret);

    /* Transfer ownership of the merged role to the client. */
    client->role = role;
    role = NULL;

    return 0;
}

/* ========================================================================
 * Denial logging
 * ======================================================================== */

struct role_name_list {
    FILE *stream;
    const char *separator;
};

static int append_role_names(const struct role_ref_array *roles, void *ctx)
{
    struct role_name_list *list = ctx;

    for (size_t i = 0; i < roles->len; i++) {
        if (roles->d[i]->name != NULL) {
            (void) fprintf(list->stream, "%s%s", list->separator, roles->d[i]->name);
            list->separator = ", ";
        }
    }

    return 0;
}

/**
 * @brief Build a comma-separated list of the names of all roles applying to
 *        @p client, for denial log messages.
 *
 * @return Heap-allocated string the caller must free(), or NULL if the client
 *         has no roles or on allocation failure.
 */
static char *auth_collect_role_names(const struct client *client)
{
    char *names = NULL;
    size_t len = 0;

    struct role_name_list list = {
        .stream = open_memstream(&names, &len),
        .separator = "",
    };
    if (list.stream == NULL) {
        return NULL;
    }

    (void) auth_visit_client_roles(client, append_role_names, &list);

    if (fclose(list.stream) != 0 || len == 0) {
        free(names);
        return NULL;
    }

    return names;
}

/**
 * @brief Log a permission-denied message with the client's identity and roles.
 *
 * Emits a LOG_WARNING with the denied operation and the specific permission
 * that was missing, then a LOG_INFO listing all roles the client holds (to
 * aid debugging and auditing).
 */
static void auth_log_denied(
    const struct client *client,
    const char *operation,
    const char *missing_permission
)
{
    char pwbuf[1024];
    const char *username = uid_to_username(client->uid, pwbuf, sizeof(pwbuf));

    LOG(LOG_WARNING, "Permission denied for uid %u(%s): '%s' requires '%s'",
        (unsigned int) client->uid, username, operation, missing_permission);

    _cleanup_(cleanup_free)
    char *roles = auth_collect_role_names(client);
    if (roles != NULL) {
        LOG(LOG_INFO, "User uid %u(%s) has roles: %s",
            (unsigned int) client->uid, username, roles);
    } else {
        LOG(LOG_INFO, "User uid %u(%s) has no roles",
            (unsigned int) client->uid, username);
    }
}

/* ========================================================================
 * Checks
 * ======================================================================== */

bool auth_allows_query(struct client *client, const char *operation)
{
    assert(client != NULL);
    assert(client->role != NULL);

    if (!client->role->query) {
        auth_log_denied(client, operation, "query");
        return false;
    }

    return true;
}

/**
 * @brief Find the device policy of @p role for @p bdf: the exact match if
 *        there is one, otherwise the "any" wildcard, otherwise NULL.
 */
static const struct device_policy *role_find_device_policy(const struct role *role, const char *bdf)
{
    const struct device_policy *any = NULL;

    for (size_t i = 0; i < role->device_policies.len; i++) {
        const struct device_policy *dp = role->device_policies.d[i];
        if (strcmp(dp->bdf, bdf) == 0) {
            return dp;
        }
        if (strcmp(dp->bdf, "any") == 0) {
            any = dp;
        }
    }

    return any;
}

bool auth_allows_device(
    struct client *client,
    const struct device *device,
    enum permission permission,
    const char *operation
)
{
    assert(client != NULL);
    assert(client->role != NULL);
    assert(device != NULL);

    /* All device-access operations require the query permission. */
    if (!auth_allows_query(client, operation)) {
        return false;
    }

    const char *bdf = device->pci_info.bdf;
    const struct device_policy *dp = role_find_device_policy(client->role, bdf);
    if (dp == NULL || !device_policy_grants(dp, permission)) {
        char missing[128];
        snprintf(missing, sizeof(missing), "%s (device %s)", permission_name(permission), bdf);
        auth_log_denied(client, operation, missing);
        return false;
    }

    return true;
}
