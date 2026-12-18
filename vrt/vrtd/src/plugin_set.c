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
 * @file plugin_set.c
 * @brief Plugin loading, the host side of <vrtd/plugin.h>, and hook dispatch.
 */

#define _GNU_SOURCE

#include "plugin_set.h"

#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syslog.h>
#include <unistd.h>

#include "array.h"
#include "request.h"
#include "utils.h"

/*
 * The highest status a daemon puts on the wire.  Keep in step with
 * enum vrtd_ret in <vrtd/wire.h>.
 */
#define PLUGIN_LAST_WIRE_STATUS VRTD_RET_SHELL_LOCKED

/** @brief One loaded plugin instance. */
struct plugin {
    /** @brief Handle given to the plugin; plugin_from_host() maps it back. */
    struct vrtd_plugin_host host;

    /** @brief Name from the config section (owning). */
    char *name;
    /** @brief Canonical path of the shared object (owning). */
    char *path;
    /** @brief Option keys and values, copied from the config (owning). */
    struct str_array option_keys;
    struct str_array option_values;

    /** @brief dlopen() handle, or NULL. */
    void *handle;
    /** @brief The plugin's exported vrtd_plugin_info (inside @c handle). */
    const struct vrtd_plugin_info *info;
    /** @brief The plugin's per-instance state from init. */
    void *data;
    /** @brief init succeeded, so fini is due. */
    bool initialized;
    /** @brief init is running, so register_hook is allowed. */
    bool registering;

    /** @brief The set the plugin's hooks go into (non-owning). */
    struct plugin_set *set;
};

/** @brief One registered hook. */
struct plugin_hook {
    /** @brief The plugin that registered it (non-owning). */
    const struct plugin *plugin;
    /** @brief Opcode, or VRTD_PLUGIN_ANY_OPCODE. */
    uint32_t opcode;
    vrtd_plugin_pre_fn pre;
    vrtd_plugin_post_fn post;
    vrtd_plugin_pdi_fn inspect;
    size_t max_bytes;
    void *user;
};

static void cleanup_plugin(struct plugin *plugin);

DECLARE_OWNING_PTR_ARRAY(plugin_hook_ptr_array, struct plugin_hook *, free)
DECLARE_OWNING_PTR_ARRAY(plugin_ptr_array, struct plugin *, cleanup_plugin)

struct plugin_set {
    /** @brief Plugins in load order (owning). */
    struct plugin_ptr_array plugins;
    /** @brief Hooks in registration order, which follows load order (owning). */
    struct plugin_hook_ptr_array hooks;
};

/* ---- The host interface -------------------------------------------------- */

static struct plugin *plugin_from_host(const struct vrtd_plugin_host *host)
{
    return (struct plugin *) ((uintptr_t) host - offsetof(struct plugin, host));
}

static int plugin_add_hook(struct plugin *plugin, struct plugin_hook entry)
{
    _cleanup_(cleanup_free)
    struct plugin_hook *hook = malloc(sizeof(*hook));
    FAIL_ERRNO_IF_LOG(hook == NULL, ENOMEM, LOG_ERR, "Plugin %s: could not store hook", plugin->name);

    *hook = entry;
    hook->plugin = plugin;

    int ret = plugin_hook_ptr_array_push_move(&plugin->set->hooks, &hook);
    FAIL_ERRNO_IF_LOG(ret == -1, ENOMEM, LOG_ERR, "Plugin %s: could not store hook", plugin->name);

    return 0;
}

static int host_register_hook(struct vrtd_plugin_host *host, uint32_t opcode,
                              vrtd_plugin_pre_fn pre, vrtd_plugin_post_fn post, void *user)
{
    struct plugin *plugin = plugin_from_host(host);

    FAIL_ERRNO_IF_LOG(!plugin->registering, EBUSY, LOG_ERR,
                      "Plugin %s: hooks can only be registered during init", plugin->name);
    FAIL_ERRNO_IF_LOG(pre == NULL && post == NULL, EINVAL, LOG_ERR,
                      "Plugin %s: a hook needs a pre or a post callback", plugin->name);
    FAIL_ERRNO_IF_LOG(opcode != VRTD_PLUGIN_ANY_OPCODE &&
                      (opcode > UINT16_MAX || request_handler_find((uint16_t) opcode) == NULL),
                      EINVAL, LOG_ERR, "Plugin %s: cannot hook unknown opcode %u",
                      plugin->name, (unsigned int) opcode);

    return plugin_add_hook(plugin, (struct plugin_hook) {
        .opcode = opcode, .pre = pre, .post = post, .user = user,
    });
}

static bool is_pdi_opcode(uint32_t opcode)
{
    return opcode == VRTD_REQ_DESIGN_WRITE || opcode == VRTD_REQ_CFGMEM_PROGRAM ||
           opcode == VRTD_REQ_CFGMEM_PROGRAM_START;
}

static int host_register_pdi_inspector(struct vrtd_plugin_host *host, uint32_t opcode,
                                       size_t max_bytes, vrtd_plugin_pdi_fn inspect, void *user)
{
    struct plugin *plugin = plugin_from_host(host);
    FAIL_ERRNO_IF_LOG(!plugin->registering, EBUSY, LOG_ERR,
                      "Plugin %s: inspectors can only be registered during init", plugin->name);
    FAIL_ERRNO_IF_LOG(inspect == NULL || max_bytes == 0 || !is_pdi_opcode(opcode),
                      EINVAL, LOG_ERR,
                      "Plugin %s: invalid PDI inspector registration", plugin->name);

    return plugin_add_hook(plugin, (struct plugin_hook) {
        .opcode = opcode, .inspect = inspect, .max_bytes = max_bytes, .user = user,
    });
}

static const char *host_get_option(const struct vrtd_plugin_host *host, const char *key)
{
    const struct plugin *plugin = plugin_from_host(host);

    if (key == NULL) {
        return NULL;
    }

    /* The last occurrence wins, as for every other config key. */
    for (size_t i = plugin->option_keys.len; i > 0; i--) {
        if (strcmp(plugin->option_keys.d[i - 1], key) == 0) {
            return plugin->option_values.d[i - 1];
        }
    }

    return NULL;
}

__attribute__((format(printf, 3, 4)))
static void host_log(const struct vrtd_plugin_host *host, int priority, const char *fmt, ...)
{
    const struct plugin *plugin = plugin_from_host(host);
    char message[1024];

    va_list args;
    va_start(args, fmt);
    (void) vsnprintf(message, sizeof(message), fmt, args);
    va_end(args);

    LOG(LOG_PRI(priority), "Plugin %s: %s", plugin->name, message);
}

/* ---- Loading ------------------------------------------------------------- */

/* Owned by root or by us, so nobody else can change what it holds. */
static bool owner_is_trusted(const struct stat *st)
{
    return st->st_uid == 0 || st->st_uid == geteuid();
}

static int check_trusted(const char *plugin_name, const char *path, bool is_dir)
{
    struct stat st;
    int ret = stat(path, &st);
    PROPAGATE_ERROR_STDC_LOG(ret, LOG_ERR, "Plugin %s: cannot stat %s", plugin_name, path);

    if (is_dir) {
        FAIL_ERRNO_IF_LOG(!S_ISDIR(st.st_mode), ENOTDIR, LOG_ERR,
                          "Plugin %s: %s is not a directory", plugin_name, path);
    } else {
        FAIL_ERRNO_IF_LOG(!S_ISREG(st.st_mode), EPERM, LOG_ERR,
                          "Plugin %s: %s is not a regular file", plugin_name, path);
    }

    FAIL_ERRNO_IF_LOG(!owner_is_trusted(&st), EPERM, LOG_ERR,
                      "Plugin %s: %s is owned by uid %u, not by root or uid %u",
                      plugin_name, path, (unsigned int) st.st_uid, (unsigned int) geteuid());

    bool sticky_dir = is_dir && (st.st_mode & S_ISVTX);
    FAIL_ERRNO_IF_LOG((st.st_mode & (S_IWGRP | S_IWOTH)) && !sticky_dir, EPERM, LOG_ERR,
                      "Plugin %s: %s is writable by group or others", plugin_name, path);

    return 0;
}

int plugin_path_is_trusted(const char *plugin_name, const char *path)
{
    FAIL_ERRNO_IF(path == NULL || path[0] != '/', EINVAL);

    int ret = check_trusted(plugin_name, path, false);
    PROPAGATE_ERROR(ret);

    _cleanup_(cleanup_free)
    char *dir = strdup(path);
    PROPAGATE_ERROR_NULL_STDC_LOG(dir, LOG_ERR, "Plugin %s: out of memory", plugin_name);

    /* Walk up: /a/b/c.so -> /a/b -> /a -> / */
    for (;;) {
        char *slash = strrchr(dir, '/');
        assert(slash != NULL);

        if (slash == dir) {
            ret = check_trusted(plugin_name, "/", true);
            PROPAGATE_ERROR(ret);
            return 0;
        }

        *slash = '\0';

        ret = check_trusted(plugin_name, dir, true);
        PROPAGATE_ERROR(ret);
    }
}

/* Load the shared object and find its vrtd_plugin_info. */
static int plugin_open(struct plugin *plugin)
{
    int ret = plugin_path_is_trusted(plugin->name, plugin->path);
    PROPAGATE_ERROR(ret);

    (void) dlerror();
    plugin->handle = dlopen(plugin->path, RTLD_NOW | RTLD_LOCAL);
    if (plugin->handle == NULL) {
        const char *err = dlerror();
        LOG(LOG_ERR, "Plugin %s: cannot load %s: %s", plugin->name, plugin->path,
            err != NULL ? err : "unknown error");
        return -1;
    }

    (void) dlerror();
    const struct vrtd_plugin_info *info = dlsym(plugin->handle, VRTD_PLUGIN_INFO_SYMBOL);
    FAIL_IF_LOG(info == NULL, LOG_ERR, "Plugin %s: %s does not export %s",
                plugin->name, plugin->path, VRTD_PLUGIN_INFO_SYMBOL);

    FAIL_IF_LOG(info->api_version != VRTD_PLUGIN_API_VERSION, LOG_ERR,
                "Plugin %s: %s is built for plugin API version %u, but vrtd implements version %u",
                plugin->name, plugin->path, (unsigned int) info->api_version,
                (unsigned int) VRTD_PLUGIN_API_VERSION);

    FAIL_IF_LOG(info->init == NULL, LOG_ERR, "Plugin %s: %s has no init function",
                plugin->name, plugin->path);

    plugin->info = info;

    return 0;
}

static int plugin_init(struct plugin *plugin)
{
    plugin->host = (struct vrtd_plugin_host) {
        .api_version = VRTD_PLUGIN_API_VERSION,
        .name = plugin->name,
        .register_hook = host_register_hook,
        .register_pdi_inspector = host_register_pdi_inspector,
        .get_option = host_get_option,
        .log = host_log,
    };

    plugin->registering = true;
    int ret = plugin->info->init(&plugin->host, &plugin->data);
    plugin->registering = false;

    FAIL_IF_LOG(ret != 0, LOG_ERR, "Plugin %s: initialization failed", plugin->name);

    plugin->initialized = true;

    LOG(LOG_INFO, "Plugin %s: loaded %s (%s)", plugin->name, plugin->path,
        plugin->info->name != NULL ? plugin->info->name : "unnamed");

    return 0;
}

static int copy_str_array(struct str_array *dst, const struct str_array *src)
{
    for (size_t i = 0; i < src->len; i++) {
        _cleanup_(cleanup_free)
        char *s = strdup(src->d[i]);
        PROPAGATE_ERROR_NULL(s);

        int ret = str_array_push_move(dst, &s);
        PROPAGATE_ERROR(ret);
    }

    return 0;
}

/* Create the plugin of @p pc, append it to @p set, then load and initialize it. */
static int plugin_set_add(struct plugin_set *set, const struct plugin_config *pc)
{
    struct plugin *plugin = calloc(1, sizeof(*plugin));
    PROPAGATE_ERROR_NULL_STDC_LOG(plugin, LOG_ERR, "Plugin %s: out of memory", pc->name);

    /* From here on the set owns the plugin, so every error path below
     * leaves its cleanup to cleanup_plugin_set(). */
    struct plugin *plugin_ref = plugin;
    int ret = plugin_ptr_array_push_move(&set->plugins, &plugin_ref);
    if (ret == -1) {
        cleanup_plugin(plugin);
        LOG(LOG_ERR, "Plugin %s: out of memory", pc->name);
        return -1;
    }

    plugin->set = set;

    plugin->name = strdup(pc->name);
    PROPAGATE_ERROR_NULL_STDC_LOG(plugin->name, LOG_ERR, "Plugin %s: out of memory", pc->name);

    plugin->path = realpath(pc->path, NULL);
    PROPAGATE_ERROR_NULL_STDC_LOG(plugin->path, LOG_ERR, "Plugin %s: cannot resolve %s", pc->name, pc->path);

    ret = copy_str_array(&plugin->option_keys, &pc->option_keys);
    PROPAGATE_ERROR_STDC_LOG(ret, LOG_ERR, "Plugin %s: out of memory", pc->name);
    ret = copy_str_array(&plugin->option_values, &pc->option_values);
    PROPAGATE_ERROR_STDC_LOG(ret, LOG_ERR, "Plugin %s: out of memory", pc->name);

    ret = plugin_open(plugin);
    PROPAGATE_ERROR(ret);

    return plugin_init(plugin);
}

int plugin_set_load(const struct config *config, struct plugin_set **out)
{
    *out = NULL;

    if (config->plugins.len == 0) {
        return 0;
    }

    _cleanup_(cleanup_plugin_setp)
    struct plugin_set *set = calloc(1, sizeof(*set));
    PROPAGATE_ERROR_NULL_STDC_LOG(set, LOG_ERR, "Could not allocate plugin set");

    for (size_t i = 0; i < config->plugins.len; i++) {
        int ret = plugin_set_add(set, config->plugins.d[i]);
        PROPAGATE_ERROR_LOG(ret, LOG_ERR, "Failed to load plugin %s", config->plugins.d[i]->name);
    }

    LOG(LOG_INFO, "Loaded %zu plugin(s) with %zu hook(s)", set->plugins.len, set->hooks.len);

    *out = set;
    set = NULL;

    return 0;
}

/* ---- Unloading ----------------------------------------------------------- */

static void cleanup_plugin(struct plugin *plugin)
{
    if (plugin == NULL) {
        return;
    }

    if (plugin->initialized && plugin->info->fini != NULL) {
        plugin->info->fini(plugin->data);
    }

    if (plugin->handle != NULL && dlclose(plugin->handle) != 0) {
        const char *err = dlerror();
        LOG(LOG_WARNING, "Plugin %s: dlclose failed: %s", plugin->name,
            err != NULL ? err : "unknown error");
    }

    free(plugin->name);
    free(plugin->path);
    str_array_free(&plugin->option_keys);
    str_array_free(&plugin->option_values);

    free(plugin);
}

void cleanup_plugin_set(struct plugin_set *set)
{
    if (set == NULL) {
        return;
    }

    /* No hook runs once its plugin starts finalizing. */
    plugin_hook_ptr_array_free(&set->hooks);

    /* Finalize in reverse load order, so a plugin outlives the ones loaded after it. */
    while (set->plugins.len > 0) {
        struct plugin *plugin = NULL;
        plugin_ptr_array_pop_safe(&set->plugins, &plugin);
        cleanup_plugin(plugin);
    }

    plugin_ptr_array_free(&set->plugins);

    free(set);
}

size_t plugin_set_count(const struct plugin_set *set)
{
    return set != NULL ? set->plugins.len : 0;
}

/* ---- Hook dispatch ------------------------------------------------------- */

static bool hook_matches(const struct plugin_hook *hook, uint16_t opcode)
{
    return hook->opcode == VRTD_PLUGIN_ANY_OPCODE || hook->opcode == opcode;
}

static bool is_wire_status(uint16_t status)
{
    return status == VRTD_RET_OK ||
           (status >= VRTD_RET_BAD_REQUEST && status <= PLUGIN_LAST_WIRE_STATUS);
}

static uint16_t plugin_rejection(const struct plugin_hook *hook,
                                 const struct vrtd_plugin_request *req, uint16_t status)
{
    if (!is_wire_status(status)) {
        LOG(LOG_ERR, "Plugin %s: hook of %s returned invalid status %u",
            hook->plugin->name, req->name, (unsigned int) status);
        status = VRTD_RET_INTERNAL_ERROR;
    }

    LOG(LOG_NOTICE, "Plugin %s rejected %s from uid=%u conn_id=%llu with status %u",
        hook->plugin->name, req->name, (unsigned int) req->uid,
        (unsigned long long) req->conn_id, (unsigned int) status);

    return status;
}

uint16_t plugin_set_pre_request(const struct plugin_set *set, const struct vrtd_plugin_request *req)
{
    if (set == NULL) {
        return VRTD_RET_OK;
    }

    for (size_t i = 0; i < set->hooks.len; i++) {
        const struct plugin_hook *hook = set->hooks.d[i];
        if (hook->pre == NULL || !hook_matches(hook, req->opcode)) {
            continue;
        }

        uint16_t status = hook->pre(hook->user, req);
        if (status == VRTD_RET_OK) {
            continue;
        }

        return plugin_rejection(hook, req, status);
    }

    return VRTD_RET_OK;
}

/* The design writer reads from the supplied offset. AMI reopens the fd
 * through /proc/self/fd and reads the whole file into a uint32_t length.
 * Freeze the range before copying and never chase a growing source. */
static uint16_t pdi_snapshot(int source, bool design, size_t limit, int *out, size_t *size)
{
    struct stat st;
    FAIL_REQUEST_IF(source < 0 || fstat(source, &st) < 0 || !S_ISREG(st.st_mode),
                    VRTD_RET_BAD_REQUEST, LOG_WARNING, "PDI inspection requires a regular file");

    off_t offset = design ? lseek(source, 0, SEEK_CUR) : 0;
    FAIL_REQUEST_IF(offset < 0 || offset >= st.st_size, VRTD_RET_BAD_REQUEST, LOG_WARNING,
                    "PDI inspection requires a nonempty input");
    uintmax_t length = st.st_size - offset;
    FAIL_REQUEST_IF(length > limit || (!design && length > UINT32_MAX),
                    VRTD_RET_INVALID_ARGUMENT, LOG_WARNING, "PDI exceeds inspection or flash size limit");

    _cleanup_(cleanup_fd)
    int copy = memfd_create("vrtd-pdi", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    FAIL_REQUEST_IF(copy < 0, VRTD_RET_INTERNAL_ERROR, LOG_ERR, "PDI memfd_create: %m");

    while (offset < st.st_size) {
        ssize_t n = sendfile(copy, source, &offset, st.st_size - offset);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        FAIL_REQUEST_IF(n < 0, VRTD_RET_INTERNAL_ERROR, LOG_ERR, "PDI copy: %m");
        FAIL_REQUEST_IF(n == 0, VRTD_RET_BAD_REQUEST, LOG_WARNING, "PDI truncated during copy");
    }

    int seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    FAIL_REQUEST_IF(fcntl(copy, F_ADD_SEALS, seals) < 0 || lseek(copy, 0, SEEK_SET) < 0,
                    VRTD_RET_INTERNAL_ERROR, LOG_ERR, "Cannot seal or rewind PDI: %m");

    *size = (size_t) length;
    *out = copy;
    copy = -1;
    return VRTD_RET_OK;
}

uint16_t plugin_set_inspect_pdi(const struct plugin_set *set, const struct vrtd_plugin_request *req,
                                int *fd)
{
    if (set == NULL || !is_pdi_opcode(req->opcode)) {
        return VRTD_RET_OK;
    }

    size_t limit = 0;
    for (size_t i = 0; i < set->hooks.len; i++) {
        const struct plugin_hook *hook = set->hooks.d[i];
        if (hook->inspect != NULL && hook->opcode == req->opcode &&
            (limit == 0 || hook->max_bytes < limit)) {
            limit = hook->max_bytes;
        }
    }
    if (limit == 0) {
        return VRTD_RET_OK;
    }

    _cleanup_(cleanup_fd)
    int copy = -1;
    size_t size = 0;
    PROPAGATE_STATUS(pdi_snapshot(*fd, req->opcode == VRTD_REQ_DESIGN_WRITE, limit, &copy, &size));

    void *data = mmap(NULL, size, PROT_READ, MAP_SHARED, copy, 0);
    FAIL_REQUEST_IF(data == MAP_FAILED, VRTD_RET_INTERNAL_ERROR, LOG_ERR, "PDI mmap: %m");

    uint16_t status = VRTD_RET_OK;
    for (size_t i = 0; i < set->hooks.len; i++) {
        const struct plugin_hook *hook = set->hooks.d[i];
        if (hook->inspect == NULL || hook->opcode != req->opcode) {
            continue;
        }
        status = hook->inspect(hook->user, req, data, size);
        if (status != VRTD_RET_OK) {
            status = plugin_rejection(hook, req, status);
            break;
        }
    }
    (void) munmap(data, size);

    if (status == VRTD_RET_OK) {
        cleanup_fd(fd);
        *fd = copy;
        copy = -1;
    }
    return status;
}

void plugin_set_post_request(const struct plugin_set *set, const struct vrtd_plugin_request *req,
                             uint16_t status, const void *resp, uint16_t resp_size)
{
    if (set == NULL) {
        return;
    }

    if (resp_size == 0) {
        resp = NULL;
    }

    for (size_t i = 0; i < set->hooks.len; i++) {
        const struct plugin_hook *hook = set->hooks.d[i];
        if (hook->post != NULL && hook_matches(hook, req->opcode)) {
            hook->post(hook->user, req, status, resp, resp_size);
        }
    }
}
