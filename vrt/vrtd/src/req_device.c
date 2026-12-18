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
 * @file req_device.c
 * @brief Device enumeration, BAR, sensor and shell-state request handlers.
 *
 * The request table (request.c) states each request's authorization; for
 * device requests the target device is resolved before the handler runs.
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <string.h>
#include <sys/syslog.h>

#include <slash/ctldev.h>

#include <ami.h>
#include <ami_device.h>
#include <ami_sensor.h>

#include "config.h"
#include "device.h"
#include "hotplug.h"
#include "request.h"
#include "reset.h"
#include "serve.h"
#include "state.h"
#include "utils.h"

/* ---- GET_NUM_DEVICES ----------------------------------------------------- */

/**
 * Returns the number of SLASH devices currently known to the daemon.
 * Devices are numbered 0..n-1 and the count may be used by clients to
 * enumerate them.
 */
REQUEST_HANDLER(get_num_devices)
{
    resp->num_devices = req->client->state->devices.len;

    LOG(LOG_DEBUG, "get_num_devices: count=%zu uid=%u conn_id=%llu",
        (size_t)resp->num_devices,
        (unsigned int)req->client->uid, (unsigned long long)req->client->conn_id);

    return VRTD_RET_OK;
}

/* ---- GET_DEVICE_INFO ----------------------------------------------------- */

/**
 * Returns the name (the basename of the device's /dev path, e.g.
 * "slash_ctl0"), PCI metadata, and the shell/JTAG state of a device.
 */
REQUEST_HANDLER(get_device_info)
{
    const struct device *d = req->device;
    const char *slash = strrchr(d->path, '/');

    snprintf(resp->info.name, sizeof(resp->info.name), "%s", slash != NULL ? slash + 1 : d->path);
    memcpy(&resp->info.pci, &d->pci_info, sizeof(resp->info.pci));
    resp->info.shell_type = (uint8_t)d->current_shell;
    resp->info.jtag = d->jtag ? 1 : 0;

    LOG(LOG_DEBUG, "get_device_info: dev=%u uid=%u conn_id=%llu",
        (unsigned int)req->dev_number,
        (unsigned int)req->client->uid, (unsigned long long)req->client->conn_id);

    return VRTD_RET_OK;
}

/* ---- GET_DEVICE_BY_BDF --------------------------------------------------- */

/**
 * Looks up a device index by PCI BDF string.  The BDF is normalized to the
 * board-level form devices are stored under (DDDD:BB:DD): a function suffix
 * is stripped and a short BB:DD address gets the default domain.
 */
REQUEST_HANDLER(get_device_by_bdf)
{
    /* Defensively NUL-terminate the BDF string to prevent overreads. */
    char bdf[VRTD_PCI_BDF_LEN];
    memcpy(bdf, body->bdf, sizeof(bdf));
    bdf[sizeof(bdf) - 1] = '\0';

    FAIL_REQUEST_IF(bdf[0] == '\0', VRTD_RET_INVALID_ARGUMENT, LOG_WARNING,
                    "get_device_by_bdf: empty BDF string");

    const char *dot = strrchr(bdf, '.');
    if (dot != NULL) {
        LOG(LOG_WARNING,
            "get_device_by_bdf: client sent PF-level BDF '%s'; "
            "stripping function %s — use board address instead",
            bdf, dot);
    }

    char board_bdf[VRTD_PCI_BDF_LEN];
    int ret = bdf_normalize(bdf, board_bdf, sizeof(board_bdf));
    FAIL_REQUEST_IF(ret == -1, VRTD_RET_NOEXIST, LOG_NOTICE,
                    "get_device_by_bdf: no device found for bdf=%s", bdf);

    /* Linear scan; the device count is small (single digits). */
    const struct device_ptr_array *devices = &req->client->state->devices;
    for (size_t i = 0; i < devices->len; ++i) {
        if (strcmp(devices->d[i]->pci_info.bdf, board_bdf) == 0) {
            resp->dev_number = (uint32_t) i;
            LOG(LOG_DEBUG, "get_device_by_bdf: bdf=%s -> dev=%u uid=%u conn_id=%llu",
                board_bdf, (unsigned int)i,
                (unsigned int)req->client->uid, (unsigned long long)req->client->conn_id);
            return VRTD_RET_OK;
        }
    }

    LOG(LOG_NOTICE, "get_device_by_bdf: no device found for bdf=%s", board_bdf);
    return VRTD_RET_NOEXIST;
}

/* ---- GET_BAR_INFO / GET_BAR_FD ------------------------------------------- */

/**
 * Returns the slash_ioctl_bar_info structure (size and resource type) of the
 * requested BAR.  PCI devices have at most 6 BARs (indices 0-5).
 */
REQUEST_HANDLER(get_bar_info)
{
    const struct device *d = req->device;

    FAIL_REQUEST_IF(body->bar_number >= SIZEOF_ARRAY(d->bar_info), VRTD_RET_BAD_REQUEST, LOG_WARNING,
                    "get_bar_info: invalid BAR number %u", (unsigned int)body->bar_number);

    const struct slash_ioctl_bar_info *bar_info = d->bar_info[body->bar_number];
    FAIL_REQUEST_IF(bar_info == NULL, VRTD_RET_NOEXIST, LOG_NOTICE,
                    "get_bar_info: BAR %u not available on device %u",
                    (unsigned int)body->bar_number, (unsigned int)req->dev_number);

    resp->bar_info = *bar_info;

    LOG(LOG_DEBUG, "get_bar_info: dev=%u bar=%u uid=%u conn_id=%llu",
        (unsigned int)req->dev_number, (unsigned int)body->bar_number,
        (unsigned int)req->client->uid, (unsigned long long)req->client->conn_id);

    return VRTD_RET_OK;
}

/**
 * Returns an mmap-able fd for a device BAR (via SCM_RIGHTS) together with the
 * BAR's length in the response body.  The fd stays owned by the device.
 */
REQUEST_HANDLER(get_bar_fd)
{
    const struct device *d = req->device;

    FAIL_REQUEST_IF(body->bar_number >= SIZEOF_ARRAY(d->bar_files), VRTD_RET_BAD_REQUEST, LOG_WARNING,
                    "get_bar_fd: invalid BAR number %u", (unsigned int)body->bar_number);

    const struct slash_bar_file *bar_file = d->bar_files[body->bar_number];
    FAIL_REQUEST_IF(bar_file == NULL, VRTD_RET_NOEXIST, LOG_NOTICE,
                    "get_bar_fd: BAR %u not available on device %u",
                    (unsigned int)body->bar_number, (unsigned int)req->dev_number);

    int ret = client_queue_out_fd(req->client, bar_file->fd, false);
    FAIL_REQUEST_IF(ret == -1, VRTD_RET_INTERNAL_ERROR, LOG_ERR, "get_bar_fd: failed to queue BAR fd");

    resp->len = bar_file->len;

    LOG(LOG_DEBUG, "get_bar_fd: dev=%u bar=%u uid=%u conn_id=%llu",
        (unsigned int)req->dev_number, (unsigned int)body->bar_number,
        (unsigned int)req->client->uid, (unsigned long long)req->client->conn_id);

    return VRTD_RET_OK;
}

/* ---- GET_SENSOR_INFO ----------------------------------------------------- */

/* The AMI accessors of each sensor type. */
static const struct sensor_reader {
    enum ami_sensor_type type;
    int (*get_value)(ami_device *dev, const char *name, long *value, enum ami_sensor_status *status);
    int (*get_unit_mod)(ami_device *dev, const char *name, enum ami_sensor_unit_mod *mod);
} sensor_readers[] = {
    { AMI_SENSOR_TYPE_TEMP,    ami_sensor_get_temp_value,    ami_sensor_get_temp_unit_mod },
    { AMI_SENSOR_TYPE_CURRENT, ami_sensor_get_current_value, ami_sensor_get_current_unit_mod },
    { AMI_SENSOR_TYPE_VOLTAGE, ami_sensor_get_voltage_value, ami_sensor_get_voltage_unit_mod },
    { AMI_SENSOR_TYPE_POWER,   ami_sensor_get_power_value,   ami_sensor_get_power_unit_mod },
};

/**
 * Read one sensor type's value and unit modifier into @p entry.
 *
 * @return true if the entry was populated, false on error (entry is skipped).
 */
static bool sensor_read(
    ami_device *ami_dev,
    const char *sensor_name,
    const struct sensor_reader *reader,
    struct vrtd_sensor_entry *entry
)
{
    long value = 0;
    enum ami_sensor_status status = AMI_SENSOR_STATUS_INVALID;
    enum ami_sensor_unit_mod mod = AMI_SENSOR_UNIT_MOD_NONE;

    if (reader->get_value(ami_dev, sensor_name, &value, &status) != AMI_STATUS_OK) {
        return false;
    }
    (void) reader->get_unit_mod(ami_dev, sensor_name, &mod);

    memset(entry, 0, sizeof(*entry));
    snprintf(entry->name, sizeof(entry->name), "%s", sensor_name);
    entry->type = (uint8_t)reader->type;
    entry->status = (uint8_t)status;
    entry->unit_mod = (int8_t)mod;
    entry->value = (int32_t)value;

    return true;
}

/**
 * Read every (sensor-name, sensor-type) pair of @p sensors into @p entries.
 *
 * @return The number of entries filled, at most VRTD_SENSOR_MAX_ENTRIES.
 */
static uint32_t sensor_read_all(
    ami_device *ami_dev,
    struct ami_sensor *sensors,
    struct vrtd_sensor_entry *entries
)
{
    uint32_t count = 0;

    for (struct ami_sensor *s = sensors; s != NULL; s = s->next) {
        /* Check which types this sensor supports. */
        uint32_t type_mask = 0;
        if (ami_sensor_get_type(ami_dev, s->name, &type_mask) != AMI_STATUS_OK) {
            continue;
        }

        for (size_t t = 0; t < SIZEOF_ARRAY(sensor_readers); t++) {
            if (!(type_mask & sensor_readers[t].type)) {
                continue;
            }

            if (count >= VRTD_SENSOR_MAX_ENTRIES) {
                LOG(LOG_WARNING, "get_sensor_info: sensor count exceeds message limit, "
                    "truncating at %u entries", count);
                return count;
            }

            if (sensor_read(ami_dev, s->name, &sensor_readers[t], &entries[count])) {
                count++;
            }
        }
    }

    return count;
}

/**
 * Queries all sensors of a device via the AMI (Alveo Management Interface)
 * library and returns their current values and statuses.
 *
 * The AMI device handle is opened on-demand for PF0 (the AVED management
 * function), sensors are discovered and read, then the handle is closed.
 * The response holds one entry per (sensor-name, sensor-type) pair, truncated
 * at VRTD_SENSOR_MAX_ENTRIES.
 */
REQUEST_HANDLER(get_sensor_info)
{
    const struct device *d = req->device;

    /* Compute PF0 BDF for AMI (AMI runs on PF0, the AVED function). */
    char pf0_bdf[VRTD_PCI_BDF_LEN] = {0};
    int ret = pci_bdf_set_function(d->pci_info.bdf, 0, pf0_bdf);
    FAIL_REQUEST_IF(ret != 0, VRTD_RET_INTERNAL_ERROR, LOG_ERR,
                    "get_sensor_info: failed to compute PF0 BDF from %s", d->pci_info.bdf);

    _cleanup_(ami_dev_delete)
    ami_device *ami_dev = NULL;
    ret = ami_dev_find(pf0_bdf, &ami_dev);
    FAIL_REQUEST_IF(ret != AMI_STATUS_OK, VRTD_RET_INTERNAL_ERROR, LOG_ERR,
                    "get_sensor_info: ami_dev_find(%s) failed: %s", pf0_bdf, ami_get_last_error());

    ret = ami_sensor_discover(ami_dev);
    FAIL_REQUEST_IF(ret != AMI_STATUS_OK, VRTD_RET_INTERNAL_ERROR, LOG_ERR,
                    "get_sensor_info: ami_sensor_discover(%s) failed: %s", pf0_bdf, ami_get_last_error());

    /* Get the list of sensors (grouped by name). */
    struct ami_sensor *sensors = NULL;
    int num_sensors = 0;
    ret = ami_sensor_get_sensors(ami_dev, &sensors, &num_sensors);
    FAIL_REQUEST_IF(ret != AMI_STATUS_OK, VRTD_RET_INTERNAL_ERROR, LOG_ERR,
                    "get_sensor_info: ami_sensor_get_sensors(%s) failed: %s", pf0_bdf, ami_get_last_error());

    uint32_t count = sensor_read_all(ami_dev, sensors, resp->sensors);

    resp->num_sensors = count;
    *resp_size = (uint16_t)(sizeof(resp->num_sensors) + count * sizeof(struct vrtd_sensor_entry));

    LOG(LOG_DEBUG, "get_sensor_info: dev=%u sensors=%u uid=%u conn_id=%llu",
        (unsigned int)req->dev_number, count,
        (unsigned int)req->client->uid, (unsigned long long)req->client->conn_id);

    return VRTD_RET_OK;
}

/* ---- SET_SHELL_STATE ----------------------------------------------------- */

/**
 * Sets vrtd's in-memory shell/JTAG state of a device.  The shell type can only
 * be set while it is unknown, and the JTAG flag can only be set, not cleared
 * (device rediscovery and reset clear it).
 */
REQUEST_HANDLER(set_shell_state)
{
    struct device *d = req->device;
    enum vrtd_shell_type shell_type = (enum vrtd_shell_type)body->shell_type;

    uint32_t unused_partition = 0;
    int ret = shell_boot_partition(shell_type, &unused_partition);
    FAIL_REQUEST_IF(ret != 0, VRTD_RET_INVALID_ARGUMENT, LOG_WARNING,
                    "set_shell_state: invalid shell type %u", (unsigned int)body->shell_type);

    FAIL_REQUEST_IF(d->current_shell != VRTD_SHELL_UNKNOWN && d->current_shell != shell_type,
                    VRTD_RET_BUSY, LOG_NOTICE,
                    "set_shell_state: refusing to change known shell state dev=%u current=%u requested=%u",
                    (unsigned int)req->dev_number,
                    (unsigned int)d->current_shell, (unsigned int)shell_type);

    FAIL_REQUEST_IF(body->jtag == 0 && d->jtag, VRTD_RET_BUSY, LOG_NOTICE,
                    "set_shell_state: refusing to clear JTAG flag for dev=%u",
                    (unsigned int)req->dev_number);

    d->current_shell = shell_type;
    d->jtag = body->jtag != 0;

    LOG(LOG_INFO, "set_shell_state: dev=%u shell=%u jtag=%u uid=%u conn_id=%llu",
        (unsigned int)req->dev_number, (unsigned int)d->current_shell,
        (unsigned int)d->jtag, (unsigned int)req->client->uid,
        (unsigned long long)req->client->conn_id);

    return VRTD_RET_OK;
}
