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

#include <gtest/gtest.h>

#include <cstring>

extern "C" {
#include "auth.h"
#include "config.h"
#include "device.h"
#include "request.h"
#include "state.h"
}

static constexpr uint32_t ALL_PERMISSIONS = PERMISSION_BIT(PERMISSION_COUNT) - 1;

static struct device_policy *make_dp(const char *bdf, uint32_t permissions) {
    auto *dp = static_cast<struct device_policy *>(calloc(1, sizeof(struct device_policy)));
    dp->bdf = strdup(bdf);
    dp->permissions = permissions;
    return dp;
}

class AuthTest : public ::testing::Test {
   protected:
    struct config cfg{};
    struct device dev{};
    struct vrtd state{};
    struct client cl{};
    struct user_config default_user{};
    struct role *fullaccess_role = nullptr;
    struct role *info_role = nullptr;

    void SetUp() override {
        memset(&cfg, 0, sizeof(cfg));
        memset(&dev, 0, sizeof(dev));
        memset(&state, 0, sizeof(state));
        memset(&cl, 0, sizeof(cl));
        memset(&default_user, 0, sizeof(default_user));

        strncpy(dev.pci_info.bdf, "0000:03:00", sizeof(dev.pci_info.bdf) - 1);

        ASSERT_EQ(role_merge_new(&fullaccess_role, "fullaccess"), 0);
        fullaccess_role->query = true;
        struct device_policy *dp = make_dp("any", ALL_PERMISSIONS);
        ASSERT_EQ(device_policy_ptr_array_push_move(&fullaccess_role->device_policies, &dp), 0);

        ASSERT_EQ(role_merge_new(&info_role, "info"), 0);
        info_role->query = true;

        struct role *fa_ref = fullaccess_role;
        ASSERT_EQ(role_ptr_array_push_move(&cfg.roles, &fa_ref), 0);
        struct role *info_ref = info_role;
        ASSERT_EQ(role_ptr_array_push_move(&cfg.roles, &info_ref), 0);

        default_user.name = strdup("*");
        cfg.default_user = &default_user;

        struct device *dev_ptr = &dev;
        ASSERT_EQ(device_ptr_array_push(&state.devices, dev_ptr), 0);

        state.config = &cfg;

        cl.uid = getuid();
        cl.state = &state;
        cl.role = nullptr;
        cl.fd = -1;
        cl.in_fd = -1;
    }

    void TearDown() override {
        cleanup_rolep(&cl.role);
        gid_t_array_free(&cl.gids);

        // dev is stack-allocated, so we must not call the owning
        // device_ptr_array_free (which would free(dev)).
        free(state.devices.d);
        state.devices.d = nullptr;
        state.devices.len = 0;
        state.devices.cap = 0;

        role_ptr_array_free(&cfg.roles);

        str_array_free(&default_user.role_names);
        role_ref_array_free(&default_user.roles);
        free(default_user.name);

        user_config_ptr_array_free(&cfg.users);
        group_config_ptr_array_free(&cfg.groups);
    }

    void assignRole(struct role *role_template) {
        struct role *merged = nullptr;
        ASSERT_EQ(role_merge_new(&merged, "merged"), 0);
        ASSERT_EQ(role_merge_add_role(merged, role_template), 0);
        cl.role = merged;
    }

    void assignPolicies(const char *name, struct device_policy *a, struct device_policy *b = nullptr) {
        struct role *role = nullptr;
        ASSERT_EQ(role_merge_new(&role, name), 0);
        role->query = true;
        ASSERT_EQ(device_policy_ptr_array_push_move(&role->device_policies, &a), 0);
        if (b != nullptr) {
            ASSERT_EQ(device_policy_ptr_array_push_move(&role->device_policies, &b), 0);
        }
        cl.role = role;
    }

    /* Run the pre-handler checks of the request table entry for @opcode. */
    template <typename Body>
    uint16_t prepare(uint16_t opcode, const Body &body) {
        struct request req{};
        req.client = &cl;
        req.handler = request_handler_find(opcode);
        EXPECT_NE(req.handler, nullptr);
        if (req.handler == nullptr) {
            return VRTD_RET_BAD_REQUEST;
        }
        req.size = sizeof(body);
        return request_prepare(&req, &body);
    }

    /* A request body naming device @dev_number. */
    template <typename Body>
    static Body on_device(uint32_t dev_number) {
        Body body{};
        body.dev_number = dev_number;
        return body;
    }
};

// --- Query-only operations ---

TEST_F(AuthTest, GetNumDevicesAllowedWithQuery) {
    assignRole(info_role);
    EXPECT_EQ(prepare(VRTD_REQ_GET_NUM_DEVICES, vrtd_req_get_num_devices{}), VRTD_RET_OK);
}

TEST_F(AuthTest, GetNumDevicesDeniedWithoutQuery) {
    struct role *empty = nullptr;
    ASSERT_EQ(role_merge_new(&empty, "empty"), 0);
    cl.role = empty;
    EXPECT_EQ(prepare(VRTD_REQ_GET_NUM_DEVICES, vrtd_req_get_num_devices{}), VRTD_RET_AUTH_ERROR);
}

TEST_F(AuthTest, GetDeviceInfoAllowed) {
    assignRole(info_role);
    EXPECT_EQ(prepare(VRTD_REQ_GET_DEVICE_INFO, on_device<vrtd_req_get_device_info>(0)), VRTD_RET_OK);
}

TEST_F(AuthTest, GetDeviceByBdfAllowed) {
    assignRole(info_role);
    EXPECT_EQ(prepare(VRTD_REQ_GET_DEVICE_BY_BDF, vrtd_req_get_device_by_bdf{}), VRTD_RET_OK);
}

TEST_F(AuthTest, GetBarInfoAllowed) {
    assignRole(info_role);
    EXPECT_EQ(prepare(VRTD_REQ_GET_BAR_INFO, on_device<vrtd_req_get_bar_info>(0)), VRTD_RET_OK);
}

TEST_F(AuthTest, QdmaGetInfoAllowed) {
    assignRole(info_role);
    EXPECT_EQ(prepare(VRTD_REQ_QDMA_GET_INFO, on_device<vrtd_req_qdma_get_info>(0)), VRTD_RET_OK);
}

TEST_F(AuthTest, GetSensorInfoAllowed) {
    assignRole(info_role);
    EXPECT_EQ(prepare(VRTD_REQ_GET_SENSOR_INFO, on_device<vrtd_req_get_sensor_info>(0)), VRTD_RET_OK);
}

// --- Device-access operations: fullaccess role ---

TEST_F(AuthTest, GetBarFdAllowedFullaccess) {
    assignRole(fullaccess_role);
    EXPECT_EQ(prepare(VRTD_REQ_GET_BAR_FD, on_device<vrtd_req_get_bar_fd>(0)), VRTD_RET_OK);
}

TEST_F(AuthTest, QdmaQpairAddAllowed) {
    assignRole(fullaccess_role);
    EXPECT_EQ(prepare(VRTD_REQ_QDMA_QPAIR_ADD, on_device<vrtd_req_qdma_qpair_add>(0)), VRTD_RET_OK);
}

TEST_F(AuthTest, BufferOpenAllowed) {
    assignRole(fullaccess_role);
    EXPECT_EQ(prepare(VRTD_REQ_BUFFER_OPEN, on_device<vrtd_req_buffer_open>(0)), VRTD_RET_OK);
}

TEST_F(AuthTest, BufferCloseAllowed) {
    assignRole(fullaccess_role);
    EXPECT_EQ(prepare(VRTD_REQ_BUFFER_CLOSE, on_device<vrtd_req_buffer_close>(0)), VRTD_RET_OK);
}

TEST_F(AuthTest, DesignWriteAllowed) {
    assignRole(fullaccess_role);
    EXPECT_EQ(prepare(VRTD_REQ_DESIGN_WRITE, on_device<vrtd_req_design_write>(0)), VRTD_RET_OK);
}

TEST_F(AuthTest, CfgmemProgramAllowed) {
    assignRole(fullaccess_role);
    EXPECT_EQ(prepare(VRTD_REQ_CFGMEM_PROGRAM, on_device<vrtd_req_cfgmem_program>(0)), VRTD_RET_OK);
    EXPECT_EQ(prepare(VRTD_REQ_CFGMEM_PROGRAM_START, on_device<vrtd_req_cfgmem_program_start>(0)), VRTD_RET_OK);
}

TEST_F(AuthTest, ClockOpAllowed) {
    assignRole(fullaccess_role);
    EXPECT_EQ(prepare(VRTD_REQ_CLOCK_OP, on_device<vrtd_req_clock_op>(0)), VRTD_RET_OK);
}

TEST_F(AuthTest, HotplugOpAllowed) {
    assignRole(fullaccess_role);
    struct request req{};
    req.client = &cl;
    req.handler = request_handler_find(VRTD_REQ_DEVICE_HOTPLUG_OP);
    EXPECT_EQ(request_authorize_device(&req, 0, PERMISSION_PCIE_HOTPLUG), VRTD_RET_OK);
    EXPECT_EQ(req.device, &dev);
}

TEST_F(AuthTest, SetShellStateAllowed) {
    assignRole(fullaccess_role);
    EXPECT_EQ(prepare(VRTD_REQ_SET_SHELL_STATE, on_device<vrtd_req_set_shell_state>(0)), VRTD_RET_OK);
}

TEST_F(AuthTest, BufferOpenRawAllowed) {
    assignRole(fullaccess_role);
    EXPECT_EQ(prepare(VRTD_REQ_BUFFER_OPEN_RAW, on_device<vrtd_req_buffer_open_raw>(0)), VRTD_RET_OK);
}

// --- Device-access denied with info-only role ---

TEST_F(AuthTest, GetBarFdDeniedInfoOnly) {
    assignRole(info_role);
    EXPECT_EQ(prepare(VRTD_REQ_GET_BAR_FD, on_device<vrtd_req_get_bar_fd>(0)), VRTD_RET_AUTH_ERROR);
}

TEST_F(AuthTest, BufferOpenDeniedInfoOnly) {
    assignRole(info_role);
    EXPECT_EQ(prepare(VRTD_REQ_BUFFER_OPEN, on_device<vrtd_req_buffer_open>(0)), VRTD_RET_AUTH_ERROR);
}

TEST_F(AuthTest, DesignWriteDeniedInfoOnly) {
    assignRole(info_role);
    EXPECT_EQ(prepare(VRTD_REQ_DESIGN_WRITE, on_device<vrtd_req_design_write>(0)), VRTD_RET_AUTH_ERROR);
}

TEST_F(AuthTest, CfgmemProgramDeniedInfoOnly) {
    assignRole(info_role);
    EXPECT_EQ(prepare(VRTD_REQ_CFGMEM_PROGRAM, on_device<vrtd_req_cfgmem_program>(0)), VRTD_RET_AUTH_ERROR);
}

TEST_F(AuthTest, ClockOpDeniedInfoOnly) {
    assignRole(info_role);
    EXPECT_EQ(prepare(VRTD_REQ_CLOCK_OP, on_device<vrtd_req_clock_op>(0)), VRTD_RET_AUTH_ERROR);
}

TEST_F(AuthTest, HotplugOpDeniedInfoOnly) {
    assignRole(info_role);
    struct request req{};
    req.client = &cl;
    req.handler = request_handler_find(VRTD_REQ_DEVICE_HOTPLUG_OP);
    EXPECT_EQ(request_authorize_device(&req, 0, PERMISSION_PCIE_HOTPLUG), VRTD_RET_AUTH_ERROR);
}

TEST_F(AuthTest, SetShellStateDeniedInfoOnly) {
    assignRole(info_role);
    EXPECT_EQ(prepare(VRTD_REQ_SET_SHELL_STATE, on_device<vrtd_req_set_shell_state>(0)), VRTD_RET_AUTH_ERROR);
}

// Each device request needs exactly its own permission.
TEST_F(AuthTest, DeviceRequestsNeedTheirOwnPermission) {
    for (uint16_t opcode = 0; opcode < UINT16_MAX; opcode++) {
        const struct request_handler *h = request_handler_find(opcode);
        if (h == nullptr || h->auth != REQUEST_AUTH_DEVICE) {
            continue;
        }
        SCOPED_TRACE(h->name);

        uint8_t body[VRTD_MSG_MAX_SIZE] = {};
        struct request req{};
        req.client = &cl;
        req.handler = h;
        req.size = h->req_size;

        assignPolicies("all_but_one", make_dp("any", ALL_PERMISSIONS & ~PERMISSION_BIT(h->permission)));
        EXPECT_EQ(request_prepare(&req, body), VRTD_RET_AUTH_ERROR);
        cleanup_rolep(&cl.role);

        req.device = nullptr;
        assignPolicies("just_one", make_dp("any", PERMISSION_BIT(h->permission)));
        EXPECT_EQ(request_prepare(&req, body), VRTD_RET_OK);
        cleanup_rolep(&cl.role);
    }
}

// --- Exact BDF match vs "any" wildcard ---

TEST_F(AuthTest, ExactBdfMatchTakesPriority) {
    assignPolicies("mixed", make_dp("any", 0), make_dp("0000:03:00", ALL_PERMISSIONS));
    EXPECT_EQ(prepare(VRTD_REQ_GET_BAR_FD, on_device<vrtd_req_get_bar_fd>(0)), VRTD_RET_OK);
}

TEST_F(AuthTest, ExactBdfMatchOverridesWildcard) {
    assignPolicies("mixed", make_dp("any", ALL_PERMISSIONS), make_dp("0000:03:00", 0));
    EXPECT_EQ(prepare(VRTD_REQ_GET_BAR_FD, on_device<vrtd_req_get_bar_fd>(0)), VRTD_RET_AUTH_ERROR);
}

TEST_F(AuthTest, WildcardFallbackWhenNoExactMatch) {
    assignPolicies("wildcard_only", make_dp("any", PERMISSION_BIT(PERMISSION_BAR_ACCESS)));
    EXPECT_EQ(prepare(VRTD_REQ_GET_BAR_FD, on_device<vrtd_req_get_bar_fd>(0)), VRTD_RET_OK);
}

TEST_F(AuthTest, NoPolicyMatchDenied) {
    assignPolicies("no_devices", make_dp("0000:99:00", ALL_PERMISSIONS));
    EXPECT_EQ(prepare(VRTD_REQ_GET_BAR_FD, on_device<vrtd_req_get_bar_fd>(0)), VRTD_RET_AUTH_ERROR);
}

// --- Invalid device index and malformed requests ---

TEST_F(AuthTest, DeviceIndexOutOfRange) {
    assignRole(fullaccess_role);
    EXPECT_EQ(prepare(VRTD_REQ_GET_BAR_FD, on_device<vrtd_req_get_bar_fd>(999)), VRTD_RET_NOEXIST);
}

TEST_F(AuthTest, DeviceIndexNotProbedWithoutQuery) {
    struct role *empty = nullptr;
    ASSERT_EQ(role_merge_new(&empty, "empty"), 0);
    cl.role = empty;
    EXPECT_EQ(prepare(VRTD_REQ_GET_BAR_FD, on_device<vrtd_req_get_bar_fd>(999)), VRTD_RET_AUTH_ERROR);
}

TEST_F(AuthTest, MalformedRequestRejectedBeforeAuth) {
    assignRole(fullaccess_role);
    struct request req{};
    req.client = &cl;
    req.handler = request_handler_find(VRTD_REQ_GET_BAR_FD);
    req.size = sizeof(struct vrtd_req_get_bar_fd) - 1;
    struct vrtd_req_get_bar_fd body{};
    EXPECT_EQ(request_prepare(&req, &body), VRTD_RET_BAD_REQUEST);
    EXPECT_EQ(cl.role->name, std::string("merged"));  // role untouched
}

// --- auth_ensure_role: lazy role merging via default_user ---

TEST_F(AuthTest, EnsureRoleMergesDefaultUser) {
    ASSERT_EQ(role_ref_array_push(&default_user.roles, fullaccess_role), 0);

    EXPECT_EQ(prepare(VRTD_REQ_GET_NUM_DEVICES, vrtd_req_get_num_devices{}), VRTD_RET_OK);
    ASSERT_NE(cl.role, nullptr);
    EXPECT_TRUE(cl.role->query);
}

TEST_F(AuthTest, EnsureRoleMergesUidUser) {
    auto *uid_user = static_cast<struct user_config *>(calloc(1, sizeof(struct user_config)));
    uid_user->name = strdup("testuser");
    uid_user->uid = getuid();
    ASSERT_EQ(role_ref_array_push(&uid_user->roles, fullaccess_role), 0);

    struct user_config *uid_ptr = uid_user;
    ASSERT_EQ(user_config_ptr_array_push_move(&cfg.users, &uid_ptr), 0);

    EXPECT_EQ(prepare(VRTD_REQ_BUFFER_OPEN, on_device<vrtd_req_buffer_open>(0)), VRTD_RET_OK);
}

TEST_F(AuthTest, EnsureRoleMergesGidGroup) {
    gid_t gid = getgid();
    ASSERT_EQ(gid_t_array_push(&cl.gids, gid), 0);

    auto *grp = static_cast<struct group_config *>(calloc(1, sizeof(struct group_config)));
    grp->name = strdup("testgroup");
    grp->gid = gid;
    ASSERT_EQ(role_ref_array_push(&grp->roles, fullaccess_role), 0);

    struct group_config *grp_ptr = grp;
    ASSERT_EQ(group_config_ptr_array_push_move(&cfg.groups, &grp_ptr), 0);

    EXPECT_EQ(prepare(VRTD_REQ_DESIGN_WRITE, on_device<vrtd_req_design_write>(0)), VRTD_RET_OK);
}

TEST_F(AuthTest, EnsureRoleEmptyDefaultDeniesAll) {
    EXPECT_EQ(prepare(VRTD_REQ_GET_NUM_DEVICES, vrtd_req_get_num_devices{}), VRTD_RET_AUTH_ERROR);
}

TEST_F(AuthTest, RegionStatusOnlyNeedsQueryButResetRequiresDesignWrite) {
    assignRole(info_role);
    auto body = on_device<vrtd_req_region_op>(0);
    body.op = VRTD_REGION_OP_STATUS;
    EXPECT_EQ(prepare(VRTD_REQ_REGION_OP, body), VRTD_RET_OK);
    body.op = VRTD_REGION_OP_RESET;
    EXPECT_EQ(prepare(VRTD_REQ_REGION_OP, body), VRTD_RET_AUTH_ERROR);
}

TEST_F(AuthTest, RegionResetAllowedWithDesignWrite) {
    assignPolicies("design", make_dp("any", PERMISSION_BIT(PERMISSION_DESIGN_WRITE)));
    auto body = on_device<vrtd_req_region_op>(0);
    body.op = VRTD_REGION_OP_RESET;
    EXPECT_EQ(prepare(VRTD_REQ_REGION_OP, body), VRTD_RET_OK);
}
