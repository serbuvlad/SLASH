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

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <string>

#include <unistd.h>

extern "C" {
#include "config.h"
}

static struct device_policy *make_device_policy(const char *bdf, bool bar, bool qdma, bool buffer,
                                                bool design_write, bool cfgmem_program, bool clock,
                                                bool pcie_hotplug, bool raw_mem_access) {
    auto *dp = static_cast<struct device_policy *>(calloc(1, sizeof(struct device_policy)));
    dp->bdf = strdup(bdf);
    dp->permissions = (bar ? PERMISSION_BIT(PERMISSION_BAR_ACCESS) : 0) |
                      (qdma ? PERMISSION_BIT(PERMISSION_QDMA) : 0) |
                      (buffer ? PERMISSION_BIT(PERMISSION_BUFFER) : 0) |
                      (design_write ? PERMISSION_BIT(PERMISSION_DESIGN_WRITE) : 0) |
                      (cfgmem_program ? PERMISSION_BIT(PERMISSION_CFGMEM_PROGRAM) : 0) |
                      (clock ? PERMISSION_BIT(PERMISSION_CLOCK) : 0) |
                      (pcie_hotplug ? PERMISSION_BIT(PERMISSION_PCIE_HOTPLUG) : 0) |
                      (raw_mem_access ? PERMISSION_BIT(PERMISSION_RAW_MEM_ACCESS) : 0);
    return dp;
}

// --- role_merge_new ---

TEST(RoleMergeTest, NewCreatesEmptyRole) {
    struct role *r = nullptr;
    ASSERT_EQ(role_merge_new(&r, "test_role"), 0);
    ASSERT_NE(r, nullptr);
    EXPECT_STREQ(r->name, "test_role");
    EXPECT_FALSE(r->query);
    EXPECT_EQ(r->device_policies.len, 0u);
    cleanup_role(r);
}

// --- role_merge_add_role ---

TEST(RoleMergeTest, MergeQueryFlag) {
    struct role *dst = nullptr;
    struct role *src = nullptr;
    ASSERT_EQ(role_merge_new(&dst, "dst"), 0);
    ASSERT_EQ(role_merge_new(&src, "src"), 0);

    EXPECT_FALSE(dst->query);
    src->query = true;

    ASSERT_EQ(role_merge_add_role(dst, src), 0);
    EXPECT_TRUE(dst->query);

    cleanup_role(src);
    cleanup_role(dst);
}

TEST(RoleMergeTest, MergeQueryOrSemantics) {
    struct role *dst = nullptr;
    struct role *src = nullptr;
    ASSERT_EQ(role_merge_new(&dst, "dst"), 0);
    ASSERT_EQ(role_merge_new(&src, "src"), 0);

    dst->query = true;
    src->query = false;

    ASSERT_EQ(role_merge_add_role(dst, src), 0);
    EXPECT_TRUE(dst->query);

    cleanup_role(src);
    cleanup_role(dst);
}

TEST(RoleMergeTest, MergeDevicePolicies) {
    struct role *dst = nullptr;
    struct role *src = nullptr;
    ASSERT_EQ(role_merge_new(&dst, "dst"), 0);
    ASSERT_EQ(role_merge_new(&src, "src"), 0);

    struct device_policy *dp = make_device_policy("0000:03:00", true, false, true, false, false, false, false, false);
    struct device_policy *src_ptr = dp;
    ASSERT_EQ(device_policy_ptr_array_push_move(&src->device_policies, &src_ptr), 0);

    ASSERT_EQ(role_merge_add_role(dst, src), 0);

    ASSERT_EQ(dst->device_policies.len, 1u);
    EXPECT_STREQ(dst->device_policies.d[0]->bdf, "0000:03:00");
    EXPECT_TRUE(device_policy_grants(dst->device_policies.d[0], PERMISSION_BAR_ACCESS));
    EXPECT_FALSE(device_policy_grants(dst->device_policies.d[0], PERMISSION_QDMA));
    EXPECT_TRUE(device_policy_grants(dst->device_policies.d[0], PERMISSION_BUFFER));

    cleanup_role(src);
    cleanup_role(dst);
}

TEST(RoleMergeTest, MergeDevicePoliciesOrPerField) {
    struct role *dst = nullptr;
    struct role *src = nullptr;
    ASSERT_EQ(role_merge_new(&dst, "dst"), 0);
    ASSERT_EQ(role_merge_new(&src, "src"), 0);

    struct device_policy *dp1 = make_device_policy("0000:03:00", true, false, false, false, false, false, false, false);
    struct device_policy *ptr1 = dp1;
    ASSERT_EQ(device_policy_ptr_array_push_move(&dst->device_policies, &ptr1), 0);

    struct device_policy *dp2 = make_device_policy("0000:03:00", false, true, false, false, true, true, false, false);
    struct device_policy *ptr2 = dp2;
    ASSERT_EQ(device_policy_ptr_array_push_move(&src->device_policies, &ptr2), 0);

    ASSERT_EQ(role_merge_add_role(dst, src), 0);

    ASSERT_EQ(dst->device_policies.len, 1u);
    EXPECT_TRUE(device_policy_grants(dst->device_policies.d[0], PERMISSION_BAR_ACCESS));
    EXPECT_TRUE(device_policy_grants(dst->device_policies.d[0], PERMISSION_QDMA));
    EXPECT_TRUE(device_policy_grants(dst->device_policies.d[0], PERMISSION_CFGMEM_PROGRAM));
    EXPECT_TRUE(device_policy_grants(dst->device_policies.d[0], PERMISSION_CLOCK));

    cleanup_role(src);
    cleanup_role(dst);
}

TEST(RoleMergeTest, MergeDevicePoliciesDifferentBdf) {
    struct role *dst = nullptr;
    struct role *src = nullptr;
    ASSERT_EQ(role_merge_new(&dst, "dst"), 0);
    ASSERT_EQ(role_merge_new(&src, "src"), 0);

    struct device_policy *dp1 = make_device_policy("0000:03:00", true, false, false, false, false, false, false, false);
    struct device_policy *ptr1 = dp1;
    ASSERT_EQ(device_policy_ptr_array_push_move(&dst->device_policies, &ptr1), 0);

    struct device_policy *dp2 = make_device_policy("0000:04:00", false, true, false, false, false, false, false, false);
    struct device_policy *ptr2 = dp2;
    ASSERT_EQ(device_policy_ptr_array_push_move(&src->device_policies, &ptr2), 0);

    ASSERT_EQ(role_merge_add_role(dst, src), 0);

    ASSERT_EQ(dst->device_policies.len, 2u);

    cleanup_role(src);
    cleanup_role(dst);
}

TEST(RoleMergeTest, MergeWildcardPolicy) {
    struct role *dst = nullptr;
    struct role *src = nullptr;
    ASSERT_EQ(role_merge_new(&dst, "dst"), 0);
    ASSERT_EQ(role_merge_new(&src, "src"), 0);

    struct device_policy *dp = make_device_policy("any", true, true, true, true, true, true, true, true);
    struct device_policy *ptr = dp;
    ASSERT_EQ(device_policy_ptr_array_push_move(&src->device_policies, &ptr), 0);

    ASSERT_EQ(role_merge_add_role(dst, src), 0);

    ASSERT_EQ(dst->device_policies.len, 1u);
    EXPECT_STREQ(dst->device_policies.d[0]->bdf, "any");
    EXPECT_TRUE(device_policy_grants(dst->device_policies.d[0], PERMISSION_BAR_ACCESS));
    EXPECT_TRUE(device_policy_grants(dst->device_policies.d[0], PERMISSION_CFGMEM_PROGRAM));
    EXPECT_TRUE(device_policy_grants(dst->device_policies.d[0], PERMISSION_RAW_MEM_ACCESS));

    cleanup_role(src);
    cleanup_role(dst);
}

// --- role_merge_add_array ---

TEST(RoleMergeTest, MergeArray) {
    struct role *dst = nullptr;
    ASSERT_EQ(role_merge_new(&dst, "dst"), 0);

    struct role *r1 = nullptr;
    struct role *r2 = nullptr;
    ASSERT_EQ(role_merge_new(&r1, "r1"), 0);
    ASSERT_EQ(role_merge_new(&r2, "r2"), 0);

    r1->query = true;

    struct device_policy *dp = make_device_policy("any", false, true, false, false, false, false, false, false);
    struct device_policy *ptr = dp;
    ASSERT_EQ(device_policy_ptr_array_push_move(&r2->device_policies, &ptr), 0);

    struct role_ref_array roles = role_ref_array_init();
    ASSERT_EQ(role_ref_array_push(&roles, r1), 0);
    ASSERT_EQ(role_ref_array_push(&roles, r2), 0);

    ASSERT_EQ(role_merge_add_array(dst, &roles), 0);

    EXPECT_TRUE(dst->query);
    ASSERT_EQ(dst->device_policies.len, 1u);
    EXPECT_TRUE(device_policy_grants(dst->device_policies.d[0], PERMISSION_QDMA));

    role_ref_array_free(&roles);
    cleanup_role(r2);
    cleanup_role(r1);
    cleanup_role(dst);
}

// --- Cleanup functions ---

TEST(ConfigCleanupTest, CleanupDevicePolicyZeroed) {
    auto *dp = static_cast<struct device_policy *>(calloc(1, sizeof(struct device_policy)));
    cleanup_device_policy(dp);
}

TEST(ConfigCleanupTest, CleanupRoleZeroed) {
    auto *r = static_cast<struct role *>(calloc(1, sizeof(struct role)));
    cleanup_role(r);
}

// --- Permission names ---

TEST(PermissionTest, NamesRoundTrip) {
    for (int p = 0; p < PERMISSION_COUNT; p++) {
        enum permission parsed;
        ASSERT_EQ(permission_from_name(permission_name(static_cast<enum permission>(p)), &parsed), 0);
        EXPECT_EQ(parsed, p);
    }
}

TEST(PermissionTest, UnknownNameRejected) {
    enum permission parsed;
    EXPECT_EQ(permission_from_name("query-devices", &parsed), -1);
    EXPECT_STREQ(permission_name(PERMISSION_COUNT), "unknown");
}

// --- bdf_normalize ---

TEST(BdfNormalizeTest, AcceptedForms) {
    char out[32];
    ASSERT_EQ(bdf_normalize("03:00", out, sizeof(out)), 0);
    EXPECT_STREQ(out, "0000:03:00");
    ASSERT_EQ(bdf_normalize("0000:65:00.2", out, sizeof(out)), 0);
    EXPECT_STREQ(out, "0000:65:00");
    ASSERT_EQ(bdf_normalize("65:00.1", out, sizeof(out)), 0);
    EXPECT_STREQ(out, "0000:65:00");
    ASSERT_EQ(bdf_normalize("any", out, sizeof(out)), 0);
    EXPECT_STREQ(out, "any");
}

TEST(BdfNormalizeTest, RejectedForms) {
    char out[32];
    errno = 0;
    EXPECT_EQ(bdf_normalize("garbage", out, sizeof(out)), -1);
    EXPECT_EQ(errno, EINVAL);
    EXPECT_EQ(bdf_normalize("0000:65:00:0", out, sizeof(out)), -1);

    char tiny[8];
    errno = 0;
    EXPECT_EQ(bdf_normalize("03:00", tiny, sizeof(tiny)), -1);
    EXPECT_EQ(errno, ENAMETOOLONG);
}

// --- config_load: per-device permission keys ---

class ConfigLoadTest : public ::testing::Test {
   protected:
    std::string path;
    struct config *config = nullptr;

    void TearDown() override {
        cleanup_configp(&config);
        if (!path.empty()) {
            unlink(path.c_str());
        }
        unsetenv("VRTD_CONFIG");
    }

    int load(const char *text) {
        char tmpl[] = "/tmp/vrtd_config_test_XXXXXX";
        int fd = mkstemp(tmpl);
        EXPECT_GE(fd, 0);
        path = tmpl;
        EXPECT_EQ(write(fd, text, strlen(text)), static_cast<ssize_t>(strlen(text)));
        close(fd);
        setenv("VRTD_CONFIG", path.c_str(), 1);
        return config_load(&config);
    }
};

TEST_F(ConfigLoadTest, DevicePermissionsParseIntoBitmask) {
    ASSERT_EQ(load("[role:r]\n"
                   "query-devices = yes\n"
                   "[role:r:03:00.1]\n"
                   "bar-access = full\n"
                   "qdma = yes\n"
                   "clock = yes\n"
                   "clock = no\n"
                   "[user:*]\n"
                   "role = r\n"), 0);

    ASSERT_EQ(config->roles.len, 1u);
    const struct role *r = config->roles.d[0];
    EXPECT_TRUE(r->query);
    ASSERT_EQ(r->device_policies.len, 1u);
    EXPECT_STREQ(r->device_policies.d[0]->bdf, "0000:03:00");
    EXPECT_EQ(r->device_policies.d[0]->permissions,
              PERMISSION_BIT(PERMISSION_BAR_ACCESS) | PERMISSION_BIT(PERMISSION_QDMA));

    ASSERT_EQ(config->default_user->roles.len, 1u);
    EXPECT_EQ(config->default_user->roles.d[0], r);
}

TEST_F(ConfigLoadTest, EveryPermissionKeyIsAccepted) {
    ASSERT_EQ(load("[role:r:any]\n"
                   "bar-access = full\n"
                   "qdma = yes\n"
                   "buffer = yes\n"
                   "design-write = yes\n"
                   "cfgmem-program = yes\n"
                   "clock = yes\n"
                   "pcie-hotplug = yes\n"
                   "raw-mem-access = yes\n"), 0);

    ASSERT_EQ(config->roles.len, 1u);
    ASSERT_EQ(config->roles.d[0]->device_policies.len, 1u);
    EXPECT_EQ(config->roles.d[0]->device_policies.d[0]->permissions, PERMISSION_BIT(PERMISSION_COUNT) - 1);
}

TEST_F(ConfigLoadTest, UnknownDeviceKeyFails) {
    EXPECT_EQ(load("[role:r:any]\nfrobnicate = yes\n"), -1);
}

TEST_F(ConfigLoadTest, InvalidYesNoValueFails) {
    EXPECT_EQ(load("[role:r:any]\nqdma = maybe\n"), -1);
}

TEST_F(ConfigLoadTest, BarAccessOnlyAcceptsFull) {
    EXPECT_EQ(load("[role:r:any]\nbar-access = yes\n"), -1);
}

TEST_F(ConfigLoadTest, InvalidDeviceSelectorFails) {
    EXPECT_EQ(load("[role:r:garbage]\nqdma = yes\n"), -1);
}

// --- Plugin sections ---

TEST_F(ConfigLoadTest, PluginSectionsParseInOrderWithOptions) {
    ASSERT_EQ(load("[plugin:audit]\n"
                   "path = /usr/lib/vrt/plugins/old.so\n"
                   "log-file = /var/log/a.log\n"
                   "[plugin:policy]\n"
                   "path = /usr/lib/vrt/plugins/policy.so\n"
                   "[plugin:audit]\n"
                   "path = /usr/lib/vrt/plugins/audit.so\n"
                   "level = 2\n"),
              0);

    ASSERT_EQ(config->plugins.len, 2u);

    const struct plugin_config *audit = config->plugins.d[0];
    EXPECT_STREQ(audit->name, "audit");
    EXPECT_STREQ(audit->path, "/usr/lib/vrt/plugins/audit.so");  // the last path wins
    ASSERT_EQ(audit->option_keys.len, 2u);
    ASSERT_EQ(audit->option_values.len, 2u);
    EXPECT_STREQ(audit->option_keys.d[0], "log-file");
    EXPECT_STREQ(audit->option_values.d[0], "/var/log/a.log");
    EXPECT_STREQ(audit->option_keys.d[1], "level");
    EXPECT_STREQ(audit->option_values.d[1], "2");

    const struct plugin_config *policy = config->plugins.d[1];
    EXPECT_STREQ(policy->name, "policy");
    EXPECT_EQ(policy->option_keys.len, 0u);
}

TEST_F(ConfigLoadTest, PluginWithoutPathIsRejected) {
    EXPECT_EQ(load("[plugin:audit]\n"
                   "log-file = /var/log/a.log\n"),
              -1);
}

TEST_F(ConfigLoadTest, PluginWithRelativePathIsRejected) {
    EXPECT_EQ(load("[plugin:audit]\n"
                   "path = plugins/audit.so\n"),
              -1);
}

TEST_F(ConfigLoadTest, NoPluginSectionsMeansNoPlugins) {
    ASSERT_EQ(load("[role:r]\n"
                   "query-devices = yes\n"),
              0);

    EXPECT_EQ(config->plugins.len, 0u);
}
