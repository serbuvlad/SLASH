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

/*
 * Tests for plugin loading and request hooks.  They load the test plugins
 * built from test_plugin.c, which append one line per event to a record
 * file the tests then inspect.
 */

#include <gtest/gtest.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <initializer_list>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

extern "C" {
#include "config.h"
#include "device.h"
#include "plugin_set.h"
#include "request.h"
#include "serve.h"
#include "state.h"
}

using Options = std::initializer_list<std::pair<const char *, std::string>>;

static const std::string kApi = "api=" + std::to_string(VRTD_PLUGIN_API_VERSION);

static void copy_file(const std::string &from, const std::string &to, mode_t mode)
{
    std::ifstream src(from, std::ios::binary);
    ASSERT_TRUE(src.good()) << from;
    std::ofstream dst(to, std::ios::binary | std::ios::trunc);
    dst << src.rdbuf();
    dst.close();
    ASSERT_EQ(chmod(to.c_str(), mode), 0) << to;
}

static int str_array_append(struct str_array *arr, const char *s)
{
    char *copy = strdup(s);
    return copy != nullptr ? str_array_push_move(arr, &copy) : -1;
}

/* Owns a scratch directory holding copies of the test plugins and the record file. */
class PluginTestBase {
   protected:
    std::string dir;
    std::string plugin;
    std::string record;
    struct config cfg{};
    struct plugin_set *set = nullptr;

    void create_dir() {
        char tmpl[] = "/tmp/vrtd_plugin_test_XXXXXX";
        ASSERT_NE(mkdtemp(tmpl), nullptr);
        dir = tmpl;
        plugin = dir + "/test_plugin.so";
        record = dir + "/record.txt";
        copy_file(TEST_PLUGIN_PATH, plugin, 0755);
    }

    void remove_dir() {
        cleanup_plugin_setp(&set);
        plugin_config_ptr_array_free(&cfg.plugins);

        if (dir.empty()) {
            return;
        }
        (void) chmod(dir.c_str(), 0700);
        DIR *d = opendir(dir.c_str());
        if (d != nullptr) {
            while (struct dirent *e = readdir(d)) {
                if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0) {
                    (void) unlink((dir + "/" + e->d_name).c_str());
                }
            }
            closedir(d);
        }
        (void) rmdir(dir.c_str());
    }

    /* Append a [plugin:NAME] entry recording to the shared record file. */
    void add_plugin(const char *name, const std::string &path, Options options = {}) {
        auto *pc = static_cast<struct plugin_config *>(calloc(1, sizeof(struct plugin_config)));
        ASSERT_NE(pc, nullptr);
        pc->name = strdup(name);
        pc->path = strdup(path.c_str());
        ASSERT_EQ(str_array_append(&pc->option_keys, "record"), 0);
        ASSERT_EQ(str_array_append(&pc->option_values, record.c_str()), 0);
        for (const auto &[key, value] : options) {
            ASSERT_EQ(str_array_append(&pc->option_keys, key), 0);
            ASSERT_EQ(str_array_append(&pc->option_values, value.c_str()), 0);
        }
        ASSERT_EQ(plugin_config_ptr_array_push_move(&cfg.plugins, &pc), 0);
    }

    std::vector<std::string> recorded() const {
        std::vector<std::string> lines;
        std::ifstream in(record);
        for (std::string line; std::getline(in, line);) {
            lines.push_back(line);
        }
        return lines;
    }

    /* Truncate rather than unlink: the plugins keep the file open (O_APPEND). */
    void clear_record() const {
        if (truncate(record.c_str(), 0) != 0 && errno != ENOENT) {
            ADD_FAILURE() << "truncate " << record << ": " << strerror(errno);
        }
    }
};

// --- Loading ---

class PluginLoadTest : public ::testing::Test, public PluginTestBase {
   protected:
    void SetUp() override { create_dir(); }
    void TearDown() override { remove_dir(); }
};

TEST_F(PluginLoadTest, NoPluginsYieldNoSet) {
    ASSERT_EQ(plugin_set_load(&cfg, &set), 0);
    EXPECT_EQ(set, nullptr);
    EXPECT_EQ(plugin_set_count(set), 0u);
}

TEST_F(PluginLoadTest, InitReceivesNameVersionAndOptions) {
    add_plugin("p1", plugin, {{"color", "red"}, {"color", "blue"}});

    ASSERT_EQ(plugin_set_load(&cfg, &set), 0);
    ASSERT_NE(set, nullptr);
    EXPECT_EQ(plugin_set_count(set), 1u);

    /* The last occurrence of a key wins. */
    std::string expected = "init p1 " + kApi + " color=blue";
    EXPECT_EQ(recorded(), std::vector<std::string>{expected});
}

TEST_F(PluginLoadTest, FinalizesInReverseLoadOrder) {
    add_plugin("p1", plugin);
    add_plugin("p2", plugin);
    ASSERT_EQ(plugin_set_load(&cfg, &set), 0);
    clear_record();

    cleanup_plugin_setp(&set);

    EXPECT_EQ(recorded(), (std::vector<std::string>{"fini p2", "fini p1"}));
}

TEST_F(PluginLoadTest, FailedInitUnloadsTheEarlierPlugins) {
    add_plugin("p1", plugin);
    add_plugin("p2", plugin, {{"fail-init", "yes"}});

    EXPECT_EQ(plugin_set_load(&cfg, &set), -1);
    EXPECT_EQ(set, nullptr);

    std::vector<std::string> lines = recorded();
    ASSERT_EQ(lines.size(), 4u);
    EXPECT_EQ(lines[1], "init p2 " + kApi + " color=-");
    EXPECT_EQ(lines[2], "init-failed p2");
    EXPECT_EQ(lines[3], "fini p1");  // p2 failed init, so its fini is not called by vrtd
}

TEST_F(PluginLoadTest, RejectsAMissingFile) {
    add_plugin("p1", plugin);
    add_plugin("p2", dir + "/missing.so");

    EXPECT_EQ(plugin_set_load(&cfg, &set), -1);
    EXPECT_EQ(set, nullptr);
    EXPECT_EQ(recorded().back(), "fini p1");
}

TEST_F(PluginLoadTest, RejectsAnObjectWithoutPluginInfo) {
    copy_file(TEST_PLUGIN_NOINFO_PATH, dir + "/noinfo.so", 0755);
    add_plugin("p1", dir + "/noinfo.so");

    EXPECT_EQ(plugin_set_load(&cfg, &set), -1);
    EXPECT_EQ(set, nullptr);
}

TEST_F(PluginLoadTest, RejectsAnotherApiVersion) {
    copy_file(TEST_PLUGIN_BADVER_PATH, dir + "/badver.so", 0755);
    add_plugin("p1", dir + "/badver.so");

    EXPECT_EQ(plugin_set_load(&cfg, &set), -1);
    EXPECT_TRUE(recorded().empty()) << "init must not run";
}

TEST_F(PluginLoadTest, RejectsAFileThatIsNotAnObject) {
    copy_file("/etc/hostname", dir + "/text.so", 0644);
    add_plugin("p1", dir + "/text.so");

    EXPECT_EQ(plugin_set_load(&cfg, &set), -1);
}

TEST_F(PluginLoadTest, RejectsAGroupWritableFile) {
    ASSERT_EQ(chmod(plugin.c_str(), 0775), 0);
    add_plugin("p1", plugin);

    EXPECT_EQ(plugin_set_load(&cfg, &set), -1);
    EXPECT_TRUE(recorded().empty());
}

TEST_F(PluginLoadTest, RejectsAWorldWritableDirectory) {
    ASSERT_EQ(chmod(dir.c_str(), 0777), 0);
    add_plugin("p1", plugin);

    EXPECT_EQ(plugin_set_load(&cfg, &set), -1);
}

TEST_F(PluginLoadTest, AcceptsAStickyWorldWritableDirectory) {
    ASSERT_EQ(chmod(dir.c_str(), 01777), 0);
    add_plugin("p1", plugin);

    EXPECT_EQ(plugin_set_load(&cfg, &set), 0);
}

TEST_F(PluginLoadTest, ChecksTheTargetOfASymlink) {
    std::string target = dir + "/writable.so";
    copy_file(TEST_PLUGIN_PATH, target, 0666);
    std::string link = dir + "/link.so";
    ASSERT_EQ(symlink(target.c_str(), link.c_str()), 0);

    errno = 0;
    char *resolved = realpath(link.c_str(), nullptr);
    ASSERT_NE(resolved, nullptr);
    EXPECT_EQ(plugin_path_is_trusted("p1", resolved), -1);
    EXPECT_EQ(errno, EPERM);
    free(resolved);

    add_plugin("p1", link);
    EXPECT_EQ(plugin_set_load(&cfg, &set), -1);
}

TEST_F(PluginLoadTest, TrustsTheScratchCopy) {
    EXPECT_EQ(plugin_path_is_trusted("p1", plugin.c_str()), 0);
    EXPECT_EQ(plugin_path_is_trusted("p1", "relative.so"), -1);
}

TEST_F(PluginLoadTest, InvalidRegistrationsFail) {
    add_plugin("p1", plugin, {{"probe-register", "yes"}});

    ASSERT_EQ(plugin_set_load(&cfg, &set), 0);

    std::string einval = std::to_string(EINVAL);
    std::vector<std::string> lines = recorded();
    ASSERT_EQ(lines.size(), 3u);
    EXPECT_EQ(lines[1], "register unknown-opcode ret=-1 errno=" + einval);
    EXPECT_EQ(lines[2], "register no-callbacks ret=-1 errno=" + einval);
}

TEST_F(PluginLoadTest, AFailingHookRegistrationFailsTheLoad) {
    add_plugin("p1", plugin, {{"deny-opcode", "65535"}});

    EXPECT_EQ(plugin_set_load(&cfg, &set), -1);
}

TEST_F(PluginLoadTest, TwoSetsOfTheSameObjectKeepTheirInstancesApart) {
    /* What a reload does: load the new set, then retire the old one. */
    add_plugin("p1", plugin, {{"color", "old"}});
    ASSERT_EQ(plugin_set_load(&cfg, &set), 0);

    struct config new_cfg{};
    std::swap(cfg.plugins, new_cfg.plugins);
    add_plugin("p1", plugin, {{"color", "new"}});
    struct plugin_set *new_set = nullptr;
    ASSERT_EQ(plugin_set_load(&cfg, &new_set), 0);

    cleanup_plugin_setp(&set);
    set = new_set;
    plugin_config_ptr_array_free(&new_cfg.plugins);

    EXPECT_EQ(recorded(), (std::vector<std::string>{
                              "init p1 " + kApi + " color=old",
                              "init p1 " + kApi + " color=new",
                              "fini p1",
                          }));
}

// --- Hooks around dispatch ---

class PluginDispatchTest : public ::testing::Test, public PluginTestBase {
   protected:
    struct user_config default_user{};
    struct device dev{};
    struct vrtd state{};
    std::unique_ptr<struct client> cl = std::make_unique<struct client>();
    std::string uid = std::to_string(getuid());

    void SetUp() override {
        create_dir();

        struct role *query = nullptr;
        ASSERT_EQ(role_merge_new(&query, "query"), 0);
        query->query = true;
        struct role *query_ref = query;
        ASSERT_EQ(role_ptr_array_push_move(&cfg.roles, &query_ref), 0);

        default_user.name = strdup("*");
        ASSERT_EQ(role_ref_array_push(&default_user.roles, query), 0);
        cfg.default_user = &default_user;
        state.config = &cfg;

        strncpy(dev.pci_info.bdf, "0000:03:00", sizeof(dev.pci_info.bdf) - 1);
        ASSERT_EQ(device_ptr_array_push(&state.devices, &dev), 0);

        memset(cl.get(), 0, sizeof(*cl));
        cl->uid = getuid();
        cl->conn_id = 42;
        cl->state = &state;
        cl->fd = -1;
        cl->in_fd = -1;
    }

    void TearDown() override {
        state.plugins = nullptr;  // owned by `set`
        if (cl->in_fd >= 0) {
            close(cl->in_fd);
        }
        client_release_out_fds(cl.get());
        cleanup_rolep(&cl->role);

        free(state.devices.d);
        role_ptr_array_free(&cfg.roles);
        role_ref_array_free(&default_user.roles);
        free(default_user.name);

        remove_dir();
    }

    void load() {
        ASSERT_EQ(plugin_set_load(&cfg, &set), 0);
        state.plugins = set;
        clear_record();
    }

    template <typename Body>
    void dispatch(uint16_t opcode, const Body &body, uint16_t size = sizeof(Body)) {
        struct vrtd_req_header *h = CLIENT_IN_HEADER(*cl);
        h->opcode = opcode;
        h->size = size;
        h->seqno = 7;
        memcpy(cl->inb + sizeof(*h), &body, sizeof(body));
        request_dispatch(cl.get());
    }

    struct vrtd_resp_header *resp() { return CLIENT_OUT_HEADER(*cl); }
};

static std::string status(uint16_t s) { return std::to_string(s); }

TEST_F(PluginDispatchTest, HooksSeeTheRequestAndTheResponse) {
    add_plugin("p1", plugin, {{"hook-any", "yes"}});
    load();

    dispatch(VRTD_REQ_GET_NUM_DEVICES, vrtd_req_get_num_devices{});

    EXPECT_EQ(resp()->ret, VRTD_RET_OK);
    std::string size = std::to_string(sizeof(vrtd_req_get_num_devices));
    std::string resp_size = std::to_string(sizeof(vrtd_resp_get_num_devices));
    EXPECT_EQ(recorded(), (std::vector<std::string>{
                              "pre p1 get_num_devices dev=- bdf=- uid=" + uid + " size=" + size,
                              "post p1 get_num_devices status=0 resp_size=" + resp_size + " resp=set",
                          }));
}

TEST_F(PluginDispatchTest, DeviceRequestsCarryTheTargetDevice) {
    add_plugin("p1", plugin, {{"hook-any", "yes"}});
    load();

    dev.path = strdup("/dev/slash_ctl0");
    struct vrtd_req_get_device_info body{};
    body.dev_number = 0;
    dispatch(VRTD_REQ_GET_DEVICE_INFO, body);
    free(dev.path);
    dev.path = nullptr;

    EXPECT_EQ(resp()->ret, VRTD_RET_OK);
    std::vector<std::string> lines = recorded();
    ASSERT_EQ(lines.size(), 2u);
    EXPECT_EQ(lines[0].rfind("pre p1 get_device_info dev=0 bdf=0000:03:00 ", 0), 0u) << lines[0];
}

TEST_F(PluginDispatchTest, APreHookRejectionStopsTheRequestAndTheChain) {
    add_plugin("denier", plugin, {{"deny-opcode", std::to_string(VRTD_REQ_GET_NUM_DEVICES)},
                                  {"deny-status", status(VRTD_RET_BUSY)}});
    add_plugin("observer", plugin, {{"hook-any", "yes"}});
    load();

    dispatch(VRTD_REQ_GET_NUM_DEVICES, vrtd_req_get_num_devices{});

    EXPECT_EQ(resp()->seqno, 7u);
    EXPECT_EQ(resp()->ret, VRTD_RET_BUSY);
    EXPECT_EQ(resp()->size, 0u);
    /* The observer's pre callback does not run; its post callback sees the rejection. */
    EXPECT_EQ(recorded(), (std::vector<std::string>{
                              "deny denier get_num_devices",
                              "post observer get_num_devices status=" + status(VRTD_RET_BUSY) +
                                  " resp_size=0 resp=null",
                          }));
}

TEST_F(PluginDispatchTest, InvalidRejectionStatusesBecomeInternalErrors) {
    for (uint16_t bad : {static_cast<uint16_t>(VRTD_RET_BAD_CONN), static_cast<uint16_t>(999)}) {
        SCOPED_TRACE(bad);
        cleanup_plugin_setp(&set);
        plugin_config_ptr_array_free(&cfg.plugins);
        add_plugin("p1", plugin, {{"deny-opcode", std::to_string(VRTD_REQ_GET_NUM_DEVICES)},
                                  {"deny-status", status(bad)}});
        load();

        dispatch(VRTD_REQ_GET_NUM_DEVICES, vrtd_req_get_num_devices{});

        EXPECT_EQ(resp()->ret, VRTD_RET_INTERNAL_ERROR);
    }
}

TEST_F(PluginDispatchTest, HooksForOtherOpcodesDoNotRun) {
    add_plugin("p1", plugin, {{"deny-opcode", std::to_string(VRTD_REQ_GET_BAR_FD)}});
    load();

    dispatch(VRTD_REQ_GET_NUM_DEVICES, vrtd_req_get_num_devices{});

    EXPECT_EQ(resp()->ret, VRTD_RET_OK);
    EXPECT_TRUE(recorded().empty());
}

TEST_F(PluginDispatchTest, RequestsTheTableRejectsReachOnlyPostHooks) {
    add_plugin("p1", plugin, {{"hook-any", "yes"}});
    load();

    struct vrtd_req_get_bar_fd body{};
    body.dev_number = 0;
    dispatch(VRTD_REQ_GET_BAR_FD, body);  // the query-only role lacks bar-access

    EXPECT_EQ(resp()->ret, VRTD_RET_AUTH_ERROR);
    EXPECT_EQ(recorded(), (std::vector<std::string>{
                              "post p1 get_bar_fd status=" + status(VRTD_RET_AUTH_ERROR) +
                                  " resp_size=0 resp=null",
                          }));
}

TEST_F(PluginDispatchTest, AShortDeviceRequestNamesNoDevice) {
    add_plugin("p1", plugin, {{"hook-any", "yes"}});
    load();

    dispatch(VRTD_REQ_GET_DEVICE_INFO, vrtd_req_get_device_info{}, 2);

    EXPECT_EQ(resp()->ret, VRTD_RET_BAD_REQUEST);
    EXPECT_EQ(recorded(), (std::vector<std::string>{
                              "post p1 get_device_info status=" + status(VRTD_RET_BAD_REQUEST) +
                                  " resp_size=0 resp=null",
                          }));
}

TEST_F(PluginDispatchTest, UnknownOpcodesReachNoHook) {
    add_plugin("p1", plugin, {{"hook-any", "yes"}});
    load();

    dispatch(VRTD_REQ_REGION_OP + 1, vrtd_req_get_num_devices{});

    EXPECT_EQ(resp()->ret, VRTD_RET_BAD_REQUEST);
    EXPECT_TRUE(recorded().empty());
}

TEST_F(PluginDispatchTest, DeferredResponsesReachPostHooksOnCompletion) {
    add_plugin("p1", plugin, {{"hook-any", "yes"}});
    load();

    /* What design_write_finalize() leaves behind for a completed write. */
    struct vrtd_req_header *h = CLIENT_IN_HEADER(*cl);
    h->opcode = VRTD_REQ_DESIGN_WRITE;
    h->size = sizeof(struct vrtd_req_design_write);
    memset(cl->inb + sizeof(*h), 0, sizeof(struct vrtd_req_design_write));
    resp()->ret = VRTD_RET_OK;
    resp()->size = sizeof(struct vrtd_resp_design_write);

    request_notify_complete(cl.get());

    EXPECT_EQ(recorded(), (std::vector<std::string>{
                              "post p1 design_write status=0 resp_size=" +
                                  std::to_string(sizeof(struct vrtd_resp_design_write)) + " resp=set",
                          }));
}

TEST_F(PluginDispatchTest, TheDeviceListIsNotReadWhileAnAsyncOpOwnsIt) {
    add_plugin("p1", plugin, {{"hook-any", "yes"}, {"post-detail", "yes"}});
    load();

    struct vrtd_req_header *h = CLIENT_IN_HEADER(*cl);
    h->opcode = VRTD_REQ_GET_DEVICE_INFO;
    h->size = sizeof(struct vrtd_req_get_device_info);
    memset(cl->inb + sizeof(*h), 0, sizeof(struct vrtd_req_get_device_info));  // dev_number 0
    resp()->ret = VRTD_RET_OK;
    resp()->size = 0;

    state.async_device_op_in_progress = true;
    request_notify_complete(cl.get());
    state.async_device_op_in_progress = false;
    request_notify_complete(cl.get());

    std::vector<std::string> lines = recorded();
    ASSERT_EQ(lines.size(), 4u);
    EXPECT_EQ(lines[1].rfind("post-detail p1 get_device_info dev=0 bdf=- ", 0), 0u) << lines[1];
    EXPECT_EQ(lines[3].rfind("post-detail p1 get_device_info dev=0 bdf=0000:03:00 ", 0), 0u) << lines[3];
}

TEST_F(PluginDispatchTest, PostHooksSeeTheDeviceAsItWasBeforeTheHandler) {
    add_plugin("p1", plugin, {{"hook-any", "yes"}, {"post-detail", "yes"}});
    load();

    /* Rejected by the table (no bar-access), so the handler never runs; the
     * view the post hook gets is the one built before dispatch. */
    struct vrtd_req_get_bar_fd body{};
    body.dev_number = 0;
    dispatch(VRTD_REQ_GET_BAR_FD, body);

    std::vector<std::string> lines = recorded();
    ASSERT_EQ(lines.size(), 2u);
    EXPECT_EQ(lines[1].rfind("post-detail p1 get_bar_fd dev=0 bdf=0000:03:00 ", 0), 0u) << lines[1];
}

TEST_F(PluginDispatchTest, HooksCannotBeRegisteredOutsideInit) {
    add_plugin("p1", plugin, {{"late-register", "yes"}});
    load();

    dispatch(VRTD_REQ_GET_NUM_DEVICES, vrtd_req_get_num_devices{});

    std::vector<std::string> lines = recorded();
    ASSERT_GE(lines.size(), 2u);
    EXPECT_EQ(lines[1], "late-register ret=-1 errno=" + std::to_string(EBUSY));
}

TEST_F(PluginDispatchTest, WithoutPluginsDispatchIsUnchanged) {
    dispatch(VRTD_REQ_GET_NUM_DEVICES, vrtd_req_get_num_devices{});

    EXPECT_EQ(resp()->ret, VRTD_RET_OK);
    EXPECT_FALSE(std::ifstream(record).good());
}

TEST_F(PluginLoadTest, RejectsInspectionOfNonProgrammingOpcode) {
    add_plugin("p", plugin, {{"inspect-opcode", std::to_string(VRTD_REQ_GET_NUM_DEVICES)}});
    EXPECT_EQ(plugin_set_load(&cfg, &set), -1);
}

class PdiInspectionTest : public PluginDispatchTest {
   protected:
    void SetUp() override {
        PluginDispatchTest::SetUp();
        auto *dp = static_cast<struct device_policy *>(calloc(1, sizeof(struct device_policy)));
        ASSERT_NE(dp, nullptr);
        dp->bdf = strdup("any");
        dp->permissions = PERMISSION_BIT(PERMISSION_DESIGN_WRITE) | PERMISSION_BIT(PERMISSION_CFGMEM_PROGRAM);
        ASSERT_EQ(device_policy_ptr_array_push_move(&cfg.roles.d[0]->device_policies, &dp), 0);
        cl->in_fd = memfd_create("source", MFD_CLOEXEC);
        ASSERT_GE(cl->in_fd, 0);
    }
};

TEST_F(PdiInspectionTest, DesignUsesOnlyApprovedBytesFromCurrentOffset) {
    const auto opcode = std::to_string(VRTD_REQ_DESIGN_WRITE);
    add_plugin("first", plugin, {{"inspect-opcode", opcode}});
    add_plugin("second", plugin, {{"inspect-opcode", opcode}, {"max-bytes", "4"}});
    load();
    ASSERT_EQ(write(cl->in_fd, "xxP\0DI", 6), 6);
    ASSERT_EQ(lseek(cl->in_fd, 2, SEEK_SET), 2);
    int original = dup(cl->in_fd);
    ASSERT_GE(original, 0);

    dispatch(VRTD_REQ_DESIGN_WRITE, vrtd_req_design_write{});
    // The test device has no writer. The handler leaves its input available for inspection.
    EXPECT_EQ(resp()->ret, VRTD_RET_NOEXIST);
    EXPECT_EQ(recorded(), (std::vector<std::string>{"inspect first design_write size=4",
                                                    "inspect second design_write size=4"}));
    EXPECT_EQ(pwrite(original, "xxxx", 4, 2), 4);
    close(original);

    char buf[5]{};
    ASSERT_EQ(read(cl->in_fd, buf, sizeof(buf)), 4);
    EXPECT_EQ(memcmp(buf, "P\0DI", 4), 0);
    EXPECT_EQ(pwrite(cl->in_fd, "x", 1, 0), -1);
    EXPECT_EQ(ftruncate(cl->in_fd, 0), -1);
}

TEST_F(PdiInspectionTest, RejectionStopsBeforeHandlerAndReachesPost) {
    const auto opcode = std::to_string(VRTD_REQ_DESIGN_WRITE);
    add_plugin("first", plugin, {{"inspect-opcode", opcode}, {"hook-any", "yes"}});
    add_plugin("second", plugin, {{"inspect-opcode", opcode}});
    load();
    ASSERT_EQ(pwrite(cl->in_fd, "nope", 4, 0), 4);
    dispatch(VRTD_REQ_DESIGN_WRITE, vrtd_req_design_write{});
    EXPECT_EQ(resp()->ret, VRTD_RET_AUTH_ERROR);
    auto lines = recorded();
    ASSERT_EQ(lines.size(), 3u);
    EXPECT_EQ(lines[1], "inspect first design_write size=4");
    EXPECT_EQ(lines[2], "post first design_write status=" + status(VRTD_RET_AUTH_ERROR) + " resp_size=0 resp=null");
}

TEST_F(PdiInspectionTest, BothFlashRequestsInspectFromStartBeforeSubmission) {
    add_plugin("flash", plugin, {{"inspect-opcode", std::to_string(VRTD_REQ_CFGMEM_PROGRAM)}});
    add_plugin("start", plugin, {{"inspect-opcode", std::to_string(VRTD_REQ_CFGMEM_PROGRAM_START)}});
    load();
    ASSERT_EQ(write(cl->in_fd, "bad", 3), 3);
    dispatch(VRTD_REQ_CFGMEM_PROGRAM, vrtd_req_cfgmem_program{});
    EXPECT_EQ(resp()->ret, VRTD_RET_AUTH_ERROR);
    dispatch(VRTD_REQ_CFGMEM_PROGRAM_START, vrtd_req_cfgmem_program_start{});
    EXPECT_EQ(resp()->ret, VRTD_RET_AUTH_ERROR);
    EXPECT_EQ(recorded(), (std::vector<std::string>{"inspect flash cfgmem_program size=3",
                                                    "inspect start cfgmem_program_start size=3"}));
}

TEST_F(PdiInspectionTest, EmptyOversizedAndMissingInputsFailClosed) {
    const auto opcode = std::to_string(VRTD_REQ_DESIGN_WRITE);
    add_plugin("first", plugin, {{"inspect-opcode", opcode}});
    add_plugin("second", plugin, {{"inspect-opcode", opcode}, {"max-bytes", "3"}});
    load();
    dispatch(VRTD_REQ_DESIGN_WRITE, vrtd_req_design_write{});
    EXPECT_EQ(resp()->ret, VRTD_RET_BAD_REQUEST);
    ASSERT_EQ(pwrite(cl->in_fd, "P\0DI", 4, 0), 4);
    dispatch(VRTD_REQ_DESIGN_WRITE, vrtd_req_design_write{});
    EXPECT_EQ(resp()->ret, VRTD_RET_INVALID_ARGUMENT);
    close(cl->in_fd);
    cl->in_fd = -1;
    dispatch(VRTD_REQ_DESIGN_WRITE, vrtd_req_design_write{});
    EXPECT_EQ(resp()->ret, VRTD_RET_BAD_REQUEST);
    EXPECT_TRUE(recorded().empty());
}

TEST_F(PdiInspectionTest, UnmatchedInspectorLeavesInputUntouched) {
    add_plugin("flash", plugin, {{"inspect-opcode", std::to_string(VRTD_REQ_CFGMEM_PROGRAM)}});
    load();
    int original = cl->in_fd;
    dispatch(VRTD_REQ_DESIGN_WRITE, vrtd_req_design_write{});
    EXPECT_EQ(resp()->ret, VRTD_RET_NOEXIST);
    EXPECT_EQ(cl->in_fd, original);
    EXPECT_TRUE(recorded().empty());
}

TEST_F(PdiInspectionTest, PreRejectionSkipsCopyEvenWithEmptyInput) {
    const auto opcode = std::to_string(VRTD_REQ_DESIGN_WRITE);
    add_plugin("inspect", plugin, {{"inspect-opcode", opcode}});
    add_plugin("deny", plugin, {{"deny-opcode", opcode}});
    load();
    dispatch(VRTD_REQ_DESIGN_WRITE, vrtd_req_design_write{});
    EXPECT_EQ(resp()->ret, VRTD_RET_AUTH_ERROR);
    EXPECT_EQ(recorded(), (std::vector<std::string>{"deny deny design_write"}));
}

TEST_F(PdiInspectionTest, ApprovedFlashSnapshotCanBeReopenedLikeAmi) {
    add_plugin("flash", plugin, {{"inspect-opcode", std::to_string(VRTD_REQ_CFGMEM_PROGRAM)}});
    load();
    ASSERT_EQ(write(cl->in_fd, "P\0DI", 4), 4);
    vrtd_plugin_request req{};
    req.opcode = VRTD_REQ_CFGMEM_PROGRAM;
    req.name = "cfgmem_program";
    ASSERT_EQ(plugin_set_inspect_pdi(set, &req, &cl->in_fd), VRTD_RET_OK);
    EXPECT_EQ(lseek(cl->in_fd, 0, SEEK_CUR), 0);
    std::ifstream input("/proc/self/fd/" + std::to_string(cl->in_fd), std::ios::binary);
    char buf[5]{};
    input.read(buf, sizeof(buf));
    ASSERT_EQ(input.gcount(), 4);
    EXPECT_EQ(memcmp(buf, "P\0DI", 4), 0);
}
