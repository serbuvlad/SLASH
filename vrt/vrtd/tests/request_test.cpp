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
#include <cstring>
#include <memory>
#include <set>
#include <string>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

extern "C" {
#include "config.h"
#include "device.h"
#include "request.h"
#include "serve.h"
#include "state.h"
}

static bool fd_is_open(int fd) {
    return fcntl(fd, F_GETFD) != -1;
}

/* True if @fd still refers to the file it referred to when @before was taken.
 * (A closed descriptor number may be reused, e.g. by the journal socket.) */
static bool fd_is_same_file(int fd, const struct stat &before) {
    struct stat now;
    return fstat(fd, &now) == 0 && now.st_dev == before.st_dev && now.st_ino == before.st_ino;
}

// --- The request table ---

TEST(RequestTableTest, EveryWireOpcodeHasAHandler) {
    for (uint16_t opcode = VRTD_REQ_GET_NUM_DEVICES; opcode <= VRTD_REQ_REGION_OP; opcode++) {
        EXPECT_NE(request_handler_find(opcode), nullptr) << "opcode " << opcode;
    }
}

TEST(RequestTableTest, UnknownOpcodesHaveNoHandler) {
    EXPECT_EQ(request_handler_find(VRTD_REQ_REGION_OP + 1), nullptr);
    EXPECT_EQ(request_handler_find(UINT16_MAX), nullptr);
}

TEST(RequestTableTest, EntriesAreConsistent) {
    std::set<std::string> names;

    for (uint32_t opcode = 0; opcode <= UINT16_MAX; opcode++) {
        const struct request_handler *h = request_handler_find(static_cast<uint16_t>(opcode));
        if (h == nullptr) {
            continue;
        }
        SCOPED_TRACE(h->name);

        EXPECT_TRUE(names.insert(h->name).second) << "duplicate name";
        EXPECT_GT(h->req_size, 0u);
        EXPECT_LE(h->resp_size, VRTD_RESP_BODY_MAX);

        if (h->flags & REQUEST_F_DEVICE) {
            EXPECT_LE(h->dev_offset + sizeof(uint32_t), h->req_size);
        }
        if (h->auth == REQUEST_AUTH_DEVICE) {
            EXPECT_TRUE(h->flags & REQUEST_F_DEVICE) << "device auth needs a target device";
            EXPECT_LT(h->permission, PERMISSION_COUNT);
        }
    }
}

TEST(RequestTableTest, OnlyStatusPollingRunsDuringAsyncOps) {
    for (uint32_t opcode = 0; opcode <= UINT16_MAX; opcode++) {
        const struct request_handler *h = request_handler_find(static_cast<uint16_t>(opcode));
        if (h != nullptr && (h->flags & REQUEST_F_DURING_ASYNC_OP)) {
            EXPECT_EQ(opcode, VRTD_REQ_CFGMEM_PROGRAM_STATUS) << h->name;
        }
    }
}

// --- Dispatch ---

class RequestDispatchTest : public ::testing::Test {
   protected:
    struct config cfg{};
    struct user_config default_user{};
    struct device dev{};
    struct vrtd state{};
    std::unique_ptr<struct client> cl = std::make_unique<struct client>();

    void SetUp() override {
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
        cl->state = &state;
        cl->fd = -1;
        cl->in_fd = -1;
    }

    void TearDown() override {
        client_release_out_fds(cl.get());
        cleanup_rolep(&cl->role);

        free(state.devices.d);
        role_ptr_array_free(&cfg.roles);
        role_ref_array_free(&default_user.roles);
        free(default_user.name);
    }

    template <typename Body>
    void put_request(uint16_t opcode, const Body &body, uint16_t size = sizeof(Body)) {
        struct vrtd_req_header *h = CLIENT_IN_HEADER(*cl);
        h->opcode = opcode;
        h->size = size;
        h->seqno = 0x1234;
        memcpy(cl->inb + sizeof(*h), &body, sizeof(body));
    }

    struct vrtd_resp_header *resp() {
        return CLIENT_OUT_HEADER(*cl);
    }
};

TEST_F(RequestDispatchTest, GetNumDevices) {
    put_request(VRTD_REQ_GET_NUM_DEVICES, vrtd_req_get_num_devices{});
    request_dispatch(cl.get());

    EXPECT_EQ(resp()->seqno, 0x1234u);
    EXPECT_EQ(resp()->ret, VRTD_RET_OK);
    ASSERT_EQ(resp()->size, sizeof(struct vrtd_resp_get_num_devices));
    EXPECT_EQ(CLIENT_OUT_BODY(*cl, vrtd_resp_get_num_devices)->num_devices, 1u);
}

TEST_F(RequestDispatchTest, GetDeviceInfoResolvesTheDevice) {
    dev.path = strdup("/dev/slash_ctl7");
    struct vrtd_req_get_device_info body{};
    body.dev_number = 0;
    put_request(VRTD_REQ_GET_DEVICE_INFO, body);
    request_dispatch(cl.get());
    free(dev.path);
    dev.path = nullptr;

    EXPECT_EQ(resp()->ret, VRTD_RET_OK);
    ASSERT_EQ(resp()->size, sizeof(struct vrtd_resp_get_device_info));
    const struct vrtd_resp_get_device_info *info = CLIENT_OUT_BODY(*cl, vrtd_resp_get_device_info);
    EXPECT_STREQ(info->info.name, "slash_ctl7");
    EXPECT_STREQ(info->info.pci.bdf, "0000:03:00");
}

TEST_F(RequestDispatchTest, GetDeviceByShortBdf) {
    struct vrtd_req_get_device_by_bdf body{};
    strcpy(body.bdf, "03:00.1");
    put_request(VRTD_REQ_GET_DEVICE_BY_BDF, body);
    request_dispatch(cl.get());

    EXPECT_EQ(resp()->ret, VRTD_RET_OK);
    EXPECT_EQ(CLIENT_OUT_BODY(*cl, vrtd_resp_get_device_by_bdf)->dev_number, 0u);
}

TEST_F(RequestDispatchTest, UnknownOpcode) {
    put_request(VRTD_REQ_REGION_OP + 1, vrtd_req_get_num_devices{});
    request_dispatch(cl.get());

    EXPECT_EQ(resp()->seqno, 0x1234u);
    EXPECT_EQ(resp()->ret, VRTD_RET_BAD_REQUEST);
    EXPECT_EQ(resp()->size, 0u);
}

TEST_F(RequestDispatchTest, MalformedRequest) {
    put_request(VRTD_REQ_GET_DEVICE_INFO, vrtd_req_get_device_info{}, sizeof(struct vrtd_req_get_device_info) - 1);
    request_dispatch(cl.get());

    EXPECT_EQ(resp()->ret, VRTD_RET_BAD_REQUEST);
    EXPECT_EQ(resp()->size, 0u);
}

TEST_F(RequestDispatchTest, ErrorReplyHasNoBody) {
    struct vrtd_req_get_bar_fd body{};
    body.dev_number = 0;
    put_request(VRTD_REQ_GET_BAR_FD, body);  // the query-only role lacks bar-access
    request_dispatch(cl.get());

    EXPECT_EQ(resp()->ret, VRTD_RET_AUTH_ERROR);
    EXPECT_EQ(resp()->size, 0u);
    EXPECT_EQ(cl->out_fd_count, 0u);
}

TEST_F(RequestDispatchTest, MissingDevice) {
    struct vrtd_req_get_device_info body{};
    body.dev_number = 1;
    put_request(VRTD_REQ_GET_DEVICE_INFO, body);
    request_dispatch(cl.get());

    EXPECT_EQ(resp()->ret, VRTD_RET_NOEXIST);
}

// --- Outbound descriptor ownership ---

TEST_F(RequestDispatchTest, ReleaseClosesOnlyOwnedFds) {
    int fds[2];
    ASSERT_EQ(pipe(fds), 0);

    ASSERT_EQ(client_queue_out_fd(cl.get(), fds[0], true), 0);
    ASSERT_EQ(client_queue_out_fd(cl.get(), fds[1], false), 0);
    EXPECT_EQ(cl->out_fd_count, 2u);

    client_release_out_fds(cl.get());

    EXPECT_EQ(cl->out_fd_count, 0u);
    EXPECT_FALSE(fd_is_open(fds[0]));
    EXPECT_TRUE(fd_is_open(fds[1]));
    close(fds[1]);
}

TEST_F(RequestDispatchTest, QueueOverflowClosesOwnedFd) {
    int fds[2];
    ASSERT_EQ(pipe(fds), 0);
    int extra = dup(fds[0]);
    ASSERT_GE(extra, 0);
    struct stat extra_stat;
    ASSERT_EQ(fstat(extra, &extra_stat), 0);

    ASSERT_EQ(client_queue_out_fd(cl.get(), fds[0], false), 0);
    ASSERT_EQ(client_queue_out_fd(cl.get(), fds[1], false), 0);

    errno = 0;
    EXPECT_EQ(client_queue_out_fd(cl.get(), extra, true), -1);
    EXPECT_EQ(errno, EOVERFLOW);
    EXPECT_FALSE(fd_is_same_file(extra, extra_stat));

    client_release_out_fds(cl.get());
    close(fds[0]);
    close(fds[1]);
}

TEST_F(RequestDispatchTest, TakeInFdTransfersOwnership) {
    int fds[2];
    ASSERT_EQ(pipe(fds), 0);
    cl->in_fd = fds[0];

    EXPECT_EQ(client_take_in_fd(cl.get()), fds[0]);
    EXPECT_EQ(cl->in_fd, -1);
    EXPECT_EQ(client_take_in_fd(cl.get()), -1);

    close(fds[0]);
    close(fds[1]);
}
