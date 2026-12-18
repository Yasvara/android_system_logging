// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Minimal C++ Binder bridge connecting Rust `logd` to Android's `ILogd` and
// `ILogcatManagerService` Binder interfaces with 100% ABI compatibility.

#include <stdint.h>

#include <android/os/BnLogd.h>
#include <android/os/logcat/ILogcatManagerService.h>
#include <binder/IServiceManager.h>
#include <binder/ProcessState.h>
#include <utils/String16.h>

extern "C" void logd_rs_handle_approval(int32_t uid, int32_t gid, int32_t pid, int32_t fd,
                                        bool approved);

namespace {

class LogdRustBinderService : public android::os::BnLogd {
  public:
    android::binder::Status approve(int32_t uid, int32_t gid, int32_t pid, int32_t fd) override {
        logd_rs_handle_approval(uid, gid, pid, fd, true);
        return android::binder::Status::ok();
    }

    android::binder::Status decline(int32_t uid, int32_t gid, int32_t pid, int32_t fd) override {
        logd_rs_handle_approval(uid, gid, pid, fd, false);
        return android::binder::Status::ok();
    }
};

android::sp<android::os::logcat::ILogcatManagerService> GetLogcatManager() {
    auto sm = android::defaultServiceManager();
    if (sm == nullptr) {
        return nullptr;
    }
    auto binder = sm->checkService(android::String16("logcat"));
    if (binder == nullptr) {
        return nullptr;
    }
    return android::interface_cast<android::os::logcat::ILogcatManagerService>(binder);
}

}  // namespace

extern "C" bool logd_binder_init() {
    android::sp<LogdRustBinderService> service = new LogdRustBinderService();
    auto status =
            android::defaultServiceManager()->addService(android::String16("logd"), service);
    if (status != android::OK) {
        return false;
    }
    android::ProcessState::self()->startThreadPool();
    return true;
}

extern "C" bool logd_binder_start_thread(int32_t uid, int32_t gid, int32_t pid, int32_t fd) {
    auto svc = GetLogcatManager();
    if (svc == nullptr) {
        return false;
    }
    auto status = svc->startThread(uid, gid, pid, fd);
    return status.isOk();
}

extern "C" void logd_binder_finish_thread(int32_t uid, int32_t gid, int32_t pid, int32_t fd) {
    auto svc = GetLogcatManager();
    if (svc != nullptr) {
        svc->finishThread(uid, gid, pid, fd);
    }
}
