#pragma once

#include <jni.h>
#include <stdint.h>
#include <sys/types.h>

#define ZYGISK_API_VERSION 5

namespace zygisk {

struct Api;
struct AppSpecializeArgs;
struct ServerSpecializeArgs;

class ModuleBase {
public:
    virtual void onLoad(Api *, JNIEnv *) {}
    virtual void preAppSpecialize(AppSpecializeArgs *) {}
    virtual void postAppSpecialize(const AppSpecializeArgs *) {}
    virtual void preServerSpecialize(ServerSpecializeArgs *) {}
    virtual void postServerSpecialize(const ServerSpecializeArgs *) {}
};

struct AppSpecializeArgs {
    jint &uid;
    jint &gid;
    jintArray &gids;
    jint &runtime_flags;
    jobjectArray &rlimits;
    jint &mount_external;
    jstring &se_info;
    jstring &nice_name;
    jstring &instruction_set;
    jstring &app_data_dir;
    jintArray *fds_to_ignore = nullptr;
    jboolean *is_child_zygote = nullptr;
    jboolean *is_top_app = nullptr;
    jobjectArray *pkg_data_info_list = nullptr;
    jobjectArray *whitelisted_data_info_list = nullptr;
    jboolean *mount_data_dirs = nullptr;
    jboolean *mount_storage_dirs = nullptr;
    jboolean *mount_sysprop_overrides = nullptr;

    AppSpecializeArgs() = delete;
};

struct ServerSpecializeArgs {
    jint &uid;
    jint &gid;
    jintArray &gids;
    jint &runtime_flags;
    jlong &permitted_capabilities;
    jlong &effective_capabilities;

    ServerSpecializeArgs() = delete;
};

namespace internal {

struct api_table;
template <class T> void entry_impl(api_table *, JNIEnv *);

}

enum Option : int {
    FORCE_DENYLIST_UNMOUNT = 0,
    DLCLOSE_MODULE_LIBRARY = 1,
};

class Api {
public:
    int connectCompanion();
    int getModuleDir();
    void setOption(Option);
    uint32_t getFlags();
    bool exemptFd(int);
    void hookJniNativeMethods(JNIEnv *, const char *, JNINativeMethod *, int);
    void pltHookRegister(dev_t, ino_t, const char *, void *, void **);
    bool pltHookCommit();

private:
    internal::api_table *tbl;
    template <class T> friend void internal::entry_impl(internal::api_table *, JNIEnv *);
};

namespace internal {

struct module_abi {
    long api_version;
    ModuleBase *impl;
    void (*preAppSpecialize)(ModuleBase *, AppSpecializeArgs *);
    void (*postAppSpecialize)(ModuleBase *, const AppSpecializeArgs *);
    void (*preServerSpecialize)(ModuleBase *, ServerSpecializeArgs *);
    void (*postServerSpecialize)(ModuleBase *, const ServerSpecializeArgs *);

    explicit module_abi(ModuleBase *module) : api_version(ZYGISK_API_VERSION), impl(module) {
        preAppSpecialize = [](ModuleBase *self, AppSpecializeArgs *args) {
            self->preAppSpecialize(args);
        };
        postAppSpecialize = [](ModuleBase *self, const AppSpecializeArgs *args) {
            self->postAppSpecialize(args);
        };
        preServerSpecialize = [](ModuleBase *self, ServerSpecializeArgs *args) {
            self->preServerSpecialize(args);
        };
        postServerSpecialize = [](ModuleBase *self, const ServerSpecializeArgs *args) {
            self->postServerSpecialize(args);
        };
    }
};

struct api_table {
    void *impl;
    bool (*registerModule)(api_table *, module_abi *);
    void (*hookJniNativeMethods)(JNIEnv *, const char *, JNINativeMethod *, int);
    void (*pltHookRegister)(dev_t, ino_t, const char *, void *, void **);
    bool (*exemptFd)(int);
    bool (*pltHookCommit)();
    int (*connectCompanion)(void *);
    void (*setOption)(void *, Option);
    int (*getModuleDir)(void *);
    uint32_t (*getFlags)(void *);
};

template <class T> Api entry_api;
template <class T> T entry_module;
template <class T> module_abi entry_abi(&entry_module<T>);

template <class T>
void entry_impl(api_table *table, JNIEnv *env) {
    entry_api<T>.tbl = table;
    if (!table->registerModule(table, &entry_abi<T>)) return;
    entry_module<T>.onLoad(&entry_api<T>, env);
}

}

inline int Api::connectCompanion() {
    return tbl->connectCompanion ? tbl->connectCompanion(tbl->impl) : -1;
}

inline int Api::getModuleDir() {
    return tbl->getModuleDir ? tbl->getModuleDir(tbl->impl) : -1;
}

inline void Api::setOption(Option option) {
    if (tbl->setOption) tbl->setOption(tbl->impl, option);
}

inline uint32_t Api::getFlags() {
    return tbl->getFlags ? tbl->getFlags(tbl->impl) : 0;
}

inline bool Api::exemptFd(int fd) {
    return tbl->exemptFd != nullptr && tbl->exemptFd(fd);
}

inline void Api::hookJniNativeMethods(JNIEnv *env, const char *class_name,
                                      JNINativeMethod *methods, int count) {
    if (tbl->hookJniNativeMethods) tbl->hookJniNativeMethods(env, class_name, methods, count);
}

inline void Api::pltHookRegister(dev_t dev, ino_t inode, const char *symbol,
                                 void *new_function, void **old_function) {
    if (tbl->pltHookRegister) {
        tbl->pltHookRegister(dev, inode, symbol, new_function, old_function);
    }
}

inline bool Api::pltHookCommit() {
    return tbl->pltHookCommit != nullptr && tbl->pltHookCommit();
}

}

#define REGISTER_ZYGISK_MODULE(clazz) \
    extern "C" __attribute__((visibility("default"), used)) \
    void zygisk_module_entry(zygisk::internal::api_table *table, JNIEnv *env) { \
        zygisk::internal::entry_impl<clazz>(table, env); \
    }
