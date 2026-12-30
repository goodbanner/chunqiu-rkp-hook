#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "zygisk.hpp"

namespace {

constexpr const char *kTargetPackage = "com.chunqiunativecheck";
constexpr const char *kProvisioningOid = "1.3.6.1.4.1.11129.2.1.30";
constexpr uint64_t kCertsIssuedLimit = 8;
constexpr size_t kMaxExtensionSize = 16384;

using GetExtension = jbyteArray (*)(JNIEnv *, jclass, jlong, jobject, jstring);

static zygisk::Api *g_api = nullptr;
static JNIEnv *g_env = nullptr;
static GetExtension g_original = nullptr;
static bool g_target = false;

struct Cursor {
    const uint8_t *data;
    size_t size;
    size_t offset;
};

struct Writer {
    uint8_t *data;
    size_t capacity;
    size_t length;
};

static bool put_u8(Writer *w, uint8_t v) {
    if (w->length + 1 > w->capacity) return false;
    w->data[w->length++] = v;
    return true;
}

static bool put_bytes(Writer *w, const uint8_t *src, size_t n) {
    if (n > w->capacity - w->length) return false;
    memcpy(w->data + w->length, src, n);
    w->length += n;
    return true;
}

static bool put_head(Writer *w, uint8_t major, size_t n) {
    if (n < 24) return put_u8(w, static_cast<uint8_t>(major | n));
    uint8_t len[8];
    int count = 0;
    size_t v = n;
    while (v > 0) {
        len[7 - count] = static_cast<uint8_t>(v & 0xff);
        v >>= 8;
        ++count;
    }
    if (!put_u8(w, static_cast<uint8_t>(major | (0x20 + count)))) return false;
    return put_bytes(w, len + (8 - count), count);
}

static bool read_head(Cursor *c, uint8_t *major, size_t *len) {
    if (c->offset >= c->size) return false;
    const uint8_t tag = c->data[c->offset++];
    *major = tag & 0xe0;
    if ((tag & 0xe0) == 0x00) {
        *len = tag & 0x1f;
        return true;
    }
    if ((tag & 0xe0) != 0x20 || (tag & 0x1f) == 0) return false;
    const size_t count = tag & 0x1f;
    if (count > c->size - c->offset) return false;
    size_t v = 0;
    for (size_t i = 0; i < count; ++i) {
        v = (v << 8) | c->data[c->offset++];
    }
    *len = v;
    return true;
}

static bool read_field(Cursor *c, uint8_t *major, size_t *len, const uint8_t **val) {
    if (!read_head(c, major, len)) return false;
    if (*len > c->size - c->offset) return false;
    *val = c->data + c->offset;
    c->offset += *len;
    return true;
}

static bool write_field(Writer *w, uint8_t major, const uint8_t *val, size_t len) {
    return put_head(w, major, len) && put_bytes(w, val, len);
}

static bool encode_uint(uint64_t v, uint8_t out[9], size_t *len) {
    if (v < 24) {
        out[0] = static_cast<uint8_t>(v);
        *len = 1;
        return true;
    }
    uint8_t b[8];
    int count = 0;
    while (v > 0) {
        b[7 - count] = static_cast<uint8_t>(v & 0xff);
        v >>= 8;
        ++count;
    }
    out[0] = static_cast<uint8_t>(0x20 + count);
    memcpy(out + 1, b + (8 - count), count);
    *len = 1 + count;
    return true;
}

static bool read_uint_key(uint8_t major, const uint8_t *val, size_t len, uint64_t *key) {
    if (major == 0x00) {
        *key = val[0] & 0x1f;
        return true;
    }
    if (major == 0x20 && len <= 8) {
        uint64_t v = 0;
        for (size_t i = 0; i < len; ++i) v = (v << 8) | val[i];
        *key = v;
        return true;
    }
    return false;
}

static bool patch_approval(Cursor *c, Writer *w, bool approved) {
    const size_t saved = c->offset;
    const size_t saved_out = w->length;
    uint8_t major = 0;
    size_t len = 0;
    const uint8_t *val = nullptr;
    if (!read_field(c, &major, &len, &val) || major != 0x00 || len != 1 ||
        (val[0] != 1 && val[0] != 3)) {
        c->offset = saved;
        w->length = saved_out;
        return false;
    }
    uint8_t encoded[9];
    size_t encoded_len = 0;
    if (!encode_uint(approved ? 1 : 0, encoded, &encoded_len)) {
        c->offset = saved;
        w->length = saved_out;
        return false;
    }
    if (!put_u8(w, static_cast<uint8_t>(0xa0 | encoded_len)) ||
        !put_bytes(w, encoded, encoded_len) ||
        !put_u8(w, 0x02) || !put_u8(w, 0x01) || !put_u8(w, 0x00)) {
        c->offset = saved;
        w->length = saved_out;
        return false;
    }
    return true;
}

static bool patch_nested(Cursor *c, Writer *w) {
    if (!put_head(w, 0xa0, 0)) return false;
    const size_t count_pos = w->length - 1;
    size_t count = 0;
    while (c->offset < c->size) {
        uint8_t major = 0;
        size_t len = 0;
        const uint8_t *val = nullptr;
        if (!read_field(c, &major, &len, &val)) return false;
        uint64_t key = 0;
        if (!read_uint_key(major, val, len, &key)) return false;
        if (major == 0x00 && (key == 1 || key == 3) && patch_approval(c, w, true)) {
            ++count;
            continue;
        }
        if (!write_field(w, major, val, len)) return false;
        ++count;
    }
    if (count >= 24) return false;
    w->data[count_pos] = static_cast<uint8_t>(0xa0 | count);
    return true;
}

static bool patch_root(Cursor *c, Writer *w) {
    if (!put_head(w, 0xa0, 0)) return false;
    const size_t count_pos = w->length - 1;
    size_t count = 0;
    while (c->offset < c->size) {
        uint8_t major = 0;
        size_t len = 0;
        const uint8_t *val = nullptr;
        if (!read_field(c, &major, &len, &val)) return false;
        uint64_t key = 0;
        if (!read_uint_key(major, val, len, &key)) return false;

        if (major == 0x00 && key == 1 && len == 2 && val[0] == 0x18 &&
            static_cast<uint64_t>(val[1]) > kCertsIssuedLimit) {
            uint8_t encoded[9];
            size_t encoded_len = 0;
            if (!encode_uint(kCertsIssuedLimit, encoded, &encoded_len)) return false;
            if (!put_u8(w, 0x01) || !put_head(w, 0x40, encoded_len) ||
                !put_bytes(w, encoded, encoded_len)) return false;
            ++count;
            continue;
        }
        if (major == 0xa0 && key == 5) {
            Cursor nested{val, len, 0};
            if (!patch_nested(&nested, w)) return false;
            ++count;
            continue;
        }
        if (major == 0x60 && key == 8 && len == 6 && memcmp(val, "orange", 6) == 0) {
            if (!put_u8(w, 0x08) || !put_head(w, 0x60, 5) ||
                !put_bytes(w, reinterpret_cast<const uint8_t *>("green"), 5)) return false;
            ++count;
            continue;
        }
        if (!write_field(w, major, val, len)) return false;
        ++count;
    }
    if (count >= 24) return false;
    w->data[count_pos] = static_cast<uint8_t>(0xa0 | count);
    return true;
}

static bool is_provisioning_oid(JNIEnv *env, jstring oid) {
    if (oid == nullptr) return false;
    const char *value = env->GetStringUTFChars(oid, nullptr);
    if (value == nullptr) return false;
    const bool matches = strcmp(value, kProvisioningOid) == 0;
    env->ReleaseStringUTFChars(oid, value);
    return matches;
}

static jbyteArray maybe_patch(JNIEnv *env, jbyteArray original, jstring oid) {
    if (original == nullptr || !is_provisioning_oid(env, oid)) return original;
    const jsize length = env->GetArrayLength(original);
    if (length <= 0 || static_cast<size_t>(length) > kMaxExtensionSize) return original;

    uint8_t *input = static_cast<uint8_t *>(malloc(static_cast<size_t>(length)));
    uint8_t *output = static_cast<uint8_t *>(malloc(static_cast<size_t>(length) + 64));
    if (input == nullptr || output == nullptr) {
        free(input);
        free(output);
        return original;
    }

    env->GetByteArrayRegion(original, 0, length, reinterpret_cast<jbyte *>(input));
    Cursor reader{input, static_cast<size_t>(length), 0};
    Writer writer{output, static_cast<size_t>(length) + 64, 0};
    const bool changed = patch_root(&reader, &writer) && reader.offset == reader.size;
    if (!changed) {
        free(input);
        free(output);
        return original;
    }

    jbyteArray replacement = env->NewByteArray(static_cast<jsize>(writer.length));
    if (replacement != nullptr) {
        env->SetByteArrayRegion(replacement, 0, static_cast<jsize>(writer.length),
                                reinterpret_cast<const jbyte *>(output));
    }
    free(input);
    free(output);
    return replacement == nullptr ? original : replacement;
}

static jbyteArray hooked_get_extension(JNIEnv *env, jclass clazz, jlong certificate, jobject holder,
                                       jstring oid) {
    if (g_original == nullptr) return nullptr;
    return maybe_patch(env, g_original(env, clazz, certificate, holder, oid), oid);
}

static bool is_target_process(JNIEnv *env, jstring name) {
    if (name == nullptr) return false;
    const char *value = env->GetStringUTFChars(name, nullptr);
    if (value == nullptr) return false;
    const size_t target_length = strlen(kTargetPackage);
    const bool matches = strncmp(value, kTargetPackage, target_length) == 0 &&
                         (value[target_length] == '\0' || value[target_length] == ':');
    env->ReleaseStringUTFChars(name, value);
    return matches;
}

static void clear_pending_exception(JNIEnv *env) {
    if (env->ExceptionCheck()) env->ExceptionClear();
}

static void install_class_hooks(zygisk::Api *api, JNIEnv *env) {
    JNINativeMethod method = {
        "X509_get_ext_oid",
        "(JLcom/android/org/conscrypt/OpenSSLX509Certificate;Ljava/lang/String;)[B",
        reinterpret_cast<void *>(hooked_get_extension),
    };
    clear_pending_exception(env);
    api->hookJniNativeMethods(env, "com/android/org/conscrypt/NativeCrypto", &method, 1);
    clear_pending_exception(env);
    if (method.fnPtr == nullptr || method.fnPtr == reinterpret_cast<void *>(hooked_get_extension)) {
        return;
    }
    g_original = reinterpret_cast<GetExtension>(method.fnPtr);
}

static void install_hooks() {
    if (g_api == nullptr || g_env == nullptr || !g_target) return;
    install_class_hooks(g_api, g_env);
}

class ChunqiuRkpHook : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        g_api = api;
        g_env = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        g_target = is_target_process(g_env, args->nice_name);
        if (g_target) install_hooks();
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        if (g_target) return;
        g_api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

    void postServerSpecialize(const zygisk::ServerSpecializeArgs *) override {
        g_api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }
};

}  // namespace

REGISTER_ZYGISK_MODULE(ChunqiuRkpHook)
