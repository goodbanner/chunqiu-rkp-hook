#include <jni.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "zygisk.hpp"

using zygisk::Api;
using zygisk::AppSpecializeArgs;
using zygisk::ServerSpecializeArgs;

namespace {

constexpr const char *kTargetPackage = "com.chunqiunativecheck";
constexpr const char *kProvisioningOid = "1.3.6.1.4.1.11129.2.1.30";
constexpr uint64_t kCertsIssuedLimit = 8;
constexpr size_t kMaxExtensionSize = 16384;

using GetExtension = jbyteArray (*)(JNIEnv *, jclass, jlong, jobject, jstring);

static Api *g_api = nullptr;
static JNIEnv *g_env = nullptr;
static GetExtension g_original = nullptr;
static bool g_target = false;

struct Cursor {
    const uint8_t *data;
    size_t size;
    size_t pos;

    bool read_bytes(uint8_t *out, size_t n) {
        if (n > size - pos) return false;
        memcpy(out, data + pos, n);
        pos += n;
        return true;
    }

    bool read_uint8(uint8_t *out) { return read_bytes(out, 1); }

    bool read_uint64(uint64_t *out) {
        uint8_t b[8];
        if (!read_bytes(b, 8)) return false;
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | b[i];
        *out = v;
        return true;
    }

    bool read_len(size_t *len) {
        uint8_t tag;
        if (!read_uint8(&tag)) return false;
        switch (tag & 0xe0) {
            case 0x00:
                *len = tag & 0x1f;
                return true;
            case 0x20: {
                if (tag == 0x20 || (tag & 0x1f) == 0) return false;
                size_t n = tag & 0x1f;
                size_t v = 0;
                for (size_t i = 0; i < n; ++i) {
                    uint8_t b;
                    if (!read_uint8(&b)) return false;
                    v = (v << 8) | b;
                }
                *len = v;
                return true;
            }
            case 0x40:
            case 0x60:
                return false;
            default:
                return false;
        }
    }
};

struct Writer {
    uint8_t *data;
    size_t cap;
    size_t pos;

    bool write_bytes(const uint8_t *src, size_t n) {
        if (n > cap - pos) return false;
        memcpy(data + pos, src, n);
        pos += n;
        return true;
    }

    bool write_uint8(uint8_t v) { return write_bytes(&v, 1); }

    bool write_uint64(uint64_t v) {
        uint8_t b[8];
        for (int i = 7; i >= 0; --i) {
            b[i] = static_cast<uint8_t>(v & 0xff);
            v >>= 8;
        }
        return write_bytes(b, 8);
    }

    bool write_len(uint8_t tag_base, size_t len) {
        if (len < 24) return write_uint8(static_cast<uint8_t>(tag_base | len));
        uint8_t len_bytes[8];
        int n = 0;
        size_t v = len;
        while (v > 0) {
            len_bytes[7 - n] = static_cast<uint8_t>(v & 0xff);
            v >>= 8;
            ++n;
        }
        if (n == 0) n = 1;
        if (!write_uint8(static_cast<uint8_t>(tag_base | (0x20 + n)))) return false;
        return write_bytes(len_bytes + (8 - n), n);
    }
};

static bool read_tlv(Cursor &c, uint8_t *out_tag, size_t *out_len, const uint8_t **out_val) {
    uint8_t tag;
    if (!c.read_uint8(&tag)) return false;
    size_t len = 0;
    if (!c.read_len(&len)) return false;
    if (len > c.size - c.pos) return false;
    *out_tag = tag;
    *out_len = len;
    *out_val = c.data + c.pos;
    c.pos += len;
    return true;
}

static bool write_tlv(Writer &w, uint8_t tag, const uint8_t *val, size_t len) {
    return w.write_len(tag & 0xe0, len) && w.write_bytes(val, len);
}

static bool encode_uint64(uint64_t v, uint8_t out[9], size_t *out_len) {
    if (v <= 23) {
        out[0] = static_cast<uint8_t>(v);
        *out_len = 1;
        return true;
    }
    int n = 0;
    uint8_t b[8];
    while (v > 0) {
        b[7 - n] = static_cast<uint8_t>(v & 0xff);
        v >>= 8;
        ++n;
    }
    out[0] = static_cast<uint8_t>(0x20 + n);
    memcpy(out + 1, b + (8 - n), n);
    *out_len = 1 + n;
    return true;
}

static bool patch_status_value(Cursor &c, Writer &w, uint64_t key) {
    size_t start = c.pos;
    uint8_t tag;
    size_t len;
    const uint8_t *val;
    if (!read_tlv(c, &tag, &len, &val)) return false;
    if ((tag & 0xe0) != 0x00 || (tag & 0x1f) != 2) return false;
    if (len != 1 || (val[0] != 1 && val[0] != 3)) return false;
    uint8_t encoded[9];
    size_t encoded_len = 0;
    if (!encode_uint64(key == 1 ? 0 : 1, encoded, &encoded_len)) return false;
    if (!w.write_uint8(static_cast<uint8_t>(0xa0 | encoded_len))) return false;
    if (!w.write_bytes(encoded, encoded_len)) return false;
    if (!w.write_uint8(0x02) || !w.write_uint8(0x01) || !w.write_uint8(0x00)) return false;
    return true;
}

static bool patch_cbor_map(Cursor &c, Writer &w, bool nested) {
    uint8_t tag;
    size_t len;
    const uint8_t *val;
    size_t start = c.pos;
    if (!w.write_len(0xa0, 0)) return false;
    size_t count_pos = w.pos - 1;
    size_t count = 0;
    while (c.pos < c.size) {
        if (!read_tlv(c, &tag, &len, &val)) return false;
        uint64_t key = 0;
        if ((tag & 0xe0) == 0x00) key = tag & 0x1f;
        else if ((tag & 0xe0) == 0x20 && len <= 8) {
            for (size_t i = 0; i < len; ++i) key = (key << 8) | val[i];
        } else return false;

        if (nested && (key == 1 || key == 3) && (tag & 0xe0) == 0x00) {
            size_t before = c.pos;
            size_t w_before = w.pos;
            if (patch_status_value(c, w, key)) {
                ++count;
                continue;
            }
            c.pos = before;
            w.pos = w_before;
        }

        if (!nested && key == 1 && (tag & 0xe0) == 0x00 && val[0] == 0x18 && len == 2) {
            uint64_t orig = val[1];
            if (orig > kCertsIssuedLimit) {
                uint8_t num[9];
                size_t num_len = 0;
                if (!encode_uint64(kCertsIssuedLimit, num, &num_len)) return false;
                if (!w.write_uint8(0x01) || !w.write_len(0x40, num_len) ||
                    !w.write_bytes(num, num_len)) return false;
                ++count;
                continue;
            }
        }

        if (!nested && key == 5 && (tag & 0xe0) == 0xa0) {
            Cursor nc{val, len, 0};
            size_t nstart = w.pos;
            if (!w.write_len(0xa0, 0)) return false;
            size_t ncount_pos = w.pos - 1;
            size_t ncount = 0;
            while (nc.pos < nc.size) {
                uint8_t ntag;
                size_t nlen;
                const uint8_t *nval;
                if (!read_tlv(nc, &ntag, &nlen, &nval)) return false;
                uint64_t nkey = 0;
                if ((ntag & 0xe0) == 0x00) nkey = ntag & 0x1f;
                else if ((ntag & 0xe0) == 0x20 && nlen <= 8) {
                    for (size_t i = 0; i < nlen; ++i) nkey = (nkey << 8) | nval[i];
                } else return false;

                if ((nkey == 1 || nkey == 3) && (ntag & 0xe0) == 0x00) {
                    size_t nbefore = nc.pos;
                    size_t nw_before = w.pos;
                    if (patch_status_value(nc, w, nkey)) {
                        ++ncount;
                        continue;
                    }
                    nc.pos = nbefore;
                    w.pos = nw_before;
                }
                if (!write_tlv(w, ntag, nval, nlen)) return false;
                ++ncount;
            }
            if (ncount < 24) w.data[ncount_pos] = static_cast<uint8_t>(0xa0 | ncount);
            else return false;
            ++count;
            continue;
        }

        if (!nested && key == 8 && (tag & 0xe0) == 0x60 && len == 6 &&
            memcmp(val, "orange", 6) == 0) {
            if (!w.write_uint8(0x08) || !w.write_len(0x60, 5) ||
                !w.write_bytes(reinterpret_cast<const uint8_t *>("green"), 5)) return false;
            ++count;
            continue;
        }

        if (!write_tlv(w, tag, val, len)) return false;
        ++count;
    }
    if (count < 24) w.data[count_pos] = static_cast<uint8_t>(0xa0 | count);
    else return false;
    return w.pos > start;
}

static jbyteArray patch_extension(JNIEnv *env, jbyteArray original, jstring oid) {
    if (original == nullptr || oid == nullptr) return original;
    const char *oid_chars = env->GetStringUTFChars(oid, nullptr);
    if (oid_chars == nullptr) return original;
    bool target = strcmp(oid_chars, kProvisioningOid) == 0;
    env->ReleaseStringUTFChars(oid, oid_chars);
    if (!target) return original;

    jsize len = env->GetArrayLength(original);
    if (len <= 0 || static_cast<size_t>(len) > kMaxExtensionSize) return original;
    uint8_t *buf = new (std::nothrow) uint8_t[len];
    if (buf == nullptr) return original;
    env->GetByteArrayRegion(original, 0, len, reinterpret_cast<jbyte *>(buf));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        delete[] buf;
        return original;
    }

    Cursor c{buf, static_cast<size_t>(len), 0};
    uint8_t *out = new (std::nothrow) uint8_t[kMaxExtensionSize * 2];
    if (out == nullptr) {
        delete[] buf;
        return original;
    }
    Writer w{out, kMaxExtensionSize * 2, 0};
    bool ok = patch_cbor_map(c, w, false);
    if (ok && c.pos == c.size && w.pos > 0) {
        jbyteArray result = env->NewByteArray(static_cast<jsize>(w.pos));
        if (result != nullptr) {
            env->SetByteArrayRegion(result, 0, static_cast<jsize>(w.pos),
                                    reinterpret_cast<const jbyte *>(out));
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                env->DeleteLocalRef(result);
                result = nullptr;
            }
        } else if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
        if (result != nullptr) {
            delete[] buf;
            delete[] out;
            return result;
        }
    }
    delete[] buf;
    delete[] out;
    return original;
}

static jbyteArray hooked_get_extension(JNIEnv *env, jclass clazz, jlong certificate, jobject holder,
                                       jstring oid) {
    if (g_original == nullptr) return nullptr;
    return patch_extension(env, g_original(env, clazz, certificate, holder, oid), oid);
}

static bool is_target_process(JNIEnv *env, jstring name) {
    if (name == nullptr) return false;
    const char *chars = env->GetStringUTFChars(name, nullptr);
    if (chars == nullptr) return false;
    size_t len = strlen(chars);
    size_t klen = strlen(kTargetPackage);
    bool matches = len >= klen && memcmp(chars, kTargetPackage, klen) == 0 &&
                   (len == klen || chars[klen] == '\0' || chars[klen] == ':');
    env->ReleaseStringUTFChars(name, chars);
    return matches;
}

static void clear_pending_exception(JNIEnv *env) {
    if (env->ExceptionCheck()) env->ExceptionClear();
}

static void install_class_hooks(Api *api, JNIEnv *env) {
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
    void onLoad(Api *api, JNIEnv *env) override {
        g_api = api;
        g_env = env;
    }

    void preAppSpecialize(AppSpecializeArgs *args) override {
        if (is_target_process(g_env, args->nice_name)) {
            g_target = true;
            install_hooks();
        }
    }

    void postAppSpecialize(const AppSpecializeArgs *) override {
        if (!g_target) {
            g_api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
        }
    }

    void postServerSpecialize(const ServerSpecializeArgs *) override {
        g_api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }
};

}  // namespace

REGISTER_ZYGISK_MODULE(ChunqiuRkpHook)
