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

using LegacyGetExtension = jbyteArray (*)(JNIEnv *, jclass, jlong, jstring);
using HolderGetExtension = jbyteArray (*)(JNIEnv *, jclass, jlong, jobject, jstring);

static zygisk::Api *g_api = nullptr;
static JNIEnv *g_env = nullptr;
static LegacyGetExtension g_legacy_original = nullptr;
static HolderGetExtension g_holder_original = nullptr;
static bool g_target = false;

struct Cursor {
    const uint8_t *data;
    size_t size;
    size_t offset;
};

struct Writer {
    uint8_t *data;
    size_t capacity;
    size_t offset;
};

struct PatchState {
    bool top_key_one;
    bool top_key_five;
    bool top_key_eight;
    bool nested_status_map;
    bool changed_count;
    bool changed_status;
    bool changed_boot_state;
};

static bool cursor_has(const Cursor &cursor, size_t count) {
    return count <= cursor.size - cursor.offset;
}

static bool read_uint(Cursor *cursor, uint8_t *major, uint64_t *argument, size_t *header_size) {
    if (!cursor_has(*cursor, 1)) return false;
    const uint8_t initial = cursor->data[cursor->offset++];
    const uint8_t initial_major = initial >> 5;
    const uint8_t additional = initial & 0x1f;
    uint64_t value = 0;
    size_t bytes = 0;

    if (additional < 24) {
        value = additional;
    } else if (additional == 24) {
        bytes = 1;
    } else if (additional == 25) {
        bytes = 2;
    } else if (additional == 26) {
        bytes = 4;
    } else if (additional == 27) {
        bytes = 8;
    } else {
        return false;
    }

    if (bytes != 0) {
        if (!cursor_has(*cursor, bytes)) return false;
        for (size_t index = 0; index < bytes; ++index) {
            value = (value << 8) | cursor->data[cursor->offset++];
        }
    }

    *major = initial_major;
    *argument = value;
    *header_size = bytes == 0 ? 1 : bytes + 1;
    return true;
}

static bool write_uint(Writer *writer, uint8_t major, uint64_t argument) {
    size_t bytes = 0;
    uint8_t additional = 0;
    if (argument < 24) {
        additional = static_cast<uint8_t>(argument);
    } else if (argument <= 0xff) {
        additional = 24;
        bytes = 1;
    } else if (argument <= 0xffff) {
        additional = 25;
        bytes = 2;
    } else if (argument <= 0xffffffffULL) {
        additional = 26;
        bytes = 4;
    } else {
        additional = 27;
        bytes = 8;
    }

    if (writer->offset > writer->capacity - (1 + bytes)) return false;
    writer->data[writer->offset++] = static_cast<uint8_t>((major << 5) | additional);
    for (size_t index = 0; index < bytes; ++index) {
        const size_t shift = (bytes - index - 1) * 8;
        writer->data[writer->offset++] = static_cast<uint8_t>((argument >> shift) & 0xff);
    }
    return true;
}

static bool copy_bytes(Writer *writer, const uint8_t *data, size_t size) {
    if (size > writer->capacity - writer->offset) return false;
    memcpy(writer->data + writer->offset, data, size);
    writer->offset += size;
    return true;
}

static bool skip_item(Cursor *cursor, int depth);

static bool skip_item(Cursor *cursor, int depth) {
    if (depth > 32) return false;
    const size_t start = cursor->offset;
    uint8_t major = 0;
    uint64_t argument = 0;
    size_t header_size = 0;
    if (!read_uint(cursor, &major, &argument, &header_size)) return false;

    if (major == 0 || major == 1) return true;
    if (major == 2 || major == 3) {
        if (!cursor_has(*cursor, static_cast<size_t>(argument))) {
            cursor->offset = start;
            return false;
        }
        cursor->offset += static_cast<size_t>(argument);
        return true;
    }
    if (major == 4) {
        for (uint64_t index = 0; index < argument; ++index) {
            if (!skip_item(cursor, depth + 1)) {
                cursor->offset = start;
                return false;
            }
        }
        return true;
    }
    if (major == 5) {
        for (uint64_t index = 0; index < argument * 2; ++index) {
            if (!skip_item(cursor, depth + 1)) {
                cursor->offset = start;
                return false;
            }
        }
        return true;
    }
    if (major == 6) return skip_item(cursor, depth + 1);
    if (major == 7) return true;
    return false;
}

static bool copy_item(Cursor *cursor, Writer *writer, int depth) {
    const size_t start = cursor->offset;
    if (!skip_item(cursor, depth)) return false;
    return copy_bytes(writer, cursor->data + start, cursor->offset - start);
}

static bool read_map_key(Cursor *cursor, uint64_t *key, size_t *start, size_t *size) {
    *start = cursor->offset;
    uint8_t major = 0;
    uint64_t argument = 0;
    size_t header_size = 0;
    if (!read_uint(cursor, &major, &argument, &header_size) || major != 0) return false;
    *key = argument;
    *size = cursor->offset - *start;
    return true;
}

static bool write_text(Writer *writer, const char *text) {
    const size_t length = strlen(text);
    return write_uint(writer, 3, length) && copy_bytes(writer,
                                                        reinterpret_cast<const uint8_t *>(text),
                                                        length);
}

static bool rewrite_text(Cursor *cursor, Writer *writer, const char *replacement,
                         bool *changed) {
    const size_t start = cursor->offset;
    uint8_t major = 0;
    uint64_t argument = 0;
    size_t header_size = 0;
    if (!read_uint(cursor, &major, &argument, &header_size) || major != 3 ||
        argument > static_cast<uint64_t>(cursor->size - cursor->offset)) {
        cursor->offset = start;
        return false;
    }
    const char *value = reinterpret_cast<const char *>(cursor->data + cursor->offset);
    const size_t value_length = static_cast<size_t>(argument);
    const bool is_not_approved = value_length == 12 && memcmp(value, "NOT_APPROVED", 12) == 0;
    const bool is_boot_state = value_length == 6 && memcmp(value, "orange", 6) == 0;
    const bool should_replace = (is_not_approved || is_boot_state) && replacement != nullptr;
    cursor->offset += value_length;
    if (!should_replace) return copy_bytes(writer, cursor->data + start, cursor->offset - start);
    *changed = true;
    return write_text(writer, replacement);
}

static bool rewrite_map(Cursor *cursor, Writer *writer, int depth, bool nested,
                        PatchState *state);

static bool rewrite_item(Cursor *cursor, Writer *writer, int depth, bool nested,
                         PatchState *state) {
    const size_t start = cursor->offset;
    uint8_t major = 0;
    uint64_t argument = 0;
    size_t header_size = 0;
    if (!read_uint(cursor, &major, &argument, &header_size)) return false;
    cursor->offset = start;
    if (major == 5) return rewrite_map(cursor, writer, depth, nested, state);
    return copy_item(cursor, writer, depth);
}

static bool rewrite_map(Cursor *cursor, Writer *writer, int depth, bool nested,
                        PatchState *state) {
    if (depth > 16) return false;
    const size_t start = cursor->offset;
    uint8_t major = 0;
    uint64_t entries = 0;
    size_t header_size = 0;
    if (!read_uint(cursor, &major, &entries, &header_size) || major != 5) {
        cursor->offset = start;
        return false;
    }
    if (!write_uint(writer, 5, entries)) {
        cursor->offset = start;
        return false;
    }

    for (uint64_t entry = 0; entry < entries; ++entry) {
        uint64_t key = 0;
        size_t key_start = 0;
        size_t key_size = 0;
        if (!read_map_key(cursor, &key, &key_start, &key_size) ||
            !copy_bytes(writer, cursor->data + key_start, key_size)) {
            cursor->offset = start;
            return false;
        }

        const size_t value_start = cursor->offset;
        if (!nested && key == 1) {
            uint8_t value_major = 0;
            uint64_t value = 0;
            size_t value_header = 0;
            if (!read_uint(cursor, &value_major, &value, &value_header) || value_major != 0) {
                cursor->offset = start;
                return false;
            }
            if (value > kCertsIssuedLimit) {
                state->changed_count = true;
                if (!write_uint(writer, 0, kCertsIssuedLimit)) {
                    cursor->offset = start;
                    return false;
                }
            } else if (!copy_bytes(writer, cursor->data + value_start,
                                   cursor->offset - value_start)) {
                cursor->offset = start;
                return false;
            }
            state->top_key_one = true;
            continue;
        }

        if (!nested && key == 5) {
            state->top_key_five = true;
            state->nested_status_map = true;
            if (!rewrite_item(cursor, writer, depth + 1, true, state)) {
                cursor->offset = start;
                return false;
            }
            continue;
        }

        if (!nested && key == 8) {
            state->top_key_eight = true;
            bool changed = false;
            if (!rewrite_text(cursor, writer, "green", &changed)) {
                cursor->offset = start;
                return false;
            }
            state->changed_boot_state = state->changed_boot_state || changed;
            continue;
        }

        if (nested && (key == 1 || key == 3)) {
            bool changed = false;
            if (!rewrite_text(cursor, writer, "APPROVED", &changed)) {
                cursor->offset = start;
                return false;
            }
            state->changed_status = state->changed_status || changed;
            continue;
        }

        if (!copy_item(cursor, writer, depth + 1)) {
            cursor->offset = start;
            return false;
        }
    }
    return true;
}

static bool read_der_length(const uint8_t *data, size_t size, size_t *offset, size_t *length) {
    if (*offset >= size) return false;
    const uint8_t first = data[(*offset)++];
    if ((first & 0x80) == 0) {
        *length = first;
        return true;
    }
    const size_t bytes = first & 0x7f;
    if (bytes == 0 || bytes > sizeof(size_t) || bytes > size - *offset) return false;
    size_t value = 0;
    for (size_t index = 0; index < bytes; ++index) {
        if (value > (SIZE_MAX >> 8)) return false;
        value = (value << 8) | data[(*offset)++];
    }
    *length = value;
    return true;
}

static bool write_der_length(Writer *writer, size_t length) {
    if (length < 128) {
        if (writer->offset >= writer->capacity) return false;
        writer->data[writer->offset++] = static_cast<uint8_t>(length);
        return true;
    }
    size_t bytes = 0;
    size_t value = length;
    while (value != 0) {
        ++bytes;
        value >>= 8;
    }
    if (bytes > 8 || bytes + 1 > writer->capacity - writer->offset) return false;
    writer->data[writer->offset++] = static_cast<uint8_t>(0x80 | bytes);
    for (size_t index = 0; index < bytes; ++index) {
        const size_t shift = (bytes - index - 1) * 8;
        writer->data[writer->offset++] = static_cast<uint8_t>((length >> shift) & 0xff);
    }
    return true;
}

static bool patch_extension(const uint8_t *input, size_t input_size, uint8_t *output,
                            size_t output_capacity, size_t *output_size) {
    if (input_size < 2 || input[0] != 0x04) return false;
    size_t payload_offset = 1;
    size_t payload_size = 0;
    if (!read_der_length(input, input_size, &payload_offset, &payload_size) ||
        payload_size != input_size - payload_offset || payload_size == 0) {
        return false;
    }

    Cursor cursor{input + payload_offset, payload_size, 0};
    Writer payload_writer{output + 8, output_capacity - 8, 0};
    PatchState state{};
    if (!rewrite_item(&cursor, &payload_writer, 0, false, &state) ||
        cursor.offset != cursor.size || !state.top_key_one ||
        (!state.top_key_five && !state.top_key_eight) ||
        (!state.changed_count && !state.changed_status && !state.changed_boot_state)) {
        return false;
    }

    Writer result{output, output_capacity, 0};
    if (result.capacity < 1 || !copy_bytes(&result, input, 1) ||
        !write_der_length(&result, payload_writer.offset) ||
        !copy_bytes(&result, payload_writer.data, payload_writer.offset)) {
        return false;
    }
    *output_size = result.offset;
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
    size_t output_size = 0;
    const bool changed = patch_extension(input, static_cast<size_t>(length), output,
                                         static_cast<size_t>(length) + 64, &output_size);
    if (!changed) {
        free(input);
        free(output);
        return original;
    }

    jbyteArray replacement = env->NewByteArray(static_cast<jsize>(output_size));
    if (replacement != nullptr) {
        env->SetByteArrayRegion(replacement, 0, static_cast<jsize>(output_size),
                                reinterpret_cast<const jbyte *>(output));
    }
    free(input);
    free(output);
    return replacement == nullptr ? original : replacement;
}

static jbyteArray hooked_legacy(JNIEnv *env, jclass clazz, jlong certificate, jstring oid) {
    if (g_legacy_original == nullptr) return nullptr;
    return maybe_patch(env, g_legacy_original(env, clazz, certificate, oid), oid);
}

static jbyteArray hooked_holder(JNIEnv *env, jclass clazz, jlong certificate, jobject holder,
                                jstring oid) {
    if (g_holder_original == nullptr) return nullptr;
    return maybe_patch(env, g_holder_original(env, clazz, certificate, holder, oid), oid);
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

static void install_class_hooks(zygisk::Api *api, JNIEnv *env, const char *class_name) {
    JNINativeMethod legacy[] = {
        {"X509_get_ext_oid", "(JLjava/lang/String;)[B", reinterpret_cast<void *>(hooked_legacy)},
    };
    api->hookJniNativeMethods(env, class_name, legacy, 1);
    if (legacy[0].fnPtr != nullptr && g_legacy_original == nullptr) {
        g_legacy_original = reinterpret_cast<LegacyGetExtension>(legacy[0].fnPtr);
    }

    JNINativeMethod holder[] = {
        {"X509_get_ext_oid", "(JLjava/lang/Object;Ljava/lang/String;)[B",
         reinterpret_cast<void *>(hooked_holder)},
    };
    api->hookJniNativeMethods(env, class_name, holder, 1);
    if (holder[0].fnPtr != nullptr && g_holder_original == nullptr) {
        g_holder_original = reinterpret_cast<HolderGetExtension>(holder[0].fnPtr);
    }
}

static void install_hooks() {
    if (g_api == nullptr || g_env == nullptr || !g_target) return;
    install_class_hooks(g_api, g_env, "com/android/org/conscrypt/NativeCrypto");
    install_class_hooks(g_api, g_env, "org/conscrypt/NativeCrypto");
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

}

REGISTER_ZYGISK_MODULE(ChunqiuRkpHook)
