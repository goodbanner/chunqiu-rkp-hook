APP_ABI := arm64-v8a armeabi-v7a
APP_PLATFORM := android-29
APP_STL := none
APP_CPPFLAGS := -std=c++17 -fno-exceptions -fno-rtti -fvisibility=hidden
APP_LDFLAGS := -Wl,--gc-sections -Wl,--exclude-libs,ALL
